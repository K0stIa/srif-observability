"""Tests for narrow ECC loopback proxy, SQLite WAL scoping, Nasiko hook guard, and collector negative controls."""

from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

from srif_obs.collectors import CollectorConfig, collect_snapshot
from srif_obs.contracts import EvidenceLane, ExecutionStatus, Provenance, SourceHealth
from srif_obs.ecc_proxy import EccProxyConfig, is_allowed_path, make_proxy_handler
from scripts.scope_ecc_db import scope_ecc_sqlite
from scripts.nasiko_hook_guard import GuardPolicy, evaluate_hook_event


class TestEccProxyAndHooks(unittest.TestCase):
    def test_ecc_proxy_exact_routes_traversal_host_origin_and_head(self) -> None:
        self.assertTrue(is_allowed_path("/"))
        self.assertTrue(is_allowed_path("/assets/ecc-icon.svg"))
        self.assertTrue(is_allowed_path("/api/health"))
        self.assertTrue(is_allowed_path("/api/snapshot"))
        self.assertFalse(is_allowed_path("/api/proximity"))
        self.assertFalse(is_allowed_path("/api/control-plane"))
        self.assertFalse(is_allowed_path("/assets/../api/control-plane"))
        self.assertFalse(is_allowed_path("/assets/%2e%2e/api/control-plane"))
        self.assertFalse(is_allowed_path("http://127.0.0.1:18455/api/snapshot"))

        class FakeBackend(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/api/snapshot":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"sessions":[],"allowActions":false}')
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"allowActions":false}')

        backend = ThreadingHTTPServer(("127.0.0.1", 0), FakeBackend)
        bport = backend.server_address[1]
        bt = threading.Thread(target=backend.serve_forever, daemon=True)
        bt.start()

        cfg = EccProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            backend_host="127.0.0.1",
            backend_port=bport,
            allowed_hosts=frozenset({"obs.example.ts.net:8445"}),
            allowed_origins=frozenset({"https://obs.example.ts.net:8445"}),
        )
        proxy = ThreadingHTTPServer(("127.0.0.1", 0), make_proxy_handler(cfg))
        pport = proxy.server_address[1]
        pt = threading.Thread(target=proxy.serve_forever, daemon=True)
        pt.start()

        try:
            conn = HTTPConnection("127.0.0.1", pport, timeout=3)
            # Wrong Host -> 421
            conn.request("GET", "/api/snapshot", headers={"Host": "evil.example:8445"})
            r_host = conn.getresponse()
            self.assertEqual(r_host.status, 421)
            r_host.read()

            # Wrong Origin -> 403
            conn.request(
                "GET",
                "/api/snapshot",
                headers={"Host": "obs.example.ts.net:8445", "Origin": "https://evil.example"},
            )
            r_orig = conn.getresponse()
            self.assertEqual(r_orig.status, 403)
            r_orig.read()

            # Encoded and direct traversal -> 403
            for bad_path in ("/assets/../api/control-plane", "/assets/%2e%2e/api/control-plane", "/api/proximity"):
                conn.request("GET", bad_path, headers={"Host": "obs.example.ts.net:8445"})
                r_bad = conn.getresponse()
                self.assertEqual(r_bad.status, 403)
                r_bad.read()

            # POST -> 405
            conn.request("POST", "/api/snapshot", headers={"Host": "obs.example.ts.net:8445"})
            r_post = conn.getresponse()
            self.assertEqual(r_post.status, 405)
            r_post.read()

            # Valid GET /api/snapshot -> 200
            conn.request(
                "GET",
                "/api/snapshot",
                headers={
                    "Host": "obs.example.ts.net:8445",
                    "Origin": "https://obs.example.ts.net:8445",
                },
            )
            r_ok = conn.getresponse()
            self.assertEqual(r_ok.status, 200)
            self.assertIn(b"allowActions", r_ok.read())

            # HEAD /api/snapshot -> 200 with empty body via backend GET
            conn.request(
                "HEAD",
                "/api/snapshot",
                headers={"Host": "obs.example.ts.net:8445"},
            )
            r_head = conn.getresponse()
            self.assertEqual(r_head.status, 200)
            self.assertEqual(r_head.read(), b"")
            conn.close()
        finally:
            proxy.shutdown()
            proxy.server_close()
            backend.shutdown()
            backend.server_close()

    def test_scope_ecc2_sqlite_wal_backup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            src = tmp_path / "live.db"
            dst = tmp_path / "scoped.db"
            conn = sqlite3.connect(str(src))
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                "CREATE TABLE sessions (id TEXT PRIMARY KEY, task TEXT, project TEXT, harness TEXT, "
                "working_dir TEXT, state TEXT, worktree_path TEXT, worktree_branch TEXT, "
                "created_at TEXT, updated_at TEXT, last_heartbeat_at TEXT)"
            )
            conn.execute(
                "INSERT INTO sessions VALUES ('s1', 'pr-123', 'srif_vio', 'codex', '/srv/example/srif_vio', "
                "'active', '/tmp/wt1', 'feat/x', '2026-12-05T18:00:00Z', '2026-12-05T19:00:00Z', '2026-12-05T19:00:00Z')"
            )
            conn.execute(
                "INSERT INTO sessions VALUES ('s2', 'unrelated', 'other', 'claude', '/tmp/other', "
                "'completed', NULL, NULL, '2026-12-05T18:00:00Z', '2026-12-05T19:00:00Z', '2026-12-05T19:00:00Z')"
            )
            conn.commit()
            conn.close()

            kept = scope_ecc_sqlite(src, dst, ["srif_vio"])
            self.assertEqual(kept, 1)
            out_conn = sqlite3.connect(str(dst))
            rows = out_conn.execute("SELECT id FROM sessions").fetchall()
            out_conn.close()
            self.assertEqual(rows, [("s1",)])

    def test_nasiko_hook_guard_rollout_meta_timestamps_and_turn_events(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            repo = tmp_path / "srif_vio"
            repo.mkdir()
            subprocess.check_call(["git", "-C", str(repo), "init", "-q"])
            subprocess.check_call(["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/K0stIa/srif_vio.git"])
            common_dir = (repo / ".git").resolve()

            foreign = tmp_path / "other_repo"
            foreign.mkdir()
            subprocess.check_call(["git", "-C", str(foreign), "init", "-q"])
            # Foreign host with same owner/repo must be rejected
            subprocess.check_call(["git", "-C", str(foreign), "remote", "add", "origin", "https://example.invalid/K0stIa/srif_vio.git"])

            sessions_dir = tmp_path / "codex_sessions"
            sessions_dir.mkdir()
            rollout_ok = sessions_dir / "rollout-1.jsonl"
            rollout_ok.write_text(
                json.dumps({
                    "type": "session_meta",
                    "payload": {"id": "sess-1", "cwd": str(repo), "timestamp": "2026-12-05T19:05:00+02:00"},
                }) + "\n",
                encoding="utf-8",
            )
            rollout_pre = sessions_dir / "rollout-pre.jsonl"
            rollout_pre.write_text(
                json.dumps({
                    "type": "session_meta",
                    "payload": {"id": "sess-pre", "cwd": str(repo), "timestamp": "2026-12-05T19:30:00+03:00"},  # 16:30Z < 17:00Z!
                }) + "\n",
                encoding="utf-8",
            )
            rollout_foreign = sessions_dir / "rollout-foreign.jsonl"
            rollout_foreign.write_text(
                json.dumps({
                    "type": "session_meta",
                    "payload": {"id": "sess-f", "cwd": str(foreign), "timestamp": "2026-12-05T19:05:00Z"},
                }) + "\n",
                encoding="utf-8",
            )

            stub_log = tmp_path / "stub_calls.jsonl"
            stub_cli = tmp_path / "stub_nasiko.py"
            stub_cli.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                f"with open({str(stub_log)!r}, 'ab') as f:\n"
                "    f.write(sys.stdin.buffer.read() + b'\\n---END---\\n')\n",
                encoding="utf-8",
            )
            stub_cli.chmod(0o755)

            policy = GuardPolicy(
                allowed_roots=(repo,),
                allowed_common_dirs=(common_dir,),
                allowed_origins=("https://github.com/K0stIa/srif_vio.git",),
                allowed_transcript_roots=(sessions_dir,),
                watermark_iso="2026-12-05T17:00:00Z",
                nasiko_bin=stub_cli,
                max_payload_bytes=4096,
            )

            # 1. Forged stdin session_meta pointing to repo, while actual rollout points to foreign -> REJECTED
            forged_stdin = json.dumps({
                "session_id": "sess-f",
                "turn_id": "t1",
                "hook_event_name": "UserPromptSubmit",
                "transcript_path": str(rollout_foreign),
                "session_meta": {"cwd": str(repo), "timestamp": "2026-12-05T19:05:00Z"},
            }).encode()
            ok_f, reason_f = evaluate_hook_event(forged_stdin, policy)
            self.assertFalse(ok_f, reason_f)

            # 1b. Direct foreign-host rollout -> REJECTED
            foreign_direct = json.dumps({
                "session_id": "sess-f",
                "turn_id": "t1",
                "hook_event_name": "UserPromptSubmit",
                "transcript_path": str(rollout_foreign),
            }).encode()
            ok_fd, _ = evaluate_hook_event(foreign_direct, policy)
            self.assertFalse(ok_fd)

            # 2. Pre-watermark offset timestamp (19:30+03:00 == 16:30Z < 17:00Z) -> REJECTED
            pre_stdin = json.dumps({
                "session_id": "sess-pre",
                "turn_id": "t1",
                "hook_event_name": "UserPromptSubmit",
                "transcript_path": str(rollout_pre),
            }).encode()
            ok_pre, _ = evaluate_hook_event(pre_stdin, policy)
            self.assertFalse(ok_pre)

            # 3. Overlarge stdin rejected
            ok_big, _ = evaluate_hook_event(b"{" + b" " * 5000 + b"}", policy)
            self.assertFalse(ok_big)

            # 4. Malformed health.json must NOT prevent valid reporting; same turn events reach stub unchanged
            cfg_file = tmp_path / "guard_cfg.json"
            health_file = tmp_path / "health.json"
            health_file.write_text("{corrupt-json", encoding="utf-8")
            cfg_file.write_text(
                json.dumps({
                    "allowed_roots": [str(repo)],
                    "allowed_common_dirs": [str(common_dir)],
                    "allowed_origins": ["https://github.com/K0stIa/srif_vio.git"],
                    "allowed_transcript_roots": [str(sessions_dir)],
                    "watermark_iso": "2026-12-05T17:00:00Z",
                    "nasiko_bin": str(stub_cli),
                    "health_path": str(health_file),
                    "max_payload_bytes": 4096,
                }),
                encoding="utf-8",
            )
            events = [
                json.dumps({"session_id": "sess-1", "turn_id": "t1", "hook_event_name": "UserPromptSubmit", "transcript_path": str(rollout_ok)}).encode(),
                json.dumps({"session_id": "sess-1", "turn_id": "t1", "hook_event_name": "PostToolUse", "tool_use_id": "tool-1", "transcript_path": str(rollout_ok)}).encode(),
                json.dumps({"session_id": "sess-1", "turn_id": "t1", "hook_event_name": "PostToolUse", "tool_use_id": "tool-2", "transcript_path": str(rollout_ok)}).encode(),
                json.dumps({"session_id": "sess-1", "turn_id": "t1", "hook_event_name": "Stop", "transcript_path": str(rollout_ok)}).encode(),
            ]
            for ev in events:
                subprocess.run(
                    [sys.executable, str(Path(__file__).resolve().parents[1] / "scripts" / "nasiko_hook_guard.py"), "--config", str(cfg_file)],
                    input=ev,
                    check=True,
                )
            recorded = stub_log.read_bytes().split(b"\n---END---\n")[:-1]
            self.assertEqual(recorded, events)


class TestCollectorNegativeControls(unittest.TestCase):
    def _base_cfg(self, tmp: Path) -> CollectorConfig:
        rc_dir = tmp / "rc003"
        rc_dir.mkdir(parents=True)
        # Non-boolean string "false" must stay None with missing_reasons
        (rc_dir / "gate-config.json").write_text(
            json.dumps({"base_branch": "release-condidate", "merge_policy": {"allow_auto_on_production": "false"}}),
            encoding="utf-8",
        )
        (rc_dir / "staged-manifest.json").write_text(json.dumps({"revision": "abc"}), encoding="utf-8")
        qa_prof = tmp / "qa_profile.json"
        qa_prof.write_text(json.dumps({"heads": {"123": "head123"}}), encoding="utf-8")
        live = tmp / "live.json"
        live.write_text("{}", encoding="utf-8")
        qa_res = tmp / "qa_results"
        qa_res.mkdir()
        (qa_res / "progress.json").write_text("{}", encoding="utf-8")
        fleet = tmp / "fleet"
        (fleet / "audits" / "vio-formal-phase9").mkdir(parents=True)
        (fleet / "qualifications" / "euroc-fej-20261114").mkdir(parents=True)
        (fleet / "qualifications" / "euroc-fej-20261114" / "provenance.txt").write_text("x", encoding="utf-8")
        lean = tmp / "lean"
        lean.mkdir()
        (lean / "release.json").write_text(json.dumps({"tag_name": "v4.19.0"}), encoding="utf-8")

        return CollectorConfig(
            repo_root=tmp,
            srif_vio_checkout=tmp,
            rc003_accept_dir=rc_dir,
            qa_profile_path=qa_prof,
            qa_admission_live_path=live,
            qa_results_dir=qa_res,
            srif_fleet_dir=fleet,
            lean_replay_dir=lean,
            ecc_db_path=tmp / "ecc.db",
            nasiko_status_path=None,
            evidence_dir=tmp / "evidence",
            links={"nasiko": "https://example.invalid:8444"},
        )

    def test_qa_only_never_creates_canonical_task_and_non_bool_auto_stays_none(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = self._base_cfg(tmp)

            foreign_dir = cfg.qa_results_dir / "job-foreign"
            foreign_dir.mkdir()
            (foreign_dir / "manifest.json").write_text(
                json.dumps({"job_id": "job-foreign", "pr": 123, "repository": "evil/srif_vio", "head": "head123", "receipt_sha256": "deadbeef"}),
                encoding="utf-8",
            )

            real_dir = cfg.qa_results_dir / "job-real"
            real_dir.mkdir()
            (real_dir / "evidence.tar").write_bytes(b"actual-bytes")
            (real_dir / "manifest.json").write_text(
                json.dumps({
                    "schema": "srif-vio-qa-job-v1",
                    "job_id": "job-real",
                    "pr": 123,
                    "repository": "K0stIa/srif_vio",
                    "head": "head123",
                    "receipt_sha256": "deadbeef",
                    "evidence_sha256": "0" * 64,
                }),
                encoding="utf-8",
            )

            from srif_obs.contracts import Verdict
            snap = collect_snapshot(cfg)
            self.assertIsNone(snap.profile.allow_auto_on_production)
            self.assertIn("allow_auto_on_production", snap.profile.missing_reasons)
            self.assertEqual(snap.tasks, [])
            # Strict qa_archive rejects unverified/untrusted QA dirs without creating episodes
            self.assertEqual(snap.episodes, [])
            qa_src = next(s for s in snap.sources if s.namespace == "rc003_qa")
            self.assertEqual(qa_src.health, SourceHealth.PARTIAL)
            qa_cov = next(c for c in snap.coverage if c.family == "formal_qa")
            self.assertEqual(qa_cov.observed, 2)
            self.assertEqual(qa_cov.handled, 0)
            self.assertEqual(qa_cov.skipped, 2)
            # Without result_manifest.json, provenance.txt cannot populate trajectory lane -> MISSING
            traj_assess = next(a for a in snap.assessments if a.lane == EvidenceLane.TRAJECTORY_QUALITY)
            self.assertEqual(traj_assess.provenance, Provenance.MISSING)
            self.assertIsNone(traj_assess.verdict)

    def test_ecc2_row_explicit_linkage_cached_board_21_truncation_and_idle_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = self._base_cfg(tmp)

            board_path = tmp / "board.json"
            import hashlib
            from srif_obs.board_projection import compact as bp_compact, sha as bp_sha
            bp_source = {
                "repository": "K0stIa/srif_vio",
                "repository_database_id": 1274539300,
                "repository_id": "R_kgDOS_ftJM",
                "owner": {"login": "K0stIa", "database_id": 1167576},
                "project_id": "PVT_kwDOA123",
                "project_number": 2,
                "project_url": "https://github.com/users/K0stIa/projects/2",
            }
            bp_items = [{
                "item_id": "pr-123",
                "project_id": "PVT_kwDOA123",
                "archived": False,
                "scope": "target_repository",
                "state_owner": {"name": "Super Board", "basis": "configured_project_scope"},
                "status": {
                    "name": "In Review",
                    "updated_at": "2026-12-05T18:59:00Z",
                    "field_id": "PVTSSF_1",
                    "option_id": "opt_1",
                },
                "item_updated_at": "2026-12-05T18:59:00Z",
                "content": {
                    "kind": "PullRequest",
                    "id": "PR_123",
                    "number": 123,
                    "title": "Fix PR 123",
                    "state": "OPEN",
                    "url": "https://github.com/K0stIa/srif_vio/pull/123",
                    "repository": "K0stIa/srif_vio",
                    "repository_id": "R_kgDOS_ftJM",
                    "repository_database_id": 1274539300,
                    "head_sha": "a" * 40,
                    "base_sha": "b" * 40,
                    "base_ref_name": "release-condidate",
                },
            }]
            cap_obj = {
                "schema": "github-project-v2-capture/v1",
                "kind": "complete-project-items",
                "replacement_allowed": True,
                "pagination_complete": True,
                "atomic_source_snapshot": False,
                "expected_project_id": "PVT_kwDOA123",
                "authority": {"dispatcher": "Super Board", "basis": "configured_project_scope", "task_state_writes": False},
                "collection_started_at": "2026-12-05T19:00:00Z",
                "collection_finished_at": "2026-12-05T19:00:05Z",
                "reported_total_count": 1,
                "captured_item_count": 1,
                "source_revision_kind": "derived-capture-sha256",
                "source_revision": bp_sha(bp_compact({"source": bp_source, "items": bp_items})),
                "source": bp_source,
                "coverage": {
                    "target_repository": 1,
                    "other_repository": 0,
                    "draft_without_repository_binding": 0,
                    "unavailable_content": 0,
                },
                "items": bp_items,
            }
            cap_bytes = json.dumps(cap_obj).encode("utf-8")
            cap_path = tmp / "capture.json"
            cap_path.write_bytes(cap_bytes)
            res_path = tmp / "result.json"
            res_path.write_text(
                json.dumps({
                    "schema": "github-project-v2-capture/v1",
                    "outcome": "complete",
                    "replacement_allowed": True,
                    "artifact": "capture.json",
                    "artifact_sha256": hashlib.sha256(cap_bytes).hexdigest(),
                }),
                encoding="utf-8",
            )
            linkage_path = tmp / "ecc_linkage.json"
            linkage_path.write_text(
                json.dumps({
                    "sess-1": {"repository": "K0stIa/srif_vio", "task_id": "pr-123", "sha": "a" * 40},
                }),
                encoding="utf-8",
            )

            conn = sqlite3.connect(str(cfg.ecc_db_path))
            conn.execute(
                "CREATE TABLE sessions (id TEXT PRIMARY KEY, task TEXT, project TEXT, harness TEXT, "
                "working_dir TEXT, state TEXT, worktree_path TEXT, worktree_branch TEXT, "
                "created_at TEXT, updated_at TEXT, last_heartbeat_at TEXT)"
            )
            conn.execute(
                "INSERT INTO sessions VALUES ('sess-1', 'fix PR 123', 'proj', 'codex', '/w', "
                "'failed', '/wt', 'br', '2026-12-05T18:00:00Z', '2026-12-05T19:00:00Z', '2026-12-05T19:00:00Z')"
            )
            conn.execute(
                "INSERT INTO sessions VALUES ('sess-2', 'idle row', 'proj', 'codex', '/w', "
                "'idle', NULL, NULL, '2026-12-05T18:00:00Z', '2026-12-05T18:59:00Z', '')"
            )
            for i in range(3, 22):
                conn.execute(
                    f"INSERT INTO sessions VALUES ('sess-{i}', 'row {i}', 'proj', 'codex', '/w', "
                    "'unknown', NULL, NULL, '2026-12-05T18:00:00Z', '2026-12-05T18:00:00Z', '')"
                )
            conn.commit()
            conn.close()

            cfg2 = CollectorConfig(
                **{
                    **cfg.__dict__,
                    "board_capture_path": cap_path,
                    "board_capture_result_path": res_path,
                    "board_expected_project_id": "PVT_kwDOA123",
                    "ecc_linkage_path": linkage_path,
                }
            )
            snap1 = collect_snapshot(cfg2)
            self.assertEqual(len(snap1.tasks), 1)
            # Truthy verified flag without chain cannot promote to VERIFIED
            self.assertEqual(snap1.tasks[0].provenance, Provenance.UNVERIFIED)
            self.assertEqual(len(snap1.sessions), 20)
            e_src1 = next(s for s in snap1.sources if s.namespace == "ecc_scoped")
            self.assertEqual(e_src1.health, SourceHealth.TRUNCATED)
            s1 = next(s for s in snap1.sessions if s.session_id == "sess-1")
            s2 = next(s for s in snap1.sessions if s.session_id == "sess-2")
            self.assertTrue(s1.linked)
            self.assertEqual(s1.task_id, "pr-123")
            self.assertEqual(s1.execution, ExecutionStatus.FAILED)
            self.assertFalse(s2.linked)
            self.assertEqual(s2.execution, ExecutionStatus.UNKNOWN)

            # Remove capture.json ONLY -> cached board tasks must hydrate so sess-1 STILL links to pr-123
            cap_path.unlink()
            snap2 = collect_snapshot(cfg2, previous_snapshot=snap1.to_dict())
            self.assertEqual(len(snap2.tasks), 1)
            s1_cached = next(s for s in snap2.sessions if s.session_id == "sess-1")
            self.assertTrue(s1_cached.linked)
            self.assertEqual(s1_cached.task_id, "pr-123")
            b_src = next(s for s in snap2.sources if s.namespace == "canonical_board")
            self.assertEqual(b_src.health, SourceHealth.UNAVAILABLE)

    def test_unobserved_retention_qa_timestamps_bounded_dirs_and_ecc_truncation_merge(self) -> None:
        import os
        import shutil
        from unittest.mock import patch
        from srif_obs.collectors import _bounded_dirs

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            base = self._base_cfg(tmp)
            consume_stub = tmp / "consume.py"
            consume_stub.write_text("# stub\n", encoding="utf-8")
            cfg = CollectorConfig(
                repo_root=base.repo_root,
                srif_vio_checkout=base.srif_vio_checkout,
                rc003_accept_dir=base.rc003_accept_dir,
                qa_profile_path=base.qa_profile_path,
                qa_admission_live_path=base.qa_admission_live_path,
                qa_results_dir=base.qa_results_dir,
                srif_fleet_dir=base.srif_fleet_dir,
                lean_replay_dir=base.lean_replay_dir,
                ecc_db_path=base.ecc_db_path,
                nasiko_status_path=base.nasiko_status_path,
                evidence_dir=base.evidence_dir,
                links=base.links,
                qa_consume_path=consume_stub,
                qa_consume_git_blob="deadbeef",
            )

            # (a) Healthy sibling + remove one job/receipt cleanly -> retained with original timestamps, PARTIAL
            j1 = cfg.qa_results_dir / "job-1"
            j2 = cfg.qa_results_dir / "job-2"
            for jdir, jid in ((j1, "job-1"), (j2, "job-2")):
                jdir.mkdir()
                (jdir / "manifest.json").write_text(
                    json.dumps({"schema": "srif-vio-qa-job-v1", "job_id": jid, "pr": 123, "repository": "K0stIa/srif_vio", "head": "head123"}),
                    encoding="utf-8",
                )
            a1 = cfg.srif_fleet_dir / "audits" / "vio-formal-phase9" / "results"
            a1.mkdir(parents=True, exist_ok=True)
            (a1 / "proof_receipt.json").write_text(
                json.dumps({"repository": "K0stIa/srif_vio", "receipt_verified": "false", "verdict": "VERIFIED"}),
                encoding="utf-8",
            )
            q1 = cfg.srif_fleet_dir / "qualifications" / "euroc-fej-20261114"
            (q1 / "result_manifest.json").write_text(
                json.dumps({"repository": "K0stIa/srif_vio", "verdict": "VERIFIED"}),
                encoding="utf-8",
            )

            # (c) Prior old ECC session + 21 current rows -> 20 current + 1 retained old with unchanged timestamps
            conn = sqlite3.connect(str(cfg.ecc_db_path))
            conn.execute(
                "CREATE TABLE sessions (id TEXT PRIMARY KEY, task TEXT, project TEXT, harness TEXT, "
                "working_dir TEXT, state TEXT, worktree_path TEXT, worktree_branch TEXT, "
                "created_at TEXT, updated_at TEXT, last_heartbeat_at TEXT)"
            )
            conn.execute(
                "INSERT INTO sessions VALUES ('sess-old', 'old', 'proj', 'codex', '/w', 'completed', "
                "NULL, NULL, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', '')"
            )
            conn.commit()
            conn.close()

            from srif_obs import qa_archive

            def _fake_capture(d: Path):
                return d.name

            def _fake_import(snap_name: str, signer: object, expected_job_id: str | None = None):
                rec = qa_archive.NormalizedQA(
                    job_id=snap_name,
                    repository="K0stIa/srif_vio",
                    pr=123,
                    base_sha="base000",
                    tested_head_sha="head123",
                    base_tree_sha="btree",
                    tested_tree_sha="htree",
                    profile="lean",
                    driver_sha256="d" * 64,
                    scope_digest="s" * 64,
                    bundle_sha256="b" * 64,
                    reported_status="pass",
                    reported_qa_run_id="run-1",
                    profile_contract_ref="ea10cf09",
                    signer="independent-qa",
                    provenance="signatures-and-digests-verified",
                    assessment_scope="historical-signed-receipt",
                    execution_time_reason="no execution timestamp in QA receipt",
                    independent_profile_qualification="not-assessed",
                )
                arts = (qa_archive.Artifact(name="manifest.json", data=b"{}", sha256="e" * 64),)
                return qa_archive.ImportedQA(record=rec, artifacts=arts)

            with (
                patch("srif_obs.qa_archive.signer_from_pinned_code", return_value=object()),
                patch("srif_obs.qa_archive.capture_job", side_effect=_fake_capture),
                patch("srif_obs.qa_archive.import_integrity", side_effect=_fake_import),
            ):
                snap1 = collect_snapshot(cfg)
                # (d) QA mtime remains only source_at, not execution_at
                ep1 = next(e for e in snap1.episodes if e.episode_id == "ep-qa-manifest-job-1")
                self.assertIsNotNone(ep1.timestamps.source_at)
                self.assertIsNone(ep1.timestamps.execution_at)
                # Truthful repr for receipt_verified="false"
                lean1 = next(e for e in snap1.evidence if e.namespace == "lean_formal")
                self.assertTrue(any("receipt_verified='false'" in g for g in lean1.correspondence_gaps))

                # Now remove job-2 directory, Lean receipt, and Qual receipt without error; add 21 newer ECC rows
                shutil.rmtree(j2)
                (a1 / "proof_receipt.json").unlink()
                (q1 / "result_manifest.json").unlink()
                conn = sqlite3.connect(str(cfg.ecc_db_path))
                for i in range(1, 22):
                    conn.execute(
                        f"INSERT INTO sessions VALUES ('sess-new-{i:02d}', 'new {i}', 'proj', 'codex', '/w', "
                        f"'active', NULL, NULL, '2026-12-05T19:{i:02d}:00Z', '2026-12-05T19:{i:02d}:00Z', '')"
                    )
                conn.commit()
                conn.close()

                snap2 = collect_snapshot(cfg, previous_snapshot=snap1.to_dict())
            self.assertEqual({e.episode_id for e in snap2.episodes}, {"ep-qa-manifest-job-1", "ep-qa-manifest-job-2"})
            self.assertTrue(any(e.namespace == "lean_formal" for e in snap2.evidence))
            self.assertTrue(any(e.namespace == "native_euroc" for e in snap2.evidence))
            self.assertEqual(next(s for s in snap2.sources if s.namespace == "rc003_qa").health, SourceHealth.PARTIAL)
            self.assertEqual(next(s for s in snap2.sources if s.namespace == "lean_formal").health, SourceHealth.PARTIAL)
            self.assertEqual(next(s for s in snap2.sources if s.namespace == "native_euroc").health, SourceHealth.PARTIAL)
            self.assertEqual(len(snap2.sessions), 21)
            old_s = next(s for s in snap2.sessions if s.session_id == "sess-old")
            self.assertEqual(old_s.timestamps.source_at, "2026-12-01T00:00:00Z")
            ecc_src = next(s for s in snap2.sources if s.namespace == "ecc_scoped")
            self.assertEqual(ecc_src.health, SourceHealth.TRUNCATED)
            self.assertIn("retained 1 prior observations", ecc_src.reason or "")

            # (b) Instrumented _bounded_dirs consumes at most limit + 1 eligible entries
            bdir = tmp / "bounded_test"
            bdir.mkdir()
            for i in range(10):
                (bdir / f"d{i:02d}").mkdir()
            real_scandir = os.scandir
            yielded = 0

            class CountingScandir:
                def __init__(self, path: Path) -> None:
                    self._inner = real_scandir(path)

                def __enter__(self):
                    self._it = self._inner.__enter__()
                    return self

                def __exit__(self, *args):
                    return self._inner.__exit__(*args)

                def __iter__(self):
                    nonlocal yielded
                    for entry in self._it:
                        yielded += 1
                        yield entry

            with patch("os.scandir", side_effect=lambda p: CountingScandir(p)):
                dirs, trunc, _ = _bounded_dirs(bdir, 3)
            self.assertTrue(trunc)
            self.assertEqual(len(dirs), 3)
            self.assertEqual(yielded, 4)

    def test_c001_precision_and_selected_rollout_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            c001_dir = tmp / "c001"
            for var in ("double", "native_fp32"):
                ev = c001_dir / var / "evidence"
                ev.mkdir(parents=True)
                (ev / "simulation_summary.log").write_text("valid_arm_byte_comparisons=PASS\n", encoding="utf-8")

            base = self._base_cfg(tmp)
            cfg = CollectorConfig(
                repo_root=base.repo_root,
                srif_vio_checkout=base.srif_vio_checkout,
                rc003_accept_dir=base.rc003_accept_dir,
                qa_profile_path=base.qa_profile_path,
                qa_admission_live_path=base.qa_admission_live_path,
                qa_results_dir=base.qa_results_dir,
                srif_fleet_dir=base.srif_fleet_dir,
                lean_replay_dir=base.lean_replay_dir,
                ecc_db_path=base.ecc_db_path,
                nasiko_status_path=base.nasiko_status_path,
                evidence_dir=base.evidence_dir,
                links=base.links,
                c001_freeze_dir=c001_dir,
            )
            from srif_obs.contracts import Verdict
            snap = collect_snapshot(cfg)
            c001_recs = [e for e in snap.evidence if e.namespace == "c001_precision"]
            self.assertEqual(len(c001_recs), 2)
            self.assertTrue(all(e.provenance == Provenance.UNVERIFIED for e in c001_recs))
            self.assertTrue(all(e.recorded_verdict == Verdict.VERIFIED for e in c001_recs))
            self.assertTrue(all(e.tested_sha is None for e in c001_recs))
            c001_cov = next(c for c in snap.coverage if c.family == "c001_precision")
            self.assertEqual(c001_cov.handled, 2)
            num_assess = next(a for a in snap.assessments if a.lane == EvidenceLane.NUMERICAL_VERIFICATION)
            self.assertEqual(num_assess.provenance, Provenance.UNVERIFIED)

            # Negative control: frozen_importer rejects missing inventory cleanly
            from srif_obs.frozen_importer import FrozenImportError, import_frozen_archive
            with self.assertRaises(FrozenImportError):
                import_frozen_archive(tmp / "missing_inv.json", tmp, tmp / "frozen_state")

        repo_root = Path(__file__).resolve().parents[1]
        proc = subprocess.run(
            ["python3", str(repo_root / "scripts" / "selected_rollout.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--enqueue", proc.stdout)

    def test_native_session_sidecar_codex_rollout_adapter(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ns_dir = tmp / "native_sessions"
            sub = ns_dir / "7978a12859f6a3c014661532"
            sub.mkdir(parents=True)
            nd_dir = tmp / "native_delivery"
            nd_dir.mkdir()
            sid = "01a2487d-caaf-78d3-879b-b013cbd68e11"
            tid = "01a2487d-cee7-7233-9dc7-49e411dd3e3d"
            eid = "c8bb6c35-aacf-577b-87f9-8995604e761c"
            esha = "3b30e33f2c3d9ac58df5e7223ec5671bb702bfd61b0dfeabaf81f24023c94ebb"
            csha = "ea10cf09e5922376277154b0a769df1577ec8f26"
            rid = "srif-doc-audit-dbd43a38-5197-4b68-b6da-637d5a71c3a5"
            usage = {"input_tokens": 302808, "cached_input_tokens": 253184, "output_tokens": 6003, "cache_write_input_tokens": 0}
            (sub / f"{eid}.json").write_text(
                json.dumps({
                    "schema": "srif.selected-rollout.v1",
                    "source_kind": "codex-rollout-adapter",
                    "session_id": sid,
                    "turn_id": tid,
                    "event_id": eid,
                    "event_sha256": esha,
                    "started_at": "2026-12-05T23:15:34Z",
                    "ended_at": "2026-12-05T23:17:48Z",
                    "observed_usage": usage,
                    "observed_tools": ["t1", "t2", "t3", "t4", "t5", "t6"],
                    "binding": {
                        "task_id": "WOR-256",
                        "candidate_sha": csha,
                        "run_id": rid,
                        "repo_remote": "github.com/k0stia/srif_vio",
                        "repo_root": str(tmp),
                    },
                }),
                encoding="utf-8",
            )
            # Negative control: foreign repo sidecar must be rejected
            (sub / "foreign.json").write_text(
                json.dumps({
                    "schema": "srif.selected-rollout.v1",
                    "source_kind": "codex-rollout-adapter",
                    "session_id": "11111111-1111-1111-1111-111111111111",
                    "turn_id": tid,
                    "event_id": "22222222-2222-2222-2222-222222222222",
                    "event_sha256": esha,
                    "started_at": "2026-12-05T23:15:34Z",
                    "ended_at": "2026-12-05T23:17:48Z",
                    "binding": {
                        "task_id": "WOR-256",
                        "candidate_sha": csha,
                        "run_id": rid,
                        "repo_remote": "github.com/evil/other",
                    },
                }),
                encoding="utf-8",
            )
            nd_bytes = json.dumps({
                "schema": "srif.native-delivery-readback.v1",
                "verified_delivery": True,
                "fixture": False,
                "event_id": eid,
                "source_session_id": sid,
                "server_session_id": "e635c67c-6721-5c4f-bfc1-9d4c3627ba03",
                "turn_id": tid,
                "event_sha256": esha,
                "native_started_at": "2026-12-05T23:15:34Z",
                "native_ended_at": "2026-12-05T23:17:48Z",
                "observed_usage": usage,
                "binding": {
                    "task_id": "WOR-256",
                    "candidate_sha": csha,
                    "run_id": rid,
                    "repo_remote": "github.com/k0stia/srif_vio",
                    "repo_root": str(tmp),
                },
            }).encode("utf-8")
            (nd_dir / f"{eid}.json").write_bytes(nd_bytes)
            import hashlib
            nd_sha = hashlib.sha256(nd_bytes).hexdigest()

            base = self._base_cfg(tmp)
            cfg = CollectorConfig(
                repo_root=base.repo_root,
                srif_vio_checkout=base.srif_vio_checkout,
                rc003_accept_dir=base.rc003_accept_dir,
                qa_profile_path=base.qa_profile_path,
                qa_admission_live_path=base.qa_admission_live_path,
                qa_results_dir=base.qa_results_dir,
                srif_fleet_dir=base.srif_fleet_dir,
                lean_replay_dir=base.lean_replay_dir,
                ecc_db_path=base.ecc_db_path,
                nasiko_status_path=base.nasiko_status_path,
                evidence_dir=base.evidence_dir,
                links=base.links,
                native_sessions_dir=ns_dir,
                native_delivery_dir=nd_dir,
                native_delivery_receipt_sha256=nd_sha,
            )
            from srif_obs.collectors import project_native_sessions_to_ecc_db
            projected = project_native_sessions_to_ecc_db(cfg)
            self.assertEqual(projected, 1)
            snap = collect_snapshot(cfg)
            self.assertEqual(len(snap.sessions), 1)
            s = snap.sessions[0]
            self.assertEqual(s.source_kind, "codex-rollout-adapter")
            self.assertEqual(s.provenance, Provenance.VERIFIED)
            self.assertIsNone(s.task_id)
            self.assertFalse(s.linked)
            self.assertIn("total=308811", s.note or "")
            self.assertIn("fresh=49624", s.note or "")
            self.assertIn("observed_tools=6", s.note or "")
            # Check derived ECC DB row: tool_calls=6, last_heartbeat_at=None
            conn = sqlite3.connect(str(cfg.ecc_db_path))
            row = conn.execute("SELECT harness, tokens_used, tool_calls, last_heartbeat_at FROM sessions WHERE id=?", (sid,)).fetchone()
            conn.close()
            self.assertEqual(row, ("codex-rollout-adapter", 308811, 6, None))
            # Absent pin -> cannot qualify delivery as VERIFIED
            cfg_unpinned = CollectorConfig(**{**cfg.__dict__, "native_delivery_receipt_sha256": None})
            snap_unpinned = collect_snapshot(cfg_unpinned)
            self.assertEqual(snap_unpinned.sessions[0].provenance, Provenance.UNVERIFIED)

    def test_github_history_and_legacy_board_rejected(self) -> None:
        import hashlib
        from srif_obs.dashboard import render_dashboard_html

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            base = self._base_cfg(tmp)
            # Legacy board_facts_path alone must NOT produce canonical tasks
            legacy_board = tmp / "legacy_board.json"
            legacy_board.write_text(
                json.dumps({"tasks": [{"task_id": "t1", "repository": "K0stIa/srif_vio", "owner": "Super Board", "canonical_state": "Done"}]}),
                encoding="utf-8",
            )

            comments = []
            records = []
            for idx, (rtype, role) in enumerate([
                ("admission_decision", "admission_reviewer"),
                ("builder_recovery_report", "builder"),
                ("qa_report", "qa"),
                ("qa_review_handoff", "qa_reviewer"),
            ]):
                nid = f"IC_test_{idx}"
                body = f"comment body {idx}".encode("utf-8")
                bsha = hashlib.sha256(body).hexdigest()
                comments.append({"node_id": nid, "body": body.decode("utf-8")})
                records.append({
                    "record_id": nid,
                    "record_type": rtype,
                    "role": role,
                    "source": {
                        "comment_node_id": nid,
                        "html_url": f"https://github.com/K0stIa/srif_vio/issues/147#issuecomment-{idx}",
                        "author": {"login": "tester"},
                        "created_at": "2026-12-04T09:53:21Z",
                        "body_sha256": bsha,
                    },
                })
            cap_bytes = json.dumps({"comments": comments}).encode("utf-8")
            cap_sha = hashlib.sha256(cap_bytes).hexdigest()
            cap_path = tmp / "cap.json"
            cap_path.write_bytes(cap_bytes)
            proj_bytes = json.dumps({
                "schema": "srif.github-history-projection.v1",
                "source_capture": {"sha256": cap_sha},
                "scope": {
                    "repository": {"database_id": 1274539300},
                    "issue": {"node_id": "I_kwDOS_ftJM8AAAABlGZF2g"},
                    "pull_request": {"node_id": "PR_kwDOS_ftJM8AAAABUHCgsw"},
                },
                "records": records,
            }).encode("utf-8")
            proj_sha = hashlib.sha256(proj_bytes).hexdigest()
            proj_path = tmp / "proj.json"
            proj_path.write_bytes(proj_bytes)

            cfg = CollectorConfig(
                **{
                    **base.__dict__,
                    "board_facts_path": legacy_board,
                    "github_history_projection_path": proj_path,
                    "github_history_capture_path": cap_path,
                    "github_history_projection_sha256": proj_sha,
                    "github_history_capture_sha256": cap_sha,
                }
            )
            snap = collect_snapshot(cfg)
            self.assertEqual(snap.tasks, [])
            self.assertEqual(next(s for s in snap.sources if s.namespace == "canonical_board").health, SourceHealth.UNAVAILABLE)
            self.assertEqual(len(snap.historical_receipts), 4)
            self.assertEqual(snap.sessions, [])
            self.assertFalse(any(e.namespace == "github_history" for e in snap.evidence))
            html_out = render_dashboard_html(snap.to_dict())
            self.assertIn("IC_test_0", html_out)
            self.assertIn("builder missing valid lane receipt", html_out)

            # Wrong pin or missing projection file retains all 4 last-good receipts with PARTIAL status
            proj_path.unlink()
            snap2 = collect_snapshot(cfg, previous_snapshot=snap.to_dict())
            self.assertEqual(len(snap2.historical_receipts), 4)
            gh_src2 = next(s for s in snap2.sources if s.namespace == "github_history")
            self.assertEqual(gh_src2.health, SourceHealth.PARTIAL)
            self.assertIn("missing github_history_projection_path", gh_src2.reason or "")
