"""Fresh worker telemetry must retain independent delivery and revision identities."""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import uuid

from srif_obs.collectors import CollectorConfig, collect_snapshot, project_native_sessions_to_ecc_db
from srif_obs.contracts import Provenance


class WorkerObservationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sessions = self.root / "sessions" / "destination"
        self.sessions.mkdir(parents=True)
        self.deliveries = self.root / "deliveries"
        self.deliveries.mkdir()
        self.cfg = CollectorConfig(
            repo_root=self.root, srif_vio_checkout=self.root,
            rc003_accept_dir=self.root / "rc003", qa_profile_path=self.root / "qa.json",
            qa_admission_live_path=self.root / "admission.json", qa_results_dir=self.root / "qa",
            srif_fleet_dir=self.root / "fleet", lean_replay_dir=self.root / "lean",
            ecc_db_path=self.root / "ecc.db", nasiko_status_path=None,
            evidence_dir=self.root / "evidence", links={},
            native_sessions_dir=self.sessions.parent, native_delivery_dir=self.deliveries,
        )

    def fixture(self, name, task, revision_scope="session_initial_revision"):
        identity = lambda kind: str(uuid.uuid5(uuid.NAMESPACE_URL, "fixture:" + name + ":" + kind))
        sid, tid, eid = (identity(kind) for kind in ("session", "turn", "event"))
        binding = {
            "repo_remote": "github.com/k0stia/srif_vio", "repo_root": str(self.root),
            "task_id": task, "run_id": "fixture-" + name, "candidate_sha": "a" * 40,
            "revision_scope": revision_scope,
            "revision_basis": "native_git_metadata" if revision_scope == "session_initial_revision" else "pre_post_run_receipt",
        }
        usage = {"input_tokens": 20, "cached_input_tokens": 5, "cache_write_input_tokens": 0, "output_tokens": 3}
        sidecar = {
            "schema": "srif.selected-rollout.v1", "source_kind": "codex-rollout-adapter",
            "session_id": sid, "turn_id": tid, "event_id": eid, "event_sha256": "b" * 64,
            "binding": binding, "started_at": "2026-12-07T06:00:00Z",
            "ended_at": "2026-12-07T06:00:10Z", "observed_usage": usage,
            "observed_tools": [], "quality": ["aggregate_turn_not_provider_request"],
        }
        receipt = {
            "schema": "srif.native-delivery-readback.v1", "verified_delivery": True,
            "fixture": False, "event_id": eid, "source_session_id": sid,
            "server_session_id": identity("server"), "turn_id": tid,
            "event_sha256": sidecar["event_sha256"], "binding": binding,
            "native_started_at": sidecar["started_at"], "native_ended_at": sidecar["ended_at"],
            "observed_usage": usage,
        }
        (self.sessions / (eid + ".json")).write_text(json.dumps(sidecar))
        raw = json.dumps(receipt).encode()
        (self.deliveries / (eid + ".json")).write_bytes(raw)
        return sid, eid, hashlib.sha256(raw).hexdigest()

    def test_multiple_independent_deliveries_preserve_legacy_audit(self):
        audit, _, old_pin = self.fixture("audit", "WOR-256", "invocation_pre_post_head")
        worker, event, new_pin = self.fixture("worker", "I_fixture_issue")
        cfg = replace(self.cfg, native_delivery_receipt_sha256=old_pin,
                      native_delivery_receipts={event: new_pin})
        snapshot = collect_snapshot(cfg)
        by_id = {s.session_id: s for s in snapshot.sessions}
        self.assertEqual(set(by_id), {audit, worker})
        self.assertEqual(by_id[audit].provenance, Provenance.VERIFIED)
        self.assertEqual(by_id[worker].provenance, Provenance.VERIFIED)
        self.assertFalse(by_id[worker].linked)
        self.assertIsNone(by_id[worker].task_id)
        self.assertIsNone(by_id[worker].sha)
        self.assertEqual(by_id[worker].base_sha, "a" * 40)
        self.assertEqual(by_id[worker].run_id, "fixture-worker")
        self.assertEqual(by_id[worker].source_observation["revision_scope"], "session_initial_revision")
        self.assertIsNone(by_id[worker].source_observation["tested_sha"])
        self.assertEqual(by_id[audit].sha, "a" * 40)
        self.assertIsNone(by_id[audit].base_sha)
        self.assertEqual(project_native_sessions_to_ecc_db(cfg), 2)
        with sqlite3.connect(cfg.ecc_db_path) as connection:
            rows = connection.execute("SELECT id,last_heartbeat_at FROM sessions ORDER BY id").fetchall()
            worker_row = connection.execute("SELECT task,worktree_base FROM sessions WHERE id=?", (worker,)).fetchone()
        self.assertEqual(rows, sorted([(audit, None), (worker, None)]))
        self.assertIn("revision_scope=session_initial_revision", worker_row[0])
        self.assertIn("tested_sha=unknown", worker_row[0])
        self.assertEqual(worker_row[1], "a" * 40)
        again = collect_snapshot(cfg, snapshot.to_dict())
        self.assertEqual({s.session_id: s.provenance for s in again.sessions},
                         {audit: Provenance.VERIFIED, worker: Provenance.VERIFIED})

    def test_tampered_new_receipt_does_not_disqualify_old_delivery(self):
        audit, _, old_pin = self.fixture("audit", "WOR-256", "invocation_pre_post_head")
        worker, event, new_pin = self.fixture("worker", "I_fixture_issue")
        cfg = replace(self.cfg, native_delivery_receipt_sha256=old_pin,
                      native_delivery_receipts={event: new_pin})
        receipt = self.deliveries / (event + ".json")
        value = json.loads(receipt.read_text())
        value["server_session_id"] = str(uuid.uuid4())
        receipt.write_text(json.dumps(value))
        by_id = {s.session_id: s for s in collect_snapshot(cfg).sessions}
        self.assertEqual(by_id[audit].provenance, Provenance.VERIFIED)
        self.assertEqual(by_id[worker].provenance, Provenance.UNVERIFIED)

    def test_event_pin_cannot_be_reused_for_another_delivery(self):
        first, event_a, pin_a = self.fixture("a", "I_fixture_issue")
        second, event_b, _ = self.fixture("b", "WOR-700")
        cfg = replace(self.cfg, native_delivery_receipts={event_a: pin_a, event_b: pin_a})
        by_id = {s.session_id: s for s in collect_snapshot(cfg).sessions}
        self.assertEqual(by_id[first].provenance, Provenance.VERIFIED)
        self.assertEqual(by_id[second].provenance, Provenance.UNVERIFIED)

    def test_explicit_event_pin_takes_precedence_over_legacy_pin(self):
        sid, event, pin = self.fixture("worker", "I_fixture_issue")
        cfg = replace(self.cfg, native_delivery_receipt_sha256=pin,
                      native_delivery_receipts={event: "0" * 64})
        observed = next(s for s in collect_snapshot(cfg).sessions if s.session_id == sid)
        self.assertEqual(observed.provenance, Provenance.UNVERIFIED)

    def test_invalid_scoped_pin_cannot_fall_back_to_legacy_pin(self):
        sid, event, pin = self.fixture("worker", "I_fixture_issue")
        for invalid in (None, 10, [], "not-a-digest"):
            with self.subTest(pin=invalid):
                cfg = replace(self.cfg, native_delivery_receipt_sha256=pin,
                              native_delivery_receipts={event: invalid})
                observed = next(s for s in collect_snapshot(cfg).sessions if s.session_id == sid)
                self.assertEqual(observed.provenance, Provenance.UNVERIFIED)

    def test_oversized_map_cannot_fall_back_for_an_explicit_event(self):
        sid, event, pin = self.fixture("worker", "I_fixture_issue")
        pins = {str(uuid.uuid5(uuid.NAMESPACE_URL, "extra:" + str(i))): "0" * 64 for i in range(1024)}
        pins[event] = "0" * 64
        cfg = replace(self.cfg, native_delivery_receipt_sha256=pin, native_delivery_receipts=pins)
        observed = next(s for s in collect_snapshot(cfg).sessions if s.session_id == sid)
        self.assertEqual(observed.provenance, Provenance.UNVERIFIED)

        # Unrelated invalid scoped pins do not revoke the independent legacy audit.
        del pins[event]
        pins[str(uuid.uuid5(uuid.NAMESPACE_URL, "extra:1024"))] = "0" * 64
        observed = next(s for s in collect_snapshot(cfg).sessions if s.session_id == sid)
        self.assertEqual(observed.provenance, Provenance.VERIFIED)

    def test_invalid_legacy_pin_does_not_prevent_independent_worker_delivery(self):
        audit, _, _ = self.fixture("audit", "WOR-256", "invocation_pre_post_head")
        worker, event, pin = self.fixture("worker", "I_fixture_issue")
        cfg = replace(self.cfg, native_delivery_receipt_sha256=10,
                      native_delivery_receipts={event: pin})
        by_id = {s.session_id: s for s in collect_snapshot(cfg).sessions}
        self.assertEqual(by_id[audit].provenance, Provenance.UNVERIFIED)
        self.assertEqual(by_id[worker].provenance, Provenance.VERIFIED)

    def test_caller_task_assertion_is_not_a_canonical_join(self):
        sid, event, pin = self.fixture("worker", "I_fixture_issue")
        cfg = replace(self.cfg, native_delivery_receipts={event: pin})
        path = self.sessions / (event + ".json")
        value = json.loads(path.read_text())
        value["canonical_vio_task_id"] = "I_fixture_issue"
        path.write_text(json.dumps(value))
        self.assertFalse(any(s.session_id == sid for s in collect_snapshot(cfg).sessions))

    def test_new_source_metadata_does_not_copy_unknown_content(self):
        sid, event, _ = self.fixture("worker", "I_fixture_issue")
        path = self.sessions / (event + ".json")
        value = json.loads(path.read_text())
        value["observed_usage"].update(output_tokens="PRIVATE_CANARY", prompt="PRIVATE_CANARY")
        value["quality"] = ["PRIVATE_CANARY"]
        value["binding"]["revision_basis"] = {"unknown": "PRIVATE_CANARY"}
        value["binding"]["revision_scope"] = {"unknown": "PRIVATE_CANARY"}
        path.write_text(json.dumps(value))
        session = next(s for s in collect_snapshot(self.cfg).sessions if s.session_id == sid)
        self.assertNotIn("PRIVATE_CANARY", json.dumps(session.source_observation))
        self.assertEqual(session.source_observation["native_usage"]["input_tokens"], 20)
        self.assertIsNone(session.source_observation["native_usage"]["output_tokens"])
        self.assertEqual(session.source_observation["revision_scope"], "legacy_unspecified")
        self.assertIsNone(session.sha)
        self.assertIsNone(session.base_sha)


if __name__ == "__main__":
    unittest.main()
