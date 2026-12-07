"""Synthetic provenance falsifications; these fixtures are not host acceptance."""
from copy import deepcopy
from dataclasses import replace
import hashlib
import importlib.util
import json
import os
import select
import subprocess
from pathlib import Path
import sqlite3
import sys
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

from srif_obs import native_invocation as n
from srif_obs.collectors import collect_snapshot, project_native_sessions_to_ecc_db, _native_link_matches_delivery
import test_worker_observation as worker_tests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("capture_native_invocation", ROOT / "scripts/capture_native_invocation.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


def fixture():
    sid, run = str(uuid.uuid4()), str(uuid.uuid4())
    launch = {"launcher": "/private/project-2-poll.py", "launcher_sha256": n.LAUNCHER_SHA256,
              "manifest": "/private/manifest.json", "manifest_sha256": "b" * 64,
              "checkout": "/private/repo", "checkout_head": "a" * 40,
              "wave_sha256": "c" * 64, "admit": True, "sources_unchanged": True}
    launch["argv"] = ["/usr/bin/python3", launch["launcher"], "run", launch["manifest"],
                      launch["manifest_sha256"], "--issue", "999", "--admit"]
    chain = [dict(pid=1, ppid=100, start_ticks=101, comm="python3", argv_sha256="d" * 64),
             dict(pid=2, ppid=1, start_ticks=102, comm="bash", argv_sha256="e" * 64),
             dict(pid=3, ppid=2, start_ticks=103, comm="codex", argv_sha256="f" * 64)]
    return {"schema": n.SCHEMA, "fixture": False, "host": "synthetic-host", "invocation_id": run,
            "started_at": "2026-12-07T07:00:00Z", "ended_at": "2026-12-07T07:01:00Z",
            "exit_code": 0, "observation_complete": True, "coverage_basis": "observed_open_fds_only",
            "canonical_scope": {"repository": n.REPOSITORY, "project_number": 2, "project_id": "PVT_fixture",
                                "dispatcher": "Super Board", "issue_number": 999, "item_id": "PVTI_fixture",
                                "content_id": "I_fixture", "capture_sha256": "7" * 64},
            "launch": launch, "root_process": {"pid": 1, "start_ticks": 101},
            "sessions": [{"session_id": sid, "source": "kernel_process_open_rollout_fd",
                          "role": "selected_dispatch_descendant", "nested_codex": False, "codex_exec": True,
                          "observed_at": "2026-12-07T07:00:20Z", "process_chain": chain,
                          "wave_scope": {"pid": 2, "start_ticks": 102,
                                         "script": "/private/repo/.claude/bin/super-board-codex-wave.sh",
                                         "script_sha256": "c" * 64, "cards_sha256": "6" * 64, "issue_number": 999},
                          "rollout_fd": {"fd": 45, "device": 1, "inode": 1234,
                                         "owner_flags": os.O_WRONLY | os.O_APPEND, "session_meta_sha256": "5" * 64},
                          "rollout_readback": {"prefix_bytes": 1000, "prefix_sha256": "8" * 64},
                          "native_turns": [{"turn_id": "11111111-1111-1111-1111-111111111111",
                                            "started_at": "2026-12-07T07:00:05Z", "ended_at": "2026-12-07T07:00:50Z",
                                            "start_event_at": "2026-12-07T07:00:05.400Z",
                                            "end_event_at": "2026-12-07T07:00:50.400Z"}],
                          "native_meta": {"id": sid, "cwd": "/private/repo", "repository": n.REMOTE,
                                          "initial_sha": "a" * 40}}]}


def task(doc):
    scope = doc["canonical_scope"]
    return SimpleNamespace(namespace="canonical_board", repository=n.REPOSITORY, owner="Super Board",
                           card_number=999, task_id="PVTI_fixture", source_observation={
                               "item_id": "PVTI_fixture", "project_id": "PVT_fixture", "project_number": 2,
                               "content_kind": "Issue", "content_id": "I_fixture"})


def sidecar(doc):
    row = doc["sessions"][0]
    return {"session_id": row["session_id"], "turn_id": row["native_turns"][0]["turn_id"],
            "started_at": "2026-12-07T07:00:05Z",
            "ended_at": "2026-12-07T07:00:50Z", "binding": {
        "run_id": doc["invocation_id"], "repo_root": "/private/repo", "repo_remote": n.REMOTE,
        "candidate_sha": "a" * 40, "revision_scope": "session_initial_revision",
        "task_id": "https://github.com/K0stIa/srif_vio/issues/999"}}


class InvocationContractTests(unittest.TestCase):
    def setUp(self):
        self.doc = fixture()

    def check(self, doc):
        return n.validate_receipt(doc, expected_host="synthetic-host", expected_project_id="PVT_fixture")

    def test_exact_kernel_scope_can_link_one_canonical_item(self):
        self.check(self.doc)
        result = n.canonical_link(sidecar(self.doc), (self.doc, self.doc["sessions"][0], "b" * 64), [task(self.doc)])
        self.assertEqual(result["task_id"], "PVTI_fixture")
        self.assertEqual(result["role"], "selected_dispatch_descendant")
        self.assertNotIn("tested_sha", result)

    def test_falsified_authority_fields_and_lineage_are_rejected(self):
        changes = [lambda d: d.update(host="other"), lambda d: d.update(observation_complete=False),
                   lambda d: d["launch"].update(launcher_sha256="0" * 64),
                   lambda d: d["launch"]["argv"].extend(["--issue", "1000"]),
                   lambda d: d["sessions"][0].update(source="human_banner"),
                   lambda d: d["sessions"][0].update(nested_codex=True),
                   lambda d: d["sessions"][0]["process_chain"][1].update(ppid=777),
                   lambda d: d["sessions"][0]["wave_scope"].update(issue_number=1000),
                   lambda d: d["sessions"][0]["wave_scope"].update(script_sha256="0" * 64),
                   lambda d: d["sessions"][0]["native_meta"].update(initial_sha="0" * 40),
                   lambda d: d["sessions"][0]["rollout_fd"].update(inode=None),
                   lambda d: d["sessions"][0]["rollout_fd"].update(owner_flags=os.O_RDONLY),
                   lambda d: d["sessions"].append(deepcopy(d["sessions"][0]))]
        for change in changes:
            doc = deepcopy(self.doc)
            change(doc)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(doc)

    def test_label_or_matching_clock_cannot_establish_join(self):
        sc = sidecar(self.doc)
        observation = (self.doc, self.doc["sessions"][0], "b" * 64)
        self.assertIsNone(n.canonical_link(sc, None, [task(self.doc)]))
        for key, bad in [("run_id", str(uuid.uuid4())), ("candidate_sha", "b" * 40),
                         ("repo_root", "/another/repo"), ("task_id", "WOR-999"),
                         ("revision_scope", "invocation_pre_post_head")]:
            altered = deepcopy(sc)
            altered["binding"][key] = bad
            self.assertIsNone(n.canonical_link(altered, observation, [task(self.doc)]))
        self.assertIsNone(n.canonical_link(sc, observation, [task(self.doc), task(self.doc)]))
        altered_task = task(self.doc)
        altered_task.source_observation["content_id"] = "I_other"
        self.assertIsNone(n.canonical_link(sc, observation, [altered_task]))
        outside = deepcopy(sc)
        outside["ended_at"] = "2026-12-07T07:05:00Z"
        self.assertIsNone(n.canonical_link(outside, observation, [task(self.doc)]))

    def test_independent_pin_and_ambiguous_session_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw = json.dumps(self.doc).encode()
            (root / (self.doc["invocation_id"] + ".json")).write_bytes(raw)
            pins = {self.doc["invocation_id"]: hashlib.sha256(raw).hexdigest()}
            rows, reasons = n.load_receipts(root, pins, "synthetic-host", "PVT_fixture")
            self.assertEqual(len(rows), 1)
            self.assertFalse(reasons)
            pins[self.doc["invocation_id"]] = "0" * 64
            self.assertFalse(n.load_receipts(root, pins, "synthetic-host", "PVT_fixture")[0])
            pins[self.doc["invocation_id"]] = hashlib.sha256(raw).hexdigest()
            other = deepcopy(self.doc)
            other["invocation_id"] = str(uuid.uuid4())
            other_raw = json.dumps(other).encode()
            (root / (other["invocation_id"] + ".json")).write_bytes(other_raw)
            pins[other["invocation_id"]] = hashlib.sha256(other_raw).hexdigest()
            rows, reasons = n.load_receipts(root, pins, "synthetic-host", "PVT_fixture")
            self.assertFalse(rows)
            self.assertTrue(any("multiple" in r for r in reasons))

    def test_malformed_nested_receipt_is_rejected_without_aborting_collection(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            doc = deepcopy(self.doc)
            doc["sessions"][0]["process_chain"][0] = None
            raw = json.dumps(doc).encode()
            (root / (doc["invocation_id"] + ".json")).write_bytes(raw)
            rows, reasons = n.load_receipts(root, {doc["invocation_id"]: hashlib.sha256(raw).hexdigest()},
                                           "synthetic-host", "PVT_fixture")
            self.assertFalse(rows)
            self.assertTrue(reasons)

    def test_precise_native_event_clock_qualifies_preserved_epoch_second_clock(self):
        doc = deepcopy(self.doc)
        doc["started_at"] = "2026-12-07T07:00:00.400Z"
        turn = doc["sessions"][0]["native_turns"][0]
        turn.update(started_at="2026-12-07T07:00:00Z", start_event_at="2026-12-07T07:00:00.600Z")
        self.check(doc)
        sc = sidecar(doc)
        sc["started_at"] = turn["started_at"]
        observation = (doc, doc["sessions"][0], "b" * 64)
        self.assertIsNotNone(n.canonical_link(sc, observation, [task(doc)]))
        sc["turn_id"] = str(uuid.uuid4())
        self.assertIsNone(n.canonical_link(sc, observation, [task(doc)]))

    def test_source_symlink_and_duplicate_json_are_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real.json"
            real.write_text("{}")
            link = root / "link.json"
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                n.read_regular(link)
        with self.assertRaises(ValueError):
            n.json_unique(b'{"a":1,"a":2}')


class ProcessCaptureTests(unittest.TestCase):
    def test_short_lived_dispatcher_still_gets_failed_observation_receipt(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "codex/sessions").mkdir(parents=True)
            out = root / "run"
            doc = fixture()
            process = Mock(pid=777, returncode=7)
            process.wait.return_value = 7
            process.poll.return_value = 7
            argv = ["capture_native_invocation.py", "--launcher", "/private/poll.py",
                    "--manifest", "/private/manifest.json", "--manifest-sha256", "b" * 64,
                    "--board-capture", "/private/capture.json", "--board-result", "/private/result.json",
                    "--project-id", "PVT_fixture", "--issue", "999", "--output-dir", str(out)]
            with (patch.object(sys, "argv", argv), patch.dict(os.environ, {"CODEX_HOME": str(root / "codex")}),
                  patch.object(c, "canonical_scope", return_value=doc["canonical_scope"]),
                  patch.object(c, "pinned_launch", return_value=doc["launch"]),
                  patch.object(c.subprocess, "Popen", return_value=process) as popen,
                  patch.object(c, "proc", side_effect=ProcessLookupError("exited")),
                  patch("builtins.print")):
                self.assertEqual(c.main(), 7)
            receipts = [p for p in out.glob("*.json") if p.name != "launch.json"]
            self.assertEqual(len(receipts), 1)
            result = json.loads(receipts[0].read_text())
            self.assertFalse(result["observation_complete"])
            self.assertEqual(result["exit_code"], 7)
            self.assertFalse(result["dispatcher_still_running"])
            self.assertEqual(result["sessions"], [])
            popen.assert_called_once()
            process.terminate.assert_not_called()
            process.kill.assert_not_called()

    def test_inline_polyglot_sample_readback_and_receipt_preserve_native_clocks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            def git(*args):
                return subprocess.run(["git", "-C", str(repo), *args], check=True,
                                      capture_output=True, text=True).stdout.strip()
            git("init")
            git("config", "user.email", "fixture@example.invalid")
            git("config", "user.name", "Synthetic fixture")
            git("remote", "add", "origin", "https://github.com/K0stIa/srif_vio.git")
            (repo / "README").write_text("Synthetic fixture only\n")
            git("add", "README")
            git("commit", "-m", "Synthetic fixture")
            sha = git("rev-parse", "HEAD")
            sessions = root / "sessions"
            sessions.mkdir()
            path = sessions / "rollout-synthetic.jsonl"
            sid, tid, later = (str(uuid.uuid4()) for _ in range(3))
            native = {"type": "session_meta", "payload": {"id": sid, "cwd": str(repo),
                "model_provider": "openai", "git": {"repository_url": "https://github.com/K0stIa/srif_vio.git",
                                                       "commit_hash": sha}}}
            header = json.dumps(native).encode() + b"\n"
            records = [
                {"type": "event_msg", "timestamp": "2026-12-07T07:00:00.600Z",
                 "payload": {"type": "task_started", "turn_id": tid, "started_at": 1796626800}},
                {"type": "event_msg", "timestamp": "2026-12-07T07:00:50.600Z",
                 "payload": {"type": "task_complete", "turn_id": tid, "completed_at": 1796626850}},
                {"type": "event_msg", "timestamp": "2026-12-07T08:00:00.600Z",
                 "payload": {"type": "task_started", "turn_id": later}},
                {"type": "event_msg", "timestamp": "2026-12-07T08:00:50.600Z",
                 "payload": {"type": "task_complete", "turn_id": later}}]
            path.write_bytes(header + b"".join(json.dumps(r).encode() + b"\n" for r in records))
            doc = fixture()
            wave = repo / c.WAVE
            wave.parent.mkdir(parents=True)
            wave.write_text("# synthetic pinned native wave\n")
            launch = doc["launch"]
            launch.update(checkout=str(repo), checkout_head=sha,
                          wave_sha256=c.digest(wave.read_bytes()))
            cards_arg = ' \n[{"number":999,"title":"synthetic selected card"}]\t'
            owner = os.getpid()
            rows = [
                (owner + 1, owner + 100, "python3", launch["argv"]),
                (owner + 2, owner + 1, "python3",
                 ["python3", "-", str(wave), "--config", str(repo / "config.json"),
                  "--cards", cards_arg, "--single-stage", "--output", str(root / "wave.json"),
                  "--codex=gpt-6.2-sol", "--review", str(root / "review.json")]),
                (owner + 3, owner + 2, "python3",
                 ["python3", "-", str(repo / ".claude/bin/super-board-codex-lane.sh")]),
                (owner, owner + 3, "codex", ["codex", "exec", "-m", "gpt-6.2-sol", "-C", str(repo)]),
            ]
            table = {pid: {"pid": pid, "ppid": ppid, "start_ticks": 101 + i,
                           "comm": comm, "argv": argv,
                           "argv_sha256": c.digest(b"\0".join(a.encode() for a in argv) + b"\0")}
                     for i, (pid, ppid, comm, argv) in enumerate(rows)}
            doc["root_process"] = {"pid": owner + 1, "start_ticks": 101}
            doc["started_at"] = "2026-12-07T07:00:00.400Z"
            # Synthetic /proc metadata models the observed native argv shape;
            # the append FD and the later native rollout readback are real files.
            with (path.open("ab"), patch.object(c, "proc", side_effect=table.__getitem__),
                  patch.object(c, "now", return_value="2026-12-07T07:00:20Z")):
                sampled = c.sample(table, owner + 1, launch, 999, sessions)
            self.assertEqual(len(sampled), 1)
            row = sampled[0]
            self.assertEqual(row["session_id"], sid)
            self.assertEqual(row["wave_scope"]["cards_sha256"], c.digest(cards_arg.encode()))
            self.assertTrue(row["rollout_fd"]["owner_flags"] & os.O_APPEND)
            with patch.object(c.selected_rollout, "ROLLOUTS", sessions):
                observed = c.completed_turns(row, launch, doc["canonical_scope"], doc["invocation_id"],
                                             doc["started_at"], doc["ended_at"])
            doc["sessions"] = [observed]
            n.validate_receipt(doc, expected_host="synthetic-host", expected_project_id="PVT_fixture")
            self.assertEqual(len(observed["native_turns"]), 1)
            turn = observed["native_turns"][0]
            self.assertEqual(turn["turn_id"], tid)
            self.assertEqual(turn["start_event_at"], "2026-12-07T07:00:00.600Z")
            self.assertEqual(turn["started_at"], "2026-12-07T07:00:00Z")
            self.assertEqual(observed["rollout_readback"]["prefix_sha256"], c.digest(path.read_bytes()))
            original_project = c.selected_rollout.project
            backup = path.with_suffix(".saved")
            before = path.read_bytes()
            def swapped(*args, **kwargs):
                path.rename(backup)
                path.write_bytes(before.replace(tid.encode(), str(uuid.uuid4()).encode()))
                try:
                    return original_project(*args, **kwargs)
                finally:
                    path.unlink()
                    backup.rename(path)
            with (patch.object(c.selected_rollout, "ROLLOUTS", sessions),
                  patch.object(c.selected_rollout, "project", side_effect=swapped)):
                with self.assertRaisesRegex(ValueError, "different observed file identity"):
                    c.completed_turns(row, launch, {"issue_number": 999}, str(uuid.uuid4()),
                                      "2026-12-07T07:00:00.400Z", "2026-12-07T07:01:00Z")
            self.assertEqual(path.read_bytes(), before)

    def test_real_kernel_fd_read_keeps_writer_offset_and_only_reads_first_record(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "rollout-synthetic.jsonl"
            meta = {"type": "session_meta", "payload": {"id": str(uuid.uuid4()), "cwd": "/fixture"}}
            raw = json.dumps(meta).encode() + b"\n"
            with path.open("a+b") as writer:
                writer.write(raw + b'{"type":"response_item","secret_fixture":"must not be read"}\n')
                writer.flush()
                position = writer.tell()
                records = c.open_rollouts(os.getpid(), root)
                self.assertEqual(writer.tell(), position)
                self.assertEqual(len(records), 1)
                target, payload, fd = records[0]
                self.assertEqual(target, path)
                self.assertEqual(payload, meta["payload"])
                self.assertEqual(fd["session_meta_sha256"], c.digest(raw))
                self.assertTrue(fd["owner_flags"] & os.O_APPEND)
            with path.open("rb"):
                self.assertFalse(c.open_rollouts(os.getpid(), root))
            actual = c.proc(os.getpid())
            self.assertEqual(actual["pid"], os.getpid())
            self.assertGreater(actual["start_ticks"], 0)

    def test_kernel_ancestry_requires_root_and_excludes_cycle(self):
        table = {1: {"pid": 1, "ppid": 20}, 2: {"pid": 2, "ppid": 1}, 3: {"pid": 3, "ppid": 2}}
        self.assertEqual([x["pid"] for x in c.ancestry(table, 3, 1)], [1, 2, 3])
        table[2]["ppid"] = 3
        self.assertIsNone(c.ancestry(table, 3, 1))

    def test_process_tree_unions_threads_skips_disappeared_and_rechecks_ppid(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for pid, tid, children in ((101, 101, ""), (101, 102, "202 202 999"),
                                       (101, 103, "202"), (202, 202, "303"), (303, 303, "")):
                folder = root / str(pid) / "task" / str(tid)
                folder.mkdir(parents=True)
                (folder / "children").write_text(children)
            (root / "101/task/104").mkdir()  # Thread disappears before its child file is read.
            table = {101: {"pid": 101, "ppid": 100, "start_ticks": 10},
                     202: {"pid": 202, "ppid": 101, "start_ticks": 20},
                     303: {"pid": 303, "ppid": 202, "start_ticks": 30},
                     999: {"pid": 999, "ppid": 888, "start_ticks": 40}}
            scanned = []
            original_scandir = os.scandir
            def scan(path):
                self.assertEqual(path.parent.parent, Path("/proc"))
                self.assertEqual(path.name, "task")
                scanned.append(int(path.parent.name))
                return original_scandir(root / path.parent.name / "task")
            with (patch.object(c.os, "scandir", side_effect=scan),
                  patch.object(c, "proc", side_effect=table.__getitem__) as process):
                found = c.process_tree(101, 10)
            self.assertEqual(set(found), {101, 202, 303})
            self.assertEqual(set(scanned), {101, 202, 303})
            self.assertEqual([call.args[0] for call in process.call_args_list].count(202), 1)
            with patch.object(c, "proc", return_value=table[101]):
                with self.assertRaisesRegex(ValueError, "dispatcher PID was reused"):
                    c.process_tree(101, 11)

    def test_process_tree_thread_and_child_bounds_and_invalid_kernel_ids(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for tid in (101, 102):
                (root / str(tid)).mkdir()
                (root / str(tid) / "children").write_text("")
            original_scandir = os.scandir
            def scan(_):
                return original_scandir(root)
            table = {101: {"pid": 101, "ppid": 100, "start_ticks": 10},
                     202: {"pid": 202, "ppid": 101, "start_ticks": 20},
                     203: {"pid": 203, "ppid": 101, "start_ticks": 21}}
            with (patch.object(c.os, "scandir", side_effect=scan),
                  patch.object(c, "proc", side_effect=table.__getitem__)):
                with patch.object(c, "MAX_THREADS", 1):
                    with self.assertRaisesRegex(ValueError, "thread count exceeds"):
                        c.process_tree(101, 10)
                (root / "102/children").write_text("202 invalid")
                with self.assertRaisesRegex(ValueError, "invalid kernel child identity"):
                    c.process_tree(101, 10)
                (root / "102/children").write_text("202 203")
                with patch.object(c, "MAX_CHILDREN_BYTES", 3):
                    with self.assertRaisesRegex(ValueError, "thread children exceed"):
                        c.process_tree(101, 10)
                with patch.object(c, "MAX_PROCESSES", 1):
                    with self.assertRaisesRegex(ValueError, "process children exceed"):
                        c.process_tree(101, 10)
                with patch.object(c, "MAX_PROCESSES", 2):
                    with self.assertRaisesRegex(ValueError, "process tree exceeds"):
                        c.process_tree(101, 10)
                (root / "102/children").write_text("")
                (root / "not-a-tid").mkdir()
                with self.assertRaisesRegex(ValueError, "invalid kernel thread identity"):
                    c.process_tree(101, 10)

    def test_real_process_spawned_by_non_main_thread_is_discovered(self):
        children = Path("/proc") / str(os.getpid()) / "task" / str(os.getpid()) / "children"
        if not children.exists():
            self.skipTest("kernel /proc task children files unavailable; run on the Linux deployment host")
        program = textwrap.dedent('''
            import json, queue, subprocess, sys, threading
            ready = queue.Queue()
            release = threading.Event()
            def spawn():
                child = subprocess.Popen(
                    [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"],
                    stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                ready.put({"thread": threading.get_native_id(), "child": child.pid})
                try:
                    release.wait()
                finally:
                    child.stdin.close()
                    child.wait(timeout=5)
            worker = threading.Thread(target=spawn)
            worker.start()
            print(json.dumps(ready.get(timeout=5)), flush=True)
            try:
                sys.stdin.buffer.readline()
            finally:
                release.set()
                worker.join(timeout=5)
                if worker.is_alive():
                    raise RuntimeError("synthetic spawn thread did not stop")
        ''')
        with subprocess.Popen([sys.executable, "-c", program], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            try:
                readable, _, _ = select.select([process.stdout], [], [], 10)
                self.assertTrue(readable, "synthetic threaded parent did not become ready")
                ready = json.loads(process.stdout.readline())
                self.assertNotEqual(ready["thread"], process.pid)
                task = Path("/proc") / str(process.pid) / "task"
                leader_children = (task / str(process.pid) / "children").read_text().split()
                thread_children = (task / str(ready["thread"]) / "children").read_text().split()
                self.assertNotIn(str(ready["child"]), leader_children)
                self.assertIn(str(ready["child"]), thread_children)
                first = c.proc(process.pid)
                found = c.process_tree(process.pid, first["start_ticks"])
                self.assertIn(ready["child"], found)
                self.assertEqual(found[ready["child"]]["ppid"], process.pid)
            finally:
                _, stderr = process.communicate("\n", timeout=10)
            self.assertEqual(process.returncode, 0, stderr)

    def test_selected_wave_reads_exact_cards_and_pinned_script(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wave = root / c.WAVE
            wave.parent.mkdir(parents=True)
            wave.write_text("# synthetic wave\n")
            cards = root / "selected.json"
            cards.write_text('[{"number":999}]')
            launch = {"checkout": str(root), "wave_sha256": c.digest(wave.read_bytes())}
            chain = [{"pid": 2, "start_ticks": 10, "argv": ["bash", str(wave), "--cards", str(cards)]},
                     {"pid": 3, "argv": ["codex", "exec"]}]
            self.assertEqual(c.selected_wave(chain, launch, 999)["issue_number"], 999)
            for changed in ('[{"number":1000}]', '[{"number":999},{"number":1000}]'):
                cards.write_text(changed)
                with self.assertRaises(ValueError):
                    c.selected_wave(chain, launch, 999)
            cards.write_text('[{"number":999}]')
            wave.write_text("changed")
            with self.assertRaises(ValueError):
                c.selected_wave(chain, launch, 999)

    def test_inline_wave_cards_reject_wrong_multiple_malformed_and_oversized_values(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wave = root / c.WAVE
            wave.parent.mkdir(parents=True)
            wave.write_text("# synthetic wave\n")
            launch = {"checkout": str(root), "wave_sha256": c.digest(wave.read_bytes())}
            chain = [{"pid": 2, "start_ticks": 10,
                      "argv": ["python3", "-", str(wave), "--cards", "[]"]},
                     {"pid": 3, "argv": ["codex", "exec"]}]
            invalid = (
                '[{"number":1000}]',
                '[{"number":999},{"number":1000}]',
                '[{"number":true}]',
                '[{"number":"999"}]',
                '[{"number":999,"number":999}]',
                '[{"number":999}',
                '[]',
                '[{"number":999}]' + ' ' * (1024 * 1024),
            )
            for value in invalid:
                with self.subTest(value=value[:80]):
                    chain[0]["argv"][-1] = value
                    with self.assertRaises(ValueError):
                        c.selected_wave(chain, launch, 999)
            chain[0]["argv"][-1] = '[{"number":999}]'
            duplicate = dict(chain[0], pid=4)
            with self.assertRaisesRegex(ValueError, "ambiguous native selected wave"):
                c.selected_wave([chain[0], duplicate, chain[1]], launch, 999)
            wave.write_text("changed")
            with self.assertRaisesRegex(ValueError, "wave source changed"):
                c.selected_wave(chain, launch, 999)

    def test_nested_codex_is_not_a_native_worker_observation(self):
        table = {1: {"pid": 1, "ppid": 10, "comm": "python3", "argv": ["python3"]},
                 2: {"pid": 2, "ppid": 1, "comm": "codex", "argv": ["codex", "exec"]},
                 3: {"pid": 3, "ppid": 2, "comm": "codex", "argv": ["codex", "exec"]}}
        with (patch.object(c, "selected_wave", side_effect=ValueError("no native wave")) as waves,
              patch.object(c, "open_rollouts") as rollouts):
            self.assertEqual(c.sample(table, 1, {}, 999, Path("/sessions")), [])
            self.assertEqual(waves.call_count, 1)
            rollouts.assert_not_called()


class ProjectionIntegrationTests(unittest.TestCase):
    def test_ecc_link_requires_each_native_event_and_invocation_identity(self):
        helper = worker_tests.WorkerObservationTests()
        helper.setUp()
        self.addCleanup(helper.temp.cleanup)
        sid, event, pin = helper.fixture("identity-tuple", "https://github.com/K0stIa/srif_vio/issues/999")
        cfg = replace(helper.cfg, native_delivery_receipts={event: pin})
        sc = json.loads((helper.sessions / (event + ".json")).read_text())
        observed = next(s for s in collect_snapshot(cfg).sessions if s.session_id == sid)
        linked = replace(observed, linked=True, task_id="PVTI_fixture", source_observation={
            **observed.source_observation, "task_link": {
                "task_id": "PVTI_fixture", "invocation_id": observed.run_id}})
        self.assertTrue(_native_link_matches_delivery(linked, sc))
        for key in ("source_session_id", "turn_id", "event_id"):
            different = replace(linked, source_observation={**linked.source_observation, key: str(uuid.uuid4())})
            with self.subTest(key=key):
                self.assertFalse(_native_link_matches_delivery(different, sc))
        self.assertFalse(_native_link_matches_delivery(replace(linked, run_id=str(uuid.uuid4())), sc))
        different = replace(linked, source_observation={**linked.source_observation,
            "task_link": {"task_id": "PVTI_fixture", "invocation_id": str(uuid.uuid4())}})
        self.assertFalse(_native_link_matches_delivery(different, sc))

    def test_ecc_delivered_turn_cannot_borrow_a_resumed_turns_canonical_link(self):
        helper = worker_tests.WorkerObservationTests()
        helper.setUp()
        self.addCleanup(helper.temp.cleanup)
        sid, event, pin = helper.fixture("older-delivered", "https://github.com/K0stIa/srif_vio/issues/998")
        cfg = replace(helper.cfg, native_delivery_receipts={event: pin})
        delivered = next(s for s in collect_snapshot(cfg).sessions if s.session_id == sid)
        newer_run, newer_turn, newer_event = (str(uuid.uuid4()) for _ in range(3))
        newer = replace(delivered, linked=True, task_id="PVTI_newer", run_id=newer_run,
            source_observation={**delivered.source_observation,
                "turn_id": newer_turn, "event_id": newer_event,
                "task_link": {"task_id": "PVTI_newer", "invocation_id": newer_run}})
        # The snapshot collapsed this resumed session to its newer linked turn,
        # but that new turn has no verified delivery and no ECC projection yet.
        self.assertEqual(project_native_sessions_to_ecc_db(cfg, [newer]), 1)
        with sqlite3.connect(cfg.ecc_db_path) as db:
            title, domain, started, ended, tokens = db.execute(
                "SELECT task,task_group,created_at,updated_at,tokens_used FROM sessions WHERE id=?", (sid,)).fetchone()
        self.assertIn("canonical_vio_task=null", title)
        self.assertNotIn("PVTI_newer", title)
        self.assertEqual(domain, "unknown")
        self.assertEqual((started, ended), (delivered.timestamps.source_at, delivered.timestamps.execution_at))
        self.assertEqual(tokens, 23)

    def linked_snapshot_fixture(self):
        helper = worker_tests.WorkerObservationTests()
        helper.setUp()
        self.addCleanup(helper.temp.cleanup)
        doc = fixture()
        sid, event, _ = helper.fixture("new-invocation", "https://github.com/K0stIa/srif_vio/issues/999")
        doc["sessions"][0]["session_id"] = sid
        doc["sessions"][0]["native_meta"].update(id=sid, cwd=str(helper.root))
        doc["launch"]["checkout"] = str(helper.root)
        doc["sessions"][0]["wave_scope"]["script"] = str(helper.root / c.WAVE)
        sc_path, delivery_path = helper.sessions / (event + ".json"), helper.deliveries / (event + ".json")
        sc, delivery = json.loads(sc_path.read_text()), json.loads(delivery_path.read_text())
        doc["started_at"] = "2026-12-07T05:59:59Z"
        doc["ended_at"] = "2026-12-07T07:01:00Z"
        doc["sessions"][0]["native_turns"] = [{"turn_id": sc["turn_id"],
            "started_at": sc["started_at"], "ended_at": sc["ended_at"],
            "start_event_at": sc["started_at"], "end_event_at": sc["ended_at"]}]
        sc["binding"]["run_id"] = doc["invocation_id"]
        delivery["binding"] = sc["binding"]
        sc_path.write_text(json.dumps(sc))
        delivery_raw = json.dumps(delivery).encode()
        delivery_path.write_bytes(delivery_raw)
        receipts = helper.root / "invocations"
        receipts.mkdir()
        raw = json.dumps(doc).encode()
        (receipts / (doc["invocation_id"] + ".json")).write_bytes(raw)
        cap, result = helper.root / "board.json", helper.root / "board-result.json"
        cap.write_text("{}")
        result.write_text("{}")
        # The existing normalizer has its own captured-source tests. Inject its
        # already normalized output here to isolate this new join and projection.
        normalized = {"schema": "srif.canonical-board-facts.v1", "source": {
            "pagination_complete": True, "capture_sha256": "7" * 64, "health": "ok"}, "tasks": [{
            "task_id": "PVTI_fixture", "repository": n.REPOSITORY, "owner": "Super Board",
            "canonical_state": "In QA", "card_number": 999, "target_branch": "release-condidate",
            "source_observation": task(doc).source_observation}]}
        cfg = replace(helper.cfg, native_delivery_receipts={event: hashlib.sha256(delivery_raw).hexdigest()},
                      native_invocation_dir=receipts,
                      native_invocation_receipts={doc["invocation_id"]: hashlib.sha256(raw).hexdigest()},
                      native_invocation_host="synthetic-host", board_expected_project_id="PVT_fixture",
                      board_capture_path=cap, board_capture_result_path=result)
        with patch("srif_obs.collectors.board_projection.normalize_capture", return_value=normalized):
            snapshot = collect_snapshot(cfg)
        return helper, doc, sid, event, cfg, normalized, snapshot

    def test_native_sidecar_and_ecc_link_preserve_canonical_state_and_unknown_tested_sha(self):
        helper, doc, sid, event, cfg, normalized, snapshot = self.linked_snapshot_fixture()
        observed = next(s for s in snapshot.sessions if s.session_id == sid)
        self.assertTrue(observed.linked)
        self.assertEqual(observed.task_id, "PVTI_fixture")
        self.assertIsNone(observed.sha)
        self.assertIsNone(observed.source_observation["tested_sha"])
        self.assertEqual(snapshot.tasks[0].canonical_state, "In QA")
        self.assertEqual(project_native_sessions_to_ecc_db(cfg, snapshot.sessions), 1)
        with sqlite3.connect(cfg.ecc_db_path) as db:
            title, domain = db.execute("SELECT task,task_group FROM sessions WHERE id=?", (sid,)).fetchone()
        self.assertIn("canonical_vio_task=PVTI_fixture", title)
        self.assertIn("tested_sha=unknown", title)
        self.assertEqual(domain, "github-project-2")
        broken = replace(cfg, native_invocation_receipts={doc["invocation_id"]: "0" * 64})
        with patch("srif_obs.collectors.board_projection.normalize_capture", return_value=normalized):
            unlinked = collect_snapshot(broken, snapshot.to_dict())
        self.assertFalse(next(s for s in unlinked.sessions if s.session_id == sid).linked)
        self.assertEqual(unlinked.tasks[0].canonical_state, "In QA")

    def test_missing_sidecar_cannot_retain_live_link_after_pin_loss_or_rejection(self):
        helper, doc, sid, event, cfg, normalized, snapshot = self.linked_snapshot_fixture()
        observed = next(s for s in snapshot.sessions if s.session_id == sid)
        self.assertTrue(observed.linked)
        sidecar_path = helper.sessions / (event + ".json")
        sidecar_raw = sidecar_path.read_bytes()
        variants = {
            "pin_still_valid": cfg,
            "pin_removed": replace(cfg, native_invocation_receipts={}),
            "pin_rejected": replace(cfg, native_invocation_receipts={doc["invocation_id"]: "0" * 64}),
        }
        with patch("srif_obs.collectors.board_projection.normalize_capture", return_value=normalized):
            for name, current_cfg in variants.items():
                with self.subTest(name=name):
                    self.assertEqual(project_native_sessions_to_ecc_db(cfg, snapshot.sessions), 1)
                    with sqlite3.connect(cfg.ecc_db_path) as db:
                        before = db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
                        columns = [r[1] for r in db.execute("PRAGMA table_info(sessions)")]
                    sidecar_path.unlink()
                    try:
                        retained_snapshot = collect_snapshot(current_cfg, snapshot.to_dict())
                        retained = next(s for s in retained_snapshot.sessions if s.session_id == sid)
                        self.assertFalse(retained.linked)
                        self.assertIsNone(retained.task_id)
                        self.assertIsNone(retained.source_observation["task_link"])
                        self.assertEqual(retained.source_observation["historical_task_link"],
                                         observed.source_observation["task_link"])
                        self.assertEqual(retained.timestamps, observed.timestamps)
                        self.assertEqual(retained.execution, observed.execution)
                        self.assertEqual(retained.run_id, observed.run_id)
                        self.assertEqual(retained.source_observation["native_usage"],
                                         observed.source_observation["native_usage"])
                        self.assertNotIn("canonical_vio_task_id=PVTI_fixture", retained.note)
                        self.assertNotIn("domain=github-project-2", retained.note)
                        self.assertEqual(retained_snapshot.tasks[0].canonical_state, "In QA")
                        self.assertEqual(project_native_sessions_to_ecc_db(current_cfg, retained_snapshot.sessions), 0)
                        with sqlite3.connect(cfg.ecc_db_path) as db:
                            after = db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
                        before_values, after_values = dict(zip(columns, before)), dict(zip(columns, after))
                        self.assertIn("canonical_vio_task=null", after_values["task"])
                        self.assertNotIn("PVTI_fixture", after_values["task"])
                        self.assertEqual(after_values["task_group"], "unknown")
                        for key in columns:
                            if key not in {"task", "task_group"}:
                                self.assertEqual(after_values[key], before_values[key], key)
                        repeated = collect_snapshot(current_cfg, retained_snapshot.to_dict())
                        kept = next(s for s in repeated.sessions if s.session_id == sid)
                        self.assertFalse(kept.linked)
                        self.assertEqual(kept.timestamps, observed.timestamps)
                        self.assertEqual(kept.source_observation["historical_task_link"],
                                         observed.source_observation["task_link"])
                    finally:
                        sidecar_path.write_bytes(sidecar_raw)
            restored = collect_snapshot(cfg, retained_snapshot.to_dict())
            self.assertTrue(next(s for s in restored.sessions if s.session_id == sid).linked)
            self.assertEqual(project_native_sessions_to_ecc_db(cfg, restored.sessions), 1)

    def test_undelivered_linked_resume_cannot_preserve_missing_old_turns_ecc_link(self):
        helper, doc, sid, event, cfg, normalized, snapshot = self.linked_snapshot_fixture()
        self.assertEqual(project_native_sessions_to_ecc_db(cfg, snapshot.sessions), 1)
        with sqlite3.connect(cfg.ecc_db_path) as db:
            before = db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
            columns = [r[1] for r in db.execute("PRAGMA table_info(sessions)")]
            db.execute("INSERT INTO sessions (id,task,task_group,harness) VALUES (?,?,?,?)",
                       ("unrelated", "other source", "github-project-2", "blade-native-metadata"))
        old_path = helper.sessions / (event + ".json")
        resumed = json.loads(old_path.read_text())
        old_path.unlink()
        new_run, new_turn, new_event = (str(uuid.uuid4()) for _ in range(3))
        resumed.update(turn_id=new_turn, event_id=new_event, event_sha256="f" * 64)
        resumed["binding"].update(run_id=new_run, task_id="https://github.com/K0stIa/srif_vio/issues/1000")
        (helper.sessions / (new_event + ".json")).write_text(json.dumps(resumed))
        # The new turn has a valid independent invocation binding but no native
        # delivery receipt. The old turn's invocation pin is no longer present.
        current_invocation = deepcopy(doc)
        current_invocation["invocation_id"] = new_run
        current_invocation["canonical_scope"].update(issue_number=1000, item_id="PVTI_resumed", content_id="I_resumed")
        args = current_invocation["launch"]["argv"]
        args[args.index("--issue") + 1] = "1000"
        current_invocation["sessions"][0]["wave_scope"]["issue_number"] = 1000
        current_invocation["sessions"][0]["native_turns"][0]["turn_id"] = new_turn
        receipt_raw = json.dumps(current_invocation).encode()
        (cfg.native_invocation_dir / (new_run + ".json")).write_bytes(receipt_raw)
        current_cfg = replace(cfg, native_invocation_receipts={new_run: hashlib.sha256(receipt_raw).hexdigest()})
        board = deepcopy(normalized)
        new_task = deepcopy(board["tasks"][0])
        new_task.update(task_id="PVTI_resumed", card_number=1000)
        new_task["source_observation"].update(item_id="PVTI_resumed", content_id="I_resumed")
        board["tasks"].append(new_task)
        with patch("srif_obs.collectors.board_projection.normalize_capture", return_value=board):
            current = collect_snapshot(current_cfg, snapshot.to_dict())
        linked_resume = next(s for s in current.sessions if s.session_id == sid)
        self.assertTrue(linked_resume.linked)
        self.assertEqual(linked_resume.task_id, "PVTI_resumed")
        self.assertFalse(linked_resume.source_observation["delivery_verified"])
        self.assertEqual(project_native_sessions_to_ecc_db(current_cfg, current.sessions), 0)
        with sqlite3.connect(cfg.ecc_db_path) as db:
            after = db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
            unrelated = db.execute("SELECT task,task_group FROM sessions WHERE id='unrelated'").fetchone()
        before_values, after_values = dict(zip(columns, before)), dict(zip(columns, after))
        self.assertIn("canonical_vio_task=null", after_values["task"])
        self.assertNotIn("PVTI_fixture", after_values["task"])
        self.assertNotIn("PVTI_resumed", after_values["task"])
        self.assertEqual(after_values["task_group"], "unknown")
        for key in columns:
            if key not in {"task", "task_group"}:
                self.assertEqual(after_values[key], before_values[key], key)
        self.assertEqual(unrelated, ("other source", "github-project-2"))


if __name__ == "__main__":
    unittest.main()
