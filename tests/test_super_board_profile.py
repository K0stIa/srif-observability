import importlib.util
import json
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import time
from hashlib import sha256
from contextlib import nullcontext, suppress
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, mock

OPS = Path(__file__).resolve().parents[1] / "ops/super_board"
sys.path.insert(0, str(OPS))
import dispatch
import install
import lane_exec
import lane_network
import qa_transfer
sys.path.remove(str(OPS))

SCOPE = json.loads((OPS / "scope.json").read_text())
BASE, HEAD, TREE = "a" * 40, "b" * 40, "c" * 40
SOURCE = {"base_sha": BASE, "tree_sha": TREE}
CARD = dict(number=11, status="QA", lane="qa", base_sha=BASE, head_sha=HEAD, head_tree=TREE,
            pr_number=100, rebuild_round=None)
REVIEW = dict(CARD, status="Review", lane="review", handoff_id="handoff", review_id=23,
              review_lane="standard")
LANES = {"clients": {"qa": Path("/clients/qa"), "review": Path("/clients/reviewer")},
         "codex": Path("/codex"), "auth": Path("/auth.json")}
QA_RETURN = dict(status="bounced", column="QA", qaReceipt=None, qaReturn={
    "pr_number": 100, "base_sha": BASE, "head_sha": HEAD, "round": "loop:rebuild-1",
    "issue_comment": 801, "pr_comment": 802,
})
NATIVE = Path(os.environ.get("SRIF_SUPER_BOARD_NATIVE", "/nonexistent"))
READY_SLIRP = """#!/usr/bin/python3 -B
import os, select, sys
ready, stop = (int(next(arg.split("=")[1] for arg in sys.argv if arg.startswith(key)))
               for key in ("--ready-fd=", "--exit-fd="))
os.write(ready, b"1")
os.close(ready)
select.select([stop], [], [])
"""


def load(path):
    spec = importlib.util.spec_from_file_location("test_native_" + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    sys.path.insert(0, str(path.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(path.parent))
    return module


class DispatchTest(TestCase):
    def test_ambient_auth_and_board_overrides_are_dropped(self):
        contaminated = dict.fromkeys((
            "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GH_CONFIG_DIR", "GH_HOST",
            "GIT_CONFIG_COUNT", "GIT_DIR", "GIT_SSH_COMMAND", "SB_CONFIG", "SB_REPO_PATH",
            "SB_GITHUB_HALT_FILE", "SB_REVIEW_WAKE_SOCKET", "PYTHONPATH", "PATH"), "foreign")
        with mock.patch.dict(os.environ, contaminated, clear=True):
            env = dispatch.board_env(Path("/trusted"), Path("/infra-state"), SCOPE["repository"])
        self.assertEqual(env["GH_HOST"], "github.com")
        self.assertEqual(env["PATH"].split(":")[0], "/trusted")
        self.assertEqual(env["SB_GITHUB_HALT_FILE"], "/infra-state/github-halt.json")
        self.assertNotIn("foreign", env.values())

    def test_wrong_numeric_actor_rejected_before_repository_requests(self):
        board = mock.Mock()
        board.read.return_value = dict(login=SCOPE["board_login"], id=SCOPE["publisher_id"])
        with self.assertRaisesRegex(ValueError, "board caller"):
            dispatch.board_identity(board, SCOPE)
        board.read.assert_called_once_with("user")

    def test_qa_adapter_leaves_receipt_for_board_dispatcher(self):
        command = qa_transfer.transfer_command(OPS / "bin", Path("/profile.json"), 11, QA_RETURN, CARD)
        self.assertEqual(Path(command[1]).name, "super-board-qa-return.py")
        with TemporaryDirectory() as directory:
            journal = Path(directory) / "qa.json"
            env = {"SB_INFRA_TRANSFER": str(journal)}
            with mock.patch.dict(os.environ, env, clear=True), mock.patch("builtins.print") as output:
                with self.assertRaises(SystemExit) as exit:
                    qa_transfer.lane_transfer(command, QA_RETURN, CARD)
            self.assertEqual(exit.exception.code, 0)
            self.assertEqual(json.loads(journal.read_text()), QA_RETURN)
            self.assertEqual(json.loads(output.call_args.args[0]),
                             {"status": "waiting", "column": "QA", "detail": "QA receipt awaiting board transfer"})

    def test_qa_failure_rejects_stale_head_or_base(self):
        for field in ("base_sha", "head_sha", "pr_number"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                qa_transfer.transfer_command(OPS, Path("/profile.json"), 11, QA_RETURN,
                                             dict(CARD, **{field: "stale"}))

    def test_review_changed_review_or_head_rejected_after_claim(self):
        for change in ({"base_sha": TREE}, {"head_sha": BASE}, {"handoff_id": "other"}, {"review_id": 100}, None):
            with self.subTest(change=change), TemporaryDirectory() as directory:
                root = Path(directory)
                board = self.board_for_claim()
                board.column.return_value = "Review"
                board.assignees.side_effect = [[], [], [SCOPE["board_id"]], [SCOPE["board_id"]]]
                board.assignment_event.side_effect = [None, {"id": 1}]
                fresh = dict(REVIEW, **change) if change else None
                with (mock.patch("dispatch.prepare", return_value=root),
                      mock.patch("dispatch.plan_card", return_value=fresh),
                      mock.patch("dispatch.subprocess.run") as launch,
                      self.assertRaisesRegex(ValueError, "native eligibility changed")):
                    dispatch.transact(board, SCOPE, SOURCE, REVIEW, 15, mock.Mock(), LANES, root, [], mock.Mock())
                board.edit_claim.assert_called_once_with(11, "--add-assignee")
                self.assertEqual(json.loads(next(root.glob("run-*/attempt.json")).read_text())["phase"], "preflight")
                launch.assert_not_called()

    @staticmethod
    def board_for_claim():
        board = mock.Mock()
        board.scope = SCOPE
        board.issue_state.return_value = {"state": "open", "labels": []}
        board.items.return_value = [{"id": SCOPE["item_node"], "status": "Review", "content": {}}]
        board.assignment_event.return_value = {"id": 1}
        board.assignees.return_value = []
        board.column.return_value = "QA"
        return board

    def journal(self, root, phase, *, scope=SCOPE, started=True):
        run = root / "run-previous"
        run.mkdir()
        entry = run / "attempt.json"
        qa_transfer.save(entry, {"id": run.name, "scope": scope, "source": SOURCE, "phase": phase, "card": CARD,
                                 "started": started, "assignment": {"id": 1}, "prior_assignment": None})
        return entry

    def test_duplicate_launch_ignores_title_change(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            self.journal(root, "settled")
            board = self.board_for_claim()
            with mock.patch("dispatch.result_status"), mock.patch("dispatch.subprocess.run") as launch:
                attempts = [record for _, record in dispatch.attempts_for(root, SCOPE)]
                dispatch.transact(board, SCOPE, SOURCE, dict(CARD, title="new title"), 15, mock.Mock(), LANES,
                                  root, attempts, mock.Mock())
            launch.assert_not_called()
            board.edit_claim.assert_not_called()

    def test_duplicate_admission_only_reconciles_the_first_write(self):
        with TemporaryDirectory() as directory:
            journal = Path(directory) / "admission.json"
            board = self.board_for_claim()
            board.card = ["card"]
            board.column.return_value = "Backlog"
            board.dependency_graph.return_value = {"11": {"runnable": True}}
            board.cmd.side_effect = subprocess.CalledProcessError(1, ["card"])
            with self.assertRaises(subprocess.CalledProcessError):
                dispatch.admit(board, 11, journal, SCOPE, requested=True)
            with self.assertRaisesRegex(ValueError, "write outcome ambiguous"):
                dispatch.admit(board, 11, journal, SCOPE, requested=True)
            board.column.return_value = "Ready"
            self.assertTrue(dispatch.admit(board, 11, journal, SCOPE, requested=True))
            self.assertTrue(dispatch.admit(board, 11, journal, SCOPE, requested=True))
            board.cmd.assert_called_once_with(["card", "move-once", "11", "Ready"])

    def test_admission_holds_if_issue_closes_or_dependencies_change_during_revision(self):
        for drift in ("closed", "blocked"):
            with self.subTest(drift=drift), TemporaryDirectory() as directory:
                journal = Path(directory) / "admission.json"
                board = self.board_for_claim()
                board.card = ["card"]
                board.column.return_value = "Backlog"
                board.dependency_graph.return_value = {"11": {"runnable": True}}

                def revision(*_):
                    if drift == "closed":
                        board.issue_state.return_value = {"state": "closed"}
                    else:
                        board.dependency_graph.return_value = {"11": {"runnable": False}}
                    return SOURCE

                with mock.patch("dispatch.revision", side_effect=revision), self.assertRaises(ValueError):
                    dispatch.admit(board, 11, journal, SCOPE, True, SOURCE, mock.Mock())
                self.assertFalse(journal.exists())
                board.cmd.assert_not_called()

    def test_cross_profile_state_refused_without_mutation(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            self.journal(root, "settled", scope=dict(SCOPE, project_number=2))
            board = self.board_for_claim()
            with self.assertRaisesRegex(ValueError, "another profile"):
                dispatch.attempts_for(root, SCOPE)
            board.assert_not_called()
            board.edit_claim.assert_not_called()

    def test_orphaned_launch_cannot_repeat(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            self.journal(root, "launching")
            board = self.board_for_claim()
            board.assignees.return_value = [1167576]
            with mock.patch("dispatch.subprocess.run") as launch, self.assertRaisesRegex(
                ValueError, "launch outcome unknown"
            ):
                dispatch.recover(board, dispatch.attempts_for(root, SCOPE), mock.Mock())
            launch.assert_not_called()
            board.edit_claim.assert_not_called()

    def test_ambiguous_release_only_observes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = self.journal(root, "release-pending")
            board = self.board_for_claim()
            board.assignees.return_value = [1167576]
            with self.assertRaisesRegex(ValueError, "release outcome ambiguous"):
                dispatch.recover(board, dispatch.attempts_for(root, SCOPE), mock.Mock())
            board.assignees.return_value = []
            dispatch.recover(board, dispatch.attempts_for(root, SCOPE), mock.Mock())
            self.assertEqual(json.loads(path.read_text())["phase"], "settled")
            board.edit_claim.assert_not_called()

    def test_ambiguous_claim_released_only_with_new_owned_assignment(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = self.journal(root, "claiming", started=False)
            board = self.board_for_claim()
            board.assignment_event.return_value = None
            with self.assertRaisesRegex(ValueError, "claim write outcome ambiguous"):
                dispatch.recover(board, dispatch.attempts_for(root, SCOPE), mock.Mock())
            board.edit_claim.assert_not_called()
            board.assignment_event.return_value = {"id": 1}
            board.assignees.side_effect = [[1167576], [1167576], [1167576], [1167576], []]
            dispatch.recover(board, dispatch.attempts_for(root, SCOPE), mock.Mock())
            self.assertEqual(json.loads(path.read_text())["phase"], "settled")
            self.assertFalse(json.loads(path.read_text())["started"])
            board.edit_claim.assert_called_once_with(11, "--remove-assignee")


class LifecycleTest(TestCase):
    board_for_claim = staticmethod(DispatchTest.board_for_claim)
    journal = DispatchTest.journal
    def test_claim_or_column_drift_during_source_reads_prevents_spawn(self):
        for drift in ("column", "column-unassigned", "closed", "assignment"):
            with self.subTest(drift=drift), TemporaryDirectory() as directory:
                root = Path(directory)
                board = self.board_for_claim()
                board.column.return_value = "Review"
                board.assignees.side_effect = [[], [], [SCOPE["board_id"]], [SCOPE["board_id"]], [SCOPE["board_id"]]]
                board.assignment_event.side_effect = [None, {"id": 1}, {"id": 2}]
                board.assignment_matches.side_effect = lambda _, __, stored, current: stored == current

                def source_after_drift(*args):
                    if drift.startswith("column"):
                        board.column.return_value = "QA"
                    if drift == "closed":
                        board.issue_state.return_value = {"state": "closed"}
                    return SOURCE

                with (mock.patch("dispatch.prepare", return_value=root),
                      mock.patch("dispatch.plan_card", return_value=REVIEW),
                      mock.patch("dispatch.revision", side_effect=source_after_drift),
                      mock.patch("dispatch.subprocess.run") as launch,
                      self.assertRaisesRegex(ValueError, "card moved or claim changed after preflight")):
                    dispatch.transact(board, SCOPE, SOURCE, REVIEW, 15, mock.Mock(), LANES, root, [], mock.Mock())
                launch.assert_not_called()
                board.edit_claim.assert_called_once_with(11, "--add-assignee")
                journal = next(root.glob("run-*/attempt.json"))
                state = json.loads(journal.read_text())
                self.assertEqual((state["phase"], state["assignment"], state["started"]), ("preflight", {"id": 1}, False))
                claimed = [] if drift == "column-unassigned" else [SCOPE["board_id"]]
                board.assignees.side_effect = lambda _: list(claimed)
                board.assignment_event.side_effect = None
                board.assignment_event.return_value = {"id": 2 if drift == "assignment" else 1}
                board.edit_claim.reset_mock()
                board.edit_claim.side_effect = lambda *_: claimed.clear()
                indexed = dispatch.attempts_for(root, SCOPE)
                if drift == "assignment":
                    with self.assertRaises(ValueError):
                        dispatch.recover(board, indexed, mock.Mock())
                    self.assertEqual(json.loads(journal.read_text()), state)
                    board.edit_claim.assert_not_called()
                else:
                    self.assertTrue(dispatch.recover(board, indexed, mock.Mock()))
                    self.assertEqual(json.loads(journal.read_text())["phase"], "settled")
                    self.assertEqual(claimed, [])
                    if drift == "column-unassigned":
                        board.edit_claim.assert_not_called()
                    else:
                        board.edit_claim.assert_called_once_with(11, "--remove-assignee")
                board.cmd.assert_not_called()

    def test_qa_receipt_beats_halted_wave_before_and_after_board_write(self):
        for mutation_applied in (False, True):
            with self.subTest(mutation_applied=mutation_applied), TemporaryDirectory() as directory:
                root = Path(directory)
                path = self.journal(root, "launching")
                qa_transfer.save(path.with_name("wave.json"), {"halted": True, "cards": []})
                qa_transfer.save(path.with_name("qa.json"), QA_RETURN)
                board = self.board_for_claim()
                board.path = Path("/profile.json")
                assigned = [SCOPE["board_id"]]
                board.assignees.side_effect = lambda _: assigned[:]
                board.edit_claim.side_effect = lambda *_: assigned.clear()
                board.env = dispatch.board_env(Path("/board"), root / "board", SCOPE["repository"])
                poisoned_qa = root / "qa/cache"
                poisoned_qa.mkdir(parents=True)
                (poisoned_qa / "project.json").write_text("wrong project")
                moves = []
                invocations = []

                def transfer(argv):
                    self.assertEqual(Path(argv[1]).name, "super-board-qa-return.py")
                    self.assertEqual(board.env["SB_CARD_CACHE_DIR"], str(root / "board/cache"))
                    invocations.append(argv)
                    if len(invocations) == 1 and not mutation_applied:
                        raise subprocess.CalledProcessError(1, "before board mutation")
                    if board.column(11) == "QA":
                        moves.append("Ready")
                        board.column.return_value = "Ready"
                    if len(invocations) == 1:
                        raise subprocess.CalledProcessError(1, "acknowledgment lost")

                board.cmd.side_effect = transfer
                with self.assertRaises(subprocess.CalledProcessError):
                    dispatch.recover(board, dispatch.attempts_for(root, SCOPE), mock.Mock())
                self.assertEqual(json.loads(path.read_text())["phase"], "launching")
                self.assertEqual(board.assignees(11), [SCOPE["board_id"]])
                self.assertTrue(dispatch.recover(board, dispatch.attempts_for(root, SCOPE), mock.Mock()))
                self.assertFalse(dispatch.recover(board, dispatch.attempts_for(root, SCOPE), mock.Mock()))
                result = json.loads(path.read_text())
                self.assertEqual(result["outcome"], {"finalStatus": "bounced", "column": "Ready", "qa": QA_RETURN})
                self.assertEqual(moves, ["Ready"])
                board.edit_claim.assert_called_once_with(11, "--remove-assignee")

    def test_tick_recovers_closed_exact_merge_before_new_source_or_planner(self):
        for head in (HEAD, BASE):
            with self.subTest(head=head), TemporaryDirectory() as directory:
                root = Path(directory)
                attempts_root = root / "issue-11"
                attempts_root.mkdir()
                binding = {"runtime_sha256": "runtime", "profile_sha256": "profile"}
                path = self.journal(attempts_root, "launching", scope=dict(SCOPE, **binding))
                record = json.loads(path.read_text())
                qa_transfer.save(path, dict(record, card=REVIEW))
                config = root / "config"
                config.mkdir()
                qa_transfer.save(config / "binding.json", binding)
                board = self.board_for_claim()
                board.column.return_value = "Done"
                board.issue_state.return_value["state"] = "closed"
                board.authenticated.return_value = SCOPE["board_id"]
                assigned = [SCOPE["board_id"]]
                board.assignees.side_effect = lambda _: assigned[:]
                board.edit_claim.side_effect = lambda *_: assigned.clear()
                repo = {"id": SCOPE["repository_id"]}
                board.read.side_effect = [
                    {"number": 100, "merged": True, "merge_commit_sha": TREE, "head": {"sha": head, "repo": repo},
                     "base": {"repo": repo, "ref": "main"}},
                    {"status": "ahead", "merge_base_commit": {"sha": TREE}},
                ]
                with (mock.patch.multiple(dispatch, STATE=root, CONFIG=config),
                      mock.patch("dispatch.native_paths"),
                      mock.patch("dispatch.activation_binding", return_value={"source": SOURCE}),
                      mock.patch("dispatch.authenticated_client", return_value="/board"),
                      mock.patch("dispatch.exclusion", return_value=nullcontext(15)),
                      mock.patch("dispatch.board_identity", return_value="Done"),
                      mock.patch("dispatch.revision") as revision,
                      mock.patch("dispatch.planner") as planner,
                      mock.patch("dispatch.execution_envs") as fresh,
                      mock.patch("dispatch.result_status") as result):
                    if head == HEAD:
                        dispatch.run("tick", binding, board, mock.Mock())
                        result.assert_called_once_with(board, 11, "Done", "recovered")
                        self.assertEqual(json.loads(path.read_text())["outcome"],
                                         {"column": "Done", "merged": {"pr_number": 100, "head_sha": HEAD, "merge_sha": TREE}})
                        board.edit_claim.assert_called_once_with(11, "--remove-assignee")
                    else:
                        with self.assertRaisesRegex(ValueError, "exact merged PR"):
                            dispatch.run("tick", binding, board, mock.Mock())
                        board.edit_claim.assert_not_called()
                    for operation in (revision, planner, fresh):
                        operation.assert_not_called()


    def test_merge_recovery_observes_lost_closure_ack_before_moving_done(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = self.journal(root, "launching")
            qa_transfer.save(path, dict(json.loads(path.read_text()), card=REVIEW))
            board = self.board_for_claim()
            board.repo = SCOPE["repository"].lower()
            board.card = ["card"]
            board.column.return_value = "Review"
            assigned = [SCOPE["board_id"]]
            board.assignees.side_effect = lambda _: assigned[:]
            board.edit_claim.side_effect = lambda *_: assigned.clear()
            repo = {"id": SCOPE["repository_id"]}
            pr = {"number": 100, "merged": True, "merge_commit_sha": TREE, "head": {"sha": HEAD, "repo": repo},
                  "base": {"repo": repo, "ref": "main"}}
            comparison = {"status": "ahead", "merge_base_commit": {"sha": TREE}}
            board.read.side_effect = [pr, comparison, pr, comparison]

            def apply(argv):
                if argv[:3] == ["gh", "issue", "close"]:
                    board.issue_state.return_value["state"] = "closed"
                    raise subprocess.CalledProcessError(1, "closure acknowledgement lost")
                board.column.return_value = "Done"

            board.cmd.side_effect = apply
            with self.assertRaises(subprocess.CalledProcessError):
                dispatch.recover(board, dispatch.attempts_for(root, SCOPE), mock.Mock())
            self.assertEqual(json.loads(path.read_text())["merge_step"], "close")
            board.edit_claim.assert_not_called()
            self.assertTrue(dispatch.recover(board, dispatch.attempts_for(root, SCOPE), mock.Mock()))
            self.assertEqual(board.cmd.call_args_list, [
                mock.call(["gh", "issue", "close", "11", "--repo", board.repo]),
                mock.call(["card", "move-once", "11", "Done"]),
            ])
            board.edit_claim.assert_called_once_with(11, "--remove-assignee")
            self.assertEqual(json.loads(path.read_text())["phase"], "settled")


class HostBoundaryTest(TestCase):
    def test_6a44_relay_is_dropped_before_the_https_allow(self):
        _, rules = lane_network.network_settings([{"addr_info": [{"local": "127.0.0.1"}]}])
        drop, = (line for line in rules.splitlines() if "ip daddr" in line and line.endswith(" drop"))
        self.assertIn("192.88.99.2/32", drop)
        self.assertLess(rules.index(drop), rules.index("tcp dport 443 accept"))

    def test_gate_uses_python_visible_inside_the_sandbox(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            helper = path / "slirp"
            helper.write_text(READY_SLIRP)
            helper.chmod(0o700)
            host_python = path / "host-python3"
            host_python.symlink_to(sys.executable)
            result = self.network_control(path, helper, 'print("candidate released")', interpreter=str(host_python))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "candidate released\n")

    def test_supervisor_rejects_a_pidfd_for_a_different_process(self):
        with subprocess.Popen(["/usr/bin/sleep", "30"]) as unrelated:
            caller = os.pidfd_open(unrelated.pid)
            try:
                result = subprocess.run(
                    [sys.executable, "-IB", str(OPS / "lane_network.py"), str(caller),
                     "/usr/bin/false", "--", "/usr/bin/true"],
                    pass_fds=(caller,), capture_output=True, text=True, timeout=3)
            finally:
                os.close(caller)
                unrelated.terminate()
        self.assertEqual(result.returncode, 75, result.stderr)
        self.assertIn("does not match the supervisor parent", result.stderr)

    def test_network_gate_holds_before_candidate_exec_when_helper_closes(self):
        for helper_code in ("exit 0", "exec sleep 30"):
            with self.subTest(helper_code=helper_code), TemporaryDirectory() as directory:
                path = Path(directory)
                helper = path / "slirp"
                helper.write_text(f"#!/bin/sh\n{helper_code}\n")
                helper.chmod(0o700)
                result = self.network_control(path, helper, "raise AssertionError('candidate started')")
                self.assertEqual(result.returncode, 75, result.stderr)
                self.assertIn("network helper did not become ready", result.stderr)
                self.assertNotIn("candidate started", result.stderr)

    def test_candidate_cannot_connect_to_host_canary(self):
        with TemporaryDirectory() as directory, socket.socket() as canary:
            path = Path(directory)
            helper = path / "slirp"
            helper.write_text(READY_SLIRP)
            helper.chmod(0o700)
            canary.bind(("127.0.0.1", 0))
            canary.listen()
            port = canary.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                connection, _ = canary.accept()
                connection.close()
            result = self.network_control(path, helper, f"""
import socket
try:
    socket.socket(socket.AF_PACKET, socket.SOCK_RAW).close()
except PermissionError:
    pass
else:
    raise AssertionError("candidate has raw packet access")
try:
    socket.create_connection(("127.0.0.1", {port}), timeout=1).close()
except OSError:
    print("host canary blocked")
else:
    raise AssertionError("host canary reachable")
""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "host canary blocked")

    def test_candidate_children_stop_when_the_network_helper_exits(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            helper = path / "slirp"
            helper.write_text(READY_SLIRP.replace("select.select([stop], [], [])", f"""
from pathlib import Path
import time
while not Path({str(path / 'repo/started')!r}).exists():
    time.sleep(0.01)
"""))
            helper.chmod(0o700)
            result = self.network_control(path, helper, """
from pathlib import Path
import subprocess
import time
subprocess.Popen(["/bin/sh", "-c", "sleep 2; touch survived"])
Path("started").touch()
time.sleep(30)
""")
            self.assertEqual(result.returncode, 75, result.stderr)
            self.assertIn("network helper exited while the candidate was running", result.stderr)
            self.assertTrue((path / "repo/started").exists())
            self.assertFalse((path / "repo/survived").exists())

    def test_supervisor_death_closes_gate_and_stops_helper(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            helper = path / "slirp"
            helper.write_text(READY_SLIRP[:READY_SLIRP.index("os.write")] + f"""
from pathlib import Path
Path({str(path / "helper-started")!r}).touch()
select.select([stop], [], [])
Path({str(path / "helper-stopped")!r}).touch()
""")
            helper.chmod(0o700)
            argv = self.network_control_command(path, helper, "raise AssertionError('candidate started')")
            with lane_exec.start_supervisor(*argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            text=True) as supervisor:
                try:
                    deadline = time.monotonic() + 3
                    while not (path / "helper-started").exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue((path / "helper-started").exists())
                finally:
                    supervisor.kill()
                _, stderr = supervisor.communicate(timeout=3)
            self.assertEqual(supervisor.returncode, -9)
            self.assertNotIn("candidate started", stderr)
            self.assertTrue((path / "helper-stopped").exists())

    def test_native_owner_sigkill_reaps_the_helper_and_candidate(self):
        for released in (False, True):
            with self.subTest(released=released), TemporaryDirectory() as directory:
                path = Path(directory)
                helper = path / "slirp"
                helper.write_text(READY_SLIRP[:READY_SLIRP.index("os.write")] + f"""
from pathlib import Path
Path({str(path / "helper-started")!r}).touch()
assert not any("pidfd" in os.readlink(fd) for fd in Path("/proc/self/fd").iterdir() if fd.is_symlink())
if {released!r}:
    os.write(ready, b"1")
    os.close(ready)
select.select([stop], [], [])
Path({str(path / "helper-stopped")!r}).touch()
""")
                helper.chmod(0o700)
                argv = self.network_control_command(path, helper, """
from pathlib import Path
import os
import subprocess
import time
assert not any("pidfd" in os.readlink(fd) for fd in Path("/proc/self/fd").iterdir() if fd.is_symlink())
Path("candidate-started").touch()
subprocess.Popen(["/bin/sh", "-c", "touch descendant-started; sleep 1; touch survived"],
                 start_new_session=True)
time.sleep(30)
""")
                native = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from lane_exec import start_supervisor
child = start_supervisor(*json.loads(sys.argv[3]))
pid_file = Path(sys.argv[2])
temporary = pid_file.with_suffix(".tmp")
temporary.write_text(str(child.pid))
temporary.replace(pid_file)
raise SystemExit(child.wait())
"""
                with subprocess.Popen([sys.executable, "-IB", "-c", native, str(OPS), str(path / "supervisor"),
                                       json.dumps(argv)],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as owner:
                    deadline = time.monotonic() + 3
                    witness = path / ("repo/descendant-started" if released else "helper-started")
                    pid_file = path / "supervisor"
                    while (not witness.exists() or not pid_file.exists()) and time.monotonic() < deadline:
                        time.sleep(0.01)
                    try:
                        self.assertTrue(witness.exists() and pid_file.exists())
                        pidfd = os.pidfd_open(int(pid_file.read_text()))
                        try:
                            owner.kill()
                            _, stderr = owner.communicate(timeout=1.5)
                            self.assertEqual(select.select([pidfd], [], [], 1.5)[0], [pidfd])
                        finally:
                            with suppress(ProcessLookupError):
                                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                            os.close(pidfd)
                    finally:
                        owner.kill()
                self.assertEqual(owner.returncode, -signal.SIGKILL)
                self.assertIn("native lane owner exited", stderr)
                self.assertTrue((path / "helper-stopped").exists())
                self.assertEqual((path / "repo/candidate-started").exists(), released)
                self.assertFalse((path / "repo/survived").exists())

    def network_control(self, folder, helper, script, *, interpreter=sys.executable):
        argv = self.network_control_command(folder, helper, script, interpreter=interpreter)
        with lane_exec.start_supervisor(*argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                stdout, stderr = proc.communicate(timeout=7)
            finally:
                if proc.poll() is None:
                    proc.terminate()
        return subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr)

    def network_control_command(self, folder, helper, script, *, interpreter=sys.executable):
        for name in ("repo", "home", "state", "clients", "codex", "output"):
            (folder / name).mkdir()
        for name in ("profile.json", "auth.json"):
            (folder / name).write_text("{}")
        env = dispatch.board_env(folder / "clients", folder / "state", SCOPE["repository"])
        argv = lane_exec.sandbox_command(["/usr/bin/python3", "-B", "-c", script],
                                         folder=folder, root=Path("/mnt/controller"),
                                         config=folder / "profile.json", runtime=OPS, clients=folder / "clients",
                                         codex=folder / "codex", auth=folder / "auth.json", output=folder / "output",
                                         env=env)
        runner = ("import sys; sys.path.insert(0, sys.argv[1]); import lane_network as network; "
                  "network.SLIRP = sys.argv[2]; network.SETUP_TIMEOUT = 2; network.main(sys.argv[3:])")
        return [interpreter, "-IB", "-c", runner, str(OPS), str(helper)], argv

    def test_transport_pins_reject_changed_git_or_unlisted_path_entries(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("gh", "git"):
                path = root / name
                path.write_text("#!/bin/sh\nexit 0\n")
                path.chmod(0o700)
            digests = {p.name: install.fingerprint(p)["sha256"] for p in root.iterdir()}
            self.assertEqual(dispatch.pinned_executables(root, digests, {"git", "gh"}), root)
            (root / "git").write_text("#!/bin/sh\nexit 1\n")
            with self.assertRaisesRegex(ValueError, "unverified executable"):
                dispatch.pinned_executables(root, digests, {"git", "gh"})
            (root / "bash").touch()
            with self.assertRaisesRegex(ValueError, "unexpected executable set"):
                dispatch.pinned_executables(root, digests, {"git", "gh"})

    def test_candidate_namespace_denies_board_home_state_and_proc(self):
        if not Path("/usr/bin/bwrap").is_file():
            self.skipTest("minis bubblewrap is required")
        with TemporaryDirectory() as directory:
            path = Path(directory)
            lane = path / "lane"
            for name in ("repo", "home", "state"):
                (lane / name).mkdir(parents=True)
            for name in ("privileged", "runtime", "clients", "codex", "output"):
                (path / name).mkdir()
            for name in ("profile.json", "auth.json", "privileged/host-context", "privileged/cache",
                         "privileged/worker.lock", "runtime/manifest.json"):
                (path / name).write_text("synthetic witness\n")
            root = Path("/mnt/controller")
            env = dispatch.board_env(path / "clients", path / "privileged", SCOPE["repository"])
            script = """
import json, os
from pathlib import Path
board = Path(os.sys.argv[1])
host_pid = os.sys.argv[2]
assert sorted(p.name for p in board.glob('*')) == []
assert not board.exists()
assert not Path(f'/proc/{host_pid}/root').exists()
assert os.environ['HOME'] == '/lane/home'
assert 'GH_TOKEN' not in os.environ and 'SB_INFRA_LANE' not in os.environ
assert not Path('/run/user').exists()
assert not Path.home().joinpath('.config/gh').exists()
Path('candidate-work').write_text('candidate only')
Path(os.environ['SB_CARD_CACHE_DIR']).mkdir()
Path(os.environ['SB_CARD_CACHE_DIR'], 'poison').touch()
Path(os.environ['SB_GITHUB_HALT_FILE']).write_text('QA halt')
runtime = Path(os.sys.argv[3])
try:
    (runtime / 'manifest.json').write_text('tampered')
    raise AssertionError('runtime is writable')
except OSError:
    pass
print(json.dumps({"board_paths_visible": False, "host_proc_visible": False, "candidate_writes": True}))
"""
            command = lane_exec.sandbox_command(
                ["/usr/bin/python3", "-B", "-c", script, str(path / "privileged"), str(os.getpid()), str(path / "runtime")],
                folder=lane, root=root, config=path / "profile.json", runtime=path / "runtime",
                clients=path / "clients", codex=path / "codex", auth=path / "auth.json", output=path / "output",
                env=dict(env, GH_TOKEN="synthetic", SB_INFRA_LANE="synthetic"))
            observed = subprocess.run(command, capture_output=True, text=True, timeout=15)
            self.assertEqual(observed.returncode, 0, observed.stderr)
            self.assertEqual(json.loads(observed.stdout),
                             {"board_paths_visible": False, "host_proc_visible": False, "candidate_writes": True})
            self.assertTrue((lane / "repo/candidate-work").exists())
            self.assertTrue((lane / "state/cache/poison").exists())
            self.assertEqual((path / "privileged/cache").read_text(), "synthetic witness\n")
            self.assertEqual((path / "privileged/worker.lock").read_text(), "synthetic witness\n")

    def test_candidate_mounts_only_the_selected_role_socket(self):
        with TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as own, socket.socket(socket.AF_UNIX) as other:
            path = Path(directory)
            for name in ("repo", "home", "state", "runtime/broker", "clients", "codex", "output", "broker/sockets"):
                (path / name).mkdir(parents=True)
            for name in ("profile.json", "auth.json", "runtime/broker/role_broker.py", "broker/private"):
                (path / name).touch()
            selected = path / "broker/sockets/qa.sock"
            sibling = selected.with_name("board.sock")
            for listener, address in ((own, selected), (other, sibling)):
                listener.bind(str(address))
                address.chmod(0o600)
                listener.listen()
            own.settimeout(2)
            script = """
from pathlib import Path
import socket, sys
selected, broker_code = map(Path, sys.argv[1:])
assert sorted(path.name for path in selected.parent.iterdir()) == [selected.name]
assert not (selected.parent.parent / "private").exists()
assert not broker_code.exists()
with socket.socket(socket.AF_UNIX) as client:
    client.connect(str(selected))
    client.sendall(b"selected role")
"""
            env = dispatch.board_env(path / "clients", path / "state", SCOPE["repository"])
            argv = lane_exec.sandbox_command(
                ["/usr/bin/python3", "-IB", "-c", script, str(selected), str(path / "runtime/broker/role_broker.py")],
                folder=path, root=Path("/mnt/controller"), config=path / "profile.json", runtime=path / "runtime",
                clients=path / "clients", codex=path / "codex", auth=path / "auth.json", output=path / "output",
                env=env, role_socket=selected)
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            client, _ = own.accept()
            with client:
                self.assertEqual(client.recv(32), b"selected role")

    def test_launcher_refuses_tampered_import_before_any_runtime_code(self):
        with TemporaryDirectory() as directory:
            home = Path(directory)
            config = home / ".config/super-board/srif-observability"
            releases = home / ".local/share/srif-observability-pipeline"
            config.mkdir(parents=True)
            stage = home / "stage"
            stage.mkdir()
            runs = home / "ran"
            safe = stage / "dispatch.py"
            safe.write_text("import qa_transfer\n")
            child = stage / "qa_transfer.py"
            child.write_text("print('verified import')\n")
            manifest = install.json_bytes({"files": {p.name: install.fingerprint(p) for p in stage.iterdir()}})
            (stage / "manifest.json").write_bytes(manifest)
            digest = sha256(manifest).hexdigest()
            release = releases / ("release-" + digest)
            releases.mkdir(parents=True)
            stage.rename(release)
            (config / "binding.json").write_text(json.dumps(dict(runtime=str(release), runtime_sha256=digest)))
            launcher = config / "launch"
            shutil.copy2(OPS / "launch.py", launcher)
            env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
            valid = subprocess.run([str(launcher), "check"], env=env, capture_output=True, text=True)
            self.assertEqual((valid.returncode, valid.stdout, valid.stderr), (0, "verified import\n", ""))
            self.assertFalse((release / "__pycache__").exists())
            (release / "qa_transfer.py").write_text(f"from pathlib import Path\nPath({str(runs)!r}).touch()\n")
            rejected = subprocess.run([str(launcher), "check"], env=env, capture_output=True, text=True)
            self.assertEqual((rejected.returncode, rejected.stdout), (75, ""))
            self.assertIn("installed runtime file changed: qa_transfer.py", rejected.stderr)
            self.assertFalse(runs.exists())


class NativeContractTest(TestCase):
    def setUp(self):
        if not NATIVE.is_dir():
            self.skipTest("SRIF_SUPER_BOARD_NATIVE must name the installed pinned toolkit")
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.release, self.digest = install.install(NATIVE, self.root)
        self.bin = self.release / "bin"

    def test_native_guards_are_copied_byte_for_byte_and_modes_preserved(self):
        for file in ("super-board-qa-return.py", "super-board-qa-advance.py", "super-board-dispatch.py",
                     "super-board-codex-wave.sh", "super-board-merge-gate.sh"):
            self.assertEqual(install.fingerprint(self.bin / file), install.fingerprint(NATIVE / "bin" / file))
        subprocess.run(["bash", "-n", str(self.bin / "super-board-codex-lane.sh")], check=True)
        lane = (self.bin / "super-board-codex-lane.sh").read_text().split("<<'PY'\n")[1].removesuffix("PY\n")
        compile(lane, "native scoped lane", "exec")
        (self.bin / "super-board-qa-return.py").write_text("tampered")
        with self.assertRaisesRegex(ValueError, "installed runtime file changed"):
            install.verify_runtime(self.release, self.digest)

    def test_rebound_release_uses_completed_journals_without_rewriting_them(self):
        checkout = self.root / "source"
        shutil.copytree(OPS, checkout)
        env = {**os.environ, "HOME": str(self.root)}
        installer = [sys.executable, "-B", str(checkout / "install.py"), "--native", str(NATIVE)]
        binding = self.root / ".config/super-board/srif-observability/binding.json"

        def current_scope():
            bound = json.loads(binding.read_text())
            return dict(SCOPE, profile_sha256=bound["profile_sha256"], runtime_sha256=bound["runtime_sha256"])

        subprocess.run(installer, env=env, capture_output=True, check=True)
        previous = current_scope()
        root = self.root / ".local/state/super-board/srif-observability/issue-11"
        root.mkdir()
        attempt = DispatchTest.journal(self, root, "settled", scope=previous)
        admission = root / "admission.json"
        qa_transfer.save(admission, {"scope": previous, "source": SOURCE, "phase": "confirmed"})
        before = {path: path.read_bytes() for path in (attempt, admission)}
        for filename in ("dispatch.py", "profile.json"):
            with (checkout / filename).open("a") as changed:
                changed.write("\n")

        subprocess.run([*installer, "--replace-inactive"], env=env, capture_output=True, check=True)
        current = current_scope()
        for key in ("profile_sha256", "runtime_sha256"):
            self.assertNotEqual(previous[key], current[key])
        board = DispatchTest.board_for_claim()
        board.column.return_value = "Ready"
        indexed = dispatch.attempts_for(root, current)
        self.assertFalse(dispatch.recover(board, indexed, mock.Mock()))
        self.assertTrue(dispatch.admit(board, 11, admission, current, False))
        with mock.patch("dispatch.result_status"), mock.patch("dispatch.subprocess.run") as launch:
            dispatch.transact(board, current, SOURCE, CARD, 15, mock.Mock(), LANES,
                              root, [record for _, record in indexed], mock.Mock())
        launch.assert_not_called()
        board.cmd.assert_not_called()
        self.assertEqual({path: path.read_bytes() for path in before}, before)

        for path, phase in ((attempt, "launching"), (admission, "pending")):
            qa_transfer.save(path, dict(json.loads(before[path]), phase=phase))
        rebind = subprocess.run([*installer, "--replace-inactive"], env=env, capture_output=True)
        self.assertNotEqual(rebind.returncode, 0)
        self.assertEqual(current_scope(), current)
        with self.assertRaises(ValueError):
            dispatch.attempts_for(root, current)
        with self.assertRaises(ValueError):
            dispatch.admit(board, 11, admission, current, True)
        board.cmd.assert_not_called()

    def test_native_lane_grants_only_its_state_in_the_model_permissions(self):
        if not Path("/usr/bin/bwrap").is_file():
            self.skipTest("minis bubblewrap is required")
        helper = self.root / "slirp"
        helper.write_text(READY_SLIRP)
        helper.chmod(0o700)
        network = self.release / "lane_network.py"
        network.write_text(network.read_text().replace('SLIRP = "/usr/bin/slirp4netns"', f"SLIRP = {str(helper)!r}"))
        sockets = self.root / "sockets"
        sockets.mkdir()
        launcher = self.release / "lane_exec.py"
        launcher.write_text(launcher.read_text().replace(str(lane_exec.ROLE_SOCKETS), str(sockets)))
        listener = self.enterContext(socket.socket(socket.AF_UNIX))
        qa_socket = sockets / "qa.sock"
        listener.bind(str(qa_socket))
        qa_socket.chmod(0o600)
        listener.listen()
        controller = self.root / "controller"
        controller.mkdir()
        subprocess.run(["git", "init", "--quiet", str(controller)], check=True)
        root = self.root / "lane"
        for name in ("repo", "home", "state"):
            (root / name).mkdir(parents=True)
        config = self.root / "profile.json"
        profile = json.loads((OPS / "profile.json").read_text())
        config.write_text(json.dumps(dict(profile, repo=dict(profile["repo"], path=str(controller)))))
        auth = self.root / "auth.json"
        auth.write_text("{}")
        clients = self.root / "clients"
        clients.mkdir()
        codex_dir = self.root / "codex"
        codex_dir.mkdir()
        codex = codex_dir / "codex"
        codex.write_text("""#!/usr/bin/python3 -B
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
values = [args[index + 1] for index, value in enumerate(args) if value == "-c"]
grants, = (value for value in values if value.startswith("permissions.super-board-lane.filesystem="))
assert '"/lane/state"="write"' in grants
assert '/native/worker' not in grants and '/issue-11' not in grants
assert os.environ["SB_GITHUB_HALT_FILE"] == "/lane/state/github-halt.json"
assert Path("TEST_QA_SOCKET").is_socket()
Path("/lane/state/cache").mkdir()
result = Path(args[args.index("--output-last-message") + 1])
result.write_text(json.dumps({"status": "failed", "column": "QA", "detail": "lane state write observed"}))
""".replace("TEST_QA_SOCKET", str(qa_socket)))
        codex.chmod(0o700)
        env = dispatch.board_env(clients, root / "state", SCOPE["repository"])
        env.update(SB_INFRA_LANE=str(root), SB_INFRA_CODEX=str(codex_dir), SB_INFRA_CODEX_AUTH=str(auth),
                   TMPDIR=str(self.root))
        argv = ["bash", str(self.bin / "super-board-codex-lane.sh"), "--config", str(config),
                "--card", json.dumps(dict(CARD, qa_run_id="run-fixture")), "--lane", "qa", "--codex=gpt-6.2-sol"]
        proc = subprocess.run(["/usr/bin/bwrap", "--unshare-net", "--bind", "/", "/", "--proc", "/proc",
                               "--dev", "/dev", "--die-with-parent", "--", *argv],
                              cwd=controller, env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout), {"status": "failed", "column": "QA",
                                                  "detail": "lane state write observed"})
        self.assertTrue((root / "state/cache").is_dir())

    def test_native_qa_return_rejects_qa_publisher_as_board_caller(self):
        native = load(self.bin / "super-board-qa-return.py")
        config = self.root / "profile.json"
        config.write_text((OPS / "profile.json").read_text())
        args = SimpleNamespace(config=config, issue=11, pr=100, issue_comment=801, pr_comment=802,
                               expect_base=BASE, expect_head=HEAD, round="loop:rebuild-1")
        with mock.patch.object(native.handoff.github_read, "check_halt"), mock.patch.object(
            native.handoff.github_read, "read", return_value=(None, {"login": "K0stIa", "id": 358874608})
        ), self.assertRaisesRegex(ValueError, "board account"):
            native.transfer(args)

    def test_native_qa_return_confirms_the_publisher_comments_before_board_move(self):
        native = load(self.bin / "super-board-qa-return.py")
        profile = json.loads((OPS / "profile.json").read_text())
        profile["repo"]["path"] = str(self.root)
        config = self.root / "profile.json"
        config.write_text(json.dumps(profile))
        args = SimpleNamespace(config=config, issue=11, pr=100, issue_comment=801, pr_comment=802,
                               expect_base=BASE, expect_head=HEAD, round="loop:rebuild-1")
        marker = native.handoff.marker(native.MARKER, dict(project=5, issue=11, pr=100,
                                                         base=BASE, head=HEAD, round=args.round))
        repo = SCOPE["repository"].lower()
        date = "2026-12-07T10:00:00Z"
        common = {"user": {"id": 358874608}, "created_at": date, "updated_at": date}
        pr = dict(common, id=802, body=f"[qa] [report] ❌ failed\n{marker}")
        issue = dict(common, id=801, body=f"[qa] [report] ❌ https://github.com/{repo}/pull/100\n{marker}")
        context = SimpleNamespace(pr=100, base=BASE, head=HEAD, issue=11, repo=repo, trusted_qa=358874608,
                                  github=SimpleNamespace(comments=lambda _: [issue]), pr_comments=[pr],
                                  issue_meta={"labels": [{"name": args.round}]}, owner_hold=lambda: False)
        with mock.patch.object(native.handoff, "Context", return_value=context), mock.patch.object(
            native.handoff.github_read, "check_halt"
        ), mock.patch.object(native.handoff.github_read, "read", return_value=(None, {"login": "K0stIa", "id": 1167576})), mock.patch.object(
            native.subprocess, "check_output", side_effect=["QA", "Ready", "Ready"]
        ), mock.patch.object(native.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as move:
            self.assertEqual(native.transfer(args), "confirmed in Ready")
            self.assertEqual(native.transfer(args), "already in Ready")
            context.head = TREE
            with self.assertRaisesRegex(ValueError, "base/head has changed"):
                native.transfer(args)
        self.assertEqual(move.call_count, 1)
        self.assertEqual(move.call_args.args[0][-3:], ["move-once", "11", "Ready"])

    def test_native_review_refuses_stale_base_head_and_other_handoff_or_author(self):
        decision = load(self.bin / "super_board_handoff_decision.py")
        scope = decision.Scope(SCOPE["repository"].lower(), 5, 11, 100, "main", BASE, HEAD, "run-1")
        now = datetime.now(timezone.utc)
        requested = now - timedelta(seconds=10)
        qa = decision.QAEvidence(scope, True, requested)
        handoff = decision.ReviewHandoff("handoff-1", "required", scope, requested)
        review = decision.ReviewEvidence(scope.repository, 100, 101, SCOPE["publisher_id"], HEAD,
                                         "handoff-1", "APPROVED", "approved", now)
        evaluate = decision.evaluate_handoff
        self.assertTrue(evaluate(scope, qa, handoff, now, SCOPE["publisher_id"], [review]).may_continue_to_merge_gate)
        for current in (replace(scope, base_sha=TREE), replace(scope, head_sha=TREE)):
            self.assertEqual(evaluate(current, qa, handoff, now, SCOPE["publisher_id"], [review]).status, "obsolete")
        for wrong in (replace(review, request_id="other"), replace(review, author_id=SCOPE["board_id"])):
            self.assertEqual(evaluate(scope, qa, handoff, now, SCOPE["publisher_id"], [wrong]).reason,
                             "matching_review_missing")

    def planner_fixture(self):
        fixture = self.root / "planner"
        fixture.mkdir()
        script = fixture / "super-board-wave-plan.sh"
        shutil.copy2(self.bin / script.name, script)
        (fixture / "super-board-github-read.py").write_text("raise SystemExit(0)\n")
        decision = fixture / "decision.json"
        (fixture / "super-board-review-handoff.py").write_text(
            f"from pathlib import Path\nprint(Path({str(decision)!r}).read_text())\n")
        config = fixture / "config.json"
        profile = json.loads((OPS / "profile.json").read_text())
        config.write_text(json.dumps(dict(profile, repo=dict(profile["repo"], path=str(fixture)))))
        rows = fixture / "items.json"
        deps = fixture / "deps.json"

        def plan(board, row, *, evidence, approved=False):
            rows.write_text(json.dumps({"items": [row]}))
            decision.write_text(json.dumps(evidence))
            deps.write_text(json.dumps({"11": {"runnable": True, "needsYou": True, "needsYouDone": approved,
                                               "parseable": True, "blockers": []}}))
            return json.loads(subprocess.check_output(
                ["bash", str(script), "--config", str(config), "--items", str(rows), "--deps", str(deps), "--uncapped"],
                cwd=fixture, text=True))
        return plan

    def test_native_qa_bounce_requires_exact_reviewer_cycle(self):
        plan = self.planner_fixture()
        row = {"id": SCOPE["item_node"], "status": "QA",
               "content": {"type": "Issue", "number": 11, "title": "QA rerun", "assignees": []},
               "labels": ["loop:rebuild-2"]}
        board = mock.Mock(repo=SCOPE["repository"].lower())
        board.issue_state.return_value = {"labels": [{"name": "loop:rebuild-2"}]}
        board.read.return_value = {"sha": HEAD, "tree": {"sha": TREE}}
        evidence = dict(REVIEW, repository=board.repo, issue_number=11, status="eligible", reason="reviewed")
        board.handoff.return_value = evidence
        record = {"phase": "settled", "card": dict(REVIEW, rebuild_round="loop:rebuild-1"),
                  "outcome": {"finalStatus": "bounced", "column": "QA", "rebuild_round": "loop:rebuild-2"}}
        native = plan(board, row, evidence=evidence)
        self.assertEqual(native["cards"], [])
        self.assertEqual(native["reviewHandoffWaiting"][0]["handoff_id"], "handoff")
        with mock.patch("dispatch.planner", return_value=native):
            self.assertIsNone(dispatch.plan_card(board, 11, row, SOURCE))
            stale = dict(record, outcome=dict(record["outcome"], rebuild_round="loop:rebuild-3"))
            self.assertIsNone(dispatch.plan_card(board, 11, row, SOURCE, [stale]))
            selected = dispatch.plan_card(board, 11, row, SOURCE, [record])
            self.assertEqual((selected["lane"], selected["prior_qa_handoff"], selected["rebuild_round"]),
                             ("qa", "handoff", "loop:rebuild-2"))
            board.has_current_builder.assert_not_called()
        duplicate = dict(record, started=True, card=selected)
        self.assertTrue(dispatch.duplicate(duplicate, selected))

    def test_same_head_review_resumes_once_after_native_human_approval(self):
        plan = self.planner_fixture()
        module = load(self.bin / "super-board-approval.py")
        request = module.request_for(SCOPE["repository"], 100, HEAD, "d" * 64)
        first = "2026-12-07T12:00:00Z"
        second = "2026-12-07T12:00:01Z"
        comments = [{"source": 11, "id": 85, "body": module.marker(request),
                     "user": {"login": "board", "type": "User"}, "created_at": first, "updated_at": first}]
        reply = {"source": 11, "id": 86, "body": "done", "user": {"login": "human", "type": "User"},
                 "created_at": second, "updated_at": second}
        board = DispatchTest.board_for_claim()
        board.repo = SCOPE["repository"].lower()
        board.column.return_value = "Blocked"
        board.path = self.root / "config.json"
        evidence = dict(REVIEW, repository=board.repo, issue_number=11, status="eligible", lane="standard",
                        openhands_review="required")
        row = {"id": SCOPE["item_node"], "status": "Blocked", "labels": ["needs-you"],
               "content": {"type": "Issue", "number": 11, "title": "Waiting", "assignees": []}}
        board.items.side_effect = lambda: [dict(row, status=board.column(11))]
        board.read.return_value = {"sha": HEAD, "tree": {"sha": TREE}}
        board.card = ["card"]

        def approval():
            verdict = module.validate(comments, request, {"board": "admin", "human": "write"}.get)
            return ({key: verdict[key] for key in ("request", "requestId", "approvalId", "approver")}
                    if verdict["approved"] else None)

        def move(argv):
            self.assertEqual(argv, ["card", "move-once", "11", "Review"])
            board.column.return_value = "Review"

        waiting = {"started": True, "phase": "settled", "card": REVIEW,
                   "outcome": {"finalStatus": "human-gate", "column": "Review"}}
        board.cmd.side_effect = move
        with (mock.patch("dispatch.planner", side_effect=lambda *args: plan(
                  *args, evidence=evidence, approved=approval() is not None)),
              mock.patch("dispatch.review_evidence", side_effect=lambda *_: (evidence, approval())),
              mock.patch("dispatch.revision", return_value=SOURCE),
              mock.patch("dispatch.subprocess", wraps=subprocess) as process,
              mock.patch("dispatch.result_status") as output):
            self.assertIsNone(dispatch.plan_card(board, 11, row, SOURCE, [waiting]))
            dispatch.transact(board, SCOPE, SOURCE, REVIEW, 15, mock.Mock(), LANES, self.root, [waiting], mock.Mock())
            process.run.assert_not_called()
            output.assert_called_once_with(board, 11, "Blocked", "waiting")
            output.reset_mock()
            self.assertFalse(module.validate([*comments, reply], dict(request, head=BASE),
                                             {"board": "admin", "human": "write"}.get)["approved"])
            comments.append(reply)
            resumed = dispatch.plan_card(board, 11, row, SOURCE, [waiting])
            self.assertEqual(resumed["approval"]["approvalId"], 86)
            dispatch.transact(board, SCOPE, SOURCE, resumed, 15, mock.Mock(), LANES, self.root, [waiting], mock.Mock())
            output.assert_called_once_with(board, 11, "Review", "resumed")
            board.cmd.assert_called_once_with(["card", "move-once", "11", "Review"])
            process.run.assert_not_called()
            current = dispatch.plan_card(board, 11, dict(row, status="Review"), SOURCE, [waiting])
            self.assertFalse(dispatch.duplicate(waiting, current))
            assigned = []
            board.assignees.side_effect = lambda _: assigned[:]
            board.assignment_event.side_effect = lambda *_: {"id": 99} if assigned else None
            board.read.side_effect = lambda endpoint: ({"merged": False} if "/pulls/" in endpoint
                                                       else {"sha": HEAD, "tree": {"sha": TREE}})

            def edit(issue, action):
                if action == "--add-assignee":
                    assigned.append(SCOPE["board_id"])
                else:
                    assigned.clear()

            def run(argv, **kwargs):
                output_path = Path(argv[argv.index("--output") + 1])
                qa_transfer.save(output_path, {"halted": False, "cards": [
                    {"number": 11, "lastLane": "review", "column": "Review", "finalStatus": "waiting"},
                ]})

            board.edit_claim.side_effect = edit
            process.run.side_effect = run
            contract = SimpleNamespace(TERMINAL={"waiting"})
            with mock.patch("dispatch.prepare", return_value=self.root):
                dispatch.transact(board, SCOPE, SOURCE, current, 15, contract, LANES, self.root, [waiting], mock.Mock())
                settled = [record for _, record in dispatch.attempts_for(self.root, SCOPE)]
                dispatch.transact(board, SCOPE, SOURCE, current, 15, contract, LANES, self.root,
                                  [waiting, *settled], mock.Mock())
            process.run.assert_called_once()
            self.assertEqual(board.edit_claim.call_args_list,
                             [mock.call(11, "--add-assignee"), mock.call(11, "--remove-assignee")])
            triage = dict(current, review_lane="triage")
            self.assertTrue(dispatch.duplicate(dict(waiting, card=dict(triage, approval=None),
                                                     outcome={"finalStatus": "triage-held"}), triage))

    def test_native_merge_gate_stops_at_pending_approval(self):
        sandbox = self.root / "merge-fixture"
        sandbox.mkdir()
        for script in ("super-board-merge-gate.sh", "super-board-merge-policy.py"):
            shutil.copy2(self.bin / script, sandbox)
        profile = json.loads((OPS / "profile.json").read_text())
        profile["repo"]["path"] = str(self.root)
        config = self.root / "profile.json"
        config.write_text(json.dumps(profile))
        fixtures = {
            "super-board-github-read.py": f"""import sys
kind = sys.argv[2] if '--kind' in sys.argv else ''
if kind == 'head': print('issue-11-test {HEAD}')
elif kind == 'merge-state': print('{{"state":"OPEN"}}')
elif kind == 'metadata': print('{{"files":[],"labels":[],"body":"","additions":0,"deletions":0,"changedFiles":0}}')
elif kind != 'diff' and '--check' not in sys.argv: sys.exit(80)
""",
            "super-board-review-handoff.py": 'print(\'{"status":"eligible","lane":"standard","review_id":101}\')\n',
            "super-board-approval.py": 'print(\'{"approved":false}\')\n',
        }
        for name, source in fixtures.items():
            (sandbox / name).write_text(source)
        proc = subprocess.run(["bash", str(sandbox / "super-board-merge-gate.sh"), "--config",
                               str(config), "--pr", "100", "--expect-head", HEAD, "--expect-handoff",
                               "handoff-1", "--expect-review-id", "101", "--dry-run"], cwd=self.root,
                              text=True, capture_output=True)
        self.assertEqual(proc.returncode, 7, proc.stdout + proc.stderr)
        self.assertIn("waiting for a trusted human", proc.stderr)
