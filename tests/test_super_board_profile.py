import importlib.util
import json
import os
import shutil
import subprocess
import sys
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
import qa_transfer
sys.path.remove(str(OPS))

SCOPE = json.loads((OPS / "scope.json").read_text())
BASE, HEAD, TREE = "a" * 40, "b" * 40, "c" * 40
CARD = dict(number=11, status="QA", lane="qa", base_sha=BASE, head_sha=HEAD, pr_number=100)
QA_RETURN = dict(status="bounced", column="QA", qaReceipt=None, qaReturn={
    "pr_number": 100, "base_sha": BASE, "head_sha": HEAD, "round": "loop:rebuild-1",
    "issue_comment": 801, "pr_comment": 802,
})
NATIVE = Path(os.environ.get("SRIF_SUPER_BOARD_NATIVE", "/nonexistent"))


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
        self.assertEqual(env["SB_GITHUB_HALT_FILE"], "/infra-state/native/worker/github-halt.json")
        self.assertNotIn("foreign", env.values())

    def test_wrong_numeric_actor_rejected_before_repository_requests(self):
        board = mock.Mock()
        board.read.return_value = dict(login=SCOPE["board_login"], id=SCOPE["publisher_id"])
        with self.assertRaisesRegex(ValueError, "board caller"):
            dispatch.board_identity(board, SCOPE)
        board.read.assert_called_once_with("user")

    def test_qa_bounce_routes_through_board_client(self):
        command = qa_transfer.transfer_command(OPS / "bin", Path("/profile.json"), 11, QA_RETURN, CARD)
        self.assertEqual(Path(command[1]).name, "super-board-qa-return.py")
        with TemporaryDirectory() as directory:
            journal = Path(directory) / "qa.json"
            env = {"PATH": "/qa", "SB_INFRA_BOARD_PATH": "/board", "SB_INFRA_TRANSFER": str(journal)}
            actor = SimpleNamespace(stdout=json.dumps({"login": "K0stIa", "id": 1167576}))
            with mock.patch.dict(os.environ, env, clear=True), mock.patch(
                "qa_transfer.subprocess.run", side_effect=[actor, SimpleNamespace(returncode=0)]
            ) as run:
                self.assertEqual(qa_transfer.lane_transfer(command, QA_RETURN, CARD, None).returncode, 0)
            self.assertEqual(json.loads(journal.read_text()), QA_RETURN)
            self.assertEqual(run.call_args_list[0].args[0], ["gh", "api", "user"])
            self.assertEqual(run.call_args_list[1].kwargs["env"]["PATH"], "/board")
            self.assertEqual(run.call_args_list[1].args[0], command)
            wrong = SimpleNamespace(stdout=json.dumps({"login": "c0de-b0tik", "id": 358874608}))
            with mock.patch.dict(os.environ, env, clear=True), mock.patch(
                "qa_transfer.subprocess.run", return_value=wrong
            ) as run, self.assertRaisesRegex(ValueError, "wrong actor"):
                qa_transfer.lane_transfer(command, QA_RETURN, CARD, None)
            run.assert_called_once()

    def test_qa_failure_rejects_stale_head_or_base(self):
        for field in ("base_sha", "head_sha", "pr_number"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                qa_transfer.transfer_command(OPS, Path("/profile.json"), 11, QA_RETURN,
                                             dict(CARD, **{field: "stale"}))

    def test_review_changed_review_or_head_rejected_after_claim(self):
        card = dict(CARD, status="Review", lane="review", handoff_id="handoff", review_id=23, review_lane="standard")
        evidence = dict(card, status="eligible", lane="standard", openhands_review="required")
        for field, value in (("base_sha", "c" * 40), ("head_sha", "d" * 40),
                             ("handoff_id", "other"), ("review_id", 100), ("status", "waiting")):
            with self.subTest(field=field), TemporaryDirectory() as directory:
                board = self.board_for_claim()
                board.column.return_value = "Review"
                board.assignees.side_effect = [[], [1167576]]
                board.assignment_event.side_effect = [None, {"id": 1}]
                board.handoff.return_value = dict(evidence, **{field: value})
                with mock.patch("dispatch.revision", return_value={"base_sha": BASE}), self.assertRaises(ValueError):
                    dispatch.transact(board, SCOPE, card, 15, mock.Mock(), {}, Path(directory))
                board.edit_claim.assert_called_once_with(11, "--add-assignee")

    @staticmethod
    def board_for_claim():
        board = mock.Mock()
        board.scope = SCOPE
        board.issue_state.return_value = {"state": "open"}
        board.assignees.return_value = []
        board.column.return_value = "QA"
        return board

    def journal(self, root, phase, *, scope=SCOPE, started=True):
        run = root / "run-previous"
        run.mkdir()
        entry = run / "attempt.json"
        qa_transfer.save(entry, {"scope": scope, "phase": phase, "card": CARD, "started": started,
                                 "assignment": {"id": 1}, "prior_assignment": None})
        return entry

    def test_duplicate_launch_ignores_title_change(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            self.journal(root, "settled")
            board = self.board_for_claim()
            with mock.patch("dispatch.result_status"), mock.patch("dispatch.subprocess.run") as launch:
                dispatch.transact(board, SCOPE, dict(CARD, title="new title"), 15, mock.Mock(), {}, root)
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

    def test_cross_profile_state_refused_without_mutation(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            self.journal(root, "settled", scope=dict(SCOPE, project_number=2))
            board = self.board_for_claim()
            with self.assertRaisesRegex(ValueError, "another profile"):
                dispatch.transact(board, SCOPE, CARD, 15, mock.Mock(), {}, root)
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
                dispatch.transact(board, SCOPE, CARD, 15, mock.Mock(), {}, root)
            launch.assert_not_called()
            board.edit_claim.assert_not_called()

    def test_ambiguous_release_only_observes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = self.journal(root, "release-pending")
            board = self.board_for_claim()
            board.assignees.return_value = [1167576]
            with self.assertRaisesRegex(ValueError, "release outcome ambiguous"):
                dispatch.transact(board, SCOPE, CARD, 15, mock.Mock(), {}, root)
            board.assignees.return_value = []
            dispatch.transact(board, SCOPE, CARD, 15, mock.Mock(), {}, root)
            self.assertEqual(json.loads(path.read_text())["phase"], "settled")
            board.edit_claim.assert_not_called()

    def test_ambiguous_claim_released_only_with_new_owned_assignment(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = self.journal(root, "claiming", started=False)
            board = self.board_for_claim()
            board.assignment_event.return_value = None
            with self.assertRaisesRegex(ValueError, "claim write outcome ambiguous"):
                dispatch.transact(board, SCOPE, CARD, 15, mock.Mock(), {}, root)
            board.edit_claim.assert_not_called()
            board.assignment_event.return_value = {"id": 1}
            board.assignees.side_effect = [[1167576], [1167576], []]
            dispatch.transact(board, SCOPE, CARD, 15, mock.Mock(), {}, root)
            self.assertEqual(json.loads(path.read_text())["phase"], "settled")
            self.assertFalse(json.loads(path.read_text())["started"])
            board.edit_claim.assert_called_once_with(11, "--remove-assignee")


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

    def test_native_qa_return_rejects_qa_publisher_as_board_caller(self):
        native = load(self.bin / "super-board-qa-return.py")
        config = self.root / "profile.json"
        config.write_text((OPS / "profile.json").read_text())
        args = SimpleNamespace(config=config, issue=11, pr=100, issue_comment=801, pr_comment=802,
                               expect_base=BASE, expect_head=HEAD, round="loop:rebuild-1")
        # A configured login cannot substitute for independent numeric identity.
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
