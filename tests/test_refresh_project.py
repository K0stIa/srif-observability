"""Focused offline refresh tests; no gh, network, or deployed state used."""
import fcntl
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from datetime import datetime, timedelta, timezone
from contextlib import redirect_stdout

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "src"))

import capture_project as producer
from srif_obs import board_projection as mapping
import refresh_project as m


def synthetic_capture(attempt):
    """Use the real producer with two injected, entirely synthetic replies."""
    when = "2026-12-05T00:00:00Z"
    repo = {"id": "R_fixture", "databaseId": 23, "nameWithOwner": "Example/vio"}
    project = {"id": "PVT_fixture", "number": 2, "title": "SYNTHETIC board",
               "url": "https://github.com/users/Example/projects/2", "updatedAt": when}
    user = {"databaseId": 17, "login": "Example", "projectV2": project}
    identity = {"repository": repo, "user": user}
    node = {"id": "PVTI_fixture", "isArchived": False, "updatedAt": when,
            "fieldValueByName": {"__typename": "ProjectV2ItemFieldSingleSelectValue",
                "name": "In QA", "optionId": "option_qa", "updatedAt": when,
                "field": {"id": "PVTSSF_fixture", "name": "Status"}},
            "content": {"__typename": "Issue", "id": "I_fixture", "number": 147,
                "title": "SYNTHETIC item", "updatedAt": when, "state": "CLOSED",
                "url": "https://github.com/Example/vio/issues/147", "repository": repo}}
    items = {"nodes": [node], "totalCount": 1,
             "pageInfo": {"hasNextPage": False, "endCursor": None}}
    page = {"repository": repo, "user": dict(user, projectV2=dict(project, items=items))}
    replies = iter([page, identity])
    return producer.Capture(producer.Scope("Example", 17, "vio", 23, 2, "Super Board"),
        producer.Limits(), lambda *_: producer.encoded({"data": next(replies)}),
        lambda name, raw: producer.write_new(attempt, name, raw)).capture("PVT_fixture")


class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "attempts"
        self.scope_file = self.base / "scope.json"
        self.scope = {"schema": "srif.project-refresh-scope.v1", "owner": "Example",
                      "owner_id": 17, "repository": "vio", "repository_id": 23,
                      "project_number": 2, "dispatcher": "Super Board",
                      "expected_project_id": "PVT_fixture", "gh": "/synthetic/gh"}
        self.write_scope()
        self.clock = datetime(2026, 12, 5, tzinfo=timezone.utc)
        self.clock_patch = patch.object(m, "now", lambda: self.clock)
        self.clock_patch.start()
        self.addCleanup(self.clock_patch.stop)
        self.calls = []

    def write_scope(self):
        self.scope_file.write_bytes(producer.encoded(self.scope))
        self.scope_file.chmod(0o600)

    def capture(self, argv, failure=False, incomplete=False):
        self.calls.append(argv)
        attempt = Path(argv[argv.index("--output-dir") + 1])
        attempt.mkdir(mode=0o700)
        if failure:
            result = {"schema": producer.SCHEMA, "outcome": "unavailable",
                      "replacement_allowed": False, "error_code": "gh_failed",
                      "finished_at": self.clock.isoformat()}
            code = 2
        else:
            cap = synthetic_capture(attempt)
            if incomplete:
                cap["pagination_complete"] = False
            raw = producer.encoded(cap)
            producer.write_new(attempt, "capture.json", raw)
            result = {"schema": producer.SCHEMA, "outcome": "complete", "replacement_allowed": True,
                      "artifact": "capture.json", "artifact_sha256": producer.digest(raw),
                      "finished_at": self.clock.isoformat()}
            code = 0
        producer.write_new(attempt, "result.json", producer.encoded(result))
        return code

    def refresh(self, callback=None, interval=0):
        return m.refresh(self.scope_file, self.root, interval, callback or self.capture)

    def current(self):
        return m.current_attempt(self.root)

    def test_success_uses_exact_capture_and_unchanged_normalizer(self):
        result = self.refresh()
        attempt = self.current()
        self.assertEqual(result["outcome"], "complete")
        facts = mapping.normalize_capture((attempt / "capture.json").read_bytes(),
            json.loads((attempt / "result.json").read_bytes()),
            mapping.ExpectedScope("Example/vio", 23, "Example", 17, "PVT_fixture", 2,
                                  "Super Board", "release-condidate"))
        self.assertEqual(facts["tasks"][0]["canonical_state"], "In QA")
        self.assertIsNone(facts["tasks"][0]["execution"])
        self.assertIsNone(facts["tasks"][0]["tested_sha"])
        for path in attempt.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(attempt.stat().st_mode & 0o777, 0o700)
        self.assertIn("/synthetic/gh", self.calls[0])
        self.assertEqual(json.loads((attempt / "refresh.json").read_bytes())["capture_outcome"], "complete")

    def test_first_failure_is_visible_without_prior_capture(self):
        result = self.refresh(lambda args: self.capture(args, failure=True))
        self.assertEqual(result["outcome"], "unavailable")
        self.assertFalse((self.current() / "capture.json").exists())
        self.assertEqual(json.loads((self.current() / "result.json").read_bytes())["error_code"], "gh_failed")

    def test_cli_source_failure_allows_collector_but_invalid_config_is_nonzero(self):
        args = ["--scope-file", str(self.scope_file), "--output-root", str(self.root)]
        with redirect_stdout(io.StringIO()), patch.object(producer, "main",
                side_effect=lambda argv: self.capture(argv, failure=True)):
            self.assertEqual(m.main(args), 0)
        self.scope["expected_project_id"] = ""
        self.write_scope()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(m.main(args), 2)

    def test_failure_advances_current_and_preserves_previous_good_bytes(self):
        self.refresh()
        previous = self.current()
        original = (previous / "capture.json").read_bytes()
        self.refresh(lambda args: self.capture(args, failure=True))
        self.assertNotEqual(self.current(), previous)
        self.assertEqual((previous / "capture.json").read_bytes(), original)
        self.assertFalse(json.loads((self.current() / "result.json").read_bytes())["replacement_allowed"])

    def test_incomplete_capture_cannot_remain_complete(self):
        self.refresh(lambda args: self.capture(args, incomplete=True))
        attempt = self.current()
        result = json.loads((attempt / "result.json").read_bytes())
        self.assertEqual(result["outcome"], "unavailable")
        self.assertFalse(result["replacement_allowed"])
        self.assertEqual(json.loads((attempt / "producer-result.json").read_bytes())["outcome"], "complete")

    def test_interrupted_producer_gets_failure_marker(self):
        self.refresh(lambda args: 2)
        result = json.loads((self.current() / "result.json").read_bytes())
        self.assertEqual(result["error_code"], "refresh_capture_incomplete")
        self.assertFalse(result["replacement_allowed"])

    def test_failed_atomic_replace_preserves_current_pointer(self):
        self.refresh()
        previous = self.current()
        with patch.object(m.os, "replace", side_effect=OSError("synthetic")):
            with self.assertRaises(OSError):
                self.refresh()
        self.assertEqual(self.current(), previous)
        self.assertFalse(list(self.root.glob(".current-*")))

    def test_lock_contention_skips_capture_and_preserves_pointer(self):
        self.refresh()
        previous = self.current()
        with (self.root / "refresh.lock").open("rb+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            callback = Mock(side_effect=AssertionError("must not capture while locked"))
            result = self.refresh(callback)
        self.assertEqual(result["outcome"], "skipped_lock_busy")
        self.assertEqual(self.current(), previous)
        callback.assert_not_called()

    def test_interval_applies_to_failure_without_refreshing_source_time(self):
        failed = lambda args: self.capture(args, failure=True)
        self.refresh(failed, interval=300)
        previous = self.current()
        receipt = (previous / "refresh.json").read_bytes()
        self.clock += timedelta(seconds=60)
        self.assertEqual(self.refresh(failed, interval=300)["outcome"], "skipped_min_interval")
        self.assertEqual((previous / "refresh.json").read_bytes(), receipt)
        self.assertEqual(len(self.calls), 1)
        self.clock += timedelta(seconds=241)
        self.assertEqual(self.refresh(failed, interval=300)["outcome"], "unavailable")
        self.assertEqual(len(self.calls), 2)

    def test_scope_change_is_not_throttled_by_prior_scope(self):
        self.refresh(interval=300)
        self.scope["gh"] = "/synthetic/new-gh"
        self.write_scope()
        self.refresh(interval=300)
        self.assertEqual(len(self.calls), 2)

    def test_private_scope_and_bounded_current_path_are_required(self):
        self.scope_file.chmod(0o644)
        with self.assertRaisesRegex(m.RefreshError, "unsafe_input_file"):
            self.refresh()
        self.scope_file.chmod(0o600)
        self.root.mkdir(mode=0o700)
        os.symlink("../outside", self.root / "current")
        with self.assertRaisesRegex(m.RefreshError, "current_outside_root"):
            self.refresh()
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
