"""Synthetic negative controls for the metadata consumer; no native-data claims."""

from copy import deepcopy
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from srif_obs.blade_observation import (
    BladeScope, collect_blade_sessions, project_blade_sessions_to_ecc_db,
)
from srif_obs.contracts import (
    Applicability, ExecutionStatus, Provenance, SourceHealth, TaskObservation, Timestamps,
)
from srif_obs.dashboard import render_dashboard_html


SCOPE = BladeScope("Example/vio", 2, "PVT_SYNTHETIC", "SYNTHETIC-Blade", "release")
SID = "00000000-0000-4000-8000-000000000001"
RUN = "a" * 32
NOW = "2026-12-06T01:00:00+00:00"


def fixture_capture():
    """All identifiers, counters and artifact hashes in this function are test data."""
    return {
        "schema": "srif.blade-native-capture.v1", "host": SCOPE.host,
        "scope": {"repository": SCOPE.repository, "project_number": 2,
                  "target_branch": "release", "dispatcher": "Super Board"},
        "capture_started_at": "2026-12-06T00:00:00+00:00",
        "capture_finished_at": "2026-12-06T00:00:01+00:00",
        "health": "ok", "enumeration_complete": True, "truncated": False,
        "metadata_only": True, "raw_content_exported": False,
        "reservations": [], "errors": [], "limits": {},
        "coverage": {
            "entries_observed": 1, "reservations_observed": 0, "reservations_qualified": 0,
            "admission_directories_observed": 1, "admissions_processed": 1, "sessions_emitted": 1,
            "failed_admissions": 0, "rejected_reservations": 0, "unreadable_entries": 0,
            "files_read": 4, "bytes_read": 100, "incomplete_sessions": 0,
        },
        "sessions": [{
            "session_id": SID, "native_thread_id": SID, "role": "admission_reviewer", "run_id": RUN,
            "repository": SCOPE.repository, "project_number": 2, "issue_number": 147,
            "base_sha": "c" * 40, "target_branch": "release", "execution": "completed",
            "admission": {"session": SID},
            "binding": {"qualified": True, "packet_run_id": RUN, "run_id_file": RUN,
                        "reviewer_thread_id": SID, "admission_session_id": SID,
                        "reservation_match": "absent", "reservation_run_ids": [],
                        "reservation_artifact_sha256s": []},
            "artifacts": [{"name": name, "bytes": 25, "sha256": str(index) * 64}
                          for index, name in enumerate(("run-id", "packet.json", "admission.json", "reviewer-turn.jsonl"), 1)],
            "timestamps": {"basis": None, "session_started_at": None, "session_ended_at": None,
                           "heartbeat_at": None, "execution_at": None},
            "turn_summary": {"thread_started": 1, "turn_started": 1, "turn_completed": 1, "turn_failed": 0},
            "native_usage": {"input_tokens": 100, "cached_input_tokens": 20,
                             "cache_write_input_tokens": 0, "output_tokens": 5,
                             "reasoning_output_tokens": 2, "total_tokens": 105},
            "usage_basis": "single_native_turn_completed",
        }],
    }


def fixture_task(**changes):
    task = TaskObservation(
        task_id="PVTI_SYNTHETIC", namespace="canonical_board", repository=SCOPE.repository,
        owner="Super Board", target_branch="release", tested_sha=None, current_sha=None,
        execution=ExecutionStatus.UNKNOWN, applicability=Applicability.UNKNOWN,
        provenance=Provenance.UNVERIFIED, timestamps=Timestamps(), canonical_state="Done",
        card_number=147,
        source_observation={"project_id": SCOPE.project_id, "project_number": 2,
                            "item_id": "PVTI_SYNTHETIC", "content_kind": "Issue",
                            "content_id": "I_SYNTHETIC", "content_title": "Synthetic task <script>",
                            "content_url": "https://github.com/Example/vio/issues/147"},
    )
    return replace(task, **changes)


class TestBladeObservation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.capture_path = self.root / "capture.json"
        self.result_path = self.root / "result.json"

    def tearDown(self):
        self.tmp.cleanup()

    def write_capture(self, capture, **result_changes):
        raw = (json.dumps(capture, sort_keys=True) + "\n").encode()
        self.capture_path.write_bytes(raw)
        result = {
            "schema": "srif.blade-native-result.v1", "outcome": "complete" if capture["health"] == "ok" else "partial",
            "replacement_allowed": capture["health"] == "ok", "merge_allowed": True,
            "artifact": "capture.json", "artifact_bytes": len(raw), "artifact_sha256": hashlib.sha256(raw).hexdigest(),
        }
        result.update(result_changes)
        self.result_path.write_text(json.dumps(result))

    def collect(self, previous=None, tasks=None, occupied=None):
        return collect_blade_sessions(
            capture_path=self.capture_path, result_path=self.result_path, scope=SCOPE,
            tasks=tasks if tasks is not None else [fixture_task()], previous=previous or {},
            occupied_ids=occupied or set(), now=NOW,
        )

    def test_native_identity_join_usage_and_unknown_clocks(self):
        self.write_capture(fixture_capture())
        rows, status, coverage = self.collect()
        self.assertEqual((status.health, coverage.handled), (SourceHealth.OK, 1))
        session = rows[0]
        self.assertEqual(session.task_id, "PVTI_SYNTHETIC")
        self.assertEqual(session.base_sha, "c" * 40)
        self.assertIsNone(session.sha)
        self.assertIsNone(session.timestamps.source_at)
        self.assertIsNone(session.timestamps.execution_at)
        self.assertIsNone(session.timestamps.heartbeat_at)
        self.assertEqual(session.source_observation["native_usage"]["total_tokens"], 105)
        self.assertFalse(session.source_observation["nasiko_delivery_observed"])

    def test_bad_hash_preserves_last_good_session_and_original_clocks(self):
        self.write_capture(fixture_capture())
        rows, _, _ = self.collect()
        prior = replace(rows[0], timestamps=replace(rows[0].timestamps, collection_at="2026-12-05T00:00:00Z"))
        self.capture_path.write_bytes(self.capture_path.read_bytes() + b" ")
        rows, status, coverage = self.collect(previous={SID: prior})
        self.assertEqual(rows, [prior])
        self.assertEqual(status.health, SourceHealth.UNAVAILABLE)
        self.assertEqual((coverage.handled, coverage.retained), (0, 1))
        self.assertIn("capture_hash_mismatch", status.reason)

    def test_binding_mismatch_and_duplicate_ids_cannot_create_sessions(self):
        for mutation in ("run", "thread", "duplicate", "invalid_id"):
            with self.subTest(mutation=mutation):
                capture = fixture_capture()
                if mutation == "run":
                    capture["sessions"][0]["binding"]["run_id_file"] = "b" * 32
                elif mutation == "thread":
                    capture["sessions"][0]["admission"]["session"] = "foreign"
                elif mutation == "invalid_id":
                    capture["sessions"][0]["session_id"] = {"invalid": True}
                else:
                    capture["sessions"].append(deepcopy(capture["sessions"][0]))
                    capture["coverage"]["sessions_emitted"] = 2
                self.write_capture(capture)
                rows, status, _ = self.collect()
                self.assertEqual(rows, [])
                self.assertEqual(status.health, SourceHealth.PARTIAL)

    def test_partial_capture_retains_unseen_sessions_without_promoting_reservations(self):
        self.write_capture(fixture_capture())
        prior = self.collect()[0][0]
        capture = fixture_capture()
        capture.update(health="partial", enumeration_complete=False)
        capture["sessions"] = []
        capture["coverage"].update(sessions_emitted=0, reservations_observed=1, reservations_qualified=1)
        capture["reservations"] = [{"run_id": "reservation-only"}]
        self.write_capture(capture)
        rows, status, coverage = self.collect(previous={SID: prior})
        self.assertEqual(rows, [prior])
        self.assertEqual((coverage.handled, coverage.retained), (0, 1))
        self.assertEqual(status.health, SourceHealth.PARTIAL)

    def test_ambiguous_or_foreign_canonical_identity_remains_unlinked(self):
        self.write_capture(fixture_capture())
        original = fixture_task()
        other = replace(original, task_id="PVTI_OTHER", source_observation={
            **original.source_observation, "item_id": "PVTI_OTHER"})
        for tasks in ([original, other], [fixture_task(repository="Foreign/vio")], [fixture_task(owner="Other")]):
            with self.subTest(tasks=tasks):
                rows, _, _ = self.collect(tasks=tasks)
                self.assertFalse(rows[0].linked)
                self.assertIsNone(rows[0].task_id)

    def test_fixture_foreign_host_and_collection_time_as_native_clock_rejected(self):
        for mutation in ("fixture", "host", "clock", "usage"):
            with self.subTest(mutation=mutation):
                capture = fixture_capture()
                if mutation == "fixture":
                    capture["fixture"] = True
                elif mutation == "host":
                    capture["host"] = "other"
                elif mutation == "clock":
                    capture["sessions"][0]["timestamps"]["session_started_at"] = NOW
                else:
                    capture["sessions"][0]["native_usage"]["total_tokens"] = 127
                self.write_capture(capture)
                self.assertEqual(self.collect()[0], [])

    def test_ecc_nullable_projection_and_not_null_rejection(self):
        self.write_capture(fixture_capture())
        sessions = self.collect()[0]
        for required in (False, True):
            with self.subTest(required=required):
                db = self.root / f"ecc-{required}.db"
                conn = sqlite3.connect(db)
                conn.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, task TEXT, project TEXT, agent_type TEXT, "
                             "harness TEXT, state TEXT, worktree_base TEXT, input_tokens INTEGER, output_tokens INTEGER, "
                             "tokens_used INTEGER, created_at TEXT " + ("NOT NULL" if required else "") +
                             ", updated_at TEXT, last_heartbeat_at TEXT)")
                conn.commit()
                result = project_blade_sessions_to_ecc_db(db, sessions, NOW)
                values = conn.execute("SELECT created_at, updated_at, last_heartbeat_at, tokens_used FROM sessions").fetchall()
                conn.close()
                if required:
                    self.assertEqual(result.health, SourceHealth.PARTIAL)
                    self.assertEqual(values, [])
                else:
                    self.assertEqual(result.record_count, 1)
                    self.assertEqual(values, [(None, None, None, 105)])

    def test_ui_shows_canonical_state_usage_and_base_without_new_evidence(self):
        self.write_capture(fixture_capture())
        sessions, status, coverage = self.collect()
        snapshot = {"profile": {}, "sources": [asdict(status)], "tasks": [asdict(fixture_task())],
                    "sessions": [asdict(s) for s in sessions], "coverage": [asdict(coverage)],
                    "evidence": [], "assessments": [], "episodes": [], "learning": [], "links": {}}
        rendered = render_dashboard_html(snapshot, {"ok": True})
        self.assertIn("Canonical: Done", rendered)
        self.assertIn("total_tokens=105", rendered)
        self.assertIn("base_sha=" + "c" * 40, rendered)
        self.assertIn("start=null, end=null", rendered)
        self.assertIn("Synthetic task &lt;script&gt;", rendered)
        self.assertNotIn("Synthetic task <script>", rendered)
        self.assertEqual(snapshot["evidence"], [])


if __name__ == "__main__":
    unittest.main()
