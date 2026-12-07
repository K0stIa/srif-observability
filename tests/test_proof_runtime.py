"""SYNTHETIC proof-runtime tests: no host, source, network or scientific execution."""
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from srif_obs import proof_runtime as m
from srif_obs.contracts import ProjectProfile, Snapshot, SourceHealth, Timestamps
from srif_obs.dashboard import render_dashboard_html

SCOPE = m.ProofScope("Example/vio", "SYNTHETIC-Blade", "WOR")
START = "2026-12-05T00:00:00+00:00"
FINISH = "2026-12-05T00:00:01+00:00"
NOW = "2026-12-06T00:00:00+00:00"
PRIVATE = "NEVER_EXPORT_REVIEW_COMMAND_DOSSIER_MATERIAL_OR_RAW_LOG"


def fixture_record(task="WOR-221"):
    """Every value, path, hash and reported result here is synthetic test data."""
    base, head, run = "a" * 40, "b" * 40, "synthetic-run"
    return {
        "record_id": "proof-factory:" + task, "task_id": task,
        "task_domain": "linear-proof", "repository": SCOPE.repository,
        "queue_result": {"issue": task, "base_sha": base, "head_sha": head,
            "status": "PASS", "exit_code": 75, "last_attempt_epoch": datetime.fromisoformat(START).timestamp(),
            "last_attempt_at": START, "ref": "refs/heads/synthetic",
            "workspace_relative": "work/" + task, "review_relative_path": "evidence/" + task + "/review.json"},
        "completion": {"issue": task, "base_sha": base, "head_sha": head, "status": "done",
            "linear_state_id": "synthetic-state", "integration_head": "c" * 40,
            "github": {"status": "merged", "pr_url": "https://github.com/Example/vio/pull/123",
                       "merge_sha": "c" * 40, "remote_head": "c" * 40}},
        "review": {"issue": task, "base_sha": base, "head_sha": head, "run_id": run,
            "conversation_id": "synthetic-conversation", "model": "synthetic-model",
            "execution_status": "finished", "verdict": "PASS", "binding_sha256": "d" * 64,
            "dossier_sha256": "e" * 64, "ticket_sha256": "f" * 64,
            "replay": {"base_sha": base, "head_sha": head, "run_id": run, "status": "completed",
                "exit_code": 0, "checkout_clean": True, "checker_sha256": "1" * 64,
                "log_name": "lean.log", "log_sha256": "2" * 64, "mathlib_sha": "3" * 40,
                "lean_version": "Lean (version 4.19.0)", "lean_jobs": 1}},
        "byte_bindings": {key: True if key not in ("openhands_log_sha256_matches", "qa_source_sha256_matches")
                          else None for key in m.BINDING_KEYS},
        "byte_binding_status": "matched",
        "byte_binding_basis": {"review_binding_sha256_matches": m.CANONICAL_BINDING_BASIS},
        "artifacts": [{"name": "queue/" + task + "/result.json", "bytes": 42, "sha256": "4" * 64}],
        "missing_reasons": {},
    }


def fixture_capture(records=None, *, partial=False):
    rows = [fixture_record()] if records is None else records
    return {
        "schema": m.CAPTURE_SCHEMA, "host": SCOPE.host, "metadata_only": True,
        "raw_content_exported": False, "scope": {"repository": SCOPE.repository,
            "task_domain": "linear-proof", "producer": "srif-proof-factory", "task_prefix": "WOR"},
        "capture_started_at": START, "capture_finished_at": FINISH,
        "health": "partial" if partial else "ok", "enumeration_complete": not partial,
        "truncated": False, "limits": {"max_entries": 4096, "max_records": 128,
            "max_file_bytes": 2097152, "max_total_bytes": 67108864},
        "coverage": {"entries_observed": len(rows), "queue_directories_observed": len(rows),
            "records_processed": len(rows), "records_emitted": len(rows), "failed_records": 0,
            "incomplete_records": len(rows) if partial else 0, "files_read": len(rows), "bytes_read": 42 * len(rows)},
        "records": rows, "errors": [], "errors_omitted": 0,
    }


class ProofRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.capture_path, self.result_path = self.root / "capture.json", self.root / "result.json"

    def write_capture(self, capture, result_changes=None, folder=None):
        folder = folder or self.root
        raw = (json.dumps(capture, sort_keys=True) + "\n").encode()
        (folder / "capture.json").write_bytes(raw)
        complete = capture["health"] == "ok"
        result = {"schema": m.RESULT_SCHEMA, "artifact": "capture.json", "artifact_bytes": len(raw),
            "artifact_sha256": hashlib.sha256(raw).hexdigest(), "outcome": "complete" if complete else "partial",
            "replacement_allowed": complete, "merge_allowed": True}
        result.update(result_changes or {})
        (folder / "result.json").write_text(json.dumps(result))

    def collect(self, previous=None):
        return m.collect_proof_runtime(capture_path=self.capture_path, result_path=self.result_path,
                                      scope=SCOPE, previous=previous or {}, now=NOW)

    def test_pass_nonzero_exit_and_reported_results_do_not_become_science_or_task_state(self):
        self.write_capture(fixture_capture())
        rows, status, coverage = self.collect()
        self.assertEqual((status.health, coverage.handled), (SourceHealth.OK, 1))
        row = rows[0]
        self.assertEqual((row.namespace, row.task_domain, row.task_id), (m.NAMESPACE, "linear-proof", "WOR-221"))
        self.assertEqual(row.reported_receipts["queue_result"]["exit_code"], 75)
        self.assertEqual(row.reported_receipts["queue_result"]["status"], "PASS")
        self.assertEqual(row.reported_receipts["review"]["verdict"], "PASS")
        self.assertEqual(row.reported_receipts["review"]["replay"]["exit_code"], 0)
        self.assertEqual(row.reported_receipts["completion"]["github"]["status"], "merged")
        self.assertEqual(row.timestamps.collection_at, FINISH)
        self.assertEqual(row.reported_receipts["queue_result"]["last_attempt_at"], START)
        self.assertTrue(all(getattr(row.timestamps, key) is None for key in ("source_at", "heartbeat_at", "execution_at")))
        for key in ("tested_sha", "owner", "canonical_state", "scientific_verdict", "session_id", "execution"):
            self.assertNotIn(key, asdict(row))

    def test_receipt_schema_scope_host_and_hash_failures_retain_prior_clock(self):
        self.write_capture(fixture_capture())
        prior = self.collect()[0][0]
        for mutation in ("hash", "schema", "host", "scope", "fixture", "incomplete", "unavailable"):
            with self.subTest(mutation=mutation):
                capture, result_changes = fixture_capture(), {}
                if mutation == "schema": capture["schema"] = "wrong"
                if mutation == "host": capture["host"] = "another-host"
                if mutation == "scope": capture["scope"]["task_domain"] = "canonical_board"
                if mutation == "fixture": capture["fixture"] = True
                if mutation == "incomplete": capture["enumeration_complete"] = False
                if mutation == "hash": result_changes["artifact_sha256"] = "0" * 64
                if mutation == "unavailable": result_changes.update(outcome="unavailable", replacement_allowed=False, merge_allowed=False)
                self.write_capture(capture, result_changes)
                rows, status, coverage = self.collect({prior.record_id: prior})
                self.assertEqual(status.health, SourceHealth.UNAVAILABLE)
                self.assertEqual((coverage.handled, coverage.retained), (0, 1))
                self.assertEqual(rows[0].timestamps, prior.timestamps)
                self.assertEqual(rows[0].source_observation, prior.source_observation)
                self.assertIn("retained", rows[0].missing_reasons)

    def test_legacy_reporter_survives_projection_and_cache_without_modern_claims(self):
        for reporter in (None, "", "native response model (legacy)", "m" * 256):
            with self.subTest(reporter=reporter):
                row = fixture_record()
                keep = ("issue", "base_sha", "head_sha", "model", "conversation_id", "verdict", "dossier_sha256")
                row["review"] = {key: row["review"][key] for key in keep}
                row["review"].update(model_reporter=reporter, raw_text=PRIVATE)
                available = {"review_identity_matches", "dossier_identity_matches", "dossier_sha256_matches"}
                row["byte_bindings"] = {key: True if key in available else None for key in m.BINDING_KEYS}
                row["byte_binding_status"] = "partial"
                self.write_capture(fixture_capture([row], partial=True))
                rows, status, coverage = self.collect()
                self.assertEqual((status.health, coverage.handled, coverage.retained), (SourceHealth.PARTIAL, 1, 0))
                record = rows[0]
                reported = record.reported_receipts["review"]
                self.assertEqual(reported["model_reporter"], reporter)
                self.assertEqual({key: reported[key] for key in keep}, {key: row["review"][key] for key in keep})
                for field in ("replay", "run_id", "execution_status", "binding_sha256", "ticket_sha256"):
                    self.assertIsNone(reported[field])
                self.assertEqual(record.byte_bindings, row["byte_bindings"])
                self.assertEqual(record.byte_binding_status, "partial")
                self.assertIsNone(record.timestamps.execution_at)
                cached = asdict(record)
                restored = m.hydrate_runtime(cached)
                self.assertIsNotNone(restored)
                self.assertEqual(restored.reported_receipts["review"], reported)
                self.assertNotIn(PRIVATE, json.dumps(asdict(restored)))
        for invalid in ("m" * 257, "line\nbreak", ["model"]):
            with self.subTest(invalid=invalid):
                corrupted = deepcopy(cached)
                corrupted["reported_receipts"]["review"]["model_reporter"] = invalid
                self.assertIsNone(m.hydrate_runtime(corrupted))

    def test_partial_missing_companions_preserve_coherent_prior_not_new_revision_splice(self):
        self.write_capture(fixture_capture([fixture_record(), fixture_record("WOR-222")]))
        priors = {row.record_id: row for row in self.collect()[0]}
        row = fixture_record()
        row["queue_result"]["head_sha"] = "9" * 40
        row.update(review=None, completion=None, byte_bindings=dict.fromkeys(m.BINDING_KEYS), byte_binding_status="not_available")
        self.write_capture(fixture_capture([row], partial=True))
        rows, status, coverage = self.collect(priors)
        self.assertEqual(status.health, SourceHealth.PARTIAL)
        self.assertEqual((coverage.handled, coverage.retained), (0, 2))
        current = next(record for record in rows if record.task_id == "WOR-221")
        self.assertEqual(current.reported_receipts["queue_result"]["head_sha"], "b" * 40)
        self.assertEqual(current.reported_receipts["review"]["head_sha"], "b" * 40)
        self.assertEqual(current.source_observation, priors[current.record_id].source_observation)
        self.assertIn("retained", current.missing_reasons)

    def test_conflicting_review_and_queue_replay_identities_remain_independent(self):
        self.write_capture(fixture_capture())
        prior = self.collect()[0][0]
        row = fixture_record()
        row["review"]["head_sha"] = "9" * 40
        row["byte_bindings"]["review_identity_matches"] = False
        row["byte_bindings"]["lean_log_sha256_matches"] = None
        row["byte_binding_status"] = "mismatched"
        self.write_capture(fixture_capture([row], partial=True))
        rows, status, coverage = self.collect({prior.record_id: prior})
        self.assertEqual(len(rows), 1)
        self.assertEqual(status.health, SourceHealth.PARTIAL)
        self.assertEqual(rows[0].byte_binding_status, "mismatched")
        self.assertEqual((coverage.handled, coverage.retained), (1, 0))
        self.assertEqual(rows[0].reported_receipts["review"]["replay"]["head_sha"], "b" * 40)

    def test_wrong_task_duplicate_and_false_or_missing_matched_binding_are_rejected(self):
        for mutation in ("completion", "task", "duplicate", "binding_missing", "binding_string"):
            with self.subTest(mutation=mutation):
                capture = fixture_capture()
                row = capture["records"][0]
                if mutation == "completion": row["completion"]["issue"] = "WOR-222"
                if mutation == "task": row["task_id"] = "221"
                if mutation == "binding_missing": row["byte_bindings"]["lean_log_sha256_matches"] = None
                if mutation == "binding_string": row["byte_bindings"]["lean_log_sha256_matches"] = "true"
                if mutation == "duplicate":
                    capture = fixture_capture([row, deepcopy(row)])
                self.write_capture(capture)
                rows, status, _ = self.collect()
                self.assertEqual(rows, [])
                self.assertEqual(status.health, SourceHealth.PARTIAL)

    def test_null_and_nonzero_queue_exits_preserved_and_epoch_pair_checked(self):
        for value in (None, 0, 1, 75):
            capture = fixture_capture()
            capture["records"][0]["queue_result"]["exit_code"] = value
            self.write_capture(capture)
            self.assertEqual(self.collect()[0][0].reported_receipts["queue_result"]["exit_code"], value)
        capture["records"][0]["queue_result"]["last_attempt_epoch"] *= 1000
        self.write_capture(capture)
        self.assertEqual(self.collect()[0], [])

    def test_unknown_raw_fields_are_not_exported_and_ui_is_escaped(self):
        capture = fixture_capture()
        row = capture["records"][0]
        capture["raw_log"] = row["raw_text"] = PRIVATE
        row["queue_result"]["command"] = PRIVATE
        row["completion"]["description"] = PRIVATE
        row["review"]["review_material"] = PRIVATE
        row["review"]["replay"]["log"] = PRIVATE
        row["artifacts"][0]["body"] = PRIVATE
        row["missing_reasons"]["raw"] = PRIVATE
        row["queue_result"]["status"] = '<img src=x onerror="alert(1)">'
        self.write_capture(capture)
        rows, status, _ = self.collect()
        public = [asdict(record) for record in rows]
        self.assertNotIn(PRIVATE, json.dumps(public))
        snapshot = {"profile": {}, "sources": [asdict(status)], "runtime_records": public,
                    "tasks": [], "sessions": [], "evidence": [{"evidence_id": "synthetic-science-" + str(n)} for n in range(22)]}
        rendered = render_dashboard_html(snapshot)
        self.assertIn("Proof Factory Runtime", rendered)
        self.assertIn("dossier.review_material UTF-8 plus replay-request stage", rendered)
        self.assertIn("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;", rendered)
        self.assertNotIn("<img src=x", rendered)
        self.assertNotIn(PRIVATE, rendered)
        self.assertEqual(len(snapshot["evidence"]), 22)
        self.assertEqual(snapshot["tasks"], [])
        self.assertEqual(snapshot["sessions"], [])

    def test_current_directory_is_resolved_once_for_paired_read(self):
        first, second = self.root / "first", self.root / "second"
        first.mkdir(); second.mkdir()
        self.write_capture(fixture_capture(), folder=first)
        self.write_capture(fixture_capture([fixture_record("WOR-222")]), folder=second)
        current = self.root / "current"
        current.symlink_to(first, target_is_directory=True)
        self.capture_path, self.result_path = current / "capture.json", current / "result.json"
        original = m._read_bytes
        def switch(path, limit):
            raw = original(path, limit)
            if path.name == "result.json":
                temporary = self.root / "next"
                temporary.symlink_to(second, target_is_directory=True)
                os.replace(temporary, current)
            return raw
        with patch.object(m, "_read_bytes", side_effect=switch):
            rows, status, _ = self.collect()
        self.assertEqual(rows[0].task_id, "WOR-221")
        self.assertEqual(status.health, SourceHealth.OK)

    def test_cached_projection_revalidates_and_old_snapshot_default_is_compatible(self):
        self.write_capture(fixture_capture())
        row = self.collect()[0][0]
        cached = asdict(row)
        cached["reported_receipts"]["review"]["raw_text"] = PRIVATE
        clean = m.hydrate_runtime(cached)
        self.assertIsNotNone(clean)
        self.assertNotIn(PRIVATE, json.dumps(asdict(clean)))
        cached["timestamps"]["execution_at"] = NOW
        self.assertIsNone(m.hydrate_runtime(cached))
        old = fixture_capture()
        del old["records"][0]["byte_binding_basis"]
        self.write_capture(old)
        legacy_rows, legacy_status, _ = self.collect()
        self.assertIsNone(legacy_rows[0].byte_bindings["review_binding_sha256_matches"])
        self.assertEqual(legacy_status.health, SourceHealth.PARTIAL)
        profile = ProjectProfile("synthetic", "Synthetic", SCOPE.repository, "main", None, None, None)
        snapshot = Snapshot("v1", "synthetic", NOW, None, "x", profile, [], [], [], [], [], [], [], {})
        self.assertEqual(snapshot.runtime_records, [])
        self.assertNotIn("Proof Factory Runtime", render_dashboard_html(snapshot.to_dict()))


if __name__ == "__main__":
    unittest.main()
