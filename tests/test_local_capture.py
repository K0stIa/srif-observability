"""Local subprocess capture and migration controls using synthetic source files."""
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import capture_blade as bridge
import export_blade_admissions as native_export
import export_blade_proof_runtime as proof_export
from srif_obs.blade_observation import collect_blade_sessions
from srif_obs import proof_runtime
from test_export_blade_admissions import make_fixture as native_fixture, SID, PRIVATE
from test_export_blade_proof_runtime import make_fixture as proof_fixture, TASK
from test_blade_observation import fixture_capture as native_capture, fixture_task, SCOPE as NATIVE_SCOPE
from test_proof_runtime import fixture_capture as proof_capture, SCOPE as PROOF_SCOPE


def file_hashes(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file()}


class LocalCaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.scope_path = self.root / "scope.json"
        self.output = self.root / "captures"

    def scope(self, proof=False):
        exporter = ROOT / "scripts" / ("export_blade_proof_runtime.py" if proof else "export_blade_admissions.py")
        result = {"schema": bridge.PROOF_SCOPE_SCHEMA if proof else bridge.SCOPE_SCHEMA,
                  "transport": "local", "expected_host": socket.gethostname(),
                  "state_root": str(self.state), "repository": "Example/vio",
                  "exporter_path": str(exporter), "exporter_sha256": bridge.digest(exporter.read_bytes())}
        result.update({"repository_path": "/synthetic/repository", "task_prefix": "WOR"} if proof else
                      {"project_number": 2, "target_branch": "release-condidate"})
        return result

    def refresh(self, scope):
        self.scope_path.write_bytes(bridge.encoded(scope))
        self.scope_path.chmod(0o600)
        with patch.object(bridge, "ssh_command", side_effect=AssertionError("local capture must not use SSH")):
            result = bridge.refresh(self.scope_path, self.output, min_interval=0)
        current = (self.output / "current").resolve()
        receipt = json.loads((current / "result.json").read_bytes())
        capture = json.loads((current / "capture.json").read_bytes()) if receipt["artifact"] else None
        return result, receipt, capture

    def test_local_native_subprocess_preserves_sources_and_session_ids(self):
        native_fixture(self.state)
        before = file_hashes(self.state)
        result, receipt, capture = self.refresh(self.scope())
        self.assertEqual(result["outcome"], "complete")
        self.assertEqual(receipt["transport"], "local-stdin-readonly-exporter")
        self.assertIsNone(receipt["known_hosts_sha256"])
        self.assertEqual(capture["host"], socket.gethostname())
        self.assertEqual([s["session_id"] for s in capture["sessions"]], [SID])
        self.assertNotIn(PRIVATE, json.dumps(capture))
        self.assertEqual(file_hashes(self.state), before)

    def test_local_proof_reads_copied_bytes_using_explicit_reference_root(self):
        original = self.root / "old-host-state"
        _, evidence = proof_fixture(original)
        before = proof_export.export_capture(original, "Example/vio", "/synthetic/repository", "WOR")
        shutil.copytree(original, self.state)
        copied_hashes = file_hashes(self.state)
        (evidence / "lean.log").write_text("CHANGED ORIGINAL MUST NOT BE READ")
        scope = self.scope(proof=True)
        scope["reference_root"] = str(original)
        result, receipt, capture = self.refresh(scope)
        self.assertEqual(result["outcome"], "complete")
        self.assertEqual(capture["records"], before["records"])
        self.assertEqual(capture["records"][0]["record_id"], "proof-factory:" + TASK)
        self.assertEqual(file_hashes(self.state), copied_hashes)
        self.assertEqual(receipt["transport"], "local-stdin-readonly-exporter")
        self.assertNotIn(str(original), json.dumps(capture))

    def test_local_wrong_host_publishes_failure_without_replacing_old_capture(self):
        native_fixture(self.state)
        self.refresh(self.scope())
        old_current = (self.output / "current").resolve()
        original = (old_current / "capture.json").read_bytes()
        scope = self.scope()
        scope["expected_host"] = "different-synthetic-host"
        result, receipt, capture = self.refresh(scope)
        self.assertEqual(result["outcome"], "unavailable")
        self.assertFalse(receipt["merge_allowed"])
        self.assertIsNone(capture)
        self.assertEqual((old_current / "capture.json").read_bytes(), original)

    def test_old_repository_reference_is_explicit_and_keeps_historical_receipt_bytes(self):
        original = self.root / "old-state"
        _, evidence = proof_fixture(original)
        old_repository = "/home/old-user/workspace/vio"
        dossier_path, review_path = evidence / "dossier.json", evidence / "review.json"
        dossier = json.loads(dossier_path.read_bytes())
        dossier["repo"] = old_repository
        dossier_path.write_bytes(bridge.encoded(dossier))
        review = json.loads(review_path.read_bytes())
        review = {key: review[key] for key in ("issue", "base", "head", "model", "conversation_id", "verdict")}
        review["dossier_sha256"] = bridge.digest(dossier_path.read_bytes())
        review_path.write_bytes(bridge.encoded(review))
        expected = proof_export.export_capture(original, "Example/vio", old_repository, "WOR")
        shutil.copytree(original, self.state)
        before = file_hashes(self.state)
        scope = self.scope(proof=True)
        scope["reference_root"] = str(original)
        _, _, without_alias = self.refresh(scope)
        self.assertFalse(without_alias["records"][0]["byte_bindings"]["dossier_identity_matches"])
        scope["repository_reference_path"] = old_repository
        _, _, capture = self.refresh(scope)
        self.assertEqual(capture["records"], expected["records"])
        self.assertTrue(capture["records"][0]["byte_bindings"]["dossier_identity_matches"])
        self.assertEqual(file_hashes(self.state), before)

    def test_pin_and_mixed_transport_config_fail_before_subprocess(self):
        native_fixture(self.state)
        for key, value in (("exporter_sha256", "0" * 64), ("ssh_host", "unrequested-host"),
                           ("transport", "shell"), ("reference_root", "/old/../escape"),
                           ("repository_reference_path", "/old/repository")):
            with self.subTest(key=key):
                scope = self.scope()
                scope[key] = value
                self.scope_path.write_bytes(bridge.encoded(scope))
                self.scope_path.chmod(0o600)
                with patch.object(bridge, "run_bounded", side_effect=AssertionError("must not execute")):
                    with self.assertRaises(bridge.BridgeError):
                        bridge.refresh(self.scope_path, self.output, min_interval=0)

    def test_native_reference_mapping_is_exact_and_keeps_reservation_hash(self):
        original = self.root / "original"
        native_fixture(original)
        expected = native_export.export_capture(original, "Example/vio", 2, "release-condidate")
        shutil.copytree(original, self.state)
        scope = self.scope()
        scope["reference_root"] = str(original)
        _, _, capture = self.refresh(scope)
        self.assertEqual(capture["sessions"], expected["sessions"])
        self.assertEqual(capture["reservations"], expected["reservations"])
        reservation_path = self.state / "147.reserved"
        reservation = json.loads(reservation_path.read_bytes())
        for path in (str(original) + "-other/admissions/id", str(original) + "/../outside/admissions/id"):
            reservation["run_directory"] = path
            reservation_path.write_text(json.dumps(reservation))
            _, _, failed = self.refresh(scope)
            self.assertEqual(failed["coverage"]["rejected_reservations"], 1)
            self.assertEqual(failed["reservations"], [])

    def test_proof_reference_mapping_rejects_escape_and_symlinks(self):
        original = self.root / "original"
        proof_fixture(original)
        shutil.copytree(original, self.state)
        result_path = self.state / "queue" / TASK / "result.json"
        result = json.loads(result_path.read_bytes())
        scope = self.scope(proof=True)
        scope["reference_root"] = str(original)
        for path in (str(original) + "-other/secret", str(original) + "/../secret"):
            result["review"] = path
            result_path.write_text(json.dumps(result))
            _, _, capture = self.refresh(scope)
            self.assertEqual(capture["records"], [])
            self.assertGreater(capture["coverage"]["failed_records"], 0)
        result_path.write_bytes((original / "queue" / TASK / "result.json").read_bytes())
        local_evidence = self.state / "evidence"
        shutil.rmtree(local_evidence)
        local_evidence.symlink_to(original / "evidence", target_is_directory=True)
        _, _, capture = self.refresh(scope)
        self.assertEqual(capture["health"], "partial")
        self.assertIsNone(capture["records"][0]["review"])


class MigratedProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.capture_path, self.result_path = self.root / "capture.json", self.root / "result.json"

    def write(self, capture, proof=False):
        raw = bridge.encoded(capture)
        self.capture_path.write_bytes(raw)
        complete = capture["health"] == "ok"
        self.result_path.write_bytes(bridge.encoded({
            "schema": bridge.PROOF_RESULT_SCHEMA if proof else bridge.RESULT_SCHEMA,
            "artifact": "capture.json", "artifact_bytes": len(raw), "artifact_sha256": bridge.digest(raw),
            "outcome": "complete" if complete else "partial", "replacement_allowed": complete, "merge_allowed": True,
        }))

    def native(self, scope, previous=None):
        return collect_blade_sessions(capture_path=self.capture_path, result_path=self.result_path,
            scope=scope, tasks=[fixture_task()], previous=previous or {}, occupied_ids=set(), now="2026-12-07T00:00:00Z")

    def proof(self, scope, previous=None):
        return proof_runtime.collect_proof_runtime(capture_path=self.capture_path, result_path=self.result_path,
            scope=scope, previous=previous or {}, now="2026-12-07T00:00:00Z")

    def test_native_migration_keeps_id_origin_and_native_clocks(self):
        capture = native_capture()
        self.write(capture)
        prior = self.native(NATIVE_SCOPE)[0][0]
        capture["host"] = "SYNTHETIC-minis"
        capture["capture_finished_at"] = "2026-12-07T00:00:01Z"
        self.write(capture)
        moved_scope = replace(NATIVE_SCOPE, host=capture["host"])
        rows, status, coverage = self.native(moved_scope, {prior.session_id: prior})
        moved = rows[0]
        self.assertEqual((coverage.handled, coverage.retained), (1, 0))
        self.assertEqual(moved.session_id, prior.session_id)
        self.assertEqual(moved.task_id, prior.task_id)
        self.assertEqual(moved.host, NATIVE_SCOPE.host)
        self.assertEqual(moved.source_observation["capture_host"], moved_scope.host)
        self.assertEqual(moved.source_observation["artifacts"], prior.source_observation["artifacts"])
        self.assertEqual(moved.timestamps.execution_at, prior.timestamps.execution_at)
        self.assertIsNone(moved.timestamps.heartbeat_at)
        capture["sessions"][0]["artifacts"][-1]["sha256"] = "f" * 64
        self.write(capture)
        current, _, cov = self.native(moved_scope, {moved.session_id: moved})
        self.assertEqual((cov.handled, cov.retained), (1, 0))
        self.assertEqual(current[0].host, NATIVE_SCOPE.host)

    def test_changed_native_artifact_at_transfer_keeps_prior(self):
        capture = native_capture()
        self.write(capture)
        prior = self.native(NATIVE_SCOPE)[0][0]
        capture["host"] = "SYNTHETIC-minis"
        capture["sessions"][0]["artifacts"][0]["sha256"] = "f" * 64
        self.write(capture)
        rows, status, coverage = self.native(replace(NATIVE_SCOPE, host=capture["host"]), {prior.session_id: prior})
        self.assertEqual(rows, [prior])
        self.assertEqual((coverage.handled, coverage.retained), (0, 1))
        self.assertIn("native_transfer_artifact_mismatch", status.reason)

    def test_proof_migration_preserves_identity_mismatch_and_first_host(self):
        capture = proof_capture(partial=True)
        capture["records"][0]["byte_bindings"]["lean_log_sha256_matches"] = False
        capture["records"][0]["byte_binding_status"] = "mismatched"
        self.write(capture, proof=True)
        prior = self.proof(PROOF_SCOPE)[0][0]
        capture["host"] = "SYNTHETIC-minis"
        capture["capture_finished_at"] = "2026-12-07T00:00:01Z"
        self.write(capture, proof=True)
        scope = replace(PROOF_SCOPE, host=capture["host"])
        rows, status, coverage = self.proof(scope, {prior.record_id: prior})
        moved = rows[0]
        self.assertEqual((coverage.handled, coverage.retained), (1, 0))
        self.assertEqual(moved.record_id, prior.record_id)
        self.assertEqual(moved.reported_receipts, prior.reported_receipts)
        self.assertEqual(moved.byte_binding_status, "mismatched")
        self.assertEqual(moved.source_observation["capture_host"], scope.host)
        self.assertEqual(moved.source_observation["first_observed_host"], PROOF_SCOPE.host)
        self.assertIsNone(moved.timestamps.execution_at)
        cached = proof_runtime.hydrate_runtime(asdict(moved))
        self.assertEqual(cached.source_observation["first_observed_host"], PROOF_SCOPE.host)

    def test_changed_proof_artifact_at_transfer_keeps_prior_clock(self):
        capture = proof_capture()
        self.write(capture, proof=True)
        prior = self.proof(PROOF_SCOPE)[0][0]
        capture["host"] = "SYNTHETIC-minis"
        capture["records"][0]["artifacts"][0]["sha256"] = "f" * 64
        self.write(capture, proof=True)
        rows, status, coverage = self.proof(replace(PROOF_SCOPE, host=capture["host"]), {prior.record_id: prior})
        self.assertEqual(rows[0].timestamps, prior.timestamps)
        self.assertEqual(rows[0].source_observation, prior.source_observation)
        self.assertEqual((coverage.handled, coverage.retained), (0, 1))
        self.assertIn("runtime_transfer_artifact_mismatch", status.reason)
