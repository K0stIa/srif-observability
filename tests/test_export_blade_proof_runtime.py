"""Synthetic proof-factory fixtures; no SSH, Lean execution or live state."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import export_blade_proof_runtime as m


PRIVATE = "NEVER_EXPORT_DESCRIPTION_REVIEW_MATERIAL_COMMAND_LOG_OR_TICKET"
TASK, BASE, HEAD = "WOR-221", "a" * 40, "b" * 40
RUN = "00000000-0000-5000-8000-000000000001"


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def put(path, value):
    raw = encoded(value)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def make_fixture(root):
    queue = root / "queue" / TASK
    evidence = root / "evidence" / TASK / BASE / HEAD / "superseding"
    queue.mkdir(parents=True)
    evidence.mkdir(parents=True)
    dossier = put(evidence / "dossier.json", {"repo": "Example/vio", "issue": TASK,
        "base": BASE, "head": HEAD, "review_material": PRIVATE})
    ticket = "c" * 64
    (evidence / "ticket.sha256").write_text(ticket)
    (evidence / "ticket.md").write_text(PRIVATE)
    put(evidence / "review.replay.json", {"issue": TASK, "base": BASE, "head": HEAD,
        "run_id": RUN, "stage": "replay", "dossier_sha256": dossier, "ticket_sha256": ticket})
    producer_binding = {"repo": "Example/vio", "issue": TASK, "stage": "replay", "base": BASE,
                        "head": HEAD, "run_id": RUN, "ticket_sha256": ticket,
                        "material_sha256": hashlib.sha256(PRIVATE.encode("utf-8")).hexdigest()}
    binding = hashlib.sha256(json.dumps(producer_binding, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()
    log = (PRIVATE + "\n").encode()
    log_sha = hashlib.sha256(log).hexdigest()
    (evidence / "lean.log").write_bytes(log)
    (evidence / "openhands-lean.log").write_bytes(log)
    put(evidence / "qa-source.json", {"path": "/UNFOLLOWED/credentials", "sha256": log_sha})
    put(evidence / "review.json", {"issue": TASK, "base": BASE, "head": HEAD,
        "run_id": RUN, "conversation_id": "synthetic-conversation", "model": "gpt-synthetic",
        "execution_status": "finished", "verdict": "PASS", "review": PRIVATE,
        "binding_sha256": binding, "dossier_sha256": dossier, "ticket_sha256": ticket,
        "replay": {"base": BASE, "head": HEAD, "run_id": RUN, "status": "completed", "exit_code": 0,
            "checkout_clean": True, "command": PRIVATE, "checker_sha256": "d" * 64,
            "lean": "Lean (version 4.19.0, SYNTHETIC)", "lean_jobs": 3,
            "log_name": "lean.log", "log_sha256": log_sha, "mathlib_sha": "e" * 40}})
    put(queue / "result.json", {"issue": TASK, "base": BASE, "head": HEAD, "status": "PASS",
        "exit": 75, "last_attempt": 1796365250.0086863, "description": PRIVATE, "log": PRIVATE,
        "ref": "refs/proof-factory/qualified/" + TASK + "/" + HEAD,
        "workspace": str(root / TASK / BASE / "workspaces" / TASK), "review": str(evidence / "review.json")})
    put(queue / "completion.json", {"issue": TASK, "base": BASE, "head": HEAD, "status": "done",
        "description": PRIVATE, "linear_state_id": "00000000-0000-4000-8000-000000000002",
        "integration_head": "f" * 40, "github": {"status": "merged",
            "pr_url": "https://github.com/Example/vio/pull/148", "merge_sha": "1" * 40, "remote_head": "f" * 40}})
    return queue, evidence


class ProofExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "state"
        self.queue, self.evidence = make_fixture(self.root)

    def export(self, limits=None, root=None):
        return m.export_capture(root or self.root, "Example/vio", "/synthetic/repository", "WOR", limits)

    def update(self, path, **changes):
        data = json.loads(path.read_bytes())
        data.update(changes)
        put(path, data)

    def test_reports_exit_and_byte_comparisons_stay_separate_from_science(self):
        result = self.export()
        self.assertEqual(result["health"], "ok")
        self.assertNotIn(PRIVATE, json.dumps(result))
        self.assertNotIn("UNFOLLOWED", json.dumps(result))
        row = result["records"][0]
        self.assertEqual(row["task_id"], "WOR-221")
        self.assertEqual(row["task_domain"], "linear-proof")
        self.assertEqual((row["queue_result"]["status"], row["queue_result"]["exit_code"]), ("PASS", 75))
        self.assertEqual((row["completion"]["status"], row["completion"]["github"]["status"]), ("done", "merged"))
        self.assertEqual(row["review"]["verdict"], "PASS")
        self.assertEqual(row["review"]["replay"]["exit_code"], 0)
        self.assertEqual(row["byte_binding_status"], "matched")
        self.assertTrue(all(row["byte_bindings"].values()))
        self.assertNotEqual(row["review"]["binding_sha256"],
            hashlib.sha256((self.evidence / "review.replay.json").read_bytes()).hexdigest())
        self.assertEqual(row["byte_binding_basis"]["review_binding_sha256_matches"], m.BINDING_BASIS)
        epoch = row["queue_result"]["last_attempt_epoch"]
        self.assertEqual(row["queue_result"]["last_attempt_at"], datetime.fromtimestamp(epoch, timezone.utc).isoformat())
        for forbidden in ("scientific_verdict", "tested_sha", "heartbeat_at", "execution_at", "canonical_state", "session_id"):
            self.assertNotIn(forbidden, row)
        for artifact in row["artifacts"]:
            raw = (self.root / artifact["name"]).read_bytes()
            self.assertEqual(artifact["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(artifact["bytes"], len(raw))
        self.assertEqual(result["coverage"]["files_read"], 9)
        self.update(self.queue / "result.json", exit=None)
        self.assertIsNone(self.export()["records"][0]["queue_result"]["exit_code"])

    def test_reported_pass_survives_observed_log_mismatch_without_promotion(self):
        (self.evidence / "lean.log").write_text("changed native bytes")
        result = self.export()
        row = result["records"][0]
        self.assertEqual(result["health"], "partial")
        self.assertEqual(row["review"]["verdict"], "PASS")
        self.assertEqual(row["byte_binding_status"], "mismatched")
        self.assertIs(row["byte_bindings"]["lean_log_sha256_matches"], False)

    def test_task_identity_and_review_reference_escape_are_rejected(self):
        self.update(self.queue / "result.json", issue="WOR-999")
        self.assertEqual(self.export()["records"], [])
        self.update(self.queue / "result.json", issue=TASK, review="../outside/review.json")
        result = self.export()
        self.assertEqual(result["health"], "partial")
        self.assertEqual(result["records"], [])

    def test_foreign_dossier_and_completion_identity_do_not_qualify(self):
        self.update(self.evidence / "dossier.json", repo="Other/vio")
        self.update(self.queue / "completion.json", issue="WOR-999")
        result = self.export()
        row = result["records"][0]
        self.assertIs(row["byte_bindings"]["dossier_identity_matches"], False)
        self.assertEqual(row["byte_binding_status"], "mismatched")
        self.assertIsNone(row["completion"])
        self.assertEqual(result["health"], "partial")
        dossier = json.loads((self.evidence / "dossier.json").read_bytes())
        dossier.pop("repo")
        put(self.evidence / "dossier.json", dossier)
        self.assertIsNone(self.export()["records"][0]["byte_bindings"]["review_binding_sha256_matches"])

    def test_symlinked_logs_and_root_ancestors_are_not_followed(self):
        path = self.evidence / "lean.log"
        outside = self.base / "outside.log"
        path.rename(outside)
        path.symlink_to(outside)
        result = self.export()
        self.assertIsNone(result["records"][0]["byte_bindings"]["lean_log_sha256_matches"])
        self.assertEqual(result["health"], "partial")
        alias = self.base / "alias"
        alias.symlink_to(self.base, target_is_directory=True)
        self.assertEqual(self.export(root=alias / "state")["health"], "unavailable")

    def test_missing_optional_copy_is_not_an_invented_missing_proof(self):
        (self.evidence / "openhands-lean.log").unlink()
        (self.evidence / "qa-source.json").unlink()
        result = self.export()
        self.assertEqual(result["health"], "ok")
        row = result["records"][0]
        self.assertEqual(row["byte_binding_status"], "matched")
        self.assertIsNone(row["byte_bindings"]["openhands_log_sha256_matches"])
        self.assertIsNone(row["byte_bindings"]["qa_source_sha256_matches"])

    def test_missing_required_receipt_is_partial_not_healthy_erasure(self):
        (self.evidence / "dossier.json").unlink()
        result = self.export()
        self.assertEqual(result["health"], "partial")
        self.assertEqual(result["coverage"]["incomplete_records"], 1)
        self.assertEqual(result["records"][0]["byte_binding_status"], "partial")

    def test_enumeration_records_and_byte_bounds_report_truncation(self):
        (self.root / "queue" / "WOR-222").mkdir()
        for limits in (m.Limits(max_entries=1), m.Limits(max_records=1),
                       m.Limits(max_file_bytes=1), m.Limits(max_total_bytes=1)):
            with self.subTest(limits=limits):
                result = self.export(limits=limits)
                self.assertEqual(result["health"], "partial")
                self.assertTrue(result["truncated"])
                self.assertLessEqual(result["coverage"]["bytes_read"], limits.max_total_bytes)


if __name__ == "__main__":
    unittest.main()
