"""Tests for contracts, owner-conflict rejection, stale SHA, and session linking."""

import hashlib
import unittest

from srif_obs.contracts import (
    Applicability,
    ContractViolationError,
    ExecutionStatus,
    Provenance,
    TaskObservation,
    Timestamps,
    compute_applicability,
    link_session_to_task,
    validate_owner_join,
    verify_evidence_bytes,
)


def _make_task(task_id: str, repo: str, tested_sha: str, current_sha: str) -> TaskObservation:
    return TaskObservation(
        task_id=task_id,
        namespace="canonical_board",
        repository=repo,
        owner="K0stIa",
        target_branch="release-condidate",
        tested_sha=tested_sha,
        current_sha=current_sha,
        execution=ExecutionStatus.COMPLETED,
        applicability=compute_applicability(tested_sha, current_sha),
        provenance=Provenance.VERIFIED,
        timestamps=Timestamps(collection_at="2026-12-05T19:00:00+00:00"),
        canonical_state="In Review",
    )


class TestContracts(unittest.TestCase):
    def test_verify_evidence_bytes_positive_and_tamper(self) -> None:
        payload = b'{"verdict":"VERIFIED"}'
        digest = hashlib.sha256(payload).hexdigest()
        self.assertEqual(verify_evidence_bytes(payload, digest), digest)

        with self.assertRaisesRegex(ContractViolationError, "SHA-256 mismatch"):
            verify_evidence_bytes(b'{"verdict":"NOT_VERIFIED"}', digest)

    def test_validate_owner_join_rejects_conflict(self) -> None:
        records = [
            {"task_id": "pr-123", "repository": "K0stIa/srif_vio", "owner": "K0stIa"},
            {"task_id": "pr-123", "repository": "K0stIa/srif_vio", "owner": "rogue-owner"},
        ]
        with self.assertRaisesRegex(ContractViolationError, "Conflicting owner"):
            validate_owner_join(records, key_field="task_id")

    def test_compute_applicability_stale_current_historical_unknown(self) -> None:
        self.assertEqual(compute_applicability("abc", "abc"), Applicability.CURRENT)
        self.assertEqual(compute_applicability("abc", "def"), Applicability.STALE)
        self.assertEqual(compute_applicability("abc", "abc", is_historical=True), Applicability.HISTORICAL)
        self.assertEqual(compute_applicability(None, "def"), Applicability.UNKNOWN)

    def test_link_session_two_tasks_same_sha_and_foreign_repo(self) -> None:
        shared_sha = "1111111111111111111111111111111111111111"
        tasks = {
            "pr-122": _make_task("pr-122", "K0stIa/srif_vio", shared_sha, shared_sha),
            "pr-123": _make_task("pr-123", "K0stIa/srif_vio", shared_sha, shared_sha),
            "foreign-1": _make_task("foreign-1", "other/repo", shared_sha, shared_sha),
        }

        linked, tid, reason = link_session_to_task(
            session_repo="K0stIa/srif_vio",
            session_sha=shared_sha,
            session_task_id=None,
            allowed_repo="K0stIa/srif_vio",
            tasks_by_id=tasks,
        )
        self.assertFalse(linked)
        self.assertIsNone(tid)
        self.assertIn("missing explicit task_id", reason)

        linked_f, tid_f, reason_f = link_session_to_task(
            session_repo="K0stIa/srif_vio",
            session_sha=shared_sha,
            session_task_id="foreign-1",
            allowed_repo="K0stIa/srif_vio",
            tasks_by_id=tasks,
        )
        self.assertFalse(linked_f)
        self.assertIsNone(tid_f)
        self.assertIn("repository mismatch", reason_f)

        linked_w, tid_w, _ = link_session_to_task(
            session_repo="other/repo",
            session_sha=shared_sha,
            session_task_id="pr-122",
            allowed_repo="K0stIa/srif_vio",
            tasks_by_id=tasks,
        )
        self.assertFalse(linked_w)
        self.assertIsNone(tid_w)

        linked_ok, tid_ok, _ = link_session_to_task(
            session_repo="K0stIa/srif_vio",
            session_sha=shared_sha,
            session_task_id="pr-123",
            allowed_repo="K0stIa/srif_vio",
            tasks_by_id=tasks,
        )
        self.assertTrue(linked_ok)
        self.assertEqual(tid_ok, "pr-123")
