"""Tests for immutable evidence store and atomic snapshot publisher."""

import json
from pathlib import Path
import tempfile
import unittest

from srif_obs.contracts import ContractViolationError, ProjectProfile, SCHEMA_VERSION, Snapshot
from srif_obs.publisher import ImmutableEvidenceStore, SnapshotPublisher


def _make_snapshot(is_fixture: bool = False) -> Snapshot:
    prof = ProjectProfile(
        id="srif_vio",
        name="SRIF",
        repository="K0stIa/srif_vio",
        target_branch="release-condidate",
        current_branch="main",
        current_sha="aaaa",
        allow_auto_on_production=False,
    )
    return Snapshot(
        version=SCHEMA_VERSION,
        id="snap-1",
        generated_at="2026-12-05T19:00:00+00:00",
        infra_commit="bbbb",
        profile_digest=prof.digest(),
        profile=prof,
        sources=[],
        tasks=[],
        sessions=[],
        evidence=[],
        assessments=[],
        episodes=[],
        learning=[],
        links={"nasiko": "https://example.invalid:8444"},
        is_fixture=is_fixture,
    )


class TestPublisher(unittest.TestCase):
    def test_evidence_store_rejects_id_reuse_with_different_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = ImmutableEvidenceStore(Path(td) / "evidence")
            d1, n1 = store.put("ev-1", b"original-bytes")
            self.assertEqual(n1, len(b"original-bytes"))
            d2, _ = store.put("ev-1", b"original-bytes")
            self.assertEqual(d1, d2)
            with self.assertRaisesRegex(ContractViolationError, "different bytes"):
                store.put("ev-1", b"tampered-bytes")

    def test_publisher_failure_preserves_last_good_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pub = SnapshotPublisher(Path(td) / "published")
            snap = _make_snapshot(is_fixture=False)
            pub.publish_success(snap, "<html>ok</html>")

            good_bytes = pub.snapshot_path.read_bytes()
            pub.publish_failure("2026-12-05T19:05:00+00:00", "collector timeout")

            self.assertEqual(pub.snapshot_path.read_bytes(), good_bytes)
            status = json.loads(pub.status_path.read_text(encoding="utf-8"))
            self.assertFalse(status["ok"])
            self.assertTrue(status["retained_last_good"])
            self.assertEqual(status["last_good_at"], "2026-12-05T19:00:00+00:00")
            self.assertIn("collector timeout", status["error"])

    def test_publisher_refuses_fixture_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pub = SnapshotPublisher(Path(td) / "published")
            with self.assertRaisesRegex(ContractViolationError, "fixture"):
                pub.publish_success(_make_snapshot(is_fixture=True), "<html>demo</html>")
