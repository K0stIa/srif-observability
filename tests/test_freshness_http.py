"""Behavior of the deployed read-only view when publication/capture clocks age."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest

from srif_obs.server import make_handler


class TestFreshnessHTTP(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.now = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)
        self.snapshot = {
            "id": "retained-observation",
            "generated_at": (self.now - timedelta(seconds=120)).isoformat(),
            "profile": {"repository": "test/srif"},
            "sources": [
                {"namespace": "canonical_board", "health": "partial", "record_count": 1,
                 "source_at": (self.now - timedelta(seconds=240)).isoformat(),
                 "reason": "one historical admission is incomplete"},
                {"namespace": "frozen_archive", "health": "partial", "record_count": 1,
                 "source_at": "2020-01-01T00:00:00+00:00"},
            ],
            "tasks": [{"task_id": "task-1", "canonical_state": "Ready", "owner": "Super Board"}],
            "sessions": [],
            "assessments": [{"lane": "math_proof", "verdict": "VERIFIED", "applicability": "current"}],
        }
        self.status = {"ok": True, "snapshot_id": self.snapshot["id"], "last_good_at": self.snapshot["generated_at"],
                       "last_attempt_at": self.snapshot["generated_at"]}
        self.write_inputs()
        (self.root / "index.html").write_text("PUBLISHED GREEN STATUS", encoding="utf-8")
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(self.root, max_age_seconds=900, clock=lambda: self.now),
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def write_inputs(self) -> None:
        (self.root / "snapshot.json").write_text(json.dumps(self.snapshot), encoding="utf-8")
        (self.root / "status.json").write_text(json.dumps(self.status), encoding="utf-8")

    def request(self, path: str, method: str = "GET") -> tuple[int, dict[str, str], bytes]:
        connection = HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=3)
        try:
            connection.request(method, path)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def test_same_running_server_expires_without_republication(self) -> None:
        original = {p.name: p.read_bytes() for p in self.root.iterdir()}
        code, _, body = self.request("/healthz")
        self.assertEqual(code, 200)
        fresh = json.loads(body)["freshness"]
        self.assertEqual(fresh["state"], "fresh")
        # A fresh partial capture is not a failed scientific result or an outage.
        self.assertTrue(fresh["observation_ready"])
        self.assertEqual(len(fresh["sources"]), 1)
        self.assertEqual(fresh["sources"][0]["health"], "partial")

        self.now += timedelta(minutes=16)
        code, headers, body = self.request("/healthz")
        self.assertEqual(code, 503)
        self.assertEqual(headers["X-SRIF-Observation-State"], "expired")
        self.assertFalse(json.loads(body)["observation_ready"])
        code, _, html = self.request("/")
        self.assertEqual(code, 200)
        self.assertIn(b"Snapshot expired", html)
        self.assertIn(b"Ready", html)
        self.assertIn(b"VERIFIED", html)
        self.assertNotIn(b"PUBLISHED GREEN STATUS", html)
        self.assertIn(b'http-equiv="refresh" content="60"', html)
        self.assertEqual(self.request("/snapshot.json")[2], original["snapshot.json"])
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, original)

    def test_new_publication_does_not_renew_an_old_capture(self) -> None:
        self.snapshot["generated_at"] = self.now.isoformat()
        self.snapshot["sources"][0]["source_at"] = (self.now - timedelta(hours=1)).isoformat()
        self.status["last_attempt_at"] = self.now.isoformat()
        self.write_inputs()
        code, _, body = self.request("/freshness.json")
        freshness = json.loads(body)
        self.assertEqual(code, 200)
        self.assertEqual(freshness["snapshot"]["state"], "fresh")
        self.assertEqual(freshness["sources"][0]["state"], "expired")
        self.assertEqual(freshness["sources"][0]["age_seconds"], 3600)
        self.assertEqual(freshness["state"], "degraded")
        self.assertEqual(self.request("/healthz")[0], 503)

    def test_failure_status_is_visible_without_regenerating_html(self) -> None:
        self.status.update(ok=False, error="upstream_unavailable", last_attempt_at=self.now.isoformat())
        self.write_inputs()
        code, _, body = self.request("/status.json")
        view = json.loads(body)
        self.assertEqual(code, 200)
        self.assertFalse(view["ok"])
        self.assertEqual(view["last_good_at"], self.snapshot["generated_at"])
        self.assertEqual(view["freshness"]["state"], "degraded")
        self.assertIn(b"upstream_unavailable", self.request("/")[2])
        self.assertEqual(self.request("/healthz")[0], 503)

    def test_previous_publication_status_does_not_bless_a_new_snapshot(self) -> None:
        self.snapshot["id"] = "next-publication"
        self.write_inputs()
        code, _, body = self.request("/healthz")
        self.assertEqual(code, 503)
        freshness = json.loads(body)["freshness"]
        self.assertFalse(freshness["status_matches_snapshot"])
        self.assertEqual(freshness["state"], "degraded")
        self.status["snapshot_id"] = self.snapshot["id"]
        self.write_inputs()
        self.assertEqual(self.request("/healthz")[0], 200)

    def test_future_invalid_and_missing_clock_cannot_appear_fresh(self) -> None:
        for value in ((self.now + timedelta(hours=1)).isoformat(), "not-a-time", "2026-12-06T12:00:00", None):
            with self.subTest(timestamp=value):
                self.snapshot["generated_at"] = value
                self.write_inputs()
                code, _, body = self.request("/healthz")
                self.assertEqual(code, 503)
                freshness = json.loads(body)["freshness"]
                self.assertEqual(freshness["state"], "unknown")
                self.assertIsNone(freshness["snapshot"]["age_seconds"])
                self.assertIn(b"Snapshot age is unknown", self.request("/")[2])

    def test_unavailable_capture_does_not_get_collection_attempt_clock(self) -> None:
        self.snapshot["sources"][0].update(health="unavailable", source_at=None,
                                          collection_at=self.now.isoformat())
        self.write_inputs()
        freshness = json.loads(self.request("/freshness.json")[2])
        self.assertEqual(freshness["sources"][0]["state"], "unavailable")
        self.assertIsNone(freshness["sources"][0]["age_seconds"])
        self.assertFalse(freshness["observation_ready"])

    def test_missing_snapshot_remains_readable_as_an_unavailable_view(self) -> None:
        (self.root / "snapshot.json").unlink()
        self.assertEqual(self.request("/healthz")[0], 503)
        code, _, body = self.request("/")
        self.assertEqual(code, 200)
        self.assertIn(b"Snapshot unavailable", body)

    def test_new_readonly_route_rejects_mutations_and_head_has_no_body(self) -> None:
        original = {p.name: p.read_bytes() for p in self.root.iterdir()}
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            self.assertEqual(self.request("/freshness.json", method)[0], 405)
        code, headers, body = self.request("/freshness.json", "HEAD")
        self.assertEqual(code, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, original)


if __name__ == "__main__":
    unittest.main()
