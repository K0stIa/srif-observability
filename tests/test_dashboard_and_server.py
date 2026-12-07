"""Tests for dashboard XSS escaping, URL allowlist, and strict read-only HTTP server."""

from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
import unittest

from srif_obs.dashboard import render_dashboard_html
from srif_obs.server import make_handler


class TestDashboardAndServer(unittest.TestCase):
    def test_dashboard_escapes_xss_and_blocks_unsafe_urls(self) -> None:
        snap = {
            "id": "<script>alert(1)</script>",
            "generated_at": "2026-12-05T19:00:00+00:00",
            "infra_commit": "abcd1234",
            "profile": {
                "repository": "K0stIa/srif_vio",
                "target_branch": "release-condidate",
                "current_branch": "<img src=x onerror=alert(1)>",
                "current_sha": "1234567890abcdef",
                "allow_auto_on_production": False,
                "staged_revisions": {},
            },
            "links": {
                "nasiko": "javascript:alert(1)",
                "ecc": "https://obs.example.ts.net:8445",
            },
            "sources": [],
            "tasks": [],
            "sessions": [],
            "assessments": [],
        }
        html_out = render_dashboard_html(snap, {"ok": True})
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertNotIn("javascript:alert(1)", html_out)
        self.assertIn("https://obs.example.ts.net:8445", html_out)

    def test_readonly_http_server_denies_writes_and_arbitrary_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            (tmp_path / "index.html").write_text("<html>home</html>", encoding="utf-8")
            (tmp_path / "snapshot.json").write_text('{"ok":true}', encoding="utf-8")
            (tmp_path / "status.json").write_text('{"ok":true}', encoding="utf-8")
            (tmp_path / "secret.txt").write_text("secret", encoding="utf-8")

            server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(tmp_path))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                conn = HTTPConnection("127.0.0.1", port, timeout=3)
                conn.request("GET", "/")
                r1 = conn.getresponse()
                self.assertEqual(r1.status, 200)
                self.assertEqual(r1.getheader("X-Frame-Options"), "DENY")
                self.assertEqual(r1.getheader("X-Content-Type-Options"), "nosniff")
                r1.read()

                conn.request("GET", "/secret.txt")
                r2 = conn.getresponse()
                self.assertEqual(r2.status, 404)
                r2.read()

                for method in ("POST", "PUT", "PATCH", "DELETE"):
                    conn.request(method, "/snapshot.json", body=b"{}")
                    rw = conn.getresponse()
                    assert rw.status == 405
                    rw.read()
                conn.close()
            finally:
                server.shutdown()
                server.server_close()
