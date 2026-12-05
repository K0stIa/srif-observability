"""Tests for Nasiko analytics-only proxy allowlist and incremental SSE streaming."""

from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
import unittest

from srif_obs.nasiko_proxy import NasikoProxyConfig, is_allowed_nasiko_request, make_nasiko_proxy_handler


class TestNasikoProxy(unittest.TestCase):
    def test_explicit_get_allowlist_denies_agent_proxy_wildcard(self) -> None:
        self.assertTrue(is_allowed_nasiko_request("GET", "/"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/login"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/sessions"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/sessions/"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/sessions/d3d7a11d-c893-57ae-a0af-5ca69573ac8c"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/mark-nasiko.svg"))
        self.assertFalse(is_allowed_nasiko_request("GET", "/trace"))
        self.assertFalse(is_allowed_nasiko_request("GET", "/sessions/not-a-uuid"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/api/me"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/api/me/coding-agents/privacy"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/api/agents"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/api/agents/60c56b55-854f-4ffa-930d-9463eee7d9ca"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/api/agents/60c56b55-854f-4ffa-930d-9463eee7d9ca/versions"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/api/observability/session/list"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/api/observability/session/d3d7a11d-c893-57ae-a0af-5ca69573ac8c/tool-calls"))
        self.assertTrue(is_allowed_nasiko_request("GET", "/api/observability/agents/admin-codex/logs/stream"))
        self.assertTrue(is_allowed_nasiko_request("POST", "/api/telemetry/coding-agent/events/batch"))

        # Must deny /api/agents/{uuid}/.well-known/agent-card.json and arbitrary agent suffix / unknown APIs
        self.assertFalse(is_allowed_nasiko_request("GET", "/api/agents/60c56b55-854f-4ffa-930d-9463eee7d9ca/.well-known/agent-card.json"))
        self.assertFalse(is_allowed_nasiko_request("GET", "/api/agents/60c56b55-854f-4ffa-930d-9463eee7d9ca/chat"))
        self.assertFalse(is_allowed_nasiko_request("GET", "/api/unknown/endpoint"))
        self.assertFalse(is_allowed_nasiko_request("POST", "/api/eval/run"))

    def test_sse_streaming_delivers_first_event_before_upstream_eof(self) -> None:
        release_upstream = threading.Event()

        class SseBackend(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"data: {\"msg\":\"first\"}\n\n")
                self.wfile.flush()
                # Hold socket open until client has already received first event
                release_upstream.wait(timeout=5)

        backend = ThreadingHTTPServer(("127.0.0.1", 0), SseBackend)
        bport = backend.server_address[1]
        threading.Thread(target=backend.serve_forever, daemon=True).start()

        cfg = NasikoProxyConfig(listen_host="127.0.0.1", listen_port=0, backend_host="127.0.0.1", backend_port=bport)
        proxy = ThreadingHTTPServer(("127.0.0.1", 0), make_nasiko_proxy_handler(cfg))
        pport = proxy.server_address[1]
        threading.Thread(target=proxy.serve_forever, daemon=True).start()

        try:
            conn = HTTPConnection("127.0.0.1", pport, timeout=3)
            conn.request("GET", "/api/observability/agents/admin-codex/logs/stream")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertTrue((resp.getheader("Content-Type") or "").startswith("text/event-stream"))
            first_line = resp.readline()
            self.assertIn(b"first", first_line)
            release_upstream.set()
            conn.close()
        finally:
            release_upstream.set()
            proxy.shutdown()
            proxy.server_close()
            backend.shutdown()
            backend.server_close()
