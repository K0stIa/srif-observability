"""Analytics-only reverse proxy for Nasiko (explicit read allowlist + SSE streaming)."""

from __future__ import annotations

from dataclasses import dataclass
from http import HTTPStatus
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
from urllib.parse import unquote

ALLOWED_POST_PATHS = frozenset({
    "/api/auth/login",
    "/api/auth/logout",
    "/api/agents/coding-integrations",
    "/api/telemetry/coding-agent/events/batch",
})

ALLOWED_EXACT_GET_PATHS = frozenset({
    "/",
    "/index.html",
    "/login",
    "/sessions",
    "/sessions/",
    "/mark-nasiko.svg",
    "/health",
    "/ready",
    "/favicon.ico",
    "/api/me",
    "/api/me/coding-agents/privacy",
    "/api/agents",
    "/api/observability/session/list",
    "/api/observability/finops/dashboard",
})

ALLOWED_GET_PATTERNS = (
    re.compile(r"^/assets/[A-Za-z0-9._/@-]+$"),
    re.compile(r"^/sessions/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"),
    re.compile(r"^/api/agents/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?:/versions)?$"),
    re.compile(r"^/api/observability/session/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?:/tool-calls)?$"),
    re.compile(r"^/api/observability/trace/[0-9a-fA-F]{16,64}$"),
    re.compile(r"^/api/observability/span/[0-9a-fA-F]{16,64}/[0-9a-fA-F]{8,32}$"),
    re.compile(r"^/api/observability/agents/[A-Za-z0-9._:-]+/logs(?:/stream)?$"),
    re.compile(r"^/api/observability/agent/[0-9a-fA-F-]+/(?:stats|resources)$"),
)

MAX_FINITE_RESPONSE_BYTES = 8_388_608


@dataclass(frozen=True)
class NasikoProxyConfig:
    listen_host: str = "127.0.0.1"
    listen_port: int = 18444
    backend_host: str = "127.0.0.1"
    backend_port: int = 18454


def is_allowed_nasiko_request(method: str, raw_path: str) -> bool:
    if not raw_path.startswith("/") or raw_path.startswith("//"):
        return False
    path_only = raw_path.split("?", 1)[0].split("#", 1)[0]
    lowered = path_only.lower()
    if "%" in lowered or "\\" in lowered or ".." in lowered or "/./" in lowered:
        decoded = unquote(path_only)
        if ".." in decoded or "\\" in decoded or "//" in decoded:
            return False
    if method in {"GET", "HEAD"}:
        if path_only in ALLOWED_EXACT_GET_PATHS:
            return True
        return any(pat.fullmatch(path_only) for pat in ALLOWED_GET_PATTERNS)
    if method == "POST":
        return path_only in ALLOWED_POST_PATHS
    return False


def make_nasiko_proxy_handler(cfg: NasikoProxyConfig) -> type[BaseHTTPRequestHandler]:
    class NasikoProxyHandler(BaseHTTPRequestHandler):
        server_version = "nasiko-analytics-proxy/0.2"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _reject(self, status: HTTPStatus, msg: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(msg)

        def _forward(self, method: str) -> None:
            if not is_allowed_nasiko_request(method, self.path):
                self._reject(HTTPStatus.FORBIDDEN, b'{"error":"route_denied_analytics_only"}\n')
                return

            content_len = int(self.headers.get("Content-Length") or "0")
            if content_len > 4_194_304:
                self._reject(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, b'{"error":"payload_too_large"}\n')
                return
            body = self.rfile.read(content_len) if content_len > 0 else None

            fwd_headers = {}
            for hdr in ("Accept", "Authorization", "Content-Type", "Cookie", "Last-Event-ID"):
                if val := self.headers.get(hdr):
                    fwd_headers[hdr] = val

            is_sse_path = self.path.split("?", 1)[0].endswith("/logs/stream")
            conn = HTTPConnection(cfg.backend_host, cfg.backend_port, timeout=30 if is_sse_path else 15)
            try:
                conn.request(method, self.path, body=body, headers=fwd_headers)
                resp = conn.getresponse()
                ctype = (resp.getheader("Content-Type") or "").lower()
                is_sse = ctype.startswith("text/event-stream")

                self.send_response(resp.status)
                for k, v in resp.getheaders():
                    if k.lower() not in {"transfer-encoding", "connection", "content-length"}:
                        self.send_header(k, v)
                self.send_header("X-Content-Type-Options", "nosniff")

                if is_sse and method == "GET":
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    self.wfile.flush()
                    while True:
                        chunk = resp.readline(4096)
                        if not chunk:
                            break
                        try:
                            self.wfile.write(chunk)
                            self.wfile.flush()
                        except (BrokenPipeError, ConnectionResetError, OSError):
                            break
                    return

                resp_body = resp.read(MAX_FINITE_RESPONSE_BYTES) if method != "HEAD" else b""
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(resp_body)
            except OSError:
                self._reject(HTTPStatus.BAD_GATEWAY, b'{"error":"nasiko_backend_unavailable"}\n')
            finally:
                conn.close()

        def do_GET(self) -> None:
            self._forward("GET")

        def do_HEAD(self) -> None:
            self._forward("HEAD")

        def do_POST(self) -> None:
            self._forward("POST")

        def do_PUT(self) -> None:
            self._reject(HTTPStatus.METHOD_NOT_ALLOWED, b'{"error":"method_denied"}\n')

        def do_PATCH(self) -> None:
            self._reject(HTTPStatus.METHOD_NOT_ALLOWED, b'{"error":"method_denied"}\n')

        def do_DELETE(self) -> None:
            self._reject(HTTPStatus.METHOD_NOT_ALLOWED, b'{"error":"method_denied"}\n')

    return NasikoProxyHandler


def serve_nasiko_proxy(cfg: NasikoProxyConfig) -> None:
    httpd = ThreadingHTTPServer((cfg.listen_host, cfg.listen_port), make_nasiko_proxy_handler(cfg))
    httpd.serve_forever()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Analytics-only reverse proxy for Nasiko")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=18444)
    parser.add_argument("--backend-host", default="127.0.0.1")
    parser.add_argument("--backend-port", type=int, default=18454)
    args = parser.parse_args()
    serve_nasiko_proxy(
        NasikoProxyConfig(
            listen_host=args.listen_host,
            listen_port=args.listen_port,
            backend_host=args.backend_host,
            backend_port=args.backend_port,
        )
    )
