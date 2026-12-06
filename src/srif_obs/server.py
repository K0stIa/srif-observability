"""Strict allowlist GET/HEAD static server for published SRIF observability files."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re


ALLOWED_ROUTES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/snapshot.json": ("snapshot.json", "application/json; charset=utf-8"),
    "/status.json": ("status.json", "application/json; charset=utf-8"),
    "/healthz": ("status.json", "application/json; charset=utf-8"),
    "/frozen-projection.json": ("frozen-projection.json", "application/json; charset=utf-8"),
    "/frozen-receipt.json": ("frozen-receipt.json", "application/json; charset=utf-8"),
    "/c000-receipt.json": ("c000-receipt.json", "application/json; charset=utf-8"),
}

_BLOB_ROUTE_RE = re.compile(r"^/c000-blob/([0-9a-f]{64})$")
_MAX_BLOB_BYTES = 20 * 1024 * 1024

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "Cache-Control": "no-store",
}


def make_handler(publish_dir: Path) -> type[BaseHTTPRequestHandler]:
    resolved_dir = publish_dir.resolve()

    class ReadOnlyHandler(BaseHTTPRequestHandler):
        server_version = "srif-obs-readonly/0.1"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_security_headers(self) -> None:
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)

        def _serve_c000_blob(self, blob_hex: str, send_body: bool) -> None:
            receipt_path = (resolved_dir / "c000-receipt.json").resolve()
            blobs_link = resolved_dir / "c000-blobs"
            if receipt_path.parent != resolved_dir or not receipt_path.is_file() or not blobs_link.exists():
                self.send_response(HTTPStatus.NOT_FOUND)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                if send_body:
                    self.wfile.write(b'{"error":"not_found"}\n')
                return
            try:
                rec = json.loads(receipt_path.read_text(encoding="utf-8"))
                allowed = {
                    str(a.get("observed_sha256") or "")
                    for a in (rec.get("artifacts") or [])
                    if isinstance(a, dict) and a.get("verified") is True
                }
            except (OSError, ValueError):
                allowed = set()
            if blob_hex not in allowed:
                self.send_response(HTTPStatus.NOT_FOUND)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                if send_body:
                    self.wfile.write(b'{"error":"not_found"}\n')
                return
            blobs_root = blobs_link.resolve()
            target = (blobs_root / blob_hex).resolve()
            if target.parent != blobs_root or not target.is_file():
                self.send_response(HTTPStatus.NOT_FOUND)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                if send_body:
                    self.wfile.write(b'{"error":"not_found"}\n')
                return
            size = target.stat().st_size
            if size > _MAX_BLOB_BYTES:
                self.send_response(HTTPStatus.CONTENT_TOO_LARGE)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                if send_body:
                    self.wfile.write(b'{"error":"blob_too_large"}\n')
                return
            self.send_response(HTTPStatus.OK)
            self._send_security_headers()
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            if send_body:
                with target.open("rb") as fh:
                    while True:
                        chunk = fh.read(65_536)
                        if not chunk:
                            break
                        self.wfile.write(chunk)

        def _handle_read(self, send_body: bool) -> None:
            path = self.path.split("?", 1)[0]
            blob_match = _BLOB_ROUTE_RE.fullmatch(path)
            if blob_match:
                self._serve_c000_blob(blob_match.group(1), send_body)
                return
            route = ALLOWED_ROUTES.get(path)
            if route is None:
                self.send_response(HTTPStatus.NOT_FOUND)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                if send_body:
                    self.wfile.write(b'{"error":"not_found"}\n')
                return

            filename, content_type = route
            target = (resolved_dir / filename).resolve()
            if target.parent != resolved_dir or not target.is_file():
                self.send_response(HTTPStatus.SERVICE_UNAVAILABLE)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                if send_body:
                    self.wfile.write(b'{"error":"snapshot_unavailable"}\n')
                return

            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self._send_security_headers()
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if send_body:
                self.wfile.write(data)

        def do_GET(self) -> None:
            self._handle_read(send_body=True)

        def do_HEAD(self) -> None:
            self._handle_read(send_body=False)

        def _deny_write(self) -> None:
            self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
            self._send_security_headers()
            self.send_header("Allow", "GET, HEAD")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(b'{"error":"method_not_allowed"}\n')

        def do_POST(self) -> None:
            self._deny_write()

        def do_PUT(self) -> None:
            self._deny_write()

        def do_PATCH(self) -> None:
            self._deny_write()

        def do_DELETE(self) -> None:
            self._deny_write()

    return ReadOnlyHandler


def serve_forever(publish_dir: Path, host: str = "127.0.0.1", port: int = 18443) -> None:
    httpd = ThreadingHTTPServer((host, port), make_handler(publish_dir))
    httpd.serve_forever()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Strict read-only SRIF observability HTTP server")
    parser.add_argument("--publish-dir", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18443)
    args = parser.parse_args()
    serve_forever(args.publish_dir, host=args.host, port=args.port)
