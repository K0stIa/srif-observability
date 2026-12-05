"""Strict allowlist GET/HEAD static server for published SRIF observability files."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ALLOWED_ROUTES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/snapshot.json": ("snapshot.json", "application/json; charset=utf-8"),
    "/status.json": ("status.json", "application/json; charset=utf-8"),
    "/healthz": ("status.json", "application/json; charset=utf-8"),
    "/frozen-projection.json": ("frozen-projection.json", "application/json; charset=utf-8"),
    "/frozen-receipt.json": ("frozen-receipt.json", "application/json; charset=utf-8"),
}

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

        def _handle_read(self, send_body: bool) -> None:
            path = self.path.split("?", 1)[0]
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
