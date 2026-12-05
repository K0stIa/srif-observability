"""Narrow loopback reverse proxy for ECC Control Pane (--read-only)."""

from __future__ import annotations

from dataclasses import dataclass
from http import HTTPStatus
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

ALLOWED_EXACT_PATHS = frozenset({
    "/",
    "/assets/ecc-icon.svg",
    "/api/health",
    "/api/snapshot",
})


@dataclass(frozen=True)
class EccProxyConfig:
    listen_host: str = "127.0.0.1"
    listen_port: int = 18445
    backend_host: str = "127.0.0.1"
    backend_port: int = 18455
    allowed_hosts: frozenset[str] = frozenset({"127.0.0.1:18445"})
    allowed_origins: frozenset[str] = frozenset({"http://127.0.0.1:18445"})


def is_allowed_path(raw_path: str) -> bool:
    """Allow only exact canonical paths; reject traversal, encoded dots, or absolute URLs."""
    if not raw_path.startswith("/") or raw_path.startswith("//"):
        return False
    path_only = raw_path.split("?", 1)[0].split("#", 1)[0]
    lowered = path_only.lower()
    if "%" in lowered or "\\" in lowered or ".." in lowered or "/./" in lowered:
        return False
    decoded = unquote(path_only)
    if decoded != path_only or ".." in decoded or "//" in decoded:
        return False
    return path_only in ALLOWED_EXACT_PATHS


def make_proxy_handler(cfg: EccProxyConfig) -> type[BaseHTTPRequestHandler]:
    backend_origin = f"http://{cfg.backend_host}:{cfg.backend_port}"
    backend_host_hdr = f"{cfg.backend_host}:{cfg.backend_port}"

    class EccProxyHandler(BaseHTTPRequestHandler):
        server_version = "ecc-readonly-proxy/0.2"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _reject(self, status: HTTPStatus, msg: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(msg)

        def _validate_host_origin(self) -> bool:
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1:
                self._reject(HTTPStatus.BAD_REQUEST, b'{"error":"ambiguous_or_missing_host"}\n')
                return False
            host_hdr = hosts[0].strip().lower()
            if host_hdr not in cfg.allowed_hosts:
                self._reject(HTTPStatus.MISDIRECTED_REQUEST, b'{"error":"invalid_host"}\n')
                return False

            origins = self.headers.get_all("Origin") or []
            if len(origins) > 1:
                self._reject(HTTPStatus.BAD_REQUEST, b'{"error":"ambiguous_origin"}\n')
                return False
            if len(origins) == 1:
                parsed = urlparse(origins[0].strip())
                norm_origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
                if norm_origin not in cfg.allowed_origins:
                    self._reject(HTTPStatus.FORBIDDEN, b'{"error":"invalid_origin"}\n')
                    return False
            return True

        def _forward_get(self, send_body: bool) -> None:
            if not self._validate_host_origin():
                return
            if not is_allowed_path(self.path):
                self._reject(HTTPStatus.FORBIDDEN, b'{"error":"path_denied"}\n')
                return

            path_only = self.path.split("?", 1)[0]
            conn = HTTPConnection(cfg.backend_host, cfg.backend_port, timeout=10)
            try:
                fwd_headers = {"Host": backend_host_hdr}
                if self.headers.get("Origin") is not None:
                    fwd_headers["Origin"] = backend_origin
                if accept := self.headers.get("Accept"):
                    fwd_headers["Accept"] = accept
                # Native ECC handlers only support GET; HEAD uses bounded backend GET
                conn.request("GET", path_only, headers=fwd_headers)
                resp = conn.getresponse()
                body = resp.read(8_388_608)
                self.send_response(resp.status)
                for k, v in resp.getheaders():
                    if k.lower() not in {"transfer-encoding", "connection", "content-length"}:
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                if send_body:
                    self.wfile.write(body)
            except OSError:
                self._reject(HTTPStatus.BAD_GATEWAY, b'{"error":"backend_unavailable"}\n')
            finally:
                conn.close()

        def do_GET(self) -> None:
            self._forward_get(send_body=True)

        def do_HEAD(self) -> None:
            self._forward_get(send_body=False)

        def _deny_mutation(self) -> None:
            self._reject(HTTPStatus.METHOD_NOT_ALLOWED, b'{"error":"read_only_proxy"}\n')

        def do_POST(self) -> None:
            self._deny_mutation()

        def do_PUT(self) -> None:
            self._deny_mutation()

        def do_PATCH(self) -> None:
            self._deny_mutation()

        def do_DELETE(self) -> None:
            self._deny_mutation()

    return EccProxyHandler


def serve_proxy(cfg: EccProxyConfig) -> None:
    httpd = ThreadingHTTPServer((cfg.listen_host, cfg.listen_port), make_proxy_handler(cfg))
    httpd.serve_forever()


if __name__ == "__main__":
    import argparse
    import os
    parser = argparse.ArgumentParser(description="Narrow loopback proxy for ECC Control Pane")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=18445)
    parser.add_argument("--backend-host", default="127.0.0.1")
    parser.add_argument("--backend-port", type=int, default=18455)
    parser.add_argument("--allowed-host", action="append", default=[])
    parser.add_argument("--allowed-origin", action="append", default=[])
    args = parser.parse_args()
    env_hosts = [h.strip().lower() for h in os.environ.get("ECC_ALLOWED_HOSTS", "").split(",") if h.strip()]
    env_origins = [o.strip().lower() for o in os.environ.get("ECC_ALLOWED_ORIGINS", "").split(",") if o.strip()]
    hosts = frozenset(
        [h.lower() for h in args.allowed_host] + env_hosts + [f"{args.listen_host}:{args.listen_port}"]
    )
    origins = frozenset(
        [o.lower() for o in args.allowed_origin] + env_origins + [f"http://{args.listen_host}:{args.listen_port}"]
    )
    serve_proxy(
        EccProxyConfig(
            listen_host=args.listen_host,
            listen_port=args.listen_port,
            backend_host=args.backend_host,
            backend_port=args.backend_port,
            allowed_hosts=hosts,
            allowed_origins=origins,
        )
    )
