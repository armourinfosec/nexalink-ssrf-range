"""A small threaded HTTP server with routing, used by every NexaLink worker and internal service (stdlib only).

Each listener binds one explicit address (never 0.0.0.0), so a service exposes exactly the interfaces it means to.
"""
from __future__ import annotations

import json
import re
import socket
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 4 * 1024 * 1024


class Request:
    def __init__(self, handler: BaseHTTPRequestHandler, body: bytes, server_port: int):
        self.method = handler.command
        self.raw_path = handler.path
        parts = urlsplit(handler.path)
        self.path = parts.path
        self.query_string = parts.query
        self.query = {k: v[-1] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        self.query_all = parse_qs(parts.query, keep_blank_values=True)
        self.headers = handler.headers
        self.body = body
        self.client_ip = handler.client_address[0]
        if self.client_ip.startswith("::ffff:"):
            self.client_ip = self.client_ip[7:]
        self.server_port = server_port
        self.request_line = handler.requestline
        self.match: re.Match | None = None

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name, default)

    def json(self):
        if not self.body:
            return {}
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise HTTPError(400, "invalid JSON body")

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class Response:
    def __init__(self, body=b"", status: int = 200, headers: dict | None = None, content_type: str | None = None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
            content_type = content_type or "application/json"
        elif isinstance(body, str):
            body = body.encode()
            content_type = content_type or "text/plain; charset=utf-8"
        self.body = body
        self.status = status
        self.headers = dict(headers or {})
        if content_type and "Content-Type" not in self.headers:
            self.headers["Content-Type"] = content_type


class HTTPError(Exception):
    def __init__(self, status: int, message: str = ""):
        super().__init__(message)
        self.status = status
        self.message = message


def json_response(data, status: int = 200, headers: dict | None = None) -> Response:
    return Response(json.dumps(data).encode(), status, headers, "application/json")


class App:
    """Routes are (method, compiled regex) pairs matched against the request path, in registration order."""

    def __init__(self, name: str, server_header: str = ""):
        self.name = name
        self.server_header = server_header
        self.routes: list[tuple[str, re.Pattern, object]] = []
        self.fallback = None

    def route(self, method: str, pattern: str):
        compiled = re.compile("^" + pattern + "$")

        def decorator(fn):
            for m in method.split(","):
                self.routes.append((m.strip().upper(), compiled, fn))
            return fn
        return decorator

    def dispatch(self, req: Request) -> Response:
        allowed = False
        for method, pattern, fn in self.routes:
            match = pattern.match(req.path)
            if not match:
                continue
            if method not in (req.method, "*"):
                allowed = True
                continue
            req.match = match
            result = fn(req, **match.groupdict())
            if isinstance(result, Response):
                return result
            if isinstance(result, tuple):
                return Response(*result)
            return json_response(result)
        if self.fallback is not None:
            return self.fallback(req)
        if allowed:
            return json_response({"error": "method not allowed"}, 405)
        return json_response({"error": "not found"}, 404)


def make_handler(app: App, port: int):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = app.server_header or "nginx"
        sys_version = ""

        def log_message(self, fmt, *args):  # one short line per request on stderr
            sys.stderr.write("%s %s %s\n" % (app.name, self.address_string(), fmt % args))

        def _handle(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length > MAX_BODY:
                self._send(Response({"error": "request too large"}, 413))
                return
            body = self.rfile.read(length) if length else b""
            req = Request(self, body, port)
            try:
                resp = app.dispatch(req)
            except HTTPError as exc:
                resp = json_response({"error": exc.message or "error"}, exc.status)
            except Exception:  # noqa: BLE001 - one failing request never stops the service
                traceback.print_exc()
                resp = json_response({"error": "internal error"}, 500)
            self._send(resp)

        def _send(self, resp: Response):
            self.send_response(resp.status)
            headers = dict(resp.headers)
            headers.setdefault("Content-Type", "application/octet-stream")
            headers["Content-Length"] = str(len(resp.body))
            for k, v in headers.items():
                if isinstance(v, list):
                    for item in v:
                        self.send_header(k, item)
                else:
                    self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(resp.body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _handle

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


def serve(app: App, host: str, port: int, background: bool = True) -> ThreadingHTTPServer:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET

    class Server(_Server):
        address_family = family

    server = Server((host, port), make_handler(app, port))
    if background:
        threading.Thread(target=server.serve_forever, name=f"{app.name}:{host}:{port}", daemon=True).start()
    else:
        server.serve_forever()
    return server


def interface_address(prefix: str) -> str:
    """The container's IPv4 address that starts with `prefix.` (for example the corpnet or control address)."""
    import fcntl
    import struct
    for _idx, name in socket.if_nameindex():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                packed = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name[:15].encode()))
            addr = socket.inet_ntoa(packed[20:24])
        except OSError:
            continue
        if addr.startswith(prefix + "."):
            return addr
    raise RuntimeError(f"no interface address in {prefix}.0/24")


def require_token(req: Request, header: str, expected: str) -> None:
    """Constant-time check of a shared internal token; 403 when it is missing or wrong."""
    import hmac
    given = req.header(header)
    if not expected or not given or not hmac.compare_digest(given.encode(), expected.encode()):
        raise HTTPError(403, "forbidden")
