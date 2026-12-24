"""Clients for the services the validator drives: workers, targets, web, outside (HTTP) and the cache (RESP)."""
from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class ServiceError(Exception):
    pass


def call(method: str, url: str, headers: dict, body: dict | None = None, timeout: float = 8.0) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    hdrs = dict(headers)
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with _opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        raise ServiceError(f"HTTP {exc.code} from {url.split('/v1')[0]}") from None
    except (urllib.error.URLError, OSError) as exc:
        raise ServiceError(f"{url.split('/', 3)[2]} unreachable ({getattr(exc, 'reason', exc)})") from None
    try:
        return json.loads(raw or b"{}")
    except ValueError:
        raise ServiceError("invalid JSON") from None


class Http:
    def __init__(self, base: str, header: str, key: str, timeout: float = 8.0):
        self.base = base.rstrip("/")
        self.headers = {header: key} if header else {}
        self.timeout = timeout

    def get(self, path: str, timeout: float | None = None) -> dict:
        return call("GET", self.base + path, self.headers, None, timeout or self.timeout)

    def post(self, path: str, body: dict | None = None, timeout: float | None = None) -> dict:
        return call("POST", self.base + path, self.headers, body if body is not None else {}, timeout or self.timeout)


class Redis:
    """A minimal RESP client (the validator user has every right in the cache's ACL)."""

    def __init__(self, host: str, port: int, user: str, password: str, timeout: float = 5.0):
        self.host, self.port, self.user, self.password, self.timeout = host, port, user, password, timeout

    @staticmethod
    def encode(*args: str) -> bytes:
        out = [f"*{len(args)}\r\n".encode()]
        for a in args:
            b = str(a).encode()
            out.append(b"$%d\r\n%s\r\n" % (len(b), b))
        return b"".join(out)

    def connect(self) -> socket.socket:
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as exc:
            raise ServiceError(f"cache unreachable ({exc})") from None
        sock.sendall(self.encode("AUTH", self.user, self.password))
        reply = _read_reply(sock.makefile("rb"))
        if isinstance(reply, Exception):
            sock.close()
            raise ServiceError(f"cache refused the validator ({reply})")
        return sock

    def commands(self, *cmds: tuple) -> list:
        if not cmds:
            return []
        sock = self.connect()
        try:
            sock.sendall(b"".join(self.encode(*c) for c in cmds))
            f = sock.makefile("rb")
            replies = [_read_reply(f) for _ in cmds]
        finally:
            sock.close()
        errors = [r for r in replies if isinstance(r, Exception)]
        if errors:
            raise ServiceError(f"cache: {errors[0]}")
        return replies


def _read_reply(f):
    line = f.readline()
    if not line:
        raise ServiceError("cache closed the connection")
    kind, rest = line[:1], line[1:].rstrip(b"\r\n")
    if kind == b"+":
        return rest.decode()
    if kind == b"-":
        return RuntimeError(rest.decode())
    if kind == b":":
        return int(rest)
    if kind == b"$":
        n = int(rest)
        if n < 0:
            return None
        data = f.read(n + 2)
        return data[:-2].decode("utf-8", "replace")
    if kind == b"*":
        n = int(rest)
        return [_read_reply(f) for _ in range(max(n, 0))]
    return rest.decode("utf-8", "replace")
