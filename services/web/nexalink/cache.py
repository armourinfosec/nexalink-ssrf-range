"""Read-only access to the internal cache (Redis ACL user `web`: GET on flags and quotas only)."""
from __future__ import annotations

import socket

from flask import current_app

_TIMEOUT = 0.8


def _encode(*args: str) -> bytes:
    out = [f"*{len(args)}\r\n".encode()]
    for a in args:
        b = str(a).encode()
        out.append(b"$%d\r\n%s\r\n" % (len(b), b))
    return b"".join(out)


def _reply(f):
    line = f.readline()
    if not line:
        raise OSError("closed")
    kind, rest = line[:1], line[1:].rstrip(b"\r\n")
    if kind == b"$":
        n = int(rest)
        if n < 0:
            return None
        return f.read(n + 2)[:-2].decode("utf-8", "replace")
    if kind == b"-":
        raise OSError(rest.decode())
    return rest.decode()


def get(key: str) -> str | None:
    settings = current_app.config["SETTINGS"]
    try:
        with socket.create_connection((settings.cache_host, 6379), timeout=_TIMEOUT) as sock:
            sock.sendall(_encode("AUTH", "web", settings.redis_password) + _encode("GET", key))
            f = sock.makefile("rb")
            _reply(f)
            return _reply(f)
    except (OSError, ValueError):
        return None


def flag(workspace: str, name: str) -> bool:
    value = get(f"nexalink.flags.{workspace}.{name}")
    return str(value or "").strip().lower() in ("1", "true", "on", "yes")


def quota(workspace: str, name: str, default: int = 0) -> int:
    value = get(f"nexalink.quota.{workspace}.{name}")
    try:
        return int(float(value)) if value not in (None, "") else default
    except ValueError:
        return default
