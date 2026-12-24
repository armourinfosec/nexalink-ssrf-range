"""Records every TCP connection a job's HTTP clients make (address actually connected), for the evidence line.

http.client (urllib.request) and urllib3 (requests) are patched once at import: after a connection is made, the
peer address is appended to the active job's recorder (thread-local). pycurl, Playwright and the policy proxy call
`record()` themselves with what their engine reports.
"""
from __future__ import annotations

import contextlib
import http.client
import threading
import time

_local = threading.local()


class Recorder:
    def __init__(self):
        self.fetches: list[dict] = []

    def record(self, **fields) -> None:
        fields.setdefault("at", time.time())
        if len(self.fetches) < 400:
            self.fetches.append(fields)

    @contextlib.contextmanager
    def active(self):
        previous = getattr(_local, "recorder", None)
        _local.recorder = self
        try:
            yield self
        finally:
            _local.recorder = previous


def current() -> Recorder | None:
    return getattr(_local, "recorder", None)


def record(**fields) -> None:
    rec = current()
    if rec is not None:
        rec.record(**fields)


def _peer(sock):
    try:
        peer = sock.getpeername()
        host = peer[0]
        if host.startswith("::ffff:"):
            host = host[7:]
        return host, peer[1]
    except (OSError, AttributeError, IndexError):
        return None, None


def _patch_http_client():
    original = http.client.HTTPConnection.connect

    def connect(self):
        try:
            original(self)
        except OSError as exc:
            record(client="http.client", host=self.host, port=self.port, connected=None, error=type(exc).__name__)
            raise
        ip, port = _peer(self.sock)
        record(client="http.client", host=self.host, port=self.port, connected=ip, connected_port=port)

    http.client.HTTPConnection.connect = connect


def _patch_urllib3():
    try:
        import urllib3.connection as uc
    except ImportError:
        return
    original = uc.HTTPConnection.connect

    def connect(self):
        try:
            original(self)
        except Exception as exc:
            record(client="urllib3", host=self.host, port=self.port, connected=None, error=type(exc).__name__)
            raise
        ip, port = _peer(self.sock)
        record(client="urllib3", host=self.host, port=self.port, connected=ip, connected_port=port)

    uc.HTTPConnection.connect = connect


_patch_http_client()
_patch_urllib3()
