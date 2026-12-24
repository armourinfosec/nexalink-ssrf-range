"""Test helpers: serve a target's apps on 127.0.0.1 (no network needed) and talk to them with http.client."""
from __future__ import annotations

import http.client
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))   # the service package sits next to tests/

from nexalink_common import httpd  # noqa: E402


class Client:
    def __init__(self, port: int, host: str = "127.0.0.1"):
        self.port = port
        self.host = host

    def request(self, method: str, path: str, body=None, headers: dict | None = None, host_header: str | None = None,
                timeout: float = 10):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        hdrs = dict(headers or {})
        if host_header is not None:
            hdrs["Host"] = host_header
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), data

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def text(self, path, **kw):
        status, _h, data = self.get(path, **kw)
        return status, data.decode("utf-8", "replace")

    def json(self, method, path, body=None, **kw):
        status, _h, data = self.request(method, path, body, **kw)
        return status, json.loads(data or b"{}")


@pytest.fixture
def events():
    return []


@pytest.fixture
def serve():
    servers = []

    def _serve(app) -> Client:
        server = httpd.serve(app, "127.0.0.1", 0)
        servers.append(server)
        return Client(server.server_address[1])
    yield _serve
    for server in servers:
        server.shutdown()
        server.server_close()
