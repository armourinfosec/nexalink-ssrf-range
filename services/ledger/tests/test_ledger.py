"""ledger: nothing listens before seeding; each app opens on a port inside its own range, moves when the port changes,
emits `ledger.hit` for every request, and the archive and backoffice actions behave as the labs expect."""
from __future__ import annotations

import http.client
import socket
import time

import pytest

from service.app import APPS, ARCHIVE_DELAY, State, build_control
from service.kit import Events

KEY = "control-key-for-tests"
CTRL = {"X-NexaLink-Control-Key": KEY}
FIRST = {"ledger.port.reconcile": "8123", "ledger.port.payroll_sync": "6123", "ledger.port.treasury": "9123",
         "ledger.port.archive": "10123", "ledger.port.backoffice": "11123"}


@pytest.fixture
def state(events):
    st = State(Events("ledger", sink=events.append), host="127.0.0.1", archive_delay=0.05)
    yield st
    st.listeners.close_all()


@pytest.fixture
def control(state, serve):
    return serve(build_control(state, KEY))


def seed(control, slots):
    status, body = control.json("POST", "/v1/control/seed", {"slots": slots}, headers=CTRL)
    assert status == 200, body


def is_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


def call(port: int, method: str = "GET", path: str = "/"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=b"{}" if method == "POST" else None)
    resp = conn.getresponse()
    data = resp.read()
    server = resp.getheader("Server")
    conn.close()
    return resp.status, data, server


def test_nothing_listens_before_seeding(state, control):
    assert state.ports() == {}
    for port in map(int, FIRST.values()):
        assert not is_open(port)
    assert control.json("GET", "/v1/control/info", headers=CTRL)[1]["ports"] == {}


def test_each_app_opens_on_its_seeded_port_and_every_request_is_an_event(state, control, events):
    seed(control, FIRST)
    assert state.ports() == {"reconcile": 8123, "payroll-sync": 6123, "treasury": 9123, "archive": 10123,
                             "backoffice": 11123}
    servers = set()
    for name, (slot, *_rest) in APPS.items():
        port = int(FIRST[slot])
        status, body, server = call(port, "GET", "/")
        assert status == 200 and APPS[name][3].encode() in body
        servers.add(server)
        ev = events[-1]
        assert (ev["target"], ev["event"], ev["object"]) == ("ledger", "ledger.hit", name)
        assert ev["detail"] == {"app": name, "port": port, "method": "GET", "path": "/", "query": ""}
        assert ev["source_ip"] == "127.0.0.1"
        assert call(port, "DELETE", "/nothing/here")[0] in (404, 405)
        assert events[-1]["detail"]["path"] == "/nothing/here", "unknown paths are events too"
    assert len(servers) == 5, "each app has its own Server header"


def test_ports_move_and_the_old_port_closes(state, control):
    seed(control, FIRST)
    seed(control, {"ledger.port.archive": "10999", "ledger.port.reconcile": "8000"})
    assert not is_open(10123) and not is_open(8123)
    assert is_open(10999) and is_open(8000) and is_open(6123)
    status, info = control.json("GET", "/v1/control/info", headers=CTRL)
    assert info["ports"]["archive"] == 10999 and "corpnet:10999" in info["listeners"]


@pytest.mark.parametrize("slot,bad", [("ledger.port.reconcile", "7999"), ("ledger.port.payroll_sync", "8000"),
                                      ("ledger.port.treasury", "9200"), ("ledger.port.archive", "11000"),
                                      ("ledger.port.backoffice", "abc")])
def test_ports_outside_the_range_are_refused(state, control, slot, bad):
    seed(control, {slot: bad})
    assert state.ports() == {}
    if bad.isdigit():
        assert not is_open(int(bad))


def test_archive_handshake(state, control, events):
    seed(control, FIRST)
    status, body, _s = call(10123, "POST", "/archive/v1/handshake")
    assert status == 200 and b'"accepted": true' in body
    assert [e["event"] for e in events[-2:]] == ["ledger.hit", "archive.connected"]
    assert events[-1]["object"] == "archive"
    assert call(8123, "POST", "/archive/v1/handshake")[0] in (404, 405), "only the archive has the handshake"


def test_archive_answers_slowly_by_default(events):
    assert ARCHIVE_DELAY == 1.0
    st = State(Events("ledger", sink=events.append), host="127.0.0.1")
    try:
        st.on_seed({"ledger.port.archive": "10456", "ledger.port.reconcile": "8456"})
        started = time.monotonic()
        call(10456)
        assert time.monotonic() - started >= 0.95
        started = time.monotonic()
        call(8456)
        assert time.monotonic() - started < 0.5
    finally:
        st.listeners.close_all()


def test_backoffice_export_run(state, control, events):
    seed(control, FIRST)
    status, body, _s = call(11123, "GET", "/exports/run?board=2026-q4")
    assert status == 200 and b"export queued" in body and b"2026-q4" in body
    ev = events[-1]
    assert ev["object"] == "backoffice" and ev["detail"]["path"] == "/exports/run"
    assert ev["detail"]["query"] == "board=2026-q4"
    assert ev["request_line"] == "GET /exports/run?board=2026-q4 HTTP/1.1"


def test_control_api(control):
    assert control.json("GET", "/healthz")[1] == {"ok": True, "service": "ledger"}
    assert control.json("GET", "/v1/control/info")[0] == 403
    seed(control, {"ledger.port.treasury": "9000"})
    status, info = control.json("GET", "/v1/control/info", headers=CTRL)
    assert info["slots"] == ["ledger.port.treasury"] and info["objects"] == []
    assert control.json("POST", "/v1/control/reset", {"objects": []}, headers=CTRL)[0] == 200
