"""The /__solve/ contract (templates/solve-notification.md) and the solve relay.

The relay (solve.tick) reads the validator's GET /v1/labs (generations, last resets) and GET /v1/solves?since=<seq>,
as the academy's elected timer does every 2 s; these tests call it directly, then run the real timer, so a solve is
shown reaching the stream with no academy page involved.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from academy import solve
from conftest import Env

LAB = "bas-01-webhook-loopback"
TITLE = "Test delivery to localhost"          # the catalogue's title, not the validator's
OTHER = "rbd-01-preview-rebind"
SHARED_SHA256 = {
    "notify.js": "018f1ba786dbdccce6cf6cb3b19c01d88e86242e78377171a55fd3aa28f40353",
    "notify-worker.js": "dabb40d9f82bdd5f1e7fefb947c99e7cefb58f7576ea75543bd89c6543fdbe25",
    "notify.css": "30e2dd8e1f4d5ea42e90a3015691dff5fcc66545225e95f551b790e581d9e852",
}


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def ago(seconds: float) -> str:
    return iso(datetime.now(timezone.utc) - timedelta(seconds=seconds))


def read_events(response, want: int, timeout: float = 6.0) -> list[tuple[str, dict | None]]:
    """Read `want` SSE frames (events and comments) from a streamed test-client response."""
    frames, buf, deadline = [], "", time.monotonic() + timeout
    chunks = iter(response.response)
    while len(frames) < want and time.monotonic() < deadline:
        chunk = next(chunks)
        buf += chunk.decode() if isinstance(chunk, bytes) else chunk
        while "\n\n" in buf:
            block, buf = buf.split("\n\n", 1)
            if block.startswith(":"):
                frames.append((block, None))
                continue
            name = next(line[7:] for line in block.splitlines() if line.startswith("event: "))
            data = json.loads(next(line[6:] for line in block.splitlines() if line.startswith("data: ")))
            frames.append((name, data))
    return frames


def stream(env, **headers):
    return env.client.get("/__solve/events", headers=headers or {"Host": "127.0.0.1:9090"}, buffered=False)


# ------------------------------------------------------------------------------------------ static and settings
def test_static_files_are_the_shared_files(env):
    for name, ctype in (("notify.js", "text/javascript"), ("notify-worker.js", "text/javascript"),
                        ("notify.css", "text/css")):
        r = env.client.get(f"/__solve/{name}")
        assert r.status_code == 200
        assert r.headers["Content-Type"].startswith(ctype)
        assert r.headers["Cache-Control"] == "max-age=3600"
        assert hashlib.sha256(r.data).hexdigest() == SHARED_SHA256[name], name


def test_settings_start_on_and_change_with_json_only(env, tmp_path, validator, outside):
    c = env.client
    assert c.get("/__solve/settings").get_json() == {"in_app": True}
    assert c.post("/__solve/settings", data={"in_app": "false"}).status_code == 415
    assert c.post("/__solve/settings", data="in_app=false", content_type="text/plain").status_code == 415
    for bad in ('{"in_app": "false"}', "{}", "[]", "not json", '{"in_app": 0}'):
        assert c.post("/__solve/settings", data=bad, content_type="application/json").status_code == 400, bad
    assert c.get("/__solve/settings").get_json() == {"in_app": True}
    r = c.post("/__solve/settings", data=json.dumps({"in_app": False}), content_type="application/json")
    assert r.status_code == 204 and r.data == b""
    assert c.get("/__solve/settings").get_json() == {"in_app": False}
    # kept in the academy's store: a restarted academy (a new app on the same database) keeps it
    again = Env(tmp_path, validator, outside)
    assert again.client.get("/__solve/settings").get_json() == {"in_app": False}
    again.client.post("/__solve/settings", data=json.dumps({"in_app": True}), content_type="application/json")
    assert env.client.get("/__solve/settings").get_json() == {"in_app": True}


def test_solve_routes_are_outside_csrf_and_sessions(env):
    r = env.client.post("/__solve/settings", data=json.dumps({"in_app": False}), content_type="application/json")
    assert r.status_code == 204                         # no CSRF token needed
    for path in ("/__solve/settings", "/__solve/notify.js", "/__solve/notify.css"):
        assert "Set-Cookie" not in env.client.get(path).headers, path


def test_unknown_paths_are_404(env):
    for path in ("/__solve/", "/__solve", "/__solve/nothing", "/__solve/notify.js/x", "/__solve/academy.css"):
        assert env.client.get(path).status_code == 404, path
    assert env.client.post("/__solve/events", data="{}", content_type="application/json").status_code == 404
    assert env.client.delete("/__solve/settings").status_code in (404, 405)


# ------------------------------------------------------------------------------------------ the relay
def test_the_relay_reads_new_solves_since_its_cursor(env, validator):
    assert solve.tick(env.app) == 0
    assert validator.requests("GET", "/v1/solves")[-1]["query"] == {"since": "0"}
    first = validator.solve(LAB, at=ago(5))
    assert solve.tick(env.app) == 1
    assert env.solve_store.cursor() == first["seq"]
    assert validator.requests("GET", "/v1/solves")[-1]["query"] == {"since": "0"}
    assert solve.tick(env.app) == 0                     # nothing new: asked from the cursor on
    assert validator.requests("GET", "/v1/solves")[-1]["query"] == {"since": str(first["seq"])}
    # mirrored into the learner's progress too
    assert env.store.progress(LAB)["status"] == "solved"
    rows = env.solve_store.replay(ago(60))
    assert [(r["lab"], r["generation"], r["title"]) for r in rows] == [(LAB, 1, TITLE)]
    for call in validator.requests("GET", "/v1/solves"):
        assert call["headers"]["x-academy-token"] == "academy-token-for-tests"


def test_unknown_labs_are_skipped_and_a_validator_restart_rewinds(env, validator):
    validator.seq = 7
    validator.solves.append({"seq": 7, "lab": "not-in-this-catalogue", "code": "XXX-01", "title": "x", "at": ago(1)})
    assert solve.tick(env.app) == 0 and env.solve_store.cursor() == 7
    validator.solves.clear()
    validator.seq = 2                                   # a fresh validator store: its sequence starts again
    assert solve.tick(env.app) == 0 and env.solve_store.cursor() == 0
    validator.solve(LAB)
    assert solve.tick(env.app) == 1


def test_the_relay_waits_while_the_validator_is_down(offline):
    assert solve.tick(offline.app) == 0
    assert offline.solve_store.cursor() == 0


def test_a_solve_older_than_the_last_reset_belongs_to_the_previous_generation(env, validator):
    validator.solve(LAB, at=ago(30))
    validator.reset_lab(LAB, at=ago(10))                # reset between the solve and the relay
    assert solve.tick(env.app) == 1
    row = env.solve_store.after(0)[0]
    assert row["generation"] == 1 and validator.labs[LAB]["generation"] == 2
    assert env.solve_store.replay(ago(600)) == []       # a reset has undone it: not replayed


# ------------------------------------------------------------------------------------------ the stream
def test_a_solve_reaches_the_stream_without_any_academy_page(env, validator):
    validator.labs[LAB]["generation"] = 4
    validator.solve(LAB, at=ago(2))
    solve.tick(env.app)
    r = stream(env, Host="192.168.1.7:9090")
    assert r.status_code == 200
    assert r.headers["Content-Type"].startswith("text/event-stream")
    assert r.headers["Cache-Control"] == "no-cache" and r.headers["X-Accel-Buffering"] == "no"
    frames = read_events(r, 2)
    assert frames[0] == ("settings", {"in_app": True})
    name, data = frames[1]
    assert name == "solved"
    assert set(data) == {"lab", "title", "generation", "solved_at", "academy_url"}
    assert data["lab"] == LAB and data["title"] == TITLE and data["generation"] == 4
    assert datetime.strptime(data["solved_at"], "%Y-%m-%dT%H:%M:%SZ")
    assert data["academy_url"] == f"http://192.168.1.7:9090/labs/{LAB}"
    r.close()


def test_academy_url_from_the_app_origin_uses_the_dashboard_port(env, validator):
    validator.solve(LAB)
    solve.tick(env.app)
    r = stream(env, Host="127.0.0.1:9080", **{"X-Solve-Surface": "app"})
    _, data = read_events(r, 2)[1]
    assert data["academy_url"] == f"http://127.0.0.1:9090/labs/{LAB}"
    r.close()
    r = stream(env, Host="10.0.0.5:9080", **{"X-Solve-Surface": "app"})
    assert read_events(r, 2)[1][1]["academy_url"] == f"http://10.0.0.5:9090/labs/{LAB}"
    r.close()


def test_replay_is_oldest_first_current_generation_and_last_ten_minutes(env, validator):
    validator.solve(OTHER, at=ago(1200))               # older than the replay window
    solve.tick(env.app)
    validator.labs[OTHER]["solved"] = False
    validator.solve(LAB, at=ago(120))
    validator.solve("rest-01-import-url-filter", at=ago(60))
    solve.tick(env.app)
    r = stream(env)
    frames = read_events(r, 3)
    assert [f[1]["lab"] for f in frames[1:]] == [LAB, "rest-01-import-url-filter"]
    r.close()
    validator.reset_lab(LAB)                            # reset: that lab's solve is no longer replayed
    r = stream(env)
    frames = read_events(r, 2)
    assert frames[1][1]["lab"] == "rest-01-import-url-filter"
    r.close()
    # the same solve has the same solved_at in every replay
    r = stream(env)
    assert read_events(r, 2)[1][1]["solved_at"] == frames[1][1]["solved_at"]
    r.close()


def test_a_solve_relayed_by_another_process_reaches_an_open_stream(tmp_path, validator, outside):
    db = tmp_path / "shared" / "academy.db"
    holder = Env(tmp_path, validator, outside, database_path=db)     # the process holding the stream
    relay = Env(tmp_path, validator, outside, database_path=db)      # the elected timer's process
    r = stream(holder)
    assert read_events(r, 1) == [("settings", {"in_app": True})]
    validator.solve(LAB)
    solve.tick(relay.app)
    name, data = read_events(r, 1)[0]
    assert name == "solved" and data["lab"] == LAB
    r.close()


def test_switch_changes_and_solves_arrive_in_the_order_they_happened(env, validator):
    r = stream(env)
    assert read_events(r, 1) == [("settings", {"in_app": True})]
    env.solve_store.set_in_app(False)
    validator.solve(LAB)
    solve.tick(env.app)
    env.solve_store.set_in_app(True)
    frames = read_events(r, 3)
    assert frames == [("settings", {"in_app": False}), ("solved", frames[1][1]), ("settings", {"in_app": True})]
    assert frames[1][1]["lab"] == LAB
    r.close()


def test_keepalive(env, monkeypatch):
    monkeypatch.setattr(solve, "KEEPALIVE_SECONDS", 0.2)
    monkeypatch.setattr(solve, "STREAM_POLL_SECONDS", 0.05)
    r = stream(env)
    frames = read_events(r, 2)
    assert frames[1] == (": keepalive", None)
    r.close()


def test_the_stream_works_with_the_validator_down(offline):
    r = stream(offline)
    assert read_events(r, 1) == [("settings", {"in_app": True})]
    r.close()


# ------------------------------------------------------------------------------------------ one timer
def test_exactly_one_timer_runs_and_another_takes_over(tmp_path, validator, outside):
    db = tmp_path / "data" / "academy.db"
    first, second = (Env(tmp_path, validator, outside, database_path=db) for _ in range(2))
    lock = Path(str(db) + ".solve-timer.lock")
    timers = [solve.SolveTimer(e.app, lock, interval=0.1, retry=0.1) for e in (first, second)]
    for timer in timers:
        timer.start()
    try:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not any(t.elected.is_set() for t in timers):
            time.sleep(0.02)
        time.sleep(0.5)
        assert sum(t.elected.is_set() for t in timers) == 1
        winner = next(t for t in timers if t.elected.is_set())
        loser = next(t for t in timers if t is not winner)
        # the elected timer relays solves by itself, with no page and no test calling tick()
        validator.solve(LAB)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not first.solve_store.replay(ago(60)):
            time.sleep(0.05)
        assert first.solve_store.replay(ago(60))
        winner.stop()
        winner.join(2)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not loser.elected.is_set():
            time.sleep(0.05)
        assert loser.elected.is_set()
    finally:
        for timer in timers:
            timer.stop()
            timer.join(2)


def test_the_app_starts_its_timer_when_configured(tmp_path, validator, outside):
    env = Env(tmp_path, validator, outside, solve_timer=True)
    timer = env.app.extensions["solve_timer"]
    try:
        assert timer.elected.wait(3)
        validator.solve(LAB)
        deadline = time.monotonic() + 4                  # the 2 s timer: a solve reaches the store within ~3 s
        while time.monotonic() < deadline and not env.solve_store.replay(ago(60)):
            time.sleep(0.1)
        assert env.solve_store.replay(ago(60))
    finally:
        timer.stop()
        timer.join(3)


def test_sixteen_streams_at_once(env, validator):
    """At least 16 concurrent /__solve/events streams, each with its own thread, and pages still answer."""
    server = make_server("127.0.0.1", 0, env.app, threaded=True)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    conns = []
    try:
        for _ in range(17):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/__solve/events")
            resp = conn.getresponse()
            assert resp.status == 200
            assert resp.readline() == b"event: settings\n"
            conns.append((conn, resp))
        page = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        page.request("GET", "/healthz")
        assert page.getresponse().status == 200
        validator.solve(LAB)
        solve.tick(env.app)
        for conn, resp in conns:
            lines = [resp.readline() for _ in range(5)]
            assert b"event: solved\n" in lines
    finally:
        for conn, _ in conns:
            conn.close()
        server.shutdown()
