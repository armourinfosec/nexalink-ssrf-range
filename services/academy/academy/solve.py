"""Solve notification: the /__solve/ contract of templates/solve-notification.md.

The academy serves /__solve/ itself; the gateway proxies the NexaLink origin's /__solve/ here too (with
`X-Solve-Surface: app`, so `academy_url` then uses the dashboard's published port).

The validator decides every solve. The academy only relays them: one timer, every 2 s and in exactly one academy
process (an exclusive lock on a file next to the database elects it), reads

* `GET /v1/labs` for each lab's reset generation and last reset (and mirrors first solves into the progress store,
  the same thing the pages do), then
* `GET /v1/solves?since=<seq>` → `{"solves": [{"seq", "lab", "code", "title", "at"}], "seq": n}` for the solves
  recorded after the last one it saw,

and writes them, with the switch, into one ordered feed in the academy's SQLite store. Every stream, in whichever
gunicorn process holds it, reads that feed; nothing is kept in per-process queues, so solves and switch changes
reach every stream in the order they were recorded.

/__solve/ is outside CSRF and session handling: it changes nothing but these messages, and JSON-only POST is what
keeps another site from flipping the switch with a plain form.
"""
from __future__ import annotations

import fcntl
import json
import logging
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, Response, current_app, request, stream_with_context

from .store import CLEARED_SCHEMA, cleared_markers, solve_was_cleared

log = logging.getLogger("academy.solve")

PREFIX = "/__solve/"
TIMER_SECONDS = 2.0          # the server-side relay: a solve reaches the stream within about 3 s
STREAM_POLL_SECONDS = 0.5    # how often a stream reads the shared store (settings follow within a second)
KEEPALIVE_SECONDS = 15
REPLAY_SECONDS = 600         # a stream replays the solves of the last 10 minutes on connect
STATIC_DIR = Path(__file__).resolve().parent / "solve_static"
STATIC_FILES = {"notify.js": "text/javascript; charset=utf-8", "notify.css": "text/css; charset=utf-8",
                "notify-worker.js": "text/javascript; charset=utf-8"}
STATIC_CACHE_CONTROL = "max-age=3600"   # not a revalidation per page load in the learner's proxy history

SCHEMA = """
CREATE TABLE IF NOT EXISTS solve_feed (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,   -- the order things happened in
    kind       TEXT NOT NULL,                       -- solved | settings
    lab        TEXT,
    generation INTEGER,
    title      TEXT,
    solved_at  TEXT,
    seq        INTEGER,                             -- the validator's solve sequence number
    in_app     INTEGER,                             -- settings rows: 1 On, 0 Off
    UNIQUE (kind, lab, generation)
);
CREATE TABLE IF NOT EXISTS solve_generations (
    lab           TEXT PRIMARY KEY,
    generation    INTEGER NOT NULL,
    last_reset_at TEXT
);
CREATE TABLE IF NOT EXISTS solve_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

bp = Blueprint("solve", __name__)


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value) -> float | None:
    """ISO-8601 (with Z, +00:00 or fractions) or epoch seconds -> epoch seconds."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def normal_time(value) -> str | None:
    """Every solved_at in the feed has one shape: 2026-12-24T15:02:11Z."""
    ts = parse_time(value)
    return iso(ts) if ts is not None else None


# ------------------------------------------------------------------------------------------ shared store
class SolveStore:
    """The in-app switch and the relayed solves, one ordered feed in the academy's SQLite database."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript(SCHEMA + CLEARED_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    # the switch ------------------------------------------------------------------------------------------
    def in_app(self) -> bool:
        with self._connect() as db:
            row = db.execute("SELECT in_app FROM solve_feed WHERE kind = 'settings' ORDER BY id DESC LIMIT 1"
                             ).fetchone()
        return True if row is None else bool(row["in_app"])   # a fresh range starts On

    def set_in_app(self, value: bool) -> None:
        with self._connect() as db:
            db.execute("INSERT INTO solve_feed (kind, in_app) VALUES ('settings', ?)", (1 if value else 0,))

    # generations -----------------------------------------------------------------------------------------
    def set_generations(self, generations: dict[str, tuple[int, str | None]]) -> None:
        with self._connect() as db:
            db.executemany("INSERT INTO solve_generations (lab, generation, last_reset_at) VALUES (?, ?, ?) "
                           "ON CONFLICT (lab) DO UPDATE SET generation = excluded.generation, "
                           "last_reset_at = excluded.last_reset_at",
                           [(lab, gen, reset) for lab, (gen, reset) in generations.items()])

    def generation(self, lab: str) -> tuple[int, str | None] | None:
        with self._connect() as db:
            row = db.execute("SELECT generation, last_reset_at FROM solve_generations WHERE lab = ?",
                             (lab,)).fetchone()
        return (row["generation"], row["last_reset_at"]) if row else None

    # the validator cursor --------------------------------------------------------------------------------
    def cursor(self) -> int:
        with self._connect() as db:
            row = db.execute("SELECT value FROM solve_state WHERE key = 'seq'").fetchone()
        try:
            return int(row["value"]) if row else 0
        except ValueError:
            return 0

    def set_cursor(self, seq: int) -> None:
        with self._connect() as db:
            db.execute("INSERT INTO solve_state (key, value) VALUES ('seq', ?) "
                       "ON CONFLICT (key) DO UPDATE SET value = excluded.value", (str(int(seq)),))

    # solves ----------------------------------------------------------------------------------------------
    def record(self, lab: str, generation: int, title: str, solved_at: str, seq: int | None = None) -> bool:
        """Record a solve once per lab generation. True when it is new; never for a solve the learner has cleared
        (checked in the same write transaction, so a clear from the other process cannot come in between)."""
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if solve_was_cleared(cleared_markers(db), lab, generation, solved_at):
                return False
            cur = db.execute("INSERT OR IGNORE INTO solve_feed (kind, lab, generation, title, solved_at, seq) "
                             "VALUES ('solved', ?, ?, ?, ?, ?)", (lab, generation, title, solved_at, seq))
            return cur.rowcount == 1

    def last_id(self) -> int:
        with self._connect() as db:
            return db.execute("SELECT COALESCE(MAX(id), 0) FROM solve_feed").fetchone()[0]

    def replay(self, since: str) -> list[dict]:
        """Each lab's solve of its *current* generation since `since`, oldest first (a reset makes it stale, and so
        does clearing that lab's progress)."""
        query = ("SELECT f.id, f.lab, f.generation, f.title, f.solved_at FROM solve_feed f "
                 "LEFT JOIN solve_generations g ON g.lab = f.lab "
                 "WHERE f.kind = 'solved' AND f.solved_at >= ? "
                 "AND (g.generation IS NULL OR g.generation = f.generation) ORDER BY f.solved_at, f.id")
        with self._connect() as db:
            markers = cleared_markers(db)
            return [dict(r) for r in db.execute(query, (since,))
                    if not solve_was_cleared(markers, r["lab"], r["generation"], r["solved_at"])]

    def after(self, after_id: int) -> list[dict]:
        """Every feed row after `after_id`, in the order recorded (solves and switch changes). A solve whose progress
        the learner has cleared since it was recorded carries "cleared": True, so an open stream does not send it."""
        with self._connect() as db:
            markers = cleared_markers(db)
            rows = [dict(r) for r in db.execute(
                "SELECT id, kind, lab, generation, title, solved_at, in_app FROM solve_feed WHERE id > ? "
                "ORDER BY id", (after_id,))]
        for row in rows:
            row["cleared"] = row["kind"] == "solved" and solve_was_cleared(markers, row["lab"], row["generation"],
                                                                         row["solved_at"])
        return rows


# ------------------------------------------------------------------------------------------ the relay
def sync_states(progress_store, catalog, states: dict[str, dict] | None, solve_store: SolveStore | None = None) -> None:
    """The academy's mirror of the validator's verdicts (first solves and started labs), and, for the solve
    feed, each lab's generation and last reset. Nothing here decides a solve."""
    if not states:
        return
    known = catalog.by_id
    generations = {}
    for lab_id, state in states.items():
        if lab_id not in known:
            continue
        if isinstance(state.get("generation"), int):
            generations[lab_id] = (state["generation"], state.get("last_reset_at"))
        if state.get("solved"):
            progress_store.mark_solved(lab_id, state.get("evidence"), state.get("solved_at"),
                                       generation=state.get("generation"))
        elif (state.get("observations") or 0) > 0:
            progress_store.mark_started(lab_id)
    if generations:
        progress_store.forget_restarted_generations({lab: gen for lab, (gen, _reset) in generations.items()})
    if solve_store is not None and generations:
        solve_store.set_generations(generations)


def _generation_of(solve_store: SolveStore, lab: str, solved_at: str) -> int | None:
    """The generation a solve belongs to: the lab's current one, or the one before when the solve is older than the
    lab's last reset (a reset between the solve and this relay)."""
    known = solve_store.generation(lab)
    if known is None:
        return None
    generation, last_reset_at = known
    reset_ts, solved_ts = parse_time(last_reset_at), parse_time(solved_at)
    if reset_ts is not None and solved_ts is not None and solved_ts < reset_ts:
        return generation - 1
    return generation


def tick(app) -> int:
    """One run of the relay. Returns how many new solves it recorded."""
    ext = app.extensions
    validator, store, catalog = ext["validator"], ext["solve_store"], ext["catalog"]
    try:
        overview = validator.labs()
    except Exception:  # validator unreachable: nothing to relay this time
        return 0
    states = {lab["id"]: lab for lab in overview.get("labs", []) if isinstance(lab, dict) and "id" in lab}
    sync_states(ext["store"], catalog, states, store)
    cursor = store.cursor()
    try:
        feed = validator.solves(cursor)
    except Exception:
        return 0
    solves = [s for s in (feed.get("solves") or []) if isinstance(s, dict) and isinstance(s.get("seq"), int)]
    latest = feed.get("seq")
    if isinstance(latest, int) and latest < cursor:
        # The validator's sequence started again (its data was removed): read it from the start next time.
        store.set_cursor(0)
        return 0
    recorded = 0
    new_cursor = cursor
    for solve in sorted(solves, key=lambda s: s["seq"]):
        lab_id = str(solve.get("lab") or "")
        solved_at = normal_time(solve.get("at"))
        lab = catalog.get(lab_id)
        if lab is not None and solved_at:
            generation = solve.get("generation") if isinstance(solve.get("generation"), int) else \
                _generation_of(store, lab_id, solved_at)
            if generation is None:
                break                       # no generation known yet: keep the cursor and try again next tick
            if ext["store"].is_cleared(lab_id, generation, solved_at):
                # made before the learner cleared this lab's progress: neither a message nor progress again
                new_cursor = max(new_cursor, solve["seq"])
                continue
            if store.record(lab_id, generation, lab.title, solved_at, solve["seq"]):
                recorded += 1
                log.info("solve relayed: %s generation %s (seq %s)", lab_id, generation, solve["seq"])
            state = states.get(lab_id) or {}
            ext["store"].mark_solved(lab_id, state.get("evidence"), solved_at, generation=generation)
        new_cursor = max(new_cursor, solve["seq"])
    else:
        if not solves and isinstance(latest, int):
            new_cursor = max(new_cursor, latest)
    if new_cursor != cursor:
        store.set_cursor(new_cursor)
    return recorded


class SolveTimer(threading.Thread):
    """Runs the relay every TIMER_SECONDS in exactly one academy process (an exclusive lock on a file next to the
    database elects it; the other processes keep trying, so a restarted process can take over)."""

    def __init__(self, app, lock_path: Path, interval: float = TIMER_SECONDS, retry: float = 10.0):
        super().__init__(name="solve-timer", daemon=True)
        self.app = app
        self.lock_path = Path(lock_path)
        self.interval = interval
        self.retry = retry
        self.stop_event = threading.Event()
        self.elected = threading.Event()
        self._lock_file = None

    def _acquire(self) -> bool:
        try:
            self._lock_file = open(self.lock_path, "a+")
            fcntl.flock(self._lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            if self._lock_file is not None:
                self._lock_file.close()
                self._lock_file = None
            return False

    def run(self) -> None:
        while not self.stop_event.is_set() and not self._acquire():
            self.stop_event.wait(self.retry)
        if self.stop_event.is_set():
            return
        self.elected.set()
        while not self.stop_event.is_set():
            try:
                tick(self.app)
            except Exception:  # the timer keeps running whatever the validator answers
                log.exception("solve relay failed")
            self.stop_event.wait(self.interval)

    def stop(self) -> None:
        self.stop_event.set()
        if self._lock_file is not None:
            try:
                fcntl.flock(self._lock_file, fcntl.LOCK_UN)
            finally:
                self._lock_file.close()
                self._lock_file = None


# ------------------------------------------------------------------------------------------ the contract
def _store() -> SolveStore:
    return current_app.extensions["solve_store"]


def _academy_url(lab: str) -> str:
    """The lab's academy page on the address this request came to: the academy's own port, or, for requests the
    gateway forwards from the NexaLink origin (X-Solve-Surface: app), the dashboard's published port."""
    host_header = request.host or "127.0.0.1"
    if host_header.startswith("["):
        host, _, port = host_header.partition("]")
        host, port = host + "]", port.lstrip(":")
    else:
        host, _, port = host_header.partition(":")
    if request.headers.get("X-Solve-Surface") == "app" or not port:
        port = str(current_app.extensions["settings"].public_dashboard_port)
    return f"http://{host}:{port}/labs/{lab}"


def _plain(status: int, text: str) -> Response:
    return Response(text, status=status, mimetype="text/plain")


@bp.get(PREFIX + "<name>")
def static_file(name: str):
    if name == "settings":
        return settings_get()
    if name == "events":
        return events()
    if name not in STATIC_FILES or not (STATIC_DIR / name).is_file():
        return _plain(404, "not found\n")
    response = Response((STATIC_DIR / name).read_bytes(), mimetype=STATIC_FILES[name].split(";")[0])
    response.headers["Content-Type"] = STATIC_FILES[name]
    response.headers["Cache-Control"] = STATIC_CACHE_CONTROL
    return response


def settings_get():
    return Response(json.dumps({"in_app": _store().in_app()}), mimetype="application/json")


@bp.post(PREFIX + "settings")
def settings_post():
    if (request.mimetype or "").lower() != "application/json":
        return _plain(415, "send application/json\n")
    try:
        body = json.loads(request.get_data(cache=False) or b"{}")
    except ValueError:
        body = None
    if not isinstance(body, dict) or not isinstance(body.get("in_app"), bool):
        return _plain(400, '{"in_app": true|false}\n')
    _store().set_in_app(body["in_app"])
    return Response(status=204)


def _refresh_generations(store: SolveStore) -> None:
    """Read each lab's current generation from the validator when a stream connects, so a reset made in the last
    timer interval already keeps that lab's earlier solve out of the replay (only generations; nothing is decided
    or recorded here)."""
    try:
        overview = current_app.extensions["validator"].labs()
    except Exception:  # validator unreachable: the timer's last reading stands
        return
    store.set_generations({lab["id"]: (lab["generation"], lab.get("last_reset_at"))
                           for lab in overview.get("labs", [])
                           if isinstance(lab, dict) and "id" in lab and isinstance(lab.get("generation"), int)})


def events():
    store = _store()
    _refresh_generations(store)
    last_id = store.last_id()
    replay = store.replay(since=iso(time.time() - REPLAY_SECONDS))
    in_app = store.in_app()
    base_url = _academy_url("__LAB__")     # this request's address, fixed before the stream starts

    def public(solve: dict) -> dict:
        return {"lab": solve["lab"], "title": solve["title"], "generation": solve["generation"],
                "solved_at": solve["solved_at"], "academy_url": base_url.replace("__LAB__", solve["lab"])}

    def frame(name: str, data: dict) -> str:
        return f"event: {name}\ndata: {json.dumps(data)}\n\n"

    def generate():
        nonlocal last_id, in_app
        yield frame("settings", {"in_app": in_app})
        for solve in replay:
            yield frame("solved", public(solve))
        quiet_since = time.monotonic()
        while True:
            time.sleep(STREAM_POLL_SECONDS)
            sent = False
            for row in store.after(last_id):    # in the order recorded: switch changes and solves interleaved
                last_id = max(last_id, row["id"])
                if row["kind"] == "settings":
                    value = bool(row["in_app"])
                    if value != in_app:
                        in_app = value
                        yield frame("settings", {"in_app": in_app})
                        sent = True
                elif row["kind"] == "solved" and not row["cleared"]:
                    yield frame("solved", public(row))
                    sent = True
            if sent:
                quiet_since = time.monotonic()
            elif time.monotonic() - quiet_since >= KEEPALIVE_SECONDS:
                yield ": keepalive\n\n"
                quiet_since = time.monotonic()

    response = Response(stream_with_context(generate()), mimetype="text/event-stream")
    response.headers["Content-Type"] = "text/event-stream; charset=utf-8"
    response.headers["Cache-Control"] = "no-cache"
    response.headers["X-Accel-Buffering"] = "no"
    return response


@bp.route(PREFIX + "<path:rest>", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
def not_found(rest: str):
    return _plain(404, "not found\n")


@bp.route(PREFIX.rstrip("/"), methods=["GET", "POST"])
@bp.route(PREFIX, methods=["GET", "POST"])
def not_found_root():
    return _plain(404, "not found\n")
