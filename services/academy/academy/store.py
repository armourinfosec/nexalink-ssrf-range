"""Progress (SQLite): lab status, solve dates, revealed hints and an activity log.

Progress belongs to the learner and survives environment resets; only "Reset all progress" clears it.

Clearing progress does not reset the labs, so the validator keeps reporting a cleared lab as solved in its current
generation. `progress_cleared` remembers, per lab, the last generation whose solve was cleared, and a solve of that
generation or an earlier one is never recorded again (by the pages, the relay's sync or its solve feed). When the
validator could not be asked at the clear, the generation is unknown and the time of the clear decides instead.
Every write that records a solve reads the markers inside its own write transaction (BEGIN IMMEDIATE), so a clear
made in the other gunicorn process cannot slip in between that check and the write.
"""
from __future__ import annotations

import fcntl
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS lab_progress (
    lab_id          TEXT PRIMARY KEY,
    status          TEXT NOT NULL DEFAULT 'not_started',   -- not_started | in_progress | solved
    started_at      TEXT,
    solved_at       TEXT,
    solved_evidence TEXT,
    last_reset_at   TEXT,
    resets          INTEGER NOT NULL DEFAULT 0,
    hints_revealed  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS activity (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    lab_id  TEXT,
    kind    TEXT NOT NULL,
    detail  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_activity_id ON activity (id DESC);
"""
# Also created by the solve store (the same database), whose replay leaves cleared solves out.
CLEARED_SCHEMA = """
CREATE TABLE IF NOT EXISTS progress_cleared (
    lab_id     TEXT PRIMARY KEY,   -- a lab id, or '*' for a "Reset all progress" whose generations were not known
    generation INTEGER,            -- solves of this generation and earlier stay cleared (NULL: not known then)
    cleared_at TEXT NOT NULL       -- when; decides only when a generation is not known
);
"""
EMPTY = {"status": "not_started", "started_at": None, "solved_at": None, "solved_evidence": None,
         "last_reset_at": None, "resets": 0, "hints_revealed": 0}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(value) -> float | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()


def create_database(path: Path, schema: str) -> None:
    """Switch the database to WAL and create `schema`, one process at a time.

    Both gunicorn workers open the same new database at start. Switching it from the rollback journal to WAL needs an
    exclusive lock, and when two connections ask for it at once SQLite refuses one straight away with "database is
    locked" (waiting could deadlock, so the busy timeout does not apply). An exclusive lock on a file beside the
    database lets one process create it while the others wait and then find it ready. On an existing database both
    steps change nothing."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(f"{path}.create.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)   # released when the file closes, also if this process dies
        db = sqlite3.connect(path, timeout=10)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(schema)
        finally:
            db.close()


def cleared_markers(db: sqlite3.Connection) -> dict[str, sqlite3.Row]:
    return {row["lab_id"]: row for row in db.execute("SELECT * FROM progress_cleared")}


def solve_was_cleared(markers: dict, lab_id: str, generation, solved_at) -> bool:
    """True when this solve (lab, generation, time) is one the learner cleared, so it must not be recorded again.
    A later clear of one lab replaces its own marker; a "Reset all progress" replaces every marker."""
    marker = markers.get(lab_id) or markers.get("*")
    if marker is None:
        return False
    if marker["generation"] is not None and isinstance(generation, int):
        return generation <= marker["generation"]
    solved, cleared = _epoch(solved_at), _epoch(marker["cleared_at"])
    return solved is None or cleared is None or solved <= cleared


class ProgressStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        create_database(self.path, SCHEMA + CLEARED_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        return db

    # -- reads ---------------------------------------------------------------
    def progress(self, lab_id: str) -> dict:
        with self._connect() as db:
            row = db.execute("SELECT * FROM lab_progress WHERE lab_id = ?", (lab_id,)).fetchone()
        return dict(row) if row else {"lab_id": lab_id, **EMPTY}

    def all_progress(self) -> dict[str, dict]:
        with self._connect() as db:
            rows = db.execute("SELECT * FROM lab_progress").fetchall()
        return {row["lab_id"]: dict(row) for row in rows}

    def activity(self, limit: int = 50, lab_id: str | None = None) -> list[dict]:
        with self._connect() as db:
            if lab_id:
                rows = db.execute("SELECT * FROM activity WHERE lab_id = ? ORDER BY id DESC LIMIT ?",
                                  (lab_id, limit)).fetchall()
            else:
                rows = db.execute("SELECT * FROM activity ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]

    def is_cleared(self, lab_id: str, generation=None, solved_at=None) -> bool:
        with self._connect() as db:
            return solve_was_cleared(cleared_markers(db), lab_id, generation, solved_at)

    # -- writes --------------------------------------------------------------
    @staticmethod
    def _ensure(db: sqlite3.Connection, lab_id: str) -> None:
        db.execute("INSERT OR IGNORE INTO lab_progress (lab_id) VALUES (?)", (lab_id,))

    def log(self, lab_id: str | None, kind: str, detail: str = "") -> None:
        with self._lock, self._connect() as db:
            db.execute("INSERT INTO activity (ts, lab_id, kind, detail) VALUES (?, ?, ?, ?)",
                       (now_iso(), lab_id, kind, detail[:500]))

    def mark_started(self, lab_id: str) -> bool:
        with self._lock, self._connect() as db:
            self._ensure(db, lab_id)
            cur = db.execute("UPDATE lab_progress SET status = 'in_progress', started_at = COALESCE(started_at, ?) "
                             "WHERE lab_id = ? AND status = 'not_started'", (now_iso(), lab_id))
            return cur.rowcount == 1

    def mark_reset(self, lab_id: str) -> None:
        with self._lock, self._connect() as db:
            self._ensure(db, lab_id)
            ts = now_iso()
            db.execute("UPDATE lab_progress SET last_reset_at = ?, resets = resets + 1, "
                       "started_at = COALESCE(started_at, ?), "
                       "status = CASE WHEN status = 'not_started' THEN 'in_progress' ELSE status END "
                       "WHERE lab_id = ?", (ts, ts, lab_id))

    def mark_solved(self, lab_id: str, evidence: str | None, solved_at: str | None = None,
                    generation: int | None = None) -> bool:
        """Record the first solve the validator reports for the lab's `generation`. Returns True when this call
        recorded it; a solve the learner has cleared (see progress_cleared) is never recorded again."""
        with self._lock, self._connect() as db:
            # The markers are read and the solve written in one write transaction. The dashboard runs in two processes
            # and self._lock covers only this one, so a "Clear progress" in the other process could otherwise commit
            # between the check and the write, and the write would put the cleared solve back.
            db.execute("BEGIN IMMEDIATE")
            if solve_was_cleared(cleared_markers(db), lab_id, generation, solved_at):
                return False
            self._ensure(db, lab_id)
            row = db.execute("SELECT status FROM lab_progress WHERE lab_id = ?", (lab_id,)).fetchone()
            if row["status"] == "solved":
                return False
            ts = solved_at or now_iso()
            db.execute("UPDATE lab_progress SET status = 'solved', solved_at = ?, solved_evidence = ?, "
                       "started_at = COALESCE(started_at, ?) WHERE lab_id = ?",
                       (ts, (evidence or "")[:500], ts, lab_id))
            db.execute("INSERT INTO activity (ts, lab_id, kind, detail) VALUES (?, ?, 'solved', ?)",
                       (now_iso(), lab_id, (evidence or "Completion condition met")[:500]))
            return True

    def forget_restarted_generations(self, generations: dict[str, int]) -> None:
        """Each lab's current generation, as the validator reports it. A cleared generation ahead of it belongs to a
        numbering the validator has started again (its data was removed): the time of that clear decides instead."""
        rows = [(gen, lab) for lab, gen in generations.items() if isinstance(gen, int)]
        if not rows:
            return
        with self._lock, self._connect() as db:
            db.executemany("UPDATE progress_cleared SET generation = NULL WHERE lab_id = ? AND generation > ?",
                           [(lab, gen) for gen, lab in rows])

    def reveal_hint(self, lab_id: str, total_hints: int) -> int:
        """Reveal the next hint; returns how many hints are now revealed."""
        with self._lock, self._connect() as db:
            self._ensure(db, lab_id)
            revealed = db.execute("SELECT hints_revealed FROM lab_progress WHERE lab_id = ?",
                                  (lab_id,)).fetchone()["hints_revealed"]
            if revealed < total_hints:
                revealed += 1
                ts = now_iso()
                db.execute("UPDATE lab_progress SET hints_revealed = ?, started_at = COALESCE(started_at, ?), "
                           "status = CASE WHEN status = 'not_started' THEN 'in_progress' ELSE status END "
                           "WHERE lab_id = ?", (revealed, ts, lab_id))
                db.execute("INSERT INTO activity (ts, lab_id, kind, detail) VALUES (?, ?, 'hint', ?)",
                           (ts, lab_id, f"Revealed hint {revealed} of {total_hints}"))
            return revealed

    def reset_progress(self, lab_id: str | None = None, cleared: dict[str, int | None] | None = None) -> None:
        """Clear one lab's progress (or all of it). `cleared` maps labs to the last generation whose solve this
        clears (the current one if the validator reports it solved, else the one before; None when unknown). The
        labs themselves are not touched."""
        ts = now_iso()
        with self._lock, self._connect() as db:
            if lab_id:
                db.execute("DELETE FROM lab_progress WHERE lab_id = ?", (lab_id,))
                db.execute("DELETE FROM activity WHERE lab_id = ?", (lab_id,))
                markers = {lab_id: (cleared or {}).get(lab_id)}
            else:
                db.execute("DELETE FROM lab_progress")
                db.execute("DELETE FROM activity")
                db.execute("DELETE FROM progress_cleared")
                markers = {"*": None, **(cleared or {})}
            db.executemany("INSERT OR REPLACE INTO progress_cleared (lab_id, generation, cleared_at) VALUES (?, ?, ?)",
                           [(lab, gen if isinstance(gen, int) else None, ts) for lab, gen in markers.items()])
            db.execute("INSERT INTO activity (ts, lab_id, kind, detail) VALUES (?, ?, 'progress-reset', ?)",
                       (ts, lab_id, "Progress cleared"))
