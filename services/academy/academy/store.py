"""Progress (SQLite): lab status, solve dates, revealed hints and an activity log.

Progress belongs to the learner and survives environment resets; only "Reset all progress" clears it.
"""
from __future__ import annotations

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
EMPTY = {"status": "not_started", "started_at": None, "solved_at": None, "solved_evidence": None,
         "last_reset_at": None, "resets": 0, "hints_revealed": 0}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ProgressStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as db:
            db.executescript(SCHEMA)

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

    def mark_solved(self, lab_id: str, evidence: str | None, solved_at: str | None = None) -> bool:
        """Record the first solve the validator reports. Returns True when this call recorded it."""
        with self._lock, self._connect() as db:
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

    def reset_progress(self, lab_id: str | None = None) -> None:
        with self._lock, self._connect() as db:
            if lab_id:
                db.execute("DELETE FROM lab_progress WHERE lab_id = ?", (lab_id,))
                db.execute("DELETE FROM activity WHERE lab_id = ?", (lab_id,))
            else:
                db.execute("DELETE FROM lab_progress")
                db.execute("DELETE FROM activity")
            db.execute("INSERT INTO activity (ts, lab_id, kind, detail) VALUES (?, ?, 'progress-reset', ?)",
                       (now_iso(), lab_id, "Progress cleared"))
