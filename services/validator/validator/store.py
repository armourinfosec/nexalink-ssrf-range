"""Validator state in SQLite (validator-data volume): labs, jobs, connections, activity, credentials, solves.

Times are UNIX timestamps (REAL); the API formats them as ISO 8601 UTC.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS lab_state (
    lab_id         TEXT PRIMARY KEY,
    mode           TEXT NOT NULL,
    generation     INTEGER NOT NULL DEFAULT 0,
    vals           TEXT,                        -- JSON {name: value}; NULL until first drawn
    needs_seed     INTEGER NOT NULL DEFAULT 1,
    last_reset_at  REAL,
    seeded_at      REAL,
    solved_at      REAL,
    evidence       TEXT,
    solved_job     TEXT,
    attempts       INTEGER NOT NULL DEFAULT 0,
    blocked        INTEGER NOT NULL DEFAULT 0,
    oracle_seen    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS jobs (
    job_id      TEXT PRIMARY KEY,
    worker      TEXT NOT NULL,
    lab         TEXT NOT NULL,
    generation  INTEGER NOT NULL,
    op          TEXT NOT NULL,
    mode        TEXT NOT NULL,
    trigger     TEXT NOT NULL DEFAULT '',
    started_at  REAL NOT NULL,
    ended_at    REAL,
    ok          INTEGER,
    error_kind  TEXT,
    inputs      TEXT NOT NULL DEFAULT '{}',
    outcome     TEXT NOT NULL DEFAULT 'attempt'
);
CREATE INDEX IF NOT EXISTS idx_jobs_worker ON jobs (worker, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_lab ON jobs (lab, started_at DESC);
CREATE TABLE IF NOT EXISTS fetches (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id      TEXT NOT NULL,
    at          REAL,
    client      TEXT,
    url         TEXT,
    host        TEXT,
    port        INTEGER,
    connected   TEXT,
    status      INTEGER,
    error       TEXT
);
CREATE INDEX IF NOT EXISTS idx_fetches_job ON fetches (job_id);
CREATE TABLE IF NOT EXISTS activity (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    lab_id      TEXT NOT NULL,
    generation  INTEGER NOT NULL,
    at          REAL NOT NULL,
    op          TEXT NOT NULL DEFAULT '',
    mode        TEXT NOT NULL DEFAULT '',
    outcome     TEXT NOT NULL,
    summary     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_activity_lab ON activity (lab_id, id DESC);
CREATE TABLE IF NOT EXISTS credentials (
    access_key_id TEXT PRIMARY KEY,
    secret        TEXT NOT NULL,
    token         TEXT NOT NULL,
    lab           TEXT,
    bucket        TEXT,
    worker        TEXT NOT NULL,
    job_id        TEXT,
    generation    INTEGER NOT NULL DEFAULT 0,
    expires       REAL NOT NULL,
    revoked       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_credentials_token ON credentials (token);
CREATE TABLE IF NOT EXISTS solves (
    seq   INTEGER PRIMARY KEY AUTOINCREMENT,
    lab   TEXT NOT NULL,
    at    REAL NOT NULL
);
"""

_LAB_COLUMNS = {"mode", "generation", "vals", "needs_seed", "last_reset_at", "seeded_at", "solved_at", "evidence",
                "solved_job", "attempts", "blocked", "oracle_seen"}


def iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    def __init__(self, path: str | Path, keep_jobs: int = 4000):
        self.path = Path(path)
        self.keep_jobs = keep_jobs
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self._local = threading.local()
        self._conns: list[tuple[threading.Thread, sqlite3.Connection]] = []
        with self.db() as db:
            db.executescript(SCHEMA)

    def db(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=15, isolation_level=None, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
            with self.lock:
                # Every HTTP request runs on a new thread: close the connections of threads that have ended, or
                # their open files pile up until SQLite can no longer open the database.
                kept = []
                for thread, other in self._conns:
                    if thread.is_alive():
                        kept.append((thread, other))
                    else:
                        other.close()
                kept.append((threading.current_thread(), conn))
                self._conns = kept
        return _Tx(conn, self.lock)

    def close(self) -> None:
        with self.lock:
            for _thread, conn in self._conns:
                conn.close()
            self._conns.clear()
        self._local = threading.local()

    # -- lab state -------------------------------------------------------------------------------------------------
    @staticmethod
    def _decode(row) -> dict:
        data = dict(row)
        data["vals"] = json.loads(data["vals"]) if data["vals"] else None
        data["needs_seed"] = bool(data["needs_seed"])
        data["oracle_seen"] = bool(data["oracle_seen"])
        data["solved"] = data["solved_at"] is not None
        return data

    def create(self, lab_id: str, mode: str) -> None:
        with self.db() as db:
            db.execute("INSERT OR IGNORE INTO lab_state (lab_id, mode) VALUES (?, ?)", (lab_id, mode))

    def get(self, lab_id: str) -> dict:
        with self.db() as db:
            row = db.execute("SELECT * FROM lab_state WHERE lab_id = ?", (lab_id,)).fetchone()
        if row is None:
            raise KeyError(lab_id)
        return self._decode(row)

    def all(self) -> dict[str, dict]:
        with self.db() as db:
            rows = db.execute("SELECT * FROM lab_state").fetchall()
        return {row["lab_id"]: self._decode(row) for row in rows}

    def update(self, lab_id: str, **fields) -> None:
        unknown = set(fields) - _LAB_COLUMNS
        if unknown:
            raise KeyError(f"unknown columns {sorted(unknown)}")
        if not fields:
            return
        values = []
        for key, value in fields.items():
            if key == "vals" and value is not None:
                value = json.dumps(value, sort_keys=True)
            elif isinstance(value, bool):
                value = int(value)
            values.append(value)
        cols = ", ".join(f"{k} = ?" for k in fields)
        with self.db() as db:
            db.execute(f"UPDATE lab_state SET {cols} WHERE lab_id = ?", (*values, lab_id))

    def increment(self, lab_id: str, **deltas: int) -> None:
        deltas = {k: int(v) for k, v in deltas.items() if v}
        if not deltas:
            return
        cols = ", ".join(f"{k} = {k} + ?" for k in deltas)
        with self.db() as db:
            db.execute(f"UPDATE lab_state SET {cols} WHERE lab_id = ?", (*deltas.values(), lab_id))

    def rotate(self, lab_id: str, values: dict, now: float) -> int:
        """New per-reset values: next generation, unsolved, counters cleared."""
        with self.db() as db:
            db.execute("UPDATE lab_state SET vals = ?, generation = generation + 1, needs_seed = 1, "
                       "last_reset_at = ?, solved_at = NULL, evidence = NULL, solved_job = NULL, attempts = 0, "
                       "blocked = 0, oracle_seen = 0 WHERE lab_id = ?", (json.dumps(values, sort_keys=True), now, lab_id))
            row = db.execute("SELECT generation FROM lab_state WHERE lab_id = ?", (lab_id,)).fetchone()
            db.execute("UPDATE credentials SET revoked = 1 WHERE lab = ?", (lab_id,))
        return int(row["generation"])

    def mark_solved(self, lab_id: str, at: float, evidence: str, job_id: str | None) -> bool:
        with self.db() as db:
            cur = db.execute("UPDATE lab_state SET solved_at = ?, evidence = ?, solved_job = ? "
                             "WHERE lab_id = ? AND solved_at IS NULL", (at, evidence, job_id, lab_id))
            if cur.rowcount:
                db.execute("INSERT INTO solves (lab, at) VALUES (?, ?)", (lab_id, at))
                return True
        return False

    def solves_since(self, seq: int) -> tuple[list[dict], int]:
        with self.db() as db:
            rows = db.execute("SELECT * FROM solves WHERE seq > ? ORDER BY seq LIMIT 200", (seq,)).fetchall()
            last = db.execute("SELECT COALESCE(MAX(seq), 0) AS s FROM solves").fetchone()["s"]
        return [dict(r) for r in rows], int(last)

    # -- jobs ------------------------------------------------------------------------------------------------------
    def job_start(self, job: dict) -> None:
        with self.db() as db:
            db.execute("INSERT OR REPLACE INTO jobs (job_id, worker, lab, generation, op, mode, trigger, started_at, "
                       "inputs) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (job["job_id"], job["worker"], job["lab"], job["generation"], job["op"], job["mode"],
                        job.get("trigger", ""), job["started_at"], json.dumps(job.get("inputs") or {})[:65536]))

    def job_end(self, job_id: str, ended_at: float, ok: bool, error_kind) -> None:
        with self.db() as db:
            db.execute("UPDATE jobs SET ended_at = ?, ok = ?, error_kind = ? WHERE job_id = ?",
                       (ended_at, int(bool(ok)), error_kind, job_id))

    def job(self, job_id: str) -> dict | None:
        with self.db() as db:
            row = db.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        return dict(row) if row else None

    def set_job_outcome(self, job_id: str, outcome: str) -> None:
        with self.db() as db:
            db.execute("UPDATE jobs SET outcome = ? WHERE job_id = ?", (outcome, job_id))

    def job_at(self, worker: str, at: float, grace: float) -> dict | None:
        """The job of a worker whose window contains `at` (jobs are serialised per worker)."""
        with self.db() as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE worker = ? AND started_at <= ? AND "
                "(COALESCE(ended_at, started_at + ?) + 0.25) >= ? ORDER BY started_at DESC LIMIT 1",
                (worker, at + 0.05, grace, at)).fetchone()
        return dict(row) if row else None

    def add_fetch(self, job_id: str, f: dict) -> None:
        with self.db() as db:
            db.execute("INSERT INTO fetches (job_id, at, client, url, host, port, connected, status, error) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (job_id, f.get("at"), str(f.get("client") or "")[:40], str(f.get("url") or "")[:2048],
                        str(f.get("host") or "")[:255], _int(f.get("port")), str(f.get("connected") or "")[:64] or None,
                        _int(f.get("status")), str(f.get("error") or "")[:120] or None))

    def fetches(self, job_id: str) -> list[dict]:
        with self.db() as db:
            return [dict(r) for r in db.execute("SELECT * FROM fetches WHERE job_id = ? ORDER BY id", (job_id,))]

    def prune(self) -> None:
        with self.db() as db:
            cutoff = db.execute("SELECT started_at FROM jobs ORDER BY started_at DESC LIMIT 1 OFFSET ?",
                                (self.keep_jobs,)).fetchone()
            if cutoff:
                db.execute("DELETE FROM fetches WHERE job_id IN (SELECT job_id FROM jobs WHERE started_at < ?)",
                           (cutoff["started_at"],))
                db.execute("DELETE FROM jobs WHERE started_at < ?", (cutoff["started_at"],))
            db.execute("DELETE FROM activity WHERE id NOT IN (SELECT id FROM activity ORDER BY id DESC LIMIT 8000)")
            db.execute("DELETE FROM credentials WHERE expires < strftime('%s','now') - 86400")

    # -- activity --------------------------------------------------------------------------------------------------
    def add_activity(self, lab_id: str, generation: int, at: float, op: str, mode: str, outcome: str,
                     summary: str) -> None:
        with self.db() as db:
            db.execute("INSERT INTO activity (lab_id, generation, at, op, mode, outcome, summary) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)", (lab_id, generation, at, op, mode, outcome, summary[:400]))

    def activity(self, lab_id: str, limit: int = 30) -> list[dict]:
        with self.db() as db:
            rows = db.execute("SELECT * FROM activity WHERE lab_id = ? ORDER BY id DESC LIMIT ?",
                              (lab_id, limit)).fetchall()
        return [{"at": iso(r["at"]), "op": r["op"], "mode": r["mode"], "outcome": r["outcome"],
                 "summary": r["summary"], "generation": r["generation"]} for r in rows]

    def clear_activity(self, lab_id: str) -> None:
        with self.db() as db:
            db.execute("DELETE FROM activity WHERE lab_id = ?", (lab_id,))

    # -- credentials -----------------------------------------------------------------------------------------------
    def add_credentials(self, rec: dict) -> None:
        with self.db() as db:
            db.execute("INSERT INTO credentials (access_key_id, secret, token, lab, bucket, worker, job_id, generation, "
                       "expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (rec["access_key_id"], rec["secret"], rec["token"], rec.get("lab"), rec.get("bucket"),
                        rec["worker"], rec.get("job_id"), rec.get("generation", 0), rec["expires"]))

    def credentials(self, access_key_id: str) -> dict | None:
        with self.db() as db:
            row = db.execute("SELECT * FROM credentials WHERE access_key_id = ?", (access_key_id,)).fetchone()
        return dict(row) if row else None

    def credentials_by_token(self, token: str) -> dict | None:
        with self.db() as db:
            row = db.execute("SELECT * FROM credentials WHERE token = ?", (token,)).fetchone()
        return dict(row) if row else None


class _Tx:
    """`with store.db() as db:` serialises writers in-process and commits (autocommit connection)."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock):
        self.conn = conn
        self.lock = lock

    def __enter__(self) -> sqlite3.Connection:
        self.lock.acquire()
        return self.conn

    def __exit__(self, *exc) -> None:
        self.lock.release()


def _int(v):
    try:
        return int(v) if v is not None and v != "" else None
    except (TypeError, ValueError):
        return None
