"""SQLite access (web-data volume). One connection per request thread, autocommit, explicit transactions."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager

from flask import current_app, g


def connect(path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=20, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=20000")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _row(row):
    return dict(row) if row is not None else None


def query(sql: str, args=()) -> list[dict]:
    return [dict(r) for r in get_db().execute(sql, args).fetchall()]


def one(sql: str, args=()) -> dict | None:
    return _row(get_db().execute(sql, args).fetchone())


def scalar(sql: str, args=()):
    row = get_db().execute(sql, args).fetchone()
    return row[0] if row is not None else None


def execute(sql: str, args=()) -> int:
    cur = get_db().execute(sql, args)
    return cur.lastrowid


@contextmanager
def transaction(db: sqlite3.Connection | None = None):
    db = db or get_db()
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
    except BaseException:
        db.execute("ROLLBACK")
        raise
    db.execute("COMMIT")


def insert_rows(db: sqlite3.Connection, table: str, rows: list[dict]) -> None:
    for row in rows:
        cols = list(row)
        values = [json.dumps(v) if isinstance(v, (dict, list)) else v for v in row.values()]
        db.execute(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})", values)


def loads(value, default=None):
    if value in (None, ""):
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default
