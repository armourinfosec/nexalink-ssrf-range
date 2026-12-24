"""Helpers the imports feature modules share: calling the imports service and saving what it returned."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

from flask import g

from .. import db, rpc

WORKER = "imports"
UNAVAILABLE = "The import service is busy. Try again in a moment."
SCHEDULES = ("hourly", "daily", "weekly")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(operation: str, params: dict) -> dict:
    """A lab-routed operation on the imports service: {ok, result | error, error_kind, detail}."""
    try:
        return rpc.op(WORKER, operation, params)
    except rpc.RpcError as exc:
        return {"ok": False, "error": exc.message or UNAVAILABLE, "error_kind": "unavailable"}


def baseline(operation: str, params: dict) -> dict:
    try:
        return rpc.baseline(WORKER, operation, params, trigger="interactive")
    except rpc.RpcError as exc:
        return {"ok": False, "error": exc.message or UNAVAILABLE, "error_kind": "unavailable"}


def excerpt_of(resp: dict) -> str:
    return str((resp.get("detail") or {}).get("excerpt") or "")


def name_from_url(url: str, fallback: str) -> str:
    try:
        path = urlsplit(url).path
    except ValueError:
        path = ""
    tail = unquote(path.rstrip("/").rsplit("/", 1)[-1]) if path else ""
    tail = re.sub(r"[^\w .,()-]+", "", tail).strip()
    return (tail or fallback)[:80]


def save_import(kind: str, name: str, url: str, doc: dict) -> int:
    ws = g.workspace["id"]
    rows = list(doc.get("rows") or [])
    with db.transaction() as conn:
        import_id = conn.execute(
            "INSERT INTO imports (workspace_id, kind, name, source_url, status, row_count, created_by, created_at) "
            "VALUES (?, ?, ?, ?, 'completed', ?, ?, ?)",
            (ws, kind, name[:80], url[:2048], int(doc.get("row_count") or len(rows)), g.user["id"],
             now_iso())).lastrowid
        conn.executemany("INSERT INTO import_rows (import_id, data) VALUES (?, ?)",
                         [(import_id, json.dumps(r, ensure_ascii=False)) for r in rows[:200]])
    return import_id


def save_sync_source(name: str, url: str, schedule: str, preview: str, status: str = "ok") -> int:
    schedule = schedule if schedule in SCHEDULES else "daily"
    return db.execute(
        "INSERT INTO sync_sources (workspace_id, name, source_url, schedule, last_run_at, last_status, preview, "
        "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (g.workspace["id"], name[:80], url[:2048], schedule, now_iso(), status, preview, now_iso()))


def import_view(import_id: int | None, kind: str, name: str, doc: dict) -> dict:
    return {"id": import_id, "name": name, "format": kind, "status": "completed" if import_id else "empty",
            "row_count": int(doc.get("row_count") or 0)}
