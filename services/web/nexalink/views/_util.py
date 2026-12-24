"""Helpers shared by the core page views."""
from __future__ import annotations

from datetime import datetime, timezone

from flask import abort, g

from .. import db


def ws_id() -> int:
    return g.workspace["id"]


def scoped(table: str, row_id: int) -> dict:
    """A row of the current workspace, or 404."""
    row = db.one(f"SELECT * FROM {table} WHERE id = ? AND workspace_id = ?", (row_id, ws_id()))
    if row is None:
        abort(404)
    return row


def audit(action: str, detail: str = "") -> None:
    from flask import request
    db.execute("INSERT INTO audit_events (workspace_id, user_id, action, detail, ip, at) VALUES (?, ?, ?, ?, ?, ?)",
               (ws_id(), g.user["id"], action, detail[:300], request.remote_addr or "", now_iso()))


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def users_by_id() -> dict:
    return {u["id"]: u for u in db.query("SELECT id, username, name FROM users")}
