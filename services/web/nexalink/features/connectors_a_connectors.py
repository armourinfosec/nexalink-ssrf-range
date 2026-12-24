"""Connectors: Test connection, Import schema from URL and OAuth Discover provider (the connectors service runs them)."""
from __future__ import annotations

import json

from flask import Blueprint, g, render_template, request

from nexalink import db
from nexalink.auth import role_required
from nexalink.rpc import RpcError, op
from nexalink.views._util import audit, now_iso, scoped

bp = Blueprint("connectors_a_connectors", __name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS connector_schemas (
    connector_id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, source_url TEXT NOT NULL, title TEXT DEFAULT '',
    kind TEXT DEFAULT 'schema', fields TEXT NOT NULL DEFAULT '[]', imported_at TEXT NOT NULL);
"""
DATASETS = {"connectors": ["connector_schemas"]}

_SEEDED = [
    (1, 1, "http://hooks.acmecrm.example/api/v3/schema/contacts.json", "Contact", "schema",
     [{"name": "email", "type": "string (email)", "required": True}, {"name": "first_name", "type": "string", "required": False},
      {"name": "last_name", "type": "string", "required": False}, {"name": "company", "type": "string", "required": False},
      {"name": "lifecycle_stage", "type": "string", "required": False}, {"name": "updated_at", "type": "string (date-time)",
                                                                           "required": False}], "2026-12-22T09:00:00Z"),
    (3, 1, "http://files.partnerdrive.example/api/v1/schema/files.json", "File", "schema",
     [{"name": "id", "type": "string", "required": True}, {"name": "name", "type": "string", "required": True},
      {"name": "size", "type": "integer", "required": False}, {"name": "shared_link", "type": "string (uri)",
                                                                "required": False}], "2026-12-18T09:00:00Z"),
]


def seed(conn, dataset):
    if dataset == "connectors":
        conn.executemany("INSERT INTO connector_schemas (connector_id, workspace_id, source_url, title, kind, fields, "
                         "imported_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                         [(c, w, u, t, k, json.dumps(f), at) for c, w, u, t, k, f, at in _SEEDED])


def call(operation: str, params: dict) -> dict:
    try:
        return op("connectors", operation, params, trigger="interactive")
    except RpcError as exc:
        return {"ok": False, "error": exc.message, "error_kind": exc.kind}


def _render(c: dict, tab: str, result: dict):
    g.connectors_a_result = {"connector_id": c["id"], "tab": tab, **result}
    return render_template("integrations/connector.html", c=c, tab=tab)


@bp.post("/integrations/connectors/<int:connector_id>/test")
@role_required("owner", "admin", "member")
def test_connection(connector_id):
    c = scoped("connectors", connector_id)
    base_url = request.form.get("base_url", "").strip()
    res = call("connectors.test", {"connector_id": c["id"], "base_url": base_url})
    db.execute("UPDATE connectors SET status = ?, last_tested_at = ? WHERE id = ?",
               ("connected" if res.get("ok") else "failed", now_iso(), c["id"]))
    audit("connector.tested", c["name"])
    c = dict(scoped("connectors", connector_id), base_url=base_url)
    return _render(c, "connection", res)


@bp.post("/integrations/connectors/<int:connector_id>/schema")
@role_required("owner", "admin", "member")
def import_schema(connector_id):
    c = scoped("connectors", connector_id)
    schema_url = request.form.get("schema_url", "").strip()
    res = call("connectors.schema_import", {"connector_id": c["id"], "schema_url": schema_url})
    out = res.get("result") or {}
    if res.get("ok") and out.get("imported"):
        db.execute("INSERT OR REPLACE INTO connector_schemas (connector_id, workspace_id, source_url, title, kind, "
                   "fields, imported_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (c["id"], c["workspace_id"], schema_url[:2048], str(out.get("title") or "")[:120],
                    str(out.get("kind") or "schema"), json.dumps(out.get("fields") or []), now_iso()))
        db.execute("UPDATE connectors SET schema_url = ? WHERE id = ?", (schema_url[:2048], c["id"]))
        audit("connector.schema_imported", c["name"])
    c = dict(scoped("connectors", connector_id), schema_url=schema_url)
    return _render(c, "schema", res)


@bp.post("/integrations/connectors/<int:connector_id>/discover")
@role_required("owner", "admin", "member")
def discover(connector_id):
    c = scoped("connectors", connector_id)
    issuer_url = request.form.get("issuer_url", "").strip()
    res = call("connectors.oauth_discover", {"connector_id": c["id"], "issuer_url": issuer_url})
    out = res.get("result") or {}
    if res.get("ok") and out.get("valid"):
        db.execute("UPDATE connectors SET issuer_url = ?, status = 'connected', last_tested_at = ? WHERE id = ?",
                   (issuer_url[:2048], now_iso(), c["id"]))
        audit("connector.provider_discovered", c["name"])
    c = dict(scoped("connectors", connector_id), issuer_url=issuer_url)
    return _render(c, "auth", res)


def _panel(c=None, tab=None, **page):
    if c is None:
        return False
    result = g.get("connectors_a_result")
    if result and (result.get("connector_id") != c["id"] or result.get("tab") != tab):
        result = None
    schema = None
    if tab == "schema":
        schema = db.one("SELECT * FROM connector_schemas WHERE connector_id = ?", (c["id"],))
        if schema:
            schema["field_list"] = db.loads(schema["fields"], []) or []
    if result is None and schema is None:
        return False
    return {"result": result, "schema": schema}


PANELS = [("connectors.detail", "features/connectors/a/connector_panel.html", _panel)]
