"""Exports shared by the export features: rendered files, the export detail page and downloads (UI and API), the
API PDF branding, stored document templates and logo renders. The rendering itself runs in the export service."""
from __future__ import annotations

import base64
import json
import re

from flask import Blueprint, Response, abort, g, render_template, request

from .. import db, ratelimit, rpc
from ..api.rest import ApiError, rest_route
from ..auth import login_required
from ..views._util import now_iso, users_by_id, ws_id

bp = Blueprint("export_common", __name__)
WORKER = "export"

SCHEMA = """
CREATE TABLE IF NOT EXISTS export_files (
    export_id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, filename TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT '', data BLOB, details TEXT DEFAULT '{}', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS export_pdf_branding (
    workspace_id INTEGER PRIMARY KEY, footer_html TEXT DEFAULT '', updated_at TEXT);
CREATE TABLE IF NOT EXISTS document_templates (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, origin TEXT NOT NULL,
    template TEXT NOT NULL, created_by INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS logo_renders (
    workspace_id INTEGER PRIMARY KEY, sizes TEXT DEFAULT '{}', updated_at TEXT);
"""
DATASETS = {"exports": ["export_files", "document_templates"], "branding": ["export_pdf_branding", "logo_renders"]}
CAPTURE_LIMIT_KEY = "export.capture"


def seed(conn, dataset: str) -> None:
    if dataset == "branding":
        # the API's PDF footer starts as the plain text of each workspace's report footer
        for row in conn.execute("SELECT workspace_id, footer_html, updated_at FROM branding").fetchall():
            conn.execute("INSERT OR REPLACE INTO export_pdf_branding (workspace_id, footer_html, updated_at) "
                         "VALUES (?, ?, ?)", (row[0], row[1] or "", row[2]))
    if dataset == "exports":
        ratelimit.reset(CAPTURE_LIMIT_KEY)


# -- running an export ------------------------------------------------------------------------------------------------
def run_op(operation: str, params: dict, trigger: str = "interactive", actor: dict | None = None) -> dict:
    """{ok, result | error, error_kind} from the export service; a service that does not answer is an error too."""
    try:
        res = rpc.op(WORKER, operation, params, trigger=trigger, actor=actor)
    except rpc.RpcError as exc:
        return {"ok": False, "error": exc.message, "error_kind": exc.kind}
    if not res.get("ok"):
        res.setdefault("error", "Something went wrong. Try again later.")
    return res


def collection_rows(collection_id: int, workspace_id: int) -> list[dict]:
    """A collection's links with their cached preview columns (what an export can select from). description_html
    is the description markup as the publisher's page declared it, kept with the preview."""
    return db.query(
        "SELECT l.id, l.url, l.title, l.description, l.site_name, l.notes, l.created_at, "
        "COALESCE(NULLIF(p.description_html, ''), p.description, '') AS description_html, "
        "p.image_url AS preview_image_url, p.content_type AS preview_content_type, "
        "p.status AS preview_status, p.fetched_at AS preview_fetched_at "
        "FROM links l LEFT JOIN link_previews p ON p.link_id = l.id "
        "WHERE l.collection_id = ? AND l.workspace_id = ? ORDER BY l.id", (collection_id, workspace_id))


def collection_for(collection_id: int, workspace_id: int) -> dict | None:
    return db.one("SELECT id, name, slug, description FROM collections WHERE id = ? AND workspace_id = ?",
                  (collection_id, workspace_id))


def branding_for(workspace_id: int) -> dict:
    row = db.one("SELECT report_title, accent, header_html, footer_html FROM branding WHERE workspace_id = ?",
                 (workspace_id,)) or {}
    return {k: row.get(k) or "" for k in ("report_title", "accent", "header_html", "footer_html")}


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "export").lower()).strip("-")[:60] or "export"


def new_export(kind: str, title: str, source: str = "", status: str = "queued", content_type: str = "") -> int:
    return db.execute("INSERT INTO exports (workspace_id, kind, title, source, status, size_bytes, file, content_type, "
                      "created_by, created_at) VALUES (?, ?, ?, ?, ?, 0, '', ?, ?, ?)",
                      (ws_id(), kind, title[:200], source[:200], status, content_type, g.user["id"], now_iso()))


def finish_export(export_id: int, workspace_id: int, res: dict, filename: str, content_type: str,
                  binary_key: str = "pdf_b64", details: dict | None = None) -> dict:
    """Store what the export service returned (or why it failed). Returns the details kept for the export."""
    result = res.get("result") or {}
    info = dict(details or {})
    data = None
    if res.get("ok"):
        raw = result.get(binary_key) or ""
        data = base64.b64decode(raw) if raw else b""
        for key in ("pages", "attachments", "callback", "width", "height", "title"):
            if key in result:
                info[key] = result[key]
        status = "ready"
    else:
        info["error"] = res.get("error") or "The export failed."
        status = "failed"
    db.execute("INSERT OR REPLACE INTO export_files (export_id, workspace_id, filename, content_type, data, details, "
               "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
               (export_id, workspace_id, filename, content_type, data, json.dumps(info), now_iso()))
    db.execute("UPDATE exports SET status = ?, size_bytes = ?, content_type = ?, file = ? WHERE id = ?",
               (status, len(data or b""), content_type, filename if data is not None else "", export_id))
    return dict(info, status=status)


def export_record(export_id: int, workspace_id: int) -> dict | None:
    row = db.one("SELECT * FROM exports WHERE id = ? AND workspace_id = ?", (export_id, workspace_id))
    if row is None:
        return None
    f = db.one("SELECT filename, content_type, details, data IS NOT NULL AS has_file FROM export_files "
               "WHERE export_id = ?", (export_id,)) or {}
    row["details"] = db.loads(f.get("details"), {}) or {}
    row["filename"] = f.get("filename") or ""
    row["has_file"] = bool(f.get("has_file"))
    return row


def api_view(row: dict) -> dict:
    d = row.get("details") or {}
    out = {"id": row["id"], "kind": row["kind"], "title": row["title"], "status": row["status"],
           "size_bytes": row["size_bytes"], "created_at": row["created_at"]}
    for key in ("pages", "attachments", "callback"):
        if key in d:
            out[key] = d[key]
    if d.get("error"):
        out["error"] = d["error"]
    if row.get("has_file"):
        out["download_url"] = f"/api/v2/exports/{row['id']}/download"
    return out


def _file_response(export_id: int, workspace_id: int):
    f = db.one("SELECT filename, content_type, data FROM export_files WHERE export_id = ? AND workspace_id = ?",
               (export_id, workspace_id))
    if f is None or f["data"] is None:
        return None
    return Response(bytes(f["data"]), content_type=f["content_type"] or "application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{f["filename"] or "export"}"',
                             "Cache-Control": "private, no-store"})


# -- pages ------------------------------------------------------------------------------------------------------------
@bp.get("/exports/<int:export_id>")
@login_required
def detail(export_id):
    row = export_record(export_id, ws_id())
    if row is None:
        abort(404)
    image = None
    if row["kind"] == "screenshot" and row["has_file"]:
        f = db.one("SELECT data FROM export_files WHERE export_id = ?", (export_id,))
        image = "data:image/png;base64," + base64.b64encode(bytes(f["data"])).decode() if f and f["data"] else None
    return render_template("features/export/detail.html", export=row, image=image, people=users_by_id())


@bp.get("/exports/<int:export_id>/download")
@login_required
def download(export_id):
    resp = _file_response(export_id, ws_id())
    if resp is None:
        abort(404)
    return resp


@rest_route("/api/v2/exports/<int:export_id>", methods=["GET"])
def api_export(export_id):
    """An export and its status"""
    row = export_record(export_id, g.workspace["id"])
    if row is None:
        raise ApiError(404, "Export not found.", "not_found")
    return api_view(row)


@rest_route("/api/v2/exports/<int:export_id>/download", methods=["GET"],
            openapi={"summary": "Download a finished export",
                     "responses": {"200": {"description": "The file (PDF or PNG)"}}})
def api_download(export_id):
    resp = _file_response(export_id, g.workspace["id"])
    if resp is None:
        raise ApiError(404, "The export has no file yet.", "not_ready")
    return resp


def _exports_panel(**page):
    rows = db.query("SELECT e.id, e.title, e.kind, e.status, e.created_at FROM exports e JOIN export_files f "
                    "ON f.export_id = e.id WHERE e.workspace_id = ? ORDER BY e.id DESC LIMIT 8", (ws_id(),))
    return {"recent_files": rows, "collections": page.get("collections") or []}


PANELS = [("exports.index", "features/export/exports_panel.html", _exports_panel)]


def wants_json() -> bool:
    return "application/json" in (request.headers.get("Accept") or "")
