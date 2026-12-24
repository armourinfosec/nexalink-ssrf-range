"""Members imported from a CSV file (Admin → Members → Import CSV, with an optional avatar_url column) and the
weekly digest preview (Admin → Weekly digest), which the media service builds with the new members' avatars
inlined."""
from __future__ import annotations

import csv
import io
from datetime import datetime, timezone

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .. import db, rpc
from ..auth import role_required
from ..views._util import audit, now_iso, ws_id

bp = Blueprint("media_digest", __name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS media_member_imports (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL,
    role TEXT NOT NULL, avatar_url TEXT DEFAULT '', imported_by INTEGER, created_at TEXT NOT NULL);
"""
DATASETS = {"media_members": ["media_member_imports"]}
IMPORT_ROLES = ("admin", "member", "viewer")
MAX_ROWS = 200
MAX_BYTES = 65536


def seed(conn, dataset):
    """No imported members in the seed data."""


def _members_context(**page):
    rows = db.query("SELECT * FROM media_member_imports WHERE workspace_id = ? ORDER BY id", (g.workspace["id"],))
    return {"imported_members": rows}


PANELS = [("admin.members", "features/media/imported_members.html", _members_context)]


@bp.post("/admin/members/import")
@role_required("owner", "admin")
def import_members():
    upload = request.files.get("file")
    raw = upload.read(MAX_BYTES + 1) if upload else b""
    if not raw:
        flash("Choose a CSV file to import.", "error")
        return redirect(url_for("admin.members"))
    if len(raw) > MAX_BYTES:
        flash("The CSV file is larger than 64 KB.", "error")
        return redirect(url_for("admin.members"))
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        flash("The CSV file must be UTF-8.", "error")
        return redirect(url_for("admin.members"))
    reader = csv.DictReader(io.StringIO(text))
    fields = {(f or "").strip().lower() for f in reader.fieldnames or []}
    if not {"name", "email"} <= fields:
        flash("The CSV needs the columns name and email (role and avatar_url are optional).", "error")
        return redirect(url_for("admin.members"))
    known = {r["email"] for r in db.query("SELECT email FROM media_member_imports WHERE workspace_id = ?", (ws_id(),))}
    known |= {r["email"].lower() for r in db.query(
        "SELECT u.email FROM users u JOIN memberships m ON m.user_id = u.id WHERE m.workspace_id = ?", (ws_id(),))}
    added, skipped = 0, 0
    for i, row in enumerate(reader):
        if i >= MAX_ROWS:
            break
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items() if isinstance(v, str)}
        name, email = row.get("name", ""), row.get("email", "").lower()
        role = (row.get("role") or "member").lower()
        if not (2 <= len(name) <= 80) or "@" not in email or len(email) > 120 or role not in IMPORT_ROLES \
                or email in known:
            skipped += 1
            continue
        known.add(email)
        db.execute("INSERT INTO media_member_imports (workspace_id, name, email, role, avatar_url, imported_by, "
                   "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (ws_id(), name, email, role, row.get("avatar_url", "")[:2048], g.user["id"], now_iso()))
        added += 1
    audit("members.imported", f"{added} imported, {skipped} skipped")
    flash(f"Imported {added} member{'s' if added != 1 else ''}" + (f", skipped {skipped}." if skipped else "."))
    return redirect(url_for("admin.members"))


@bp.post("/admin/members/import/clear")
@role_required("owner", "admin")
def clear_imports():
    db.execute("DELETE FROM media_member_imports WHERE workspace_id = ?", (ws_id(),))
    flash("Imported members removed.")
    return redirect(url_for("admin.members"))


@bp.post("/admin/digest/preview")
@role_required("owner", "admin")
def digest_preview():
    members = [{"name": r["name"], "email": r["email"], "role": r["role"], "avatar_url": r["avatar_url"]}
               for r in db.query("SELECT * FROM media_member_imports WHERE workspace_id = ? ORDER BY id LIMIT 25",
                                 (ws_id(),))]
    stats = {"links": db.scalar("SELECT COUNT(*) FROM links WHERE workspace_id = ?", (ws_id(),)) or 0,
             "collections": db.scalar("SELECT COUNT(*) FROM collections WHERE workspace_id = ?", (ws_id(),)) or 0}
    week = datetime.now(timezone.utc).strftime("%G-W%V")
    params = {"workspace": g.workspace["name"], "week": week, "members": members, "stats": stats}
    try:
        reply = rpc.op("media", "digest.preview", params)
    except rpc.RpcError as exc:
        flash(exc.message, "error")
        return redirect(url_for("admin.digest"))
    if not reply.get("ok"):
        flash("The preview could not be built: " + (reply.get("error") or "We couldn't fetch that URL."), "error")
        return redirect(url_for("admin.digest"))
    result = reply.get("result") or {}
    return render_template("features/media/digest_preview.html", html=result.get("html", ""), week=week,
                           members=result.get("members", 0), inlined=result.get("inlined", 0))
