"""Data imports and scheduled sync."""
from __future__ import annotations

from flask import Blueprint, render_template

from .. import db
from ..auth import login_required
from ._util import scoped, users_by_id, ws_id

bp = Blueprint("data", __name__)


@bp.get("/data/imports")
@login_required
def imports():
    rows = db.query("SELECT * FROM imports WHERE workspace_id = ? ORDER BY created_at DESC, id DESC", (ws_id(),))
    return render_template("data/imports.html", imports=rows, people=users_by_id())


@bp.get("/data/imports/<int:import_id>")
@login_required
def import_detail(import_id):
    imp = scoped("imports", import_id)
    rows = [db.loads(r["data"], {}) for r in db.query("SELECT data FROM import_rows WHERE import_id = ? ORDER BY id "
                                                      "LIMIT 200", (import_id,))]
    columns: list[str] = []
    for r in rows:
        for k in (r if isinstance(r, dict) else {}):
            if k not in columns:
                columns.append(k)
    return render_template("data/import.html", imp=imp, rows=rows, columns=columns[:8])


@bp.get("/data/sync")
@login_required
def sync():
    rows = db.query("SELECT * FROM sync_sources WHERE workspace_id = ? ORDER BY id", (ws_id(),))
    return render_template("data/sync.html", sources=rows)


@bp.get("/data/sync/sources/<int:source_id>")
@login_required
def sync_source(source_id):
    return render_template("data/sync_source.html", source=scoped("sync_sources", source_id))
