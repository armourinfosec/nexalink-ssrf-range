"""Exports (PDF, screenshots) and HTML reports."""
from __future__ import annotations

from flask import Blueprint, render_template

from .. import db
from ..auth import login_required, role_required
from ._util import users_by_id, ws_id

bp = Blueprint("exports", __name__)


@bp.get("/exports")
@login_required
def index():
    rows = db.query("SELECT * FROM exports WHERE workspace_id = ? ORDER BY created_at DESC, id DESC", (ws_id(),))
    collections = db.query("SELECT * FROM collections WHERE workspace_id = ? ORDER BY name", (ws_id(),))
    return render_template("exports/list.html", exports=rows, people=users_by_id(), collections=collections)


@bp.get("/exports/screenshot")
@role_required("owner", "admin", "member")
def screenshot():
    return render_template("exports/screenshot.html")


@bp.get("/reports")
@role_required("owner")
def reports():
    rows = db.query("SELECT * FROM exports WHERE workspace_id = ? AND kind = 'report' ORDER BY created_at DESC",
                    (ws_id(),))
    return render_template("exports/reports.html", reports=rows)
