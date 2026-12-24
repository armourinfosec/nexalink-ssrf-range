"""Uptime and keyword monitors, status pages."""
from __future__ import annotations

from flask import Blueprint, render_template, request

from .. import db
from ..auth import login_required, role_required
from ._util import scoped, ws_id

bp = Blueprint("monitors", __name__)


@bp.get("/monitors")
@login_required
def index():
    rows = db.query("SELECT * FROM monitors WHERE workspace_id = ? ORDER BY name", (ws_id(),))
    pages = db.query("SELECT * FROM status_pages WHERE workspace_id = ? ORDER BY name", (ws_id(),))
    for p in pages:
        p["component_list"] = db.loads(p["components"], []) or []
    return render_template("monitors/list.html", monitors=rows, pages=pages, tab=request.args.get("tab", "monitors"))


@bp.get("/monitors/new")
@role_required("owner", "admin", "member")
def new():
    return render_template("monitors/new.html", kind=request.args.get("kind", "http"))


@bp.get("/monitors/<int:monitor_id>")
@login_required
def detail(monitor_id):
    m = scoped("monitors", monitor_id)
    results = db.query("SELECT * FROM monitor_results WHERE monitor_id = ? ORDER BY at DESC LIMIT 84", (monitor_id,))
    up = sum(1 for r in results if r["status"] == "up")
    uptime = round(100.0 * up / len(results), 2) if results else 100.0
    return render_template("monitors/detail.html", m=m, results=results, uptime=uptime)
