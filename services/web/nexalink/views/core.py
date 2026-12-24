"""Home, search, workspace switcher."""
from __future__ import annotations

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .. import auth, cache, db
from ..auth import login_required
from ._util import ws_id

bp = Blueprint("core", __name__)

QUOTA_DEFAULTS = {"imports": 25, "exports": 40, "monitors": 20}


@bp.get("/")
@login_required
def home():
    w = ws_id()
    links = db.query("SELECT * FROM links WHERE workspace_id = ? ORDER BY created_at DESC, id DESC LIMIT 6", (w,))
    failing = db.query("SELECT d.*, h.name AS webhook_name, h.id AS webhook_id FROM deliveries d JOIN webhooks h "
                       "ON h.id = d.webhook_id WHERE h.workspace_id = ? AND d.outcome = 'failed' "
                       "ORDER BY d.created_at DESC LIMIT 5", (w,))
    monitors = db.query("SELECT * FROM monitors WHERE workspace_id = ? ORDER BY status DESC, name LIMIT 8", (w,))
    items = db.query("SELECT i.*, f.title AS feed_title FROM feed_items i JOIN feeds f ON f.id = i.feed_id "
                     "WHERE f.workspace_id = ? ORDER BY i.published_at DESC LIMIT 6", (w,))
    usage = []
    counts = {"imports": db.scalar("SELECT COUNT(*) FROM imports WHERE workspace_id = ?", (w,)),
              "exports": db.scalar("SELECT COUNT(*) FROM exports WHERE workspace_id = ?", (w,)),
              "monitors": db.scalar("SELECT COUNT(*) FROM monitors WHERE workspace_id = ?", (w,))}
    for name, used in counts.items():
        limit = cache.quota(g.workspace["slug"], name, QUOTA_DEFAULTS[name]) or QUOTA_DEFAULTS[name]
        usage.append({"name": name.capitalize(), "used": used, "limit": limit,
                      "pct": min(100, int(100 * used / max(limit, 1)))})
    return render_template("home.html", links=links, failing=failing, monitors=monitors, items=items, usage=usage)


@bp.get("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()
    results = {"links": [], "collections": [], "feeds": []}
    if q:
        like = f"%{q}%"
        w = ws_id()
        results["links"] = db.query("SELECT * FROM links WHERE workspace_id = ? AND (title LIKE ? OR url LIKE ? OR "
                                    "description LIKE ?) ORDER BY id DESC LIMIT 25", (w, like, like, like))
        results["collections"] = db.query("SELECT * FROM collections WHERE workspace_id = ? AND name LIKE ? "
                                          "ORDER BY name", (w, like))
        results["feeds"] = db.query("SELECT * FROM feeds WHERE workspace_id = ? AND title LIKE ? ORDER BY title",
                                    (w, like))
    return render_template("search.html", q=q, results=results)


@bp.post("/workspaces/switch")
@login_required
def switch():
    try:
        target = int(request.form.get("workspace_id", "0"))
    except ValueError:
        abort(400)
    if not auth.switch_workspace(target):
        abort(403)
    flash("Workspace switched.")
    return redirect(url_for("core.home"))
