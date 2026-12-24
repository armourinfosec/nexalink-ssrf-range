"""Links, collections and public short links."""
from __future__ import annotations

from urllib.parse import urlsplit

from flask import Blueprint, abort, flash, g, make_response, redirect, render_template, request, url_for

from .. import db, events
from ..auth import login_required, role_required
from ._util import now_iso, scoped, users_by_id, ws_id

bp = Blueprint("links", __name__)


@bp.get("/links")
@login_required
def index():
    w = ws_id()
    coll = request.args.get("collection", type=int)
    q = request.args.get("q", "").strip()
    sql = "SELECT l.*, c.name AS collection_name FROM links l LEFT JOIN collections c ON c.id = l.collection_id " \
          "WHERE l.workspace_id = ?"
    args: list = [w]
    if coll:
        sql += " AND l.collection_id = ?"
        args.append(coll)
    if q:
        sql += " AND (l.title LIKE ? OR l.url LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]
    links = db.query(sql + " ORDER BY l.created_at DESC, l.id DESC LIMIT 200", args)
    collections = db.query("SELECT * FROM collections WHERE workspace_id = ? ORDER BY name", (w,))
    return render_template("links/list.html", links=links, collections=collections, coll=coll, q=q)


@bp.get("/links/new")
@role_required("owner", "admin", "member")
def new():
    collections = db.query("SELECT * FROM collections WHERE workspace_id = ? ORDER BY name", (ws_id(),))
    return render_template("links/new.html", collections=collections, url=request.args.get("url", ""))


def _detail(link_id: int, tab: str):
    link = scoped("links", link_id)
    preview = db.one("SELECT * FROM link_previews WHERE link_id = ?", (link_id,))
    collection = db.one("SELECT * FROM collections WHERE id = ?", (link["collection_id"],)) \
        if link["collection_id"] else None
    shorts = db.query("SELECT * FROM short_links WHERE link_id = ? ORDER BY created_at", (link_id,))
    insights = db.query("SELECT * FROM referrer_insights WHERE link_id = ? ORDER BY visits DESC, last_seen DESC",
                        (link_id,))
    visits = db.scalar("SELECT COUNT(*) FROM referrer_visits v JOIN short_links s ON s.code = v.code "
                       "WHERE s.link_id = ?", (link_id,))
    return render_template("links/detail.html", link=link, preview=preview, collection=collection, shorts=shorts,
                           insights=insights, visits=visits, tab=tab, people=users_by_id(),
                           collections=db.query("SELECT * FROM collections WHERE workspace_id = ? ORDER BY name",
                                                (ws_id(),)))


@bp.get("/links/<int:link_id>")
@login_required
def detail(link_id):
    tab = request.args.get("tab", "preview")
    if tab not in ("preview", "notes", "insights"):
        tab = "preview"
    return _detail(link_id, tab)


@bp.get("/links/<int:link_id>/insights")
@login_required
def insights(link_id):
    return _detail(link_id, "insights")


@bp.post("/links/<int:link_id>/notes")
@role_required("owner", "admin", "member")
def notes(link_id):
    link = scoped("links", link_id)
    db.execute("UPDATE links SET notes = ? WHERE id = ?", (request.form.get("notes", "")[:4000], link["id"]))
    events.emit("link.updated", {"workspace_id": link["workspace_id"], "link_id": link["id"]})
    flash("Notes saved.")
    return redirect(url_for("links.detail", link_id=link_id, tab="notes"))


@bp.get("/collections")
@login_required
def collections():
    rows = db.query("SELECT c.*, COUNT(l.id) AS link_count FROM collections c LEFT JOIN links l "
                    "ON l.collection_id = c.id WHERE c.workspace_id = ? GROUP BY c.id ORDER BY c.name", (ws_id(),))
    return render_template("links/collections.html", collections=rows)


@bp.get("/collections/<int:collection_id>")
@login_required
def collection(collection_id):
    c = scoped("collections", collection_id)
    links = db.query("SELECT * FROM links WHERE collection_id = ? ORDER BY created_at DESC", (collection_id,))
    exports = db.query("SELECT * FROM exports WHERE workspace_id = ? AND source = ? ORDER BY created_at DESC LIMIT 5",
                       (ws_id(), f"collection:{collection_id}"))
    return render_template("links/collection.html", collection=c, links=links, exports=exports)


@bp.get("/l/<code>")
def short(code):
    s = db.one("SELECT s.*, w.name AS workspace_name FROM short_links s JOIN workspaces w ON w.id = s.workspace_id "
               "WHERE s.code = ?", (code,))
    if s is None:
        abort(404)
    referrer = request.headers.get("Referer", "")[:500]
    db.execute("INSERT INTO referrer_visits (code, referrer, user_agent, at) VALUES (?, ?, ?, ?)",
               (code, referrer, request.headers.get("User-Agent", "")[:200], now_iso()))
    db.execute("UPDATE short_links SET clicks = clicks + 1 WHERE code = ?", (code,))
    if referrer and s["link_id"]:
        try:
            host = (urlsplit(referrer).hostname or "")[:200]
        except ValueError:
            host = ""
        if host:
            row = db.one("SELECT id FROM referrer_insights WHERE link_id = ? AND url = ?", (s["link_id"], referrer))
            if row:
                db.execute("UPDATE referrer_insights SET visits = visits + 1, last_seen = ? WHERE id = ?",
                           (now_iso(), row["id"]))
                insight_id, is_new = row["id"], False
            else:
                insight_id = db.execute("INSERT INTO referrer_insights (link_id, host, url, visits, first_seen, "
                                        "last_seen) VALUES (?, ?, ?, 1, ?, ?)",
                                        (s["link_id"], host, referrer, now_iso(), now_iso()))
                is_new = True
            events.emit("referrer.visit", {"workspace_id": s["workspace_id"], "link_id": s["link_id"], "code": code,
                                           "referrer": referrer, "insight_id": insight_id, "new": is_new})
    resp = make_response(render_template("links/short.html", short=s))
    resp.headers["Link"] = f'<{request.host_url.rstrip("/")}/api/v2/webmentions>; rel="webmention"'
    resp.headers["Referrer-Policy"] = "no-referrer-when-downgrade"
    return resp
