"""Feeds from publishers and websites."""
from __future__ import annotations

from flask import Blueprint, render_template

from .. import db
from ..auth import login_required, role_required
from ._util import scoped, ws_id

bp = Blueprint("feeds", __name__)
APPROVED_PUBLISHERS = (("Northwind News", "www.northwind-news.example"),
                       ("Harbor Weekly", "www.harbor-weekly.example"))


@bp.get("/feeds")
@login_required
def index():
    rows = db.query("SELECT f.*, (SELECT COUNT(*) FROM feed_items i WHERE i.feed_id = f.id) AS item_count FROM feeds f "
                    "WHERE f.workspace_id = ? ORDER BY f.title", (ws_id(),))
    return render_template("feeds/list.html", feeds=rows)


@bp.get("/feeds/new")
@role_required("owner", "admin", "member")
def new():
    return render_template("feeds/new.html", publishers=APPROVED_PUBLISHERS)


@bp.get("/feeds/discover")
@role_required("owner", "admin", "member")
def discover():
    return render_template("feeds/discover.html")


@bp.get("/feeds/opml")
@login_required
def opml():
    rows = db.query("SELECT * FROM feeds WHERE workspace_id = ? ORDER BY title", (ws_id(),))
    body = render_template("feeds/opml.xml", feeds=rows, workspace=None)
    return body, 200, {"Content-Type": "text/x-opml; charset=utf-8",
                       "Content-Disposition": "attachment; filename=nexalink-feeds.opml"}


@bp.get("/feeds/<int:feed_id>")
@login_required
def detail(feed_id):
    feed = scoped("feeds", feed_id)
    items = db.query("SELECT * FROM feed_items WHERE feed_id = ? ORDER BY published_at DESC LIMIT 60", (feed_id,))
    enclosures = {}
    for e in db.query("SELECT e.* FROM enclosures e JOIN feed_items i ON i.id = e.item_id WHERE i.feed_id = ?",
                      (feed_id,)):
        enclosures.setdefault(e["item_id"], []).append(e)
    return render_template("feeds/detail.html", feed=feed, items=items, enclosures=enclosures)
