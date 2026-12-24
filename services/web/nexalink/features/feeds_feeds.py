"""Feeds: add a feed from an approved publisher, discover the feeds a website announces and subscribe to one, and
preview an item's media. The feeds service fetches; this module stores what it read."""
from __future__ import annotations

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

from nexalink import db, rpc
from nexalink.auth import login_required, role_required
from nexalink.views._util import audit, now_iso, scoped, ws_id
from nexalink.views.feeds import APPROVED_PUBLISHERS

bp = Blueprint("feeds_pages", __name__)
WORKER = "feeds"


def call(operation: str, params: dict) -> dict:
    """One feeds operation; a service that does not answer is an ordinary error."""
    try:
        return rpc.op(WORKER, operation, params)
    except rpc.RpcError as exc:
        return {"ok": False, "error": exc.message, "error_kind": exc.kind}


def error_of(res: dict) -> str:
    return str(res.get("error") or rpc.BUSY)


def store_items(feed_id: int, items: list) -> int:
    count = 0
    for item in (items or [])[:60]:
        item_id = db.execute("INSERT INTO feed_items (feed_id, title, link, summary, guid, published_at) "
                             "VALUES (?, ?, ?, ?, ?, ?)",
                             (feed_id, str(item.get("title") or "Untitled")[:300], str(item.get("link") or "")[:2048],
                              str(item.get("summary") or "")[:600], str(item.get("guid") or "")[:512],
                              item.get("published") or now_iso()))
        for enc in (item.get("enclosures") or [])[:5]:
            db.execute("INSERT INTO enclosures (item_id, url, type, length) VALUES (?, ?, ?, ?)",
                       (item_id, str(enc.get("url") or "")[:2048], str(enc.get("type") or "")[:100],
                        int(enc.get("length") or 0)))
        count += 1
    return count


def store_feed(result: dict, feed_url: str, mirror_url: str = "", title: str = "") -> tuple[int, int]:
    """Save a feed the feeds service read: (feed id, number of items)."""
    feed = result.get("feed") or {}
    now = now_iso()
    feed_id = db.execute(
        "INSERT INTO feeds (workspace_id, title, feed_url, site_url, publisher, mirror_url, status, last_fetched_at, "
        "created_at) VALUES (?, ?, ?, ?, ?, ?, 'ok', ?, ?)",
        (ws_id(), (title or str(feed.get("title") or "") or "Untitled feed")[:200], feed_url[:2048],
         str(feed.get("site_url") or "")[:2048], str(feed.get("publisher") or "")[:80], mirror_url[:2048], now, now))
    return feed_id, store_items(feed_id, result.get("items") or [])


def replace_items(feed_id: int, items: list) -> int:
    db.execute("DELETE FROM enclosures WHERE item_id IN (SELECT id FROM feed_items WHERE feed_id = ?)", (feed_id,))
    db.execute("DELETE FROM feed_items WHERE feed_id = ?", (feed_id,))
    return store_items(feed_id, items)


def _items_text(n: int) -> str:
    return f"{n} item" if n == 1 else f"{n} items"


@bp.post("/feeds")
@role_required("owner", "admin", "member")
def add():
    feed_url = request.form.get("feed_url", "").strip()
    if not feed_url:
        flash("Enter the feed's address.", "error")
        return render_template("feeds/new.html", publishers=APPROVED_PUBLISHERS), 422
    res = call("feeds.add", {"feed_url": feed_url})
    if not res.get("ok"):
        flash(error_of(res), "error")
        return render_template("feeds/new.html", publishers=APPROVED_PUBLISHERS), 422
    result = res["result"]
    feed_id, count = store_feed(result, str(result["feed"].get("url") or feed_url))
    audit("feed.added", feed_url)
    flash(f"Feed added: {result['feed'].get('title') or 'Untitled feed'}, {_items_text(count)}.")
    return redirect(url_for("feeds.detail", feed_id=feed_id))


@bp.post("/feeds/discover")
@role_required("owner", "admin", "member")
def discover():
    site_url = request.form.get("site_url", "").strip()
    if not site_url:
        flash("Enter a website's address.", "error")
        return render_template("feeds/discover.html"), 422
    res = call("feeds.discover", {"site_url": site_url})
    if not res.get("ok"):
        flash(error_of(res), "error")
        return render_template("feeds/discover.html"), 422
    result = res["result"]
    return render_template("features/feeds/discovered.html", site_url=site_url, site=result.get("site") or {},
                           found=result.get("feeds") or [], excerpt=result.get("excerpt") or "")


@bp.post("/feeds/subscribe")
@role_required("owner", "admin", "member")
def subscribe():
    feed_url = request.form.get("feed_url", "").strip()
    if not feed_url:
        abort(400)
    res = call("feeds.subscribe", {"feed_url": feed_url})
    if not res.get("ok"):
        flash(error_of(res), "error")
        return redirect(url_for("feeds.discover"))
    result = res["result"]
    feed_id, count = store_feed(result, feed_url, title=request.form.get("title", "").strip()[:200])
    audit("feed.subscribed", feed_url)
    flash(f"Subscribed: {db.scalar('SELECT title FROM feeds WHERE id = ?', (feed_id,))}, {_items_text(count)}.")
    return redirect(url_for("feeds.detail", feed_id=feed_id))


@bp.get("/feeds/<int:feed_id>/items/<int:item_id>/media")
@login_required
def media(feed_id, item_id):
    feed = scoped("feeds", feed_id)
    item = db.one("SELECT * FROM feed_items WHERE id = ? AND feed_id = ?", (item_id, feed_id))
    if item is None:
        abort(404)
    enclosure = db.one("SELECT * FROM enclosures WHERE item_id = ? ORDER BY id LIMIT 1", (item_id,))
    if enclosure is None:
        abort(404)
    res = call("feeds.media_preview", {"url": enclosure["url"], "type": enclosure["type"],
                                       "length": enclosure["length"]})
    preview = res.get("result") if res.get("ok") else None
    return render_template("features/feeds/media.html", feed=feed, item=item, enclosure=enclosure, preview=preview,
                           error=None if preview else error_of(res))
