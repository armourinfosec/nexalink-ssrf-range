"""Links (previews service): saving a link builds its preview card, *Refresh preview* rebuilds it, and short-link
referrers get a site title on Links → Insights and a verified flag for link analytics."""
from __future__ import annotations

import threading
import time

from flask import Blueprint, current_app, flash, g, redirect, request, url_for

from .. import db, events, rpc
from ..auth import role_required
from ..views._util import now_iso, scoped, ws_id

bp = Blueprint("previews_links", __name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS referrer_analytics (
    insight_id INTEGER PRIMARY KEY, verified INTEGER DEFAULT 0, verified_at TEXT, title TEXT, fetched_at TEXT);
"""
DATASETS = {"links": ["referrer_analytics"]}
SITE_TITLE_DELAY_S = 1.5


def seed(conn, dataset):
    if dataset == "links":
        # analytics already verified (and titled) every referrer the seed holds
        conn.execute("INSERT INTO referrer_analytics (insight_id, verified, verified_at, title, fetched_at) "
                     "SELECT id, 1, first_seen, title, COALESCE(title_fetched_at, first_seen) FROM referrer_insights")


def _store_preview(link_id: int, card: dict) -> None:
    fetched = now_iso()
    db.execute("INSERT OR REPLACE INTO link_previews (link_id, title, description, description_html, image_url, "
               "site_name, content_type, status, fetched_at) VALUES (?, ?, ?, '', ?, ?, ?, 'ok', ?)",
               (link_id, card.get("title") or "", card.get("description") or "", card.get("image_url") or "",
                card.get("site_name") or "", card.get("content_type") or "", fetched))
    db.execute("UPDATE links SET title = COALESCE(NULLIF(?, ''), title), description = ?, site_name = ?, "
               "image_url = ?, status = 'ok' WHERE id = ?",
               (card.get("title") or "", card.get("description") or "", card.get("site_name") or "",
                card.get("image_url") or "", link_id))


def _build(operation: str, url: str) -> dict | None:
    try:
        out = rpc.op("previews", operation, {"url": url})
    except rpc.RpcError:
        return None
    return out.get("result") if out.get("ok") else None


@bp.post("/links")
@role_required("owner", "admin", "member")
def create():
    url = request.form.get("url", "").strip()[:2000]
    if not url:
        flash("Enter an address to save.", "error")
        return redirect(url_for("links.new"))
    coll = request.form.get("collection_id", type=int)
    if coll and not db.one("SELECT id FROM collections WHERE id = ? AND workspace_id = ?", (coll, ws_id())):
        coll = None
    link_id = db.execute("INSERT INTO links (workspace_id, collection_id, url, title, notes, status, added_by, "
                         "created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)",
                         (ws_id(), coll, url, url[:200], request.form.get("notes", "")[:4000], g.user["id"],
                          now_iso()))
    card = _build("links.preview", url)
    if card is not None:
        _store_preview(link_id, card)
        flash("Link saved.")
    else:
        db.execute("UPDATE links SET status = 'error' WHERE id = ?", (link_id,))
        flash("Link saved. We couldn't build a preview for that address.", "error")
    events.emit("link.created", {"workspace_id": ws_id(), "link_id": link_id, "url": url})
    return redirect(url_for("links.detail", link_id=link_id))


@bp.post("/links/<int:link_id>/refresh")
@role_required("owner", "admin", "member")
def refresh(link_id):
    link = scoped("links", link_id)
    url = (request.form.get("url") or link["url"]).strip()[:2000]
    card = _build("links.refresh", url)
    if card is not None:
        _store_preview(link["id"], card)
        flash("Preview refreshed.")
    else:
        flash("We couldn't refresh the preview. Try again later.", "error")
    events.emit("link.updated", {"workspace_id": link["workspace_id"], "link_id": link["id"]})
    return redirect(url_for("links.detail", link_id=link_id))


# -- short-link referrers ---------------------------------------------------------------------------------------------
def cached_title(workspace_id: int, url: str) -> str:
    """The preview title of a page a member saved as a link (never fetched for a referrer)."""
    row = db.one("SELECT p.title FROM links l JOIN link_previews p ON p.link_id = l.id WHERE l.workspace_id = ? "
                 "AND l.url = ? AND p.title != '' ORDER BY l.id LIMIT 1", (workspace_id, url))
    return row["title"] if row else ""


def _site_title(app, payload: dict) -> None:
    time.sleep(SITE_TITLE_DELAY_S)
    with app.app_context():
        try:
            out = rpc.op("previews", "referrers.site_title", {"url": payload["referrer"]}, trigger="background",
                         actor={"user": None, "workspace": None, "roles": []}, timeout=30)
        except rpc.RpcError:
            return
        if out.get("ok"):
            title = (out.get("result") or {}).get("title") or ""
        else:
            title = cached_title(payload["workspace_id"], payload["referrer"])
        db.execute("UPDATE referrer_insights SET title = ?, title_fetched_at = ? WHERE id = ?",
                   (title[:200], now_iso(), payload["insight_id"]))


@events.on("referrer.visit")
def _on_visit(payload):
    if not payload.get("new") or not payload.get("insight_id"):
        return
    try:                                             # analytics: is the referrer a public site?
        out = rpc.op("previews", "analytics.verify_referrer", {"url": payload["referrer"]}, trigger="background",
                     actor={"user": None, "workspace": None, "roles": []}, timeout=10)
        verified = bool(out.get("ok") and (out.get("result") or {}).get("verified"))
    except rpc.RpcError:
        verified = False
    db.execute("INSERT OR REPLACE INTO referrer_analytics (insight_id, verified, verified_at) VALUES (?, ?, ?)",
               (payload["insight_id"], int(verified), now_iso()))
    threading.Thread(target=_site_title, args=(current_app._get_current_object(), dict(payload)),
                     name="referrer-title", daemon=True).start()
