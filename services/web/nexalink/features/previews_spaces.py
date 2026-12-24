"""Spaces messages (previews service): the first link in a message unfurls into a card when the workspace's policy
trusts its domain."""
from __future__ import annotations

import json
import re

from flask import Blueprint, abort, flash, g, redirect, request, url_for

from .. import db, rpc
from ..auth import role_required, workspace_has
from ..views._util import now_iso, scoped, ws_id

bp = Blueprint("previews_spaces", __name__)
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)


def _unfurl(url: str) -> dict | None:
    trusted = [r["domain"] for r in db.query("SELECT domain FROM trusted_domains WHERE workspace_id = ?", (ws_id(),))]
    try:
        out = rpc.op("previews", "spaces.unfurl", {"url": url, "trusted_domains": trusted})
    except rpc.RpcError:
        return None
    if not out.get("ok"):
        return None
    card = out.get("result") or {}
    return {"url": url, "title": card.get("title") or url, "description": card.get("description") or "",
            "site_name": card.get("site_name") or ""}


@bp.post("/spaces/<int:space_id>/messages")
@role_required("owner", "admin", "member")
def post_message(space_id):
    if not workspace_has("spaces"):
        abort(404)
    space = scoped("spaces", space_id)
    body = request.form.get("body", "").strip()[:4000]
    if not body:
        flash("Write a message first.", "error")
        return redirect(url_for("spaces.detail", space_id=space["id"]))
    unfurl = None
    m = URL_RE.search(body)
    if m:
        unfurl = _unfurl(m.group(0).rstrip(".,;:!?)"))
    db.execute("INSERT INTO messages (space_id, user_id, body, unfurl, created_at) VALUES (?, ?, ?, ?, ?)",
               (space["id"], g.user["id"], body, json.dumps(unfurl) if unfurl else "", now_iso()))
    return redirect(url_for("spaces.detail", space_id=space["id"]))
