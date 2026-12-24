"""Profile pictures from a URL (media service): Settings → Profile → Avatar from URL, the avatar fetch endpoints of
the REST API (/api/v1 kept for old mobile clients, /api/v2 documented) and PUT /api/v2/me/avatar."""
from __future__ import annotations

from flask import Blueprint, flash, g, redirect, request, url_for

from .. import db, rpc
from ..api.rest import ApiError, rest_route
from ..auth import login_required
from ..views._util import now_iso

bp = Blueprint("media_profile", __name__)

ERROR_CODES = {"invalid": "invalid_url", "unsupported": "unsupported_image", "refused": "fetch_failed",
               "network": "fetch_failed", "upstream": "fetch_failed"}


def store_avatar(result: dict) -> dict:
    """Save a fetched avatar as the signed-in user's picture; returns what the API shows."""
    db.execute("INSERT INTO avatars (user_id, source_url, content_type, data_uri, updated_at) VALUES (?, ?, ?, ?, ?) "
               "ON CONFLICT(user_id) DO UPDATE SET source_url = excluded.source_url, content_type = "
               "excluded.content_type, data_uri = excluded.data_uri, updated_at = excluded.updated_at",
               (g.user["id"], result.get("source_url", "")[:2048], result.get("content_type", ""),
                result.get("data_uri", ""), now_iso()))
    db.execute("UPDATE users SET avatar_url = ? WHERE id = ?", (result.get("source_url", "")[:2048], g.user["id"]))
    return {"source_url": result.get("source_url", ""), "content_type": result.get("content_type", ""),
            "bytes": result.get("bytes", 0), "data_uri": result.get("data_uri", "")}


def media_call(operation: str, params: dict) -> dict:
    """Run a media operation; ApiError on any failure, with the media service's message."""
    try:
        reply = rpc.op("media", operation, params)
    except rpc.RpcError as exc:
        raise ApiError(503, exc.message, "unavailable") from None
    if not reply.get("ok"):
        kind = reply.get("error_kind") or "error"
        raise ApiError(422, reply.get("error") or "We couldn't fetch that URL.", ERROR_CODES.get(kind, "fetch_failed"))
    return reply.get("result") or {}


@bp.post("/settings/profile/avatar-url")
@login_required
def avatar_from_url():
    url = request.form.get("avatar_url", "").strip()
    if not url:
        flash("Enter an image address.", "error")
        return redirect(url_for("settings.profile"))
    try:
        result = media_call("profile.avatar_from_url", {"url": url})
    except ApiError as exc:
        flash(exc.message, "error")
        return redirect(url_for("settings.profile"))
    store_avatar(result)
    flash("Avatar updated.")
    return redirect(url_for("settings.profile"))


def _query_url() -> str:
    url = (request.args.get("url") or "").strip()
    if not url:
        raise ApiError(400, "The url query parameter is required.", "missing_url")
    return url


@rest_route("/api/v1/avatar/fetch", methods=["GET"], openapi=None)
def avatar_fetch_v1():
    return {"avatar": store_avatar(media_call("api.v1.avatar_fetch", {"url": _query_url()}))}


@rest_route("/api/v2/avatar/fetch", methods=["GET"])
def avatar_fetch_v2():
    """Set your avatar from an image URL (query parameter url)"""
    return {"avatar": store_avatar(media_call("api.v2.avatar_fetch", {"url": _query_url()}))}


@rest_route("/api/v2/me/avatar", methods=["PUT"])
def put_my_avatar():
    """Replace your avatar: {"source": {"url": "https://…"}}"""
    body = request.get_json(silent=True)
    source = body.get("source") if isinstance(body, dict) else None
    url = source.get("url") if isinstance(source, dict) else None
    if not isinstance(url, str) or not url.strip():
        raise ApiError(422, 'Send {"source": {"url": "…"}} with an image URL.', "invalid_body")
    return {"avatar": store_avatar(media_call("api.me.avatar", {"url": url.strip()}))}


@rest_route("/api/v2/me/avatar", methods=["GET"])
def get_my_avatar():
    """Your current avatar"""
    row = db.one("SELECT * FROM avatars WHERE user_id = ?", (g.user["id"],)) or {}
    return {"avatar": {"source_url": row.get("source_url", ""), "content_type": row.get("content_type", ""),
                       "data_uri": row.get("data_uri", ""), "updated_at": row.get("updated_at")}}
