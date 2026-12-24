"""The image proxy (/media/proxy?url=): link previews show external images through NexaLink, so readers' browsers
never contact third-party hosts. The media service fetches and NexaLink relays the bytes."""
from __future__ import annotations

import base64
import binascii

from flask import Blueprint, Response, request, url_for

from .. import rpc
from ..auth import login_required

bp = Blueprint("media_proxy", __name__)

_HEADERS = {"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cache-Control": "private, max-age=300"}


def _text(message: str, status: int) -> Response:
    return Response(message + "\n", status=status, content_type="text/plain; charset=utf-8", headers=_HEADERS)


@bp.get("/media/proxy")
@login_required
def proxy():
    url = (request.args.get("url") or "").strip()
    if not url:
        return _text("Missing url.", 400)
    try:
        reply = rpc.op("media", "proxy.image", {"url": url})
    except rpc.RpcError as exc:
        return _text(exc.message, 503)
    if not reply.get("ok"):
        status = 400 if reply.get("error_kind") == "invalid" else 502
        return _text(reply.get("error") or "The image could not be loaded.", status)
    result = reply.get("result") or {}
    try:
        body = base64.b64decode(result.get("body_b64") or "", validate=True)
    except (binascii.Error, ValueError):
        return _text("The image could not be loaded.", 502)
    ctype = result.get("content_type") or ""
    if not ctype.startswith("image/") or ctype == "image/svg+xml":
        ctype = "text/plain; charset=utf-8"
    return Response(body, status=200, content_type=ctype, headers=_HEADERS)


def _link_image_context(link=None, preview=None, **page):
    image = ((preview or {}).get("image_url") or (link or {}).get("image_url") or "").strip()
    if not image.startswith(("http://", "https://")):
        return False
    return {"proxied_image": url_for("media_proxy.proxy", url=image), "image_source": image}


PANELS = [("links.detail", "features/media/link_image.html", _link_image_context)]
