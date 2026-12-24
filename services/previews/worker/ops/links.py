"""Links: the preview card built when a member saves a link, and the *Refresh preview* button."""
from __future__ import annotations

from urllib.parse import urlsplit

import requests

from nexalink_worker.runtime import OpError

from .. import cards
from ..fetching import HEADERS, TIMEOUT, could_not_fetch, ctype_of, read_body, secure_get


def _url(params) -> str:
    url = str(params.get("url") or "").strip()
    if not url:
        raise OpError("Enter an address.", kind="invalid", status=400)
    return url


def _result(url: str, status: int, content_type: str, body: bytes) -> dict:
    if not 200 <= status < 300:
        raise could_not_fetch("status")
    return {"url": url, "status": status, **cards.card(body, content_type)}


# @region cld-01-vulnerable
def preview_vulnerable(ctx, params, actor):
    url = _url(params)
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT, stream=True)
        body = read_body(resp)
    except requests.RequestException:
        raise could_not_fetch() from None
    return _result(url, resp.status_code, ctype_of(resp.headers), body)
# @endregion cld-01-vulnerable


# @region cld-01-secure
def preview_secure(ctx, params, actor):
    url = _url(params)
    res = secure_get(url, headers=HEADERS)          # R1-R7: 169.254.169.254 is link-local and refused
    return _result(url, res.status, res.content_type, res.body)
# @endregion cld-01-secure


# @region flt-01-vulnerable
BLOCKED_HOSTS = {"localhost", "127.0.0.1"}


def refresh_vulnerable(ctx, params, actor):
    url = _url(params)
    try:
        host = urlsplit(url).hostname
    except ValueError:
        raise could_not_fetch("invalid") from None
    if host in BLOCKED_HOSTS:
        raise OpError("That address can't be previewed.", kind="refused")
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT, stream=True)
        body = read_body(resp)
    except requests.RequestException:
        raise could_not_fetch() from None
    return _result(url, resp.status_code, ctype_of(resp.headers), body)
# @endregion flt-01-vulnerable


# @region flt-01-secure
def refresh_secure(ctx, params, actor):
    url = _url(params)
    res = secure_get(url, headers=HEADERS)          # R2, R3: every resolved address classified; R4: pinned
    return _result(url, res.status, res.content_type, res.body)
# @endregion flt-01-secure


def register(worker):
    worker.lab_op("links.preview", "cld-01-instance-user-data", preview_vulnerable, preview_secure)
    worker.lab_op("links.refresh", "flt-01-loopback-aliases", refresh_vulnerable, refresh_secure)
