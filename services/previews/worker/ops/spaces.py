"""Spaces: a link in a message unfurls into a card, for hosts on the workspace's trusted-domain list."""
from __future__ import annotations

from urllib.parse import urlsplit

import requests

from nexalink_worker.runtime import OpError

from .. import cards
from ..fetching import HEADERS, TIMEOUT, could_not_fetch, ctype_of, read_body, secure_get


def _trusted(url: str, domains) -> bool:
    """The Enterprise policy "unfurl links from trusted domains only" (a business rule in both builds)."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not host:
        return False
    for d in domains or []:
        d = str(d).lower().strip(".")
        if d and (host == d or host.endswith("." + d)):
            return True
    return False


def _checked(params) -> str:
    url = str(params.get("url") or "").strip()
    if not _trusted(url, params.get("trusted_domains")):
        raise OpError("Links from this domain don't unfurl in this workspace.", kind="untrusted")
    return url


def _card(url: str, status: int, content_type: str, body: bytes) -> dict:
    if not 200 <= status < 300:
        raise could_not_fetch("status")
    return {"url": url, **cards.card(body, content_type)}


# @region red-01-vulnerable
def unfurl_vulnerable(ctx, params, actor):
    url = _checked(params)
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT, allow_redirects=True, stream=True)
        body = read_body(resp)
    except requests.RequestException:
        raise could_not_fetch() from None
    return _card(url, resp.status_code, ctype_of(resp.headers), body)
# @endregion red-01-vulnerable


# @region red-01-secure
def unfurl_secure(ctx, params, actor):
    url = _checked(params)
    res = secure_get(url, headers=HEADERS)          # R6: each redirect hop is checked like the first URL
    return _card(url, res.status, res.content_type, res.body)
# @endregion red-01-secure


def register(worker):
    worker.lab_op("spaces.unfurl", "red-01-partner-open-redirect", unfurl_vulnerable, unfurl_secure)
