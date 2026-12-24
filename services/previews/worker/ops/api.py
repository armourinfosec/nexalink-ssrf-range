"""The REST API's preview endpoints: /api/v2/previews (documented), /api/v2/previews/raw (the share sheet's raw view)
and /api/v2/unfurl (the unfurl service behind integrations)."""
from __future__ import annotations

import re
import socket
import unicodedata
from urllib.parse import urlsplit

import requests

from nexalink_worker.runtime import OpError

from .. import cards
from ..addresses import is_internal
from ..fetching import HEADERS, TIMEOUT, could_not_fetch, ctype_of, read_body, secure_get

RAW_LIMIT = 64 * 1024


def _url(params) -> str:
    url = str(params.get("url") or "").strip()
    if not url:
        raise OpError("url is required.", kind="invalid", status=400)
    return url


def preview_documented(ctx, params, actor):
    """POST /api/v2/previews: the card, under the destination policy."""
    url = _url(params)
    res = secure_get(url, headers=HEADERS)
    if not res.ok:
        raise could_not_fetch("status")
    return {"url": url, **cards.card(res.body, res.content_type)}


def _raw(url: str, status: int, content_type: str, body: bytes) -> dict:
    return {"url": url, "status": status, "content_type": content_type,
            "body": cards.decode(body[:RAW_LIMIT], content_type)}


# @region rest-01-vulnerable
def preview_raw_vulnerable(ctx, params, actor):
    url = _url(params)
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT, stream=True)
        body = read_body(resp)
    except requests.RequestException:
        raise could_not_fetch() from None
    return _raw(url, resp.status_code, ctype_of(resp.headers), body)
# @endregion rest-01-vulnerable


# @region rest-01-secure
def preview_raw_secure(ctx, params, actor):
    url = _url(params)
    res = secure_get(url, headers=HEADERS)          # the endpoint stays; it gets the same policy as /api/v2/previews
    return _raw(url, res.status, res.content_type, res.body)
# @endregion rest-01-secure


def _card(url: str, status: int, content_type: str, body: bytes) -> dict:
    if not 200 <= status < 300:
        raise could_not_fetch("status")
    return {"url": url, **cards.card(body, content_type)}


# @region rest-vh-01-vulnerable
MAX_URL = 64
NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]*))*$")


def _rule_set(text: str) -> None:
    """Layer 1 (on the raw request body, and again on the normalised URL): no IPv6 literals, no numeric hosts."""
    if "[" in text or "::" in text:
        raise OpError("That link format isn't supported.", kind="rule")
    for m in re.finditer(r"[a-z][a-z0-9+.-]*://([^/?#\s\"']*)", text, re.I):
        host = m.group(1).rsplit("@", 1)[-1].split(":", 1)[0].lower()
        if NUMERIC_HOST.match(host):
            raise OpError("That link format isn't supported.", kind="rule")


def unfurl_vulnerable(ctx, params, actor):
    _rule_set(str(params.get("raw_body") or ""))
    url = unicodedata.normalize("NFKC", _url(params)).lower()        # layer 2: Unicode and case
    _rule_set(url)
    if len(url) >= MAX_URL:                                          # layer 3
        raise OpError(f"Links must be shorter than {MAX_URL} characters.", kind="length")
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        raise OpError("That link format isn't supported.", kind="rule") from None
    if parts.scheme not in ("http", "https") or not host:
        raise OpError("That link format isn't supported.", kind="rule")
    try:                                                             # layer 4: where does the name point?
        if is_internal(socket.gethostbyname(host)):
            raise OpError("That link points to a private address.", kind="private")
    except socket.gaierror:
        pass                                                         # not resolvable here: let the fetch decide
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT, stream=True)
        body = read_body(resp)
    except requests.RequestException:
        raise could_not_fetch() from None
    return _card(url, resp.status_code, ctype_of(resp.headers), body)
# @endregion rest-vh-01-vulnerable


# @region rest-vh-01-secure
def unfurl_secure(ctx, params, actor):
    url = unicodedata.normalize("NFKC", _url(params)).lower()
    if len(url) >= MAX_URL:
        raise OpError(f"Links must be shorter than {MAX_URL} characters.", kind="length")
    res = secure_get(url, headers=HEADERS)          # R1-R4: every A and AAAA answer, mapped ones unwrapped, pinned
    return _card(url, res.status, res.content_type, res.body)
# @endregion rest-vh-01-secure


def register(worker):
    worker.baseline_op("api.previews", preview_documented)
    worker.lab_op("api.previews_raw", "rest-01-raw-preview", preview_raw_vulnerable, preview_raw_secure)
    worker.lab_op("api.unfurl", "rest-vh-01-ipv6-only-name", unfurl_vulnerable, unfurl_secure)
