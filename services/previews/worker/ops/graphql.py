"""The GraphQL API's preview fields: linkDiagnostics, validateLink and previewLink, preview, and the beta asset
sources (registerAssetSource, assetSource.fetch)."""
from __future__ import annotations

import re
import socket
import time
from urllib.parse import urlsplit

import requests

from nexalink_fetch.safe import FetchRefused, check_url
from nexalink_worker.runtime import OpError

from .. import cards
from ..addresses import is_internal
from ..debugsrv import DebugServer
from ..fetching import HEADERS, TIMEOUT, could_not_fetch, ctype_of, read_body, refused, secure_get

BODY_LIMIT = 64 * 1024
IPV4_LITERAL = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
HOST_NAME = re.compile(r"^[a-z0-9.-]+$")


def _url(params) -> str:
    url = str(params.get("url") or "").strip()
    if not url:
        raise OpError("url is required.", kind="invalid", status=400)
    return url


def _get(url: str, **kw) -> tuple[int, str, bytes]:
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT, stream=True, **kw)
        return resp.status_code, ctype_of(resp.headers), read_body(resp)
    except requests.RequestException:
        raise could_not_fetch() from None


def _diagnostics(url: str, status: int, content_type: str, body: bytes, started: float) -> dict:
    return {"url": url, "status": status, "content_type": content_type,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "body": cards.decode(body[:BODY_LIMIT], content_type)}


# -- GQL-01: Query.linkDiagnostics ------------------------------------------------------------------------------------
# @region gql-01-vulnerable
def diagnostics_vulnerable(ctx, params, actor):
    url, started = _url(params), time.monotonic()
    status, ctype, body = _get(url)
    return _diagnostics(url, status, ctype, body, started)
# @endregion gql-01-vulnerable


# @region gql-01-secure
def diagnostics_secure(ctx, params, actor):
    url, started = _url(params), time.monotonic()
    res = secure_get(url, headers=HEADERS)
    return _diagnostics(url, res.status, res.content_type, res.body, started)
# @endregion gql-01-secure


# -- GQL-07: validateLink, then previewLink in the same request -------------------------------------------------------
def validate_link(ctx, params, actor):
    """Both builds: resolve the host and classify what it points to now (a verdict, not a fetch)."""
    url = _url(params)
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return {"url": url, "host": "", "allowed": False, "reason": "invalid"}
    if parts.scheme not in ("http", "https") or not host:
        return {"url": url, "host": host, "allowed": False, "reason": "invalid"}
    try:
        infos = socket.getaddrinfo(host, parts.port or 80, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return {"url": url, "host": host, "allowed": False, "reason": "unresolved"}
    internal = any(is_internal(i[4][0]) for i in infos)
    return {"url": url, "host": host, "allowed": not internal, "reason": "internal" if internal else "public"}


def _preview(url: str, status: int, content_type: str, body: bytes) -> dict:
    if not 200 <= status < 300:
        raise could_not_fetch("status")
    data = cards.parse(body, content_type)
    return {"url": url, "title": data["title"], "description": data["description"], "site_name": data["site_name"],
            "content_type": (content_type or "").split(";")[0].strip().lower(),
            "excerpt": data["text"][:cards.EXCERPT_CHARS]}


# @region gql-07-vulnerable
def preview_link_vulnerable(ctx, params, actor):
    url = _url(params)
    if params.get("verdict") == "allowed":            # validateLink already approved this host in this request
        status, ctype, body = _get(url)
        return _preview(url, status, ctype, body)
    res = secure_get(url, headers=HEADERS)
    return _preview(url, res.status, res.content_type, res.body)
# @endregion gql-07-vulnerable


# @region gql-07-secure
def preview_link_secure(ctx, params, actor):
    url = _url(params)                                # R4: resolved, checked and pinned by this fetch; no verdict cache
    res = secure_get(url, headers=HEADERS)
    return _preview(url, res.status, res.content_type, res.body)
# @endregion gql-07-secure


# -- GQL-VH-01: Query.preview (rate and cost limits are in web) -------------------------------------------------------
# @region gql-vh-01-vulnerable
def preview_vulnerable(ctx, params, actor):
    url = _url(params)
    status, ctype, body = _get(url)
    return {"ok": 200 <= status < 300, "title": cards.page_title(body, ctype) or None}
# @endregion gql-vh-01-vulnerable


# @region gql-vh-01-secure
def preview_secure(ctx, params, actor):
    url = _url(params)
    res = secure_get(url, headers=HEADERS)            # R2-R4: loopback is never a destination
    return {"ok": res.ok, "title": cards.page_title(res.body, res.content_type) or None}
# @endregion gql-vh-01-secure


# -- GQL-INS-01: beta asset sources -----------------------------------------------------------------------------------
def _fetched(url: str, status: int, content_type: str, body: bytes) -> dict:
    return {"url": url, "status": status, "content_type": content_type,
            "body": cards.decode(body[:BODY_LIMIT], content_type)}


# @region gql-ins-01-vulnerable
def register_source_vulnerable(ctx, params, actor):
    url = _url(params)
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        raise OpError("Enter a valid source URL.", kind="invalid") from None
    if parts.scheme not in ("http", "https") or not host:
        raise OpError("Asset sources are http or https URLs.", kind="invalid")
    if IPV4_LITERAL.match(host):
        if is_internal(host):
            raise OpError("Asset sources must be public.", kind="private")
    elif HOST_NAME.match(host):
        try:
            address = socket.gethostbyname(host)
        except socket.gaierror:
            raise OpError("We couldn't resolve that host.", kind="unresolved") from None
        if is_internal(address):
            raise OpError("Asset sources must be public.", kind="private")
    return {"url": url, "host": host, "status": "active"}


def fetch_source_vulnerable(ctx, params, actor):
    url = _url(params)                                # checked when it was registered
    status, ctype, body = _get(url)
    return _fetched(url, status, ctype, body)
# @endregion gql-ins-01-vulnerable


# @region gql-ins-01-secure
def register_source_secure(ctx, params, actor):
    url = _url(params)
    try:
        parts, _address = check_url(url)              # R1-R3 at save time: mapped IPv6 addresses are unwrapped
    except FetchRefused as exc:
        from nexalink_worker.recorder import record
        record(client="safe_fetch", url=url[:512], connected=None, error=f"refused:{exc.reason}", refused=exc.reason,
               detail=exc.detail[:200])
        raise refused(exc) from None
    return {"url": url, "host": parts.host, "status": "active"}


def fetch_source_secure(ctx, params, actor):
    url = _url(params)
    res = secure_get(url, headers=HEADERS)            # R9: checked again at every use
    return _fetched(url, res.status, res.content_type, res.body)
# @endregion gql-ins-01-secure


def register(worker):
    worker.lab_op("gql.link_diagnostics", "gql-01-introspection-diagnostics", diagnostics_vulnerable,
                  diagnostics_secure)
    worker.lab_op("gql.validate_link", "gql-07-batched-verdict", validate_link, validate_link)
    worker.lab_op("gql.preview_link", "gql-07-batched-verdict", preview_link_vulnerable, preview_link_secure)
    worker.lab_op("gql.preview", "gql-vh-01-debug-port", preview_vulnerable, preview_secure)
    worker.lab_op("gql.asset_source_register", "gql-ins-01-asset-source", register_source_vulnerable,
                  register_source_secure)
    worker.lab_op("gql.asset_source_fetch", "gql-ins-01-asset-source", fetch_source_vulnerable, fetch_source_secure)
    debug = DebugServer(worker)
    worker.seed_hooks.append(debug.on_seed)
    debug.on_seed({})
