"""Short-link referrers: the site title on Links → Insights, and the verified referrers of link analytics."""
from __future__ import annotations

import socket
from urllib.parse import urlsplit

import requests

from nexalink_worker.runtime import OpError

from .. import cards
from ..addresses import is_internal
from ..fetching import HEADERS, TIMEOUT, could_not_fetch, ctype_of, read_body, refuse_without_fetching


def _referrer(params) -> tuple[str, str, str]:
    url = str(params.get("url") or "").strip()
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        raise OpError("Not a referrer address.", kind="invalid") from None
    if parts.scheme not in ("http", "https") or not host:
        raise OpError("Not a referrer address.", kind="invalid")
    return url, parts.scheme, parts.netloc


# @region hdr-01-vulnerable
def site_title_vulnerable(ctx, params, actor):
    url, scheme, netloc = _referrer(params)
    home = f"{scheme}://{netloc}/"                   # the referring site's home page names the site
    try:
        resp = requests.get(home, headers=HEADERS, timeout=TIMEOUT, stream=True)
        body = read_body(resp, 512 * 1024)
    except requests.RequestException:
        raise could_not_fetch() from None
    return {"url": url, "status": resp.status_code, "title": cards.page_title(body, ctype_of(resp.headers))}
# @endregion hdr-01-vulnerable


# @region hdr-01-secure
def site_title_secure(ctx, params, actor):
    # R9: a URL from a visitor's Referer header is never fetched. Insights shows the host, and a title only when a
    # member saved a link to that page (web reads it from the preview cache).
    url, _scheme, _netloc = _referrer(params)
    raise refuse_without_fetching(url, "host", "referrer URLs are not fetched")
# @endregion hdr-01-secure


# @region gql-ins-04-vulnerable
def verify_vulnerable(ctx, params, actor):
    url, _scheme, netloc = _referrer(params)
    host = urlsplit(url).hostname
    try:
        infos = socket.getaddrinfo(host, urlsplit(url).port or 80, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return {"url": url, "verified": False, "reason": "unresolved"}
    addresses = sorted({i[4][0] for i in infos})
    verified = bool(addresses) and not any(is_internal(a) for a in addresses)
    return {"url": url, "verified": verified, "reason": "public" if verified else "private"}


def titles_vulnerable(ctx, params, actor):
    url, _scheme, _netloc = _referrer(params)        # verified when it arrived, so fetched as it is now
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT, stream=True)
        body = read_body(resp, 512 * 1024)
    except requests.RequestException:
        raise could_not_fetch() from None
    return {"url": url, "status": resp.status_code, "title": cards.page_title(body, ctype_of(resp.headers))}
# @endregion gql-ins-04-vulnerable


# @region gql-ins-04-secure
def verify_secure(ctx, params, actor):
    url, _scheme, _netloc = _referrer(params)        # R9: never resolved or fetched
    raise refuse_without_fetching(url, "host", "referrer URLs are not fetched")


def titles_secure(ctx, params, actor):
    url, _scheme, _netloc = _referrer(params)        # R9; titles come from the preview cache of saved links
    raise refuse_without_fetching(url, "host", "referrer URLs are not fetched")
# @endregion gql-ins-04-secure


def register(worker):
    worker.lab_op("referrers.site_title", "hdr-01-referer-callback", site_title_vulnerable, site_title_secure)
    worker.lab_op("analytics.verify_referrer", "gql-ins-04-referrer-titles", verify_vulnerable, verify_secure)
    worker.lab_op("analytics.referrer_titles", "gql-ins-04-referrer-titles", titles_vulnerable, titles_secure)
