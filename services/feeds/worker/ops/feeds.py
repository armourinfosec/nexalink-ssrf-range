"""Feeds pages: add a feed from an approved publisher, discover the feeds a website announces, subscribe to one, and
preview an item's media."""
from __future__ import annotations

import socket
from urllib.parse import urlsplit

import urllib3

from nexalink_fetch.safe import FetchRefused, parse_url, safe_fetch
from nexalink_worker.runtime import OpError

from .. import feedlib as fl


# -- Add feed (approved publishers) ---------------------------------------------------------------------------------
# @region flt-07-parser-differential-vulnerable
def add_feed_vulnerable(ctx, params, actor):
    """Add a feed by URL. The allowlist reads the host with urllib.parse; requests (urllib3) parses the same URL
    again when it connects, and the two parsers do not always agree on where the host is."""
    feed_url = fl.text_param(params, "feed_url")
    try:
        host = (urlsplit(feed_url).hostname or "").lower()
    except ValueError:
        raise fl.invalid("Enter the feed's full address.") from None
    if host not in fl.APPROVED:
        raise fl.not_approved()
    got = fl.get(feed_url, allow_redirects=False)
    return fl.feed_answer(got, feed_url, fl.APPROVED[host])
# @endregion flt-07-parser-differential-vulnerable


# @region flt-07-parser-differential-secure
def add_feed_secure(ctx, params, actor):
    """R1: one strict parser decides (a backslash, userinfo or an odd host is refused), its host is the one the
    allowlist checks, and the request is built from its parts, never from the original string."""
    feed_url = fl.text_param(params, "feed_url")
    pol = fl.policy()
    try:
        parts = parse_url(feed_url, pol)
        if parts.host not in fl.APPROVED:
            raise fl.not_approved()
        result = safe_fetch(parts.url(), purpose="feed", policy=pol, follow_redirects=False)
    except FetchRefused:
        raise fl.refused() from None
    return fl.feed_answer(fl.Fetched.of(result), parts.url(), fl.APPROVED[parts.host])
# @endregion flt-07-parser-differential-secure


# -- Discover from a website ----------------------------------------------------------------------------------------
# @region rbd-01-check-then-resolve-vulnerable
def discover_vulnerable(ctx, params, actor):
    """Find the feeds a website announces. The check resolves the name and classifies every address correctly;
    then requests connects and resolves the name a second time, on its own."""
    site_url = fl.text_param(params, "site_url")
    prepared = fl.prepare(site_url)                    # the URL exactly as requests will connect to it
    target = urllib3.util.parse_url(prepared.url)
    pol = fl.policy()
    scheme = (target.scheme or "").lower()
    port = target.port or pol.default_port(scheme)
    if scheme not in pol.schemes or port not in pol.ports or not target.host:
        raise OpError("NexaLink can discover feeds on public websites only.", kind="not_public")
    try:
        infos = socket.getaddrinfo(target.host.strip("[]"), port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise OpError("We couldn't find that website.", kind="not_found") from None
    if not infos or not all(pol.allows_address(info[4][0]) for info in infos):
        raise OpError("NexaLink can discover feeds on public websites only.", kind="not_public")
    got = fl.send(prepared, allow_redirects=False)     # urllib3 looks the name up again here
    return fl.discovery(got, site_url)
# @endregion rbd-01-check-then-resolve-vulnerable


# @region rbd-01-check-then-resolve-secure
def discover_secure(ctx, params, actor):
    """R4: safe_fetch resolves the name once, checks that address and connects to that address; no second lookup
    exists that could answer differently."""
    site_url = fl.text_param(params, "site_url")
    try:
        result = safe_fetch(site_url, purpose="generic", policy=fl.policy(), follow_redirects=False)
    except FetchRefused:
        raise fl.refused() from None
    return fl.discovery(fl.Fetched.of(result), site_url)
# @endregion rbd-01-check-then-resolve-secure


# -- Subscribe (to a feed found by discovery) -----------------------------------------------------------------------
def subscribe(ctx, params, actor):
    """The feed's own address is checked when it is added: safe_fetch, every redirect checked."""
    feed_url = fl.text_param(params, "feed_url")
    try:
        result = safe_fetch(feed_url, purpose="feed", policy=fl.policy())
    except FetchRefused:
        raise fl.refused() from None
    got = fl.Fetched.of(result)
    if fl.parse_feed(got.body, got.content_type, got.url) is None:
        raise OpError("That address didn't return a feed.", kind="not_a_feed")
    return fl.feed_answer(got, feed_url)


# -- Media preview --------------------------------------------------------------------------------------------------
# @region doc-04-feed-enclosure-vulnerable
def media_preview_vulnerable(ctx, params, actor):
    """Preview an item's media. The URL comes from the item's <enclosure url="…"> in the feed document: the feed's
    own address was checked when the feed was added, the addresses inside it never are."""
    url = fl.text_param(params, "url")
    got = fl.get(url)
    return fl.media(got, fl.text_param(params, "type", 100))
# @endregion doc-04-feed-enclosure-vulnerable


# @region doc-04-feed-enclosure-secure
def media_preview_secure(ctx, params, actor):
    """R9: an address taken from a document goes through safe_fetch when it is used, like any other."""
    url = fl.text_param(params, "url")
    try:
        result = safe_fetch(url, purpose="generic", policy=fl.policy())
    except FetchRefused:
        raise fl.refused() from None
    return fl.media(fl.Fetched.of(result), fl.text_param(params, "type", 100))
# @endregion doc-04-feed-enclosure-secure


def register(worker) -> None:
    worker.lab_op("feeds.add", "flt-07-parser-differential", add_feed_vulnerable, add_feed_secure)
    worker.lab_op("feeds.discover", "rbd-01-check-then-resolve", discover_vulnerable, discover_secure)
    worker.lab_op("feeds.media_preview", "doc-04-feed-enclosure", media_preview_vulnerable, media_preview_secure)
    worker.baseline_op("feeds.subscribe", subscribe)
