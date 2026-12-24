"""The feed APIs: REST paging of a feed's items, SOAP SubscriptionService and FeedService, and the GraphQL feed
source test and addPublisherFeed mutation."""
from __future__ import annotations

from urllib.parse import urljoin

import urllib3

from nexalink_fetch.safe import FetchRefused, parse_url, safe_fetch
from nexalink_worker.runtime import OpError

from .. import feedlib as fl


# -- REST: GET /api/v2/feeds/{id}/items?cursor= ---------------------------------------------------------------------
# @region rest-05-cursor-next-vulnerable
def items_page_vulnerable(ctx, params, actor):
    """The next page of a feed's items. The cursor the client sends back carries the publisher's `next` URL; it
    must start with the feed's publisher origin, and requests follows whatever redirects that page answers."""
    feed_url = fl.text_param(params, "feed_url")
    next_url = fl.text_param(params, "next")
    origin = fl.origin(feed_url)
    if not origin or not next_url.startswith(origin + "/"):
        raise OpError("This cursor doesn't belong to this feed.", kind="invalid_cursor", status=400)
    got = fl.get(next_url, allow_redirects=True)
    return fl.page_answer(got)
# @endregion rest-05-cursor-next-vulnerable


# @region rest-05-cursor-next-secure
def items_page_secure(ctx, params, actor):
    """The cursor is only a page number: the upstream address is the one NexaLink derives from the stored feed,
    a cursor carrying any other URL is refused, and the fetch goes through safe_fetch (R6, R9)."""
    feed_url = fl.text_param(params, "feed_url")
    try:
        page = max(2, min(int(params.get("page") or 2), 50))
    except (TypeError, ValueError):
        raise OpError("This cursor doesn't belong to this feed.", kind="invalid_cursor", status=400) from None
    expected = fl.page_url(feed_url, page)
    if fl.text_param(params, "next") != expected:
        raise fl.refused()
    try:
        result = safe_fetch(expected, purpose="feed", policy=fl.policy())
    except FetchRefused:
        raise fl.refused() from None
    return fl.page_answer(fl.Fetched.of(result))
# @endregion rest-05-cursor-next-secure


# -- SOAP: SubscriptionService --------------------------------------------------------------------------------------
def register_endpoint(ctx, params, actor):
    """RegisterEndpoint validates <Endpoint>: safe_fetch, and it must answer with a feed."""
    endpoint = fl.text_param(params, "endpoint")
    try:
        result = safe_fetch(endpoint, purpose="feed", policy=fl.policy())
    except FetchRefused:
        raise OpError("The endpoint isn't a feed NexaLink can reach.", kind="refused") from None
    got = fl.Fetched.of(result)
    if fl.parse_feed(got.body, got.content_type, got.url) is None:
        raise OpError("The endpoint didn't return a feed.", kind="not_a_feed")
    return fl.feed_answer(got, endpoint)


# @region soap-06-mirror-endpoint-vulnerable
def refresh_vulnerable(ctx, params, actor):
    """RefreshSubscription. RegisterEndpoint validated <Endpoint>; the <ext:Mirror> extension element was stored as
    it was sent, and a refresh reads from the mirror when the subscription has one."""
    source = fl.text_param(params, "mirror_url") or fl.text_param(params, "feed_url")
    got = fl.get(source)
    return fl.refresh_answer(got, source)
# @endregion soap-06-mirror-endpoint-vulnerable


# @region soap-06-mirror-endpoint-secure
def refresh_secure(ctx, params, actor):
    """R9: every stored address, the mirror included, goes through safe_fetch at refresh time."""
    source = fl.text_param(params, "mirror_url") or fl.text_param(params, "feed_url")
    try:
        result = safe_fetch(source, purpose="feed", policy=fl.policy())
    except FetchRefused:
        raise fl.refused() from None
    return fl.refresh_answer(fl.Fetched.of(result), source)
# @endregion soap-06-mirror-endpoint-secure


# -- SOAP: FeedService ValidateFeed ---------------------------------------------------------------------------------
class _RedirectRefused(Exception):
    def __init__(self, hop: int):
        super().__init__(hop)
        self.hop = hop


# @region soap-vh-03-307-hop-vulnerable
def validate_feed_vulnerable(ctx, params, actor):
    """ValidateFeed. The first address must be an approved publisher's; a response hook checks where each redirect
    goes before requests follows it. The hook looks at 301, 302 and 303, the redirects it knows."""
    feed_url = fl.text_param(params, "feed_url")
    hops: list[str] = []

    def check_redirect(resp, *args, **kwargs):
        if resp.status_code in (301, 302, 303):
            location = urljoin(resp.url, resp.headers.get("Location", ""))
            hops.append(location)
            if not fl.public_destination(location):
                raise _RedirectRefused(len(hops))
        return resp

    prepared = fl.prepare(feed_url, hooks={"response": [check_redirect]})
    host = (urllib3.util.parse_url(prepared.url).host or "").lower()
    if host not in fl.APPROVED:
        raise OpError("Only feeds from approved publishers can be validated.", kind="not_approved")
    try:
        got = fl.send(prepared, allow_redirects=True)
    except _RedirectRefused as exc:
        raise OpError(f"Redirect {exc.hop} goes to an address that isn't allowed.", kind="redirect_refused",
                      detail={"redirects": exc.hop}) from None
    return fl.validation(got)
# @endregion soap-vh-03-307-hop-vulnerable


# @region soap-vh-03-307-hop-secure
def validate_feed_secure(ctx, params, actor):
    """R6 by hand: safe_fetch follows every 3xx itself (301, 302, 303, 307 and 308) and checks each new address
    exactly like the first; the approved-publisher rule still applies to the first address."""
    feed_url = fl.text_param(params, "feed_url")
    pol = fl.policy()
    try:
        parts = parse_url(feed_url, pol)
        if parts.host not in fl.APPROVED:
            raise OpError("Only feeds from approved publishers can be validated.", kind="not_approved")
        result = safe_fetch(parts.url(), purpose="feed", policy=pol)
    except FetchRefused:
        raise fl.refused() from None
    return fl.validation(fl.Fetched.of(result))
# @endregion soap-vh-03-307-hop-secure


# -- GraphQL: workspace { feedSource(id:) { test(url:) } } ----------------------------------------------------------
# @region gql-02-nested-test-vulnerable
def feed_source_test_vulnerable(ctx, params, actor):
    """FeedSource.test(url:): fetch an address the way the source would, and show what came back."""
    got = fl.get(fl.text_param(params, "url"))
    return fl.test_answer(got)
# @endregion gql-02-nested-test-vulnerable


# @region gql-02-nested-test-secure
def feed_source_test_secure(ctx, params, actor):
    """safe_fetch, however deep in the query the argument sits."""
    try:
        result = safe_fetch(fl.text_param(params, "url"), purpose="generic", policy=fl.policy())
    except FetchRefused:
        raise fl.refused() from None
    return fl.test_answer(fl.Fetched.of(result))
# @endregion gql-02-nested-test-secure


# -- GraphQL: addPublisherFeed(input: {publisher, path}) ------------------------------------------------------------
# @region gql-05-input-path-vulnerable
def add_publisher_feed_vulnerable(ctx, params, actor):
    """addPublisherFeed: the origin comes from the publisher, the path from the caller, and requests follows the
    publisher's redirects wherever they lead."""
    publisher, origin = fl.publisher_origin(params.get("publisher"))
    url = origin + fl.feed_path(params.get("path"))
    got = fl.get(url, allow_redirects=True)
    return fl.feed_answer(got, url, publisher)
# @endregion gql-05-input-path-vulnerable


# @region gql-05-input-path-secure
def add_publisher_feed_secure(ctx, params, actor):
    """R6: safe_fetch follows redirects itself and checks every new address; a trusted origin vouches for its own
    pages, not for where they send you."""
    publisher, origin = fl.publisher_origin(params.get("publisher"))
    url = origin + fl.feed_path(params.get("path"))
    try:
        result = safe_fetch(url, purpose="feed", policy=fl.policy())
    except FetchRefused:
        raise fl.refused() from None
    return fl.feed_answer(fl.Fetched.of(result), url, publisher)
# @endregion gql-05-input-path-secure


def register(worker) -> None:
    worker.lab_op("api.feeds.items_page", "rest-05-cursor-next", items_page_vulnerable, items_page_secure)
    worker.lab_op("soap.subscription.refresh", "soap-06-mirror-endpoint", refresh_vulnerable, refresh_secure)
    worker.lab_op("soap.feed.validate", "soap-vh-03-307-hop", validate_feed_vulnerable, validate_feed_secure)
    worker.lab_op("gql.feed_source_test", "gql-02-nested-test", feed_source_test_vulnerable, feed_source_test_secure)
    worker.lab_op("gql.add_publisher_feed", "gql-05-input-path", add_publisher_feed_vulnerable,
                  add_publisher_feed_secure)
    worker.baseline_op("soap.subscription.register", register_endpoint)
