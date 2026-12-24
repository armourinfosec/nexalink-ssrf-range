"""The feed APIs: REST paging of a feed's items (GET /api/v2/feeds/{id}/items), SOAP SubscriptionService and
FeedService, and GraphQL feed sources (workspace { feedSource(id:) { test(url:) } }) and addPublisherFeed."""
from __future__ import annotations

import base64
import binascii
import json

from flask import g, request
from graphql import GraphQLError
from lxml import etree

from nexalink import db
from nexalink.api.graphql import schema_part
from nexalink.api.rest import ApiError, rest_route
from nexalink.api.soap import Fault, soap_service
from nexalink.views._util import now_iso

from .feeds_feeds import call, error_of, replace_items, store_feed

# -- REST -----------------------------------------------------------------------------------------------------------
PAGE_SIZE = 20
ITEM_COLUMNS = "id, title, link, summary, guid, published_at"


def page_url(feed_url: str, page: int) -> str:
    """The publisher's address for one page of a feed's archive (?page=, RFC 5005 style)."""
    return feed_url + ("&" if "?" in feed_url else "?") + f"page={int(page)}"


def encode_cursor(feed: dict, page: int) -> str:
    raw = json.dumps({"feed": feed["id"], "page": page, "next": page_url(feed["feed_url"], page)},
                     separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> dict:
    text = cursor.strip().replace("+", "-").replace("/", "_")
    try:
        data = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        raise ApiError(400, "The cursor is not valid.", "invalid_cursor") from None
    if not isinstance(data, dict):
        raise ApiError(400, "The cursor is not valid.", "invalid_cursor")
    return data


def _api_error(res: dict):
    kind = res.get("error_kind") or "error"
    status, code = {"invalid_cursor": (400, "invalid_cursor"), "refused": (422, "fetch_refused"),
                    "network": (502, "fetch_failed"), "not_a_feed": (422, "not_a_feed"),
                    "busy": (503, "unavailable"), "unavailable": (503, "unavailable")}.get(kind, (422, "fetch_failed"))
    return ApiError(status, error_of(res), code)


def _feed_json(feed: dict) -> dict:
    return {"id": feed["id"], "title": feed["title"], "feed_url": feed["feed_url"], "publisher": feed["publisher"]}


@rest_route("/api/v2/feeds/<int:feed_id>/items", methods=["GET"], openapi={
    "summary": "A feed's items, a page at a time",
    "description": "The first page holds the newest items NexaLink has stored. Pass `next_cursor` back as `cursor` "
                   "to read older items from the publisher.",
    "parameters": [{"name": "cursor", "in": "query", "required": False, "schema": {"type": "string"},
                    "description": "The `next_cursor` of the previous page"}]})
def feed_items(feed_id):
    """A feed's items, a page at a time"""
    feed = db.one("SELECT * FROM feeds WHERE id = ? AND workspace_id = ?", (feed_id, g.workspace["id"]))
    if feed is None:
        raise ApiError(404, "No such feed.", "not_found")
    cursor = request.args.get("cursor", "")
    if not cursor:
        items = db.query(f"SELECT {ITEM_COLUMNS} FROM feed_items WHERE feed_id = ? ORDER BY published_at DESC, id DESC "
                         f"LIMIT ?", (feed_id, PAGE_SIZE))
        return {"feed": _feed_json(feed), "page": 1, "items": items, "next_cursor": encode_cursor(feed, 2)}
    data = decode_cursor(cursor)
    if data.get("feed") != feed_id:
        raise ApiError(400, "This cursor belongs to another feed.", "invalid_cursor")
    try:
        page = int(data.get("page") or 2)
    except (TypeError, ValueError):
        raise ApiError(400, "The cursor is not valid.", "invalid_cursor") from None
    if not 2 <= page <= 50:
        raise ApiError(400, "The cursor is not valid.", "invalid_cursor")
    res = call("api.feeds.items_page", {"feed_id": feed_id, "feed_url": feed["feed_url"], "page": page,
                                        "next": str(data.get("next") or "")})
    if not res.get("ok"):
        raise _api_error(res)
    result = res["result"]
    items = [{"title": i.get("title"), "link": i.get("link"), "summary": i.get("summary"), "guid": i.get("guid"),
              "published_at": i.get("published")} for i in result.get("items") or []]
    return {"feed": _feed_json(feed), "page": page, "items": items,
            "next_cursor": encode_cursor(feed, page + 1) if result.get("has_next") and page < 50 else None}


# -- SOAP: SubscriptionService ----------------------------------------------------------------------------------------
SUB_NS = "urn:nexalink:feeds:subscriptions"
EXT_NS = "urn:nexalink:feeds:subscription-ext"
SUB_TYPES = (
    '<xsd:complexType name="Subscription">'
    '<xsd:annotation><xsd:documentation>A publisher feed endpoint. Extension elements from '
    f'{EXT_NS} may follow Title: ext:Mirror (anyURI) names a mirror of the endpoint that refreshes read from, '
    'ext:Priority (int) orders refreshes.</xsd:documentation></xsd:annotation>'
    '<xsd:sequence><xsd:element name="Endpoint" type="xsd:anyURI"/>'
    '<xsd:element name="Title" type="xsd:string" minOccurs="0"/>'
    '<xsd:any namespace="##other" processContents="lax" minOccurs="0" maxOccurs="unbounded"/>'
    '</xsd:sequence></xsd:complexType>'
)
subscriptions = soap_service(
    "SubscriptionService", SUB_NS,
    documentation="Subscribe a workspace to a publisher's feed endpoint, refresh it and read its state. "
                  f"A Subscription may carry extension elements from {EXT_NS}, such as ext:Mirror.",
    types_xsd=SUB_TYPES)


def _can_write() -> bool:
    return (g.get("role") or "") in ("owner", "admin", "member") or bool((g.get("user") or {}).get("is_platform_admin"))


def _extension(parent, name: str) -> str:
    for el in parent.iter():
        if isinstance(el.tag, str) and etree.QName(el).localname == name and etree.QName(el).namespace == EXT_NS:
            return "".join(el.itertext()).strip()
    return ""


def _subscription(call_, required: bool = True) -> dict:
    raw = call_.value("SubscriptionId")
    try:
        sub_id = int(raw)
    except ValueError:
        raise Fault("Client.Validation", "SubscriptionId must be a number.", detail={"Field": "SubscriptionId"}) \
            from None
    feed = db.one("SELECT * FROM feeds WHERE id = ? AND workspace_id = ?", (sub_id, g.workspace["id"]))
    if feed is None:
        raise Fault("Client.NotFound", "No such subscription.", detail={"SubscriptionId": sub_id})
    return feed


@subscriptions.operation(
    "RegisterEndpoint", input_xsd='<xsd:element name="Subscription" type="tns:Subscription"/>',
    output_xsd='<xsd:element name="SubscriptionId" type="xsd:int"/><xsd:element name="Title" type="xsd:string"/>'
               '<xsd:element name="Status" type="xsd:string"/><xsd:element name="Items" type="xsd:int"/>',
    documentation="Subscribe to a feed endpoint. The endpoint must answer with a feed NexaLink can reach.")
def register_endpoint(call_):
    if not _can_write():
        raise Fault("Client.Authorization", "Your role does not allow this.")
    subscription = call_.find("Subscription")
    if subscription is None:
        raise Fault("Client.Validation", "A Subscription is required.", detail={"Field": "Subscription"})
    endpoint = call_.value("Endpoint", root=subscription)
    if not endpoint:
        raise Fault("Client.Validation", "Endpoint is required.", detail={"Field": "Endpoint"})
    title = call_.value("Title", root=subscription)
    mirror = _extension(subscription, "Mirror")
    res = call("soap.subscription.register", {"endpoint": endpoint})
    if not res.get("ok"):
        if res.get("error_kind") in ("busy", "unavailable"):
            raise Fault("Server", error_of(res))
        raise Fault("Client.Validation", error_of(res), detail={"Field": "Endpoint"})
    feed_id, count = store_feed(res["result"], endpoint, mirror_url=mirror, title=title[:200])
    return {"SubscriptionId": feed_id, "Title": db.scalar("SELECT title FROM feeds WHERE id = ?", (feed_id,)),
            "Status": "active", "Items": count}


@subscriptions.operation(
    "RefreshSubscription", input_xsd='<xsd:element name="SubscriptionId" type="xsd:int"/>',
    output_xsd='<xsd:element name="SubscriptionId" type="xsd:int"/><xsd:element name="Status" type="xsd:string"/>'
               '<xsd:element name="Items" type="xsd:int"/><xsd:element name="Source" type="xsd:anyURI"/>'
               '<xsd:element name="Detail" type="xsd:string"/><xsd:element name="RefreshedAt" type="xsd:dateTime"/>',
    documentation="Read the subscription's feed again now (from its mirror when it has one).")
def refresh_subscription(call_):
    if not _can_write():
        raise Fault("Client.Authorization", "Your role does not allow this.")
    feed = _subscription(call_)
    res = call("soap.subscription.refresh", {"feed_url": feed["feed_url"], "mirror_url": feed["mirror_url"] or ""})
    if res.get("error_kind") in ("busy", "unavailable"):
        raise Fault("Server", error_of(res))
    now = now_iso()
    source = feed["mirror_url"] or feed["feed_url"]
    count = 0
    if res.get("ok"):
        result = res["result"]
        status, detail, source = result["status"], result["detail"], result.get("source") or source
        if status == "ok":
            count = replace_items(feed["id"], result.get("items") or [])
    else:
        status, detail = "failed", error_of(res)
    db.execute("UPDATE feeds SET status = ?, last_fetched_at = ? WHERE id = ?", (status, now, feed["id"]))
    return {"SubscriptionId": feed["id"], "Status": status, "Items": count, "Source": source, "Detail": detail,
            "RefreshedAt": now}


@subscriptions.operation(
    "GetSubscription", input_xsd='<xsd:element name="SubscriptionId" type="xsd:int"/>',
    output_xsd='<xsd:element name="SubscriptionId" type="xsd:int"/><xsd:element name="Title" type="xsd:string"/>'
               '<xsd:element name="Endpoint" type="xsd:anyURI"/><xsd:element name="Status" type="xsd:string"/>'
               '<xsd:element name="Items" type="xsd:int"/>'
               '<xsd:element name="LastRefresh" type="xsd:dateTime" minOccurs="0"/>'
               '<xsd:any namespace="##other" processContents="lax" minOccurs="0" maxOccurs="unbounded"/>',
    documentation="A subscription's endpoint, extensions and last refresh.")
def get_subscription(call_):
    feed = _subscription(call_)
    out = {"SubscriptionId": feed["id"], "Title": feed["title"], "Endpoint": feed["feed_url"],
           "Status": feed["status"], "Items": db.scalar("SELECT COUNT(*) FROM feed_items WHERE feed_id = ?",
                                                        (feed["id"],)),
           "LastRefresh": feed["last_fetched_at"] or ""}
    if feed["mirror_url"]:
        out["Mirror"] = feed["mirror_url"]
    return out


# -- SOAP: FeedService ------------------------------------------------------------------------------------------------
FEED_NS = "urn:nexalink:feeds"
feed_service = soap_service("FeedService", FEED_NS,
                            documentation="Check a publisher's feed before you add it to a workspace.")
FAULT_CODES = {"not_approved": "Client.NotApproved", "redirect_refused": "Client.Redirect",
               "not_a_feed": "Client.NotAFeed", "refused": "Client.Unreachable", "network": "Client.Unreachable",
               "invalid": "Client.Validation"}


@feed_service.operation(
    "ValidateFeed", input_xsd='<xsd:element name="FeedUrl" type="xsd:anyURI"/>',
    output_xsd='<xsd:element name="Valid" type="xsd:boolean"/><xsd:element name="Title" type="xsd:string"/>'
               '<xsd:element name="Items" type="xsd:int"/><xsd:element name="Redirects" type="xsd:int"/>',
    documentation="Fetch a feed from an approved publisher (Northwind News, Harbor Weekly) and report whether it "
                  "is a valid feed. Redirects are followed, and each one is checked.")
def validate_feed(call_):
    feed_url = call_.value("FeedUrl")
    if not feed_url:
        raise Fault("Client.Validation", "FeedUrl is required.", detail={"Field": "FeedUrl"})
    res = call("soap.feed.validate", {"feed_url": feed_url})
    if not res.get("ok"):
        kind = res.get("error_kind") or "error"
        if kind in ("busy", "unavailable"):
            raise Fault("Server", error_of(res))
        redirects = (res.get("detail") or {}).get("redirects")
        raise Fault(FAULT_CODES.get(kind, "Client"), error_of(res),
                    detail={"Redirects": redirects} if redirects is not None else None)
    result = res["result"]
    return {"Valid": True, "Title": result.get("title") or "", "Items": result.get("items", 0),
            "Redirects": result.get("redirects", 0)}


# -- GraphQL ----------------------------------------------------------------------------------------------------------
SDL = '''
"A feed the workspace follows, seen as a source of items."
type FeedSource {
  id: ID!
  title: String!
  url: String!
  publisher: String
  status: String
  "Fetch an address the way this source would (its own address when url is left out) and show what came back."
  test(url: String): FeedSourceTest!
}
"What an address answered."
type FeedSourceTest { url: String! status: Int! contentType: String body: String }
extend type Workspace {
  "One of the workspace's feeds as a source."
  feedSource(id: ID!): FeedSource
}
"A publisher NexaLink reads feeds from by path."
enum FeedPublisher { NORTHWIND HARBOR }
input AddPublisherFeedInput {
  publisher: FeedPublisher!
  "The feed's path on the publisher's site, for example /feed.xml."
  path: String!
  title: String
}
type AddPublisherFeedPayload { feed: Feed! itemCount: Int! }
extend type Mutation {
  "Follow a feed from an approved publisher by its path."
  addPublisherFeed(input: AddPublisherFeedInput!): AddPublisherFeedPayload
}
'''


def _source(row):
    if row is None:
        return None
    return {"id": row["id"], "title": row["title"], "url": row["feed_url"], "publisher": row["publisher"],
            "status": row["status"]}


def _feed_source(workspace, info, id):
    try:
        feed_id = int(id)
    except (TypeError, ValueError):
        return None
    return _source(db.one("SELECT * FROM feeds WHERE id = ? AND workspace_id = ?", (feed_id, workspace["id"])))


def _feed_source_test(source, info, url=None):
    res = call("gql.feed_source_test", {"url": url if url is not None else source["url"], "feed_id": source["id"]})
    if not res.get("ok"):
        raise GraphQLError(error_of(res))
    result = res["result"]
    return {"url": result.get("url") or "", "status": int(result.get("status") or 0),
            "contentType": result.get("content_type") or "", "body": result.get("body") or ""}


def _add_publisher_feed(_obj, info, input):
    if info.context.role not in ("owner", "admin", "member"):
        raise GraphQLError("Your role does not allow this.")
    res = call("gql.add_publisher_feed", {"publisher": input.get("publisher"), "path": input.get("path")})
    if not res.get("ok"):
        raise GraphQLError(error_of(res))
    result = res["result"]
    feed_id, count = store_feed(result, str(result["feed"].get("url") or ""), title=(input.get("title") or "")[:200])
    row = db.one("SELECT * FROM feeds WHERE id = ?", (feed_id,))
    return {"feed": {"id": row["id"], "title": row["title"], "url": row["feed_url"], "publisher": row["publisher"],
                     "status": row["status"]}, "itemCount": count}


schema_part(SDL, resolvers={"Workspace.feedSource": _feed_source, "FeedSource.test": _feed_source_test,
                            "Mutation.addPublisherFeed": _add_publisher_feed})
