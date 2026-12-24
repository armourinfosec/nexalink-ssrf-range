"""GraphQL for integrations and monitors: testConnector (a connector's connection test with the URL scalar),
reachable(url:) and createMonitor, and status-page widgets (subscribeStatusPage, statusPageWidgets).

The connectors service does the fetching; this module checks input, applies the limits and keeps the monitors.
"""
from __future__ import annotations

import ipaddress
import time
from urllib.parse import urlsplit

from flask import g
from graphql import GraphQLError, GraphQLScalarType, StringValueNode
from graphql.execution.values import get_argument_values
from graphql.language import FieldNode, FragmentSpreadNode, InlineFragmentNode

from .. import db
from ..api.graphql import schema_part
from ..modes import mode
from ..ratelimit import allow
from ..ratelimit import reset as reset_limits
from ..rpc import BUSY, RpcError, baseline, op

WORKER = "connectors"
MODE_URL_SCALAR = "graphql.url_scalar"          # GQL-03: how the URL scalar reads variables and literals
MODE_REACHABLE_LIMIT = "graphql.reachable"      # GQL-04: what the reachability limit counts
MAX_MONITORS = 25

# Monitors restored with the "monitors" dataset start with fresh reachability limits.
DATASETS = {"monitors": ["monitors", "monitor_results"]}


def seed(_db, dataset: str) -> None:
    if dataset == "monitors":
        reset_limits("graphql.reachable")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _member(info) -> None:
    if info.context.role not in ("owner", "admin", "member"):
        raise GraphQLError("Your role does not allow this.")


def _call(operation: str, params: dict, kind: str = "op") -> dict:
    res = (op if kind == "op" else baseline)(WORKER, operation, params)
    if not res.get("ok"):
        raise RpcError(res.get("error") or BUSY, res.get("error_kind") or "error")
    return res.get("result") or {}


# -- the URL scalar and testConnector ---------------------------------------------------------------------------------
_NON_PUBLIC = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "::ffff:0:0/96")]
_NON_PUBLIC_NAMES = ("localhost", ".localhost", ".internal", ".local", ".lan", ".corp", ".home.arpa")


def _url_syntax(value) -> str:
    if not isinstance(value, str):
        raise GraphQLError("URL must be a string.")
    url = value.strip()
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        host = None
    if len(url) > 2048 or parts.scheme not in ("http", "https") or not host:
        raise GraphQLError("URL must be an absolute http:// or https:// address.")
    return url


# @region gql-03-scalar-literal-vulnerable
def _url_public(value) -> str:
    """Variables: the URL must be absolute and point to a public host."""
    url = _url_syntax(value)
    host = (urlsplit(url).hostname or "").rstrip(".").lower()
    if host == "localhost" or host.endswith(_NON_PUBLIC_NAMES):
        raise GraphQLError("URL must point to a public address.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return url
    if any(address in net for net in _NON_PUBLIC if net.version == address.version):
        raise GraphQLError("URL must point to a public address.")
    return url


def _url_literal_unchecked(node, _variables=None) -> str:
    """Inline literals: only the type of the node is looked at."""
    if not isinstance(node, StringValueNode):
        raise GraphQLError("URL must be a string.")
    return node.value
# @endregion gql-03-scalar-literal-vulnerable


# @region gql-03-scalar-literal-secure
def _url_any_path(value) -> str:
    """One function for variables and literals. Where the URL may go is decided by the connectors service, which
    fetches it with safe-fetch.js (resolved, classified and pinned): a check of the name here could not know."""
    return _url_syntax(value)


def _url_literal_shared(node, _variables=None) -> str:
    if not isinstance(node, StringValueNode):
        raise GraphQLError("URL must be a string.")
    return _url_any_path(node.value)
# @endregion gql-03-scalar-literal-secure


def _parse_value(value):
    return _url_public(value) if mode(MODE_URL_SCALAR) == "vulnerable" else _url_any_path(value)


def _parse_literal(node, variables=None):
    if mode(MODE_URL_SCALAR) == "vulnerable":
        return _url_literal_unchecked(node, variables)
    return _url_literal_shared(node, variables)


URL_SCALAR = GraphQLScalarType("URL", serialize=str, parse_value=_parse_value, parse_literal=_parse_literal)


def _test_connector(_obj, info, url):
    _member(info)
    r = _call("gql.test_connector", {"url": url})
    return {"status": r.get("status"), "contentType": r.get("content_type"), "latencyMs": r.get("latency_ms"),
            "sample": r.get("sample")}


schema_part('''
"An absolute http:// or https:// URL."
scalar URL
"What a connection test saw: the answer's status, type, time and first 2 KB."
type ConnectionTestReport { status: Int contentType: String latencyMs: Int sample: String }
extend type Query {
  "Fetch a URL the way a connector does and show the start of the answer."
  testConnector(url: URL!): ConnectionTestReport
}
''', resolvers={"Query.testConnector": _test_connector}, scalars={"URL": URL_SCALAR})


# -- reachable(url:) and createMonitor --------------------------------------------------------------------------------
RATE_MESSAGE = "Too many reachability checks. Try again in a minute."


def _reachable_fields(info) -> list[str]:
    """The url of every reachable(...) field of this operation, aliases and fragments included."""
    field_def = info.parent_type.fields["reachable"]
    urls: list[str] = []

    def walk(selection_set, seen: set):
        for sel in selection_set.selections:
            if isinstance(sel, FieldNode) and sel.name.value == "reachable":
                args = get_argument_values(field_def, sel, info.variable_values)
                urls.append(str(args.get("url", "")))
            elif isinstance(sel, InlineFragmentNode):
                walk(sel.selection_set, seen)
            elif isinstance(sel, FragmentSpreadNode) and sel.name.value not in seen:
                frag = info.fragments.get(sel.name.value)
                if frag is not None:
                    walk(frag.selection_set, seen | {sel.name.value})
    walk(info.operation.selection_set, set())
    return urls


# @region gql-04-alias-scan-vulnerable
def _charge_vulnerable(info, fields: list[str]) -> None:
    """Ten requests per minute: one HTTP request counts once, however many checks it holds."""
    cache = info.context.request_cache
    if cache.get("reachable_charged"):
        return
    if not allow("graphql.reachable.requests", 10, 60):
        raise GraphQLError(RATE_MESSAGE)
    cache["reachable_charged"] = True
# @endregion gql-04-alias-scan-vulnerable


# @region gql-04-alias-scan-secure
def _charge_secure(info, fields: list[str]) -> None:
    """Twenty checks per minute: every reachable(...) field counts, aliases included."""
    if not allow("graphql.reachable.checks", 20, 60, cost=len(fields)):
        raise GraphQLError(RATE_MESSAGE)
# @endregion gql-04-alias-scan-secure


def _reachable(_obj, info, url):
    _member(info)
    batches = info.context.request_cache.setdefault("reachable_batches", {})
    key = id(info.operation)
    if key not in batches:
        try:
            fields = _reachable_fields(info)
            (_charge_vulnerable if mode(MODE_REACHABLE_LIMIT) == "vulnerable" else _charge_secure)(info, fields)
            unique = list(dict.fromkeys(fields))
            res = op(WORKER, "gql.reachable", {"urls": unique})
            if res.get("ok"):
                rows = (res.get("result") or {}).get("results") or []
            elif res.get("error_kind") == "refused":
                rows = (res.get("detail") or {}).get("results") or []
            else:
                raise RpcError(res.get("error") or BUSY)
            batches[key] = {r.get("url"): bool(r.get("reachable")) for r in rows}
        except (GraphQLError, RpcError) as exc:
            batches[key] = exc
    found = batches[key]
    if isinstance(found, Exception):
        raise found
    return found.get(url, False)


def _create_monitor(_obj, info, input):
    _member(info)
    name = str(input.get("name") or "").strip()[:80]
    url = str(input.get("url") or "").strip()
    if not name:
        raise GraphQLError("Give the monitor a name.")
    _url_syntax(url)
    interval = max(60, min(3600, int(input.get("intervalS") or 300)))
    ws = info.context.workspace
    if (db.scalar("SELECT COUNT(*) FROM monitors WHERE workspace_id = ?", (ws["id"],)) or 0) >= MAX_MONITORS:
        raise GraphQLError(f"This workspace has reached its limit of {MAX_MONITORS} monitors.")
    r = _call("gql.create_monitor", {"url": url, "name": name})
    now = _now()
    monitor_id = db.execute(
        "INSERT INTO monitors (workspace_id, name, url, kind, keyword, interval_s, status, response_ms, error_class, "
        "last_checked_at, created_by, created_at) VALUES (?, ?, ?, 'http', '', ?, ?, ?, ?, ?, ?, ?)",
        (ws["id"], name, url, interval, r.get("status") or "down", r.get("response_ms"), r.get("error_class") or "",
         now, info.context.user["id"], now))
    db.execute("INSERT INTO monitor_results (monitor_id, at, status, response_ms, error_class) VALUES (?, ?, ?, ?, ?)",
               (monitor_id, now, r.get("status") or "down", r.get("response_ms"), r.get("error_class") or ""))
    return {"id": monitor_id, "name": name, "url": url, "kind": "http", "status": r.get("status"),
            "responseMs": r.get("response_ms")}


schema_part('''
"A new uptime monitor."
input MonitorDraftInput { name: String! url: String! intervalS: Int }
extend type Query {
  "Whether anything answers this URL over HTTP."
  reachable(url: String!): Boolean!
}
extend type Mutation {
  "Create an uptime monitor and run its first check."
  createMonitor(input: MonitorDraftInput!): Monitor
}
''', resolvers={"Query.reachable": _reachable, "Mutation.createMonitor": _create_monitor})


# -- status-page widgets ------------------------------------------------------------------------------------------
def _widget(w: dict) -> dict:
    return {"id": w.get("id"), "name": w.get("name") or "", "url": w.get("url") or "",
            "pollIntervalS": w.get("poll_interval_s") or 10, "lastPolledAt": w.get("last_polled_at"),
            "page": w.get("page") or "", "indicator": w.get("indicator") or "",
            "description": w.get("description") or "", "components": w.get("components") or [],
            "lastResponse": w.get("payload") or "", "error": w.get("error") or None}


def widgets_for(slug: str) -> list[dict]:
    """The workspace's widgets as the connectors service last refreshed them (empty when it is unavailable)."""
    try:
        return [_widget(w) for w in _call("gql.status_page_widgets", {"workspace": slug}).get("widgets") or []]
    except RpcError:
        return []


def _subscribe(_obj, info, input):
    _member(info)
    url = _url_syntax(str(input.get("url") or ""))
    name = str(input.get("name") or "").strip()[:80]
    return _widget(_call("gql.status_page_subscribe", {"url": url, "name": name,
                                                       "workspace": info.context.workspace["slug"]}))


def _widgets(_obj, info):
    return widgets_for(info.context.workspace["slug"])


schema_part('''
"One component on a followed status page."
type StatusWidgetComponent { name: String! status: String! }
"A followed status page, refreshed every few seconds."
type StatusPageWidget {
  id: ID!
  name: String!
  url: String!
  pollIntervalS: Int!
  lastPolledAt: String
  page: String
  indicator: String
  description: String
  components: [StatusWidgetComponent!]!
  "The last summary document the status page returned (first 4 KB), for troubleshooting."
  lastResponse: String
  error: String
}
"A status page summary (JSON) to follow."
input StatusPageSubscriptionInput { url: String! name: String }
extend type Query {
  "Status pages this workspace follows."
  statusPageWidgets: [StatusPageWidget!]!
}
extend type Mutation {
  "Follow a status page: its summary JSON is fetched now and then every 10 seconds."
  subscribeStatusPage(input: StatusPageSubscriptionInput!): StatusPageWidget
}
''', resolvers={"Query.statusPageWidgets": _widgets, "Mutation.subscribeStatusPage": _subscribe})


def _widgets_panel(**page):
    if page.get("tab") != "status" or g.get("workspace") is None:
        return False
    return {"widgets": widgets_for(g.workspace["slug"])}


PANELS = [("monitors.index", "features/connectors/b/status_widgets.html", _widgets_panel)]
