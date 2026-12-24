"""GraphQL fields of the previews service.

/graphql:      linkDiagnostics, validateLink and previewLink, preview (rate and cost limited), Link.analytics
/graphql/beta: asset sources (registerAssetSource, assetSource, assetSources)
"""
from __future__ import annotations

from urllib.parse import urlsplit

from graphql import GraphQLError
from graphql.language import FieldNode, FragmentDefinitionNode, FragmentSpreadNode, InlineFragmentNode, \
    OperationDefinitionNode

from .. import db, modes, ratelimit, rpc
from ..api.graphql import schema_part
from ..views._util import now_iso
from .previews_links import cached_title

SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_sources (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT DEFAULT '', url TEXT NOT NULL,
    status TEXT DEFAULT 'active', created_by INTEGER, created_at TEXT NOT NULL);
"""
DATASETS = {"previews_assets": ["asset_sources"], "previews_limits": []}

PREVIEW_LIMIT, PREVIEW_WINDOW_S = 10, 600          # preview requests per account
COST_LIMIT = 50                                    # fields per preview request
COST_MODE = "graphql.preview.cost"


def seed(conn, dataset):
    if dataset == "previews_assets":
        conn.executemany(
            "INSERT INTO asset_sources (workspace_id, name, url, status, created_by, created_at) VALUES (?, ?, ?, ?, "
            "?, ?)", [(2, "Brand kit", "http://cdn.brightpixel.example/kits/bluefin/brand.json", "active", 5,
                       "2026-11-30T10:12:00Z"),
                      (2, "Press logos", "http://files.partnerdrive.example/s/bluefin-press-logos", "active", 10,
                       "2026-12-09T15:40:00Z")])
    if dataset == "previews_limits":
        ratelimit.reset(":gql.preview")


def _run(operation: str, params: dict) -> dict:
    try:
        out = rpc.op("previews", operation, params)
    except rpc.RpcError as exc:
        raise GraphQLError(exc.message) from None
    if not out.get("ok"):
        raise GraphQLError(out.get("error") or "We couldn't fetch that URL.")
    return out.get("result") or {}


def _can_edit(info) -> bool:
    return info.context.role in ("owner", "admin", "member") or bool(info.context.user.get("is_platform_admin"))


# -- linkDiagnostics --------------------------------------------------------------------------------------------------
def _diagnostics(_obj, info, url):
    r = _run("gql.link_diagnostics", {"url": url})
    return {"url": r.get("url", url), "status": r.get("status"), "contentType": r.get("content_type"),
            "elapsedMs": r.get("elapsed_ms"), "body": r.get("body")}


# -- validateLink / previewLink ---------------------------------------------------------------------------------------
def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _validate(_obj, info, url):
    r = _run("gql.validate_link", {"url": url})
    host = r.get("host") or _host(url)
    info.context.request_cache[f"previews.verdict:{host}"] = "allowed" if r.get("allowed") else "denied"
    return {"url": url, "host": host, "allowed": bool(r.get("allowed")), "reason": r.get("reason")}


def _preview_link(_obj, info, url):
    verdict = info.context.request_cache.get(f"previews.verdict:{_host(url)}")
    r = _run("gql.preview_link", {"url": url, "verdict": verdict})
    return {"url": url, "title": r.get("title"), "description": r.get("description"), "siteName": r.get("site_name"),
            "contentType": r.get("content_type"), "excerpt": r.get("excerpt")}


# -- preview (rate and cost limits) -----------------------------------------------------------------------------------
def _preview(_obj, info, url):
    try:
        out = rpc.op("previews", "gql.preview", {"url": url})
    except rpc.RpcError as exc:
        raise GraphQLError(exc.message) from None
    r = out.get("result") or {}
    return {"ok": bool(out.get("ok") and r.get("ok")), "title": r.get("title") if out.get("ok") else None}


def _selects_preview(selection_set) -> bool:
    for sel in getattr(selection_set, "selections", None) or []:
        if isinstance(sel, FieldNode) and sel.name.value == "preview":
            return True
        if getattr(sel, "selection_set", None) is not None and _selects_preview(sel.selection_set):
            return True
    return False


def _cost(selection_set, fragments: dict, expand: bool, seen: tuple = ()) -> int:
    total = 0
    for sel in getattr(selection_set, "selections", None) or []:
        if isinstance(sel, FieldNode):
            total += 1 + (_cost(sel.selection_set, fragments, expand, seen) if sel.selection_set else 0)
        elif isinstance(sel, InlineFragmentNode):
            total += _cost(sel.selection_set, fragments, expand, seen)
        elif isinstance(sel, FragmentSpreadNode) and expand:
            name = sel.name.value
            if name in fragments and name not in seen:
                total += _cost(fragments[name].selection_set, fragments, expand, seen + (name,))
    return total


def _operation(document, operation_name):
    ops = [d for d in document.definitions if isinstance(d, OperationDefinitionNode)]
    if operation_name:
        return next((o for o in ops if o.name and o.name.value == operation_name), None)
    return ops[0] if ops else None


def _preview_limits(document, context, operation_name, variables):
    if context.endpoint != "main":
        return None
    if not any(_selects_preview(getattr(d, "selection_set", None)) for d in document.definitions):
        return None
    if not ratelimit.allow("gql.preview", PREVIEW_LIMIT, PREVIEW_WINDOW_S):
        return f"Too many preview requests. You can send {PREVIEW_LIMIT} every 10 minutes."
    fragments = {d.name.value: d for d in document.definitions if isinstance(d, FragmentDefinitionNode)}
    op = _operation(document, operation_name)
    expand = modes.mode(COST_MODE) == "secure"     # the patched counter follows fragment spreads
    cost = _cost(op.selection_set, fragments, expand) if op is not None else 0
    if cost > COST_LIMIT:
        return f"This request selects {cost} fields; preview requests are limited to {COST_LIMIT}."
    return None


# -- Link.analytics (owners) ------------------------------------------------------------------------------------------
def _referrer_title(workspace_id: int, row: dict) -> str | None:
    try:
        out = rpc.op("previews", "analytics.referrer_titles", {"url": row["url"]})
    except rpc.RpcError:
        return None
    title = (out.get("result") or {}).get("title") if out.get("ok") else cached_title(workspace_id, row["url"])
    db.execute("UPDATE referrer_analytics SET title = ?, fetched_at = ? WHERE insight_id = ?",
               ((title or "")[:200], now_iso(), row["id"]))
    return title


def _analytics(obj, info):
    ctx = info.context
    if ctx.role != "owner" and not ctx.user.get("is_platform_admin"):
        raise GraphQLError("Only workspace owners can see link analytics.")
    ws = ctx.workspace["id"]
    if not db.one("SELECT id FROM links WHERE id = ? AND workspace_id = ?", (obj["id"], ws)):
        return None
    rows = db.query("SELECT i.*, a.verified, a.title AS analytics_title, a.fetched_at FROM referrer_insights i "
                    "LEFT JOIN referrer_analytics a ON a.insight_id = i.id WHERE i.link_id = ? "
                    "ORDER BY i.visits DESC, i.last_seen DESC, i.id DESC", (obj["id"],))
    referrers = []
    for r in rows:
        if r["verified"] and r["fetched_at"] is None:
            title = _referrer_title(ws, r)          # titles are fetched the first time analytics are read
        elif r["verified"]:
            title = r["analytics_title"]
        else:
            title = cached_title(ws, r["url"])
        referrers.append({"url": r["url"], "host": r["host"], "visits": r["visits"], "verified": bool(r["verified"]),
                          "title": title or None, "lastSeen": r["last_seen"]})
    visits = db.scalar("SELECT COUNT(*) FROM referrer_visits v JOIN short_links s ON s.code = v.code "
                       "WHERE s.link_id = ?", (obj["id"],))
    return {"visits": visits or 0, "referrers": referrers}


schema_part('''
"How the preview service sees a URL: status, type, timing and the body it received."
type LinkDiagnostics { url: String! status: Int contentType: String elapsedMs: Int body: String }
"Whether a link may be previewed, from where its host points now."
type LinkVerdict { url: String! host: String allowed: Boolean! reason: String }
"A preview card with a longer excerpt of the page."
type LinkPreviewCard { url: String! title: String description: String siteName: String contentType: String
  excerpt: String }
"A quick check of a page: whether it loads, and its title."
type PreviewCheck { ok: Boolean! title: String }
"A site that sent visitors through one of the link's short links."
type ReferrerAnalytics { url: String! host: String! visits: Int! verified: Boolean! title: String lastSeen: String }
"Short-link analytics for a link (workspace owners)."
type LinkAnalytics { visits: Int! referrers: [ReferrerAnalytics!]! }
extend type Link {
  "Short-link analytics. Owners only."
  analytics: LinkAnalytics
}
extend type Query {
  linkDiagnostics(url: String!): LinkDiagnostics
  "Check a link before previewing it."
  validateLink(url: String!): LinkVerdict
  "Build a preview card for a link."
  previewLink(url: String!): LinkPreviewCard
  "Check that a page loads and read its title. Limited to 10 requests every 10 minutes and 50 fields a request."
  preview(url: String!): PreviewCheck
}
''', resolvers={"Query.linkDiagnostics": _diagnostics, "Query.validateLink": _validate,
                "Query.previewLink": _preview_link, "Query.preview": _preview, "Link.analytics": _analytics},
    hooks=[_preview_limits])


# -- beta: asset sources ----------------------------------------------------------------------------------------------
def _source(row) -> dict | None:
    if row is None:
        return None
    return {"id": row["id"], "name": row["name"], "url": row["url"], "status": row["status"],
            "createdAt": row["created_at"]}


def _register_source(_obj, info, input):
    if not _can_edit(info):
        raise GraphQLError("Your role does not allow this.")
    url = str(input.get("url") or "").strip()[:2000]
    r = _run("gql.asset_source_register", {"url": url})
    sid = db.execute("INSERT INTO asset_sources (workspace_id, name, url, status, created_by, created_at) VALUES "
                     "(?, ?, ?, ?, ?, ?)", (info.context.workspace["id"], str(input.get("name") or "")[:80], url,
                                            r.get("status") or "active", info.context.user["id"], now_iso()))
    return _source(db.one("SELECT * FROM asset_sources WHERE id = ?", (sid,)))


def _get_source(_obj, info, id):
    try:
        sid = int(id)
    except (TypeError, ValueError):
        raise GraphQLError("Not found.") from None
    return _source(db.one("SELECT * FROM asset_sources WHERE id = ? AND workspace_id = ?",
                          (sid, info.context.workspace["id"])))


def _fetch_source(obj, info):
    r = _run("gql.asset_source_fetch", {"url": obj["url"]})
    return {"status": r.get("status"), "contentType": r.get("content_type"), "body": r.get("body")}


schema_part('''
"Where a brand or media asset is pulled from."
input AssetSourceInput { url: String! name: String }
"A fetched copy of an asset source."
type AssetFetch { status: Int contentType: String body: String }
"An asset source: brand files and media the workspace pulls from a URL."
type AssetSource { id: ID! name: String url: String! status: String createdAt: String fetch: AssetFetch }
extend type Query {
  assetSource(id: ID!): AssetSource
  assetSources: [AssetSource!]!
}
extend type Mutation {
  registerAssetSource(input: AssetSourceInput!): AssetSource
}
''', resolvers={"Mutation.registerAssetSource": _register_source, "Query.assetSource": _get_source,
                "Query.assetSources": lambda _o, info: [_source(r) for r in db.query(
                    "SELECT * FROM asset_sources WHERE workspace_id = ? ORDER BY id", (info.context.workspace["id"],))],
                "AssetSource.fetch": _fetch_source}, endpoint="beta")
