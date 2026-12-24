"""GraphQL: the workspace's webhooks with their delivery log, pings, and integration bundles (webhooks exported from
another workspace or a partner's setup tool) imported with `importIntegrations(bundle: JSON!)`."""
from __future__ import annotations

import json

from graphql import GraphQLError

from .. import db
from ..api.graphql import PARTS, schema_part
from ..views._util import now_iso
from .hooks_common import deliver, delivery_view, event_list, hook_view, set_origin

MAX_BUNDLE_WEBHOOKS = 10


SDL = '''
"A webhook subscription of the workspace."
type HookWebhook {
  id: ID!
  name: String!
  url: String!
  events: [String!]!
  active: Boolean!
  verifiedAt: String
  "The most recent deliveries, newest first."
  deliveries(first: Int = 10): [HookDelivery!]!
}
"One delivery of an event to a webhook endpoint."
type HookDelivery {
  id: ID!
  event: String!
  outcome: String!
  statusCode: Int
  durationMs: Int
  request: String
  "The first 1 KB of the endpoint's response."
  response: String
  createdAt: String
}
"What an integration bundle import created."
type HookBundleImport {
  imported: Int!
  webhooks: [HookWebhook!]!
  skipped: [String!]!
}
extend type Query {
  "The workspace's webhook subscriptions."
  webhooks: [HookWebhook!]!
  webhook(id: ID!): HookWebhook
}
extend type Mutation {
  """Import an integration bundle exported from another workspace or a partner's setup tool:
  {"webhooks": [{"name": "...", "url": "https://...", "events": ["link.created"]}]}. Owners and admins."""
  importIntegrations(bundle: JSON!): HookBundleImport!
  "Send a ping event to a webhook's endpoint now and return the delivery."
  pingWebhook(id: ID!): HookDelivery!
}
'''


def _ws(info) -> int:
    return info.context.workspace["id"]


def _hook(info, id) -> dict | None:
    try:
        hook_id = int(id)
    except (TypeError, ValueError):
        return None
    return db.one("SELECT * FROM webhooks WHERE id = ? AND workspace_id = ?", (hook_id, _ws(info)))


def _gql_hook(row: dict | None):
    if row is None:
        return None
    v = hook_view(row)
    return {"id": v["id"], "name": v["name"], "url": v["url"], "events": v["events"], "active": v["active"],
            "verifiedAt": v["verified_at"]}


def _gql_delivery(row: dict) -> dict:
    v = delivery_view(row)
    return {"id": v["id"], "event": v["event"], "outcome": v["outcome"], "statusCode": v["status_code"],
            "durationMs": v["duration_ms"], "request": v["request"], "response": v["response"],
            "createdAt": v["created_at"]}


def _deliveries(obj, info, first=10):
    rows = db.query("SELECT * FROM deliveries WHERE webhook_id = ? ORDER BY created_at DESC, id DESC LIMIT ?",
                    (obj["id"], max(1, min(int(first or 10), 50))))
    return [_gql_delivery(r) for r in rows]


def _webhooks(_obj, info):
    return [_gql_hook(r) for r in db.query("SELECT * FROM webhooks WHERE workspace_id = ? ORDER BY id", (_ws(info),))]


def _webhook(_obj, info, id):
    return _gql_hook(_hook(info, id))


def _import(_obj, info, bundle):
    if info.context.role not in ("owner", "admin"):
        raise GraphQLError("Only workspace owners and admins can import integrations.")
    if isinstance(bundle, str):
        try:
            bundle = json.loads(bundle)
        except ValueError:
            raise GraphQLError("The bundle is not valid JSON.") from None
    if not isinstance(bundle, dict) or not isinstance(bundle.get("webhooks"), list):
        raise GraphQLError('A bundle is an object with a "webhooks" list.')
    if len(bundle["webhooks"]) > MAX_BUNDLE_WEBHOOKS:
        raise GraphQLError(f"A bundle holds at most {MAX_BUNDLE_WEBHOOKS} webhooks.")
    created, skipped = [], []
    for i, item in enumerate(bundle["webhooks"]):
        if not isinstance(item, dict):
            skipped.append(f"webhooks[{i}]: not an object")
            continue
        name = str(item.get("name") or "").strip()[:80]
        url = str(item.get("url") or "").strip()
        if not name or not url or len(url) > 2048 or not url.lower().startswith(("http://", "https://")):
            skipped.append(f"webhooks[{i}]: needs a name and an http(s) url")
            continue
        chosen = event_list(item.get("events") if isinstance(item.get("events"), list) else []) or ["link.created"]
        hook_id = db.execute("INSERT INTO webhooks (workspace_id, name, url, events, active, verified_at, last_status, "
                             "created_by, created_at) VALUES (?, ?, ?, ?, 1, NULL, '', ?, ?)",
                             (_ws(info), name, url, ",".join(chosen), info.context.user["id"], now_iso()))
        set_origin(hook_id, "import")
        created.append(_gql_hook(db.one("SELECT * FROM webhooks WHERE id = ?", (hook_id,))))
    return {"imported": len(created), "webhooks": created, "skipped": skipped}


def _ping(_obj, info, id):
    if info.context.role == "viewer":
        raise GraphQLError("Your role does not allow this.")
    row = _hook(info, id)
    if row is None:
        raise GraphQLError("Webhook not found.")
    return _gql_delivery(deliver(row, "ping", {"message": "Links travel further together."}))


# JSON is a plain scalar (any JSON value, passed through as is). Another feature may declare it too: the merged
# schema must declare it only once.
_needs_scalar = not any("scalar JSON" in p.sdl for p in PARTS if p.endpoint == "main")
schema_part(("scalar JSON\n" if _needs_scalar else "") + SDL,
            resolvers={"Query.webhooks": _webhooks, "Query.webhook": _webhook, "HookWebhook.deliveries": _deliveries,
                       "Mutation.importIntegrations": _import, "Mutation.pingWebhook": _ping})
