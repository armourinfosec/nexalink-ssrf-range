"""Webhooks: the delivery dispatcher (one delivery per subscribed webhook on each business event), and the helpers the
hooks pages and API fronts share. Every request goes through the hooks service; this module opens no connection."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from flask import g

from .. import db, events, rpc
from ..rpc import RpcError
from ..views._util import now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS webhook_origins (
    webhook_id INTEGER PRIMARY KEY, origin TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS partner_subscriptions (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, endpoint TEXT NOT NULL, events TEXT DEFAULT '',
    created_by INTEGER, created_at TEXT NOT NULL);
"""
DATASETS = {"webhooks": ["webhook_origins", "partner_subscriptions"]}

EVENTS = ("link.created", "link.updated", "collection.exported", "import.completed", "monitor.down", "feed.item")
# Which delivery path a webhook takes, by where it was last set up: the app's form, the REST API or a bundle
# import. Webhooks from NexaLink's own seed have no origin row and use the standard delivery.
DELIVERY_OPS = {"app": "webhooks.deliver", "api": "api.webhooks.deliver", "import": "gql.bundle_deliver"}


def call(kind: str, operation: str, params: dict, trigger: str = "interactive") -> dict:
    """One hooks operation; an unreachable service is an ordinary failed result."""
    fn = rpc.op if kind == "op" else rpc.baseline
    try:
        return fn("hooks", operation, params, trigger=trigger)
    except RpcError as exc:
        return {"ok": False, "error": exc.message, "error_kind": exc.kind}


def error_of(res: dict, default: str = "Something went wrong. Try again later.") -> str:
    return str(res.get("error") or default)


def set_origin(webhook_id: int, origin: str) -> None:
    db.execute("INSERT OR REPLACE INTO webhook_origins (webhook_id, origin, updated_at) VALUES (?, ?, ?)",
               (webhook_id, origin, now_iso()))


def origin_of(webhook_id: int) -> str | None:
    return db.scalar("SELECT origin FROM webhook_origins WHERE webhook_id = ?", (webhook_id,))


def event_list(value) -> list[str]:
    if isinstance(value, str):
        value = value.split(",")
    return [e.strip() for e in (value or []) if isinstance(e, str) and e.strip() in EVENTS]


def hook_view(row: dict) -> dict:
    return {"id": row["id"], "name": row["name"], "url": row["url"],
            "events": [e for e in (row.get("events") or "").split(",") if e], "active": bool(row.get("active")),
            "verified_at": row.get("verified_at"), "last_status": row.get("last_status") or None,
            "created_at": row.get("created_at")}


def delivery_view(row: dict) -> dict:
    return {"id": row["id"], "webhook_id": row["webhook_id"], "event": row["event"], "outcome": row["outcome"],
            "status_code": row["status_code"], "duration_ms": row["duration_ms"],
            "request": row["request_excerpt"], "response": row["response_excerpt"], "created_at": row["created_at"]}


def workspace_slug(workspace_id: int) -> str:
    if g.get("workspace") and g.workspace["id"] == workspace_id:
        return g.workspace["slug"]
    return db.scalar("SELECT slug FROM workspaces WHERE id = ?", (workspace_id,)) or ""


def deliver(hook: dict, event: str, data: dict | None = None) -> dict:
    """Deliver one event to one webhook now and record it in the webhook's delivery log."""
    origin = origin_of(hook["id"])
    params = {"url": hook["url"], "event": event, "webhook_id": hook["id"],
              "workspace": workspace_slug(hook["workspace_id"]), "data": data or {}}
    started = time.monotonic()
    if origin in DELIVERY_OPS:
        res = call("op", DELIVERY_OPS[origin], params, trigger="background")
    else:
        res = call("baseline", "webhooks.deliver", params, trigger="background")
    result = res.get("result") if isinstance(res.get("result"), dict) else {}
    status = result.get("status") if isinstance(result.get("status"), int) else None
    delivered = bool(res.get("ok")) and status is not None and 200 <= status < 300
    request_excerpt = result.get("request") or f"POST {hook['url']}\n\n" + json.dumps(
        {"type": event, "webhook_id": hook["id"]})
    response_excerpt = (result.get("response") or "") if res.get("ok") else error_of(res)
    duration = result.get("duration_ms") if isinstance(result.get("duration_ms"), int) else \
        int((time.monotonic() - started) * 1000)
    delivery_id = db.execute(
        "INSERT INTO deliveries (webhook_id, event, outcome, status_code, duration_ms, request_excerpt, "
        "response_excerpt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (hook["id"], event, "delivered" if delivered else "failed", status, duration, request_excerpt[:2048],
         str(response_excerpt)[:1024], now_iso()))
    db.execute("UPDATE webhooks SET last_status = ? WHERE id = ?", ("delivered" if delivered else "failed", hook["id"]))
    return db.one("SELECT * FROM deliveries WHERE id = ?", (delivery_id,))


def _dispatch(payload: dict) -> None:
    event = payload.get("event")
    workspace_id = payload.get("workspace_id")
    if event not in EVENTS or workspace_id is None:
        return
    data = {k: v for k, v in payload.items() if k not in ("event", "workspace_id")}
    hooks = db.query("SELECT * FROM webhooks WHERE workspace_id = ? AND active = 1 ORDER BY id", (workspace_id,))
    for hook in hooks:
        if event in (hook.get("events") or "").split(","):
            deliver(hook, event, data)


for _event in EVENTS:
    events.on(_event)(_dispatch)


# -- shared checks ------------------------------------------------------------------------------------------------
def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def trusted_host(workspace_id: int, host: str) -> bool:
    """A host on the workspace's trusted partner domains (Admin → Trusted domains), or a subdomain of one."""
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    for row in db.query("SELECT domain FROM trusted_domains WHERE workspace_id = ?", (workspace_id,)):
        domain = row["domain"].lower().rstrip(".")
        if host == domain or host.endswith("." + domain):
            return True
    return False


def verified_endpoints(workspace_id: int) -> list[str]:
    """The workspace's registered, verified webhook endpoints."""
    return [r["url"] for r in db.query("SELECT url FROM webhooks WHERE workspace_id = ? AND active = 1 AND "
                                       "verified_at IS NOT NULL ORDER BY id", (workspace_id,))]
