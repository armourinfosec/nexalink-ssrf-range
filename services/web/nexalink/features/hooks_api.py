"""REST: webhook subscriptions (`/api/v2/webhooks/{id}`, deliveries, pings) and the integration proxy the mobile share
sheet uses (`POST /api/v2/integrations/{id}/proxy`, not in the OpenAPI document)."""
from __future__ import annotations

from flask import g, request

from .. import db
from ..api.rest import ApiError, api_error, rest_route
from ..modes import mode
from ..views._util import audit
from .hooks_common import (call, deliver, delivery_view, error_of, event_list, hook_view, host_of, set_origin,
                           trusted_host)

OVERRIDE_MODE = "rest.webhooks.method_override"
WEBHOOK_BODY = {"type": "object", "properties": {
    "name": {"type": "string"}, "url": {"type": "string", "format": "uri"},
    "events": {"type": "array", "items": {"type": "string"}}, "active": {"type": "boolean"}}}


def _hook(webhook_id: int) -> dict:
    row = db.one("SELECT * FROM webhooks WHERE id = ? AND workspace_id = ?", (webhook_id, g.workspace["id"]))
    if row is None:
        raise ApiError(404, "Webhook not found.", "not_found")
    return row


def _changes(body) -> dict:
    if not isinstance(body, dict):
        raise ApiError(400, "Send a JSON object.", "invalid_request")
    out: dict = {}
    if "name" in body:
        name = str(body["name"]).strip()
        if not 1 <= len(name) <= 80:
            raise ApiError(422, "A name is 1 to 80 characters.", "invalid_name")
        out["name"] = name
    if "url" in body:
        url = str(body["url"]).strip()
        if not url or len(url) > 2048:
            raise ApiError(422, "Give the endpoint URL.", "invalid_url")
        out["url"] = url
    if "events" in body:
        chosen = event_list(body["events"] if isinstance(body["events"], list) else [])
        if not chosen:
            raise ApiError(422, "Subscribe to at least one event.", "invalid_events")
        out["events"] = ",".join(chosen)
    if "active" in body:
        out["active"] = 1 if body["active"] else 0
    if not out:
        raise ApiError(422, "Nothing to update.", "invalid_request")
    return out


def _apply(row: dict, changes: dict) -> dict:
    sets = ", ".join(f"{k} = ?" for k in changes)
    values = list(changes.values())
    if "url" in changes and changes["url"] != row["url"]:
        sets += ", verified_at = NULL"
    db.execute(f"UPDATE webhooks SET {sets} WHERE id = ?", values + [row["id"]])
    set_origin(row["id"], "api")
    audit("webhook.updated", f"{row['name']} via API")
    return hook_view(db.one("SELECT * FROM webhooks WHERE id = ?", (row["id"],)))


def _update(webhook_id: int) -> dict:
    """The update path: a new endpoint is checked by the hooks service before it is saved."""
    row = _hook(webhook_id)
    changes = _changes(request.get_json(silent=True))
    if "url" in changes:
        res = call("op", "api.webhooks.update", {"url": changes["url"], "webhook_id": row["id"]}, trigger="api")
        if not res.get("ok"):
            raise ApiError(422, error_of(res), "invalid_url")
    return _apply(row, changes)


def _legacy_update(webhook_id: int) -> dict:
    """SDK 1.x sent updates as POST with X-HTTP-Method-Override, from before endpoints were checked on save."""
    row = _hook(webhook_id)
    return _apply(row, _changes(request.get_json(silent=True)))


@rest_route("/api/v2/webhooks/<int:webhook_id>", methods=["GET"])
def webhook_get(webhook_id):
    """One webhook subscription"""
    return hook_view(_hook(webhook_id))


@rest_route("/api/v2/webhooks/<int:webhook_id>", methods=["PATCH"], roles=("owner", "admin"),
            openapi={"summary": "Update a webhook subscription",
                     "description": "Change the name, endpoint URL, events or state. A new endpoint is checked "
                                    "before it is saved and must be verified again.",
                     "requestBody": {"content": {"application/json": {"schema": WEBHOOK_BODY}}}})
def webhook_patch(webhook_id):
    return _update(webhook_id)


@rest_route("/api/v2/webhooks/<int:webhook_id>", methods=["POST"], roles=("owner", "admin"), openapi=None)
def webhook_post(webhook_id):
    override = request.headers.get("X-HTTP-Method-Override", "").strip().upper()
    if override != "PATCH":
        resp = api_error(405, "Use PATCH to update a webhook. Clients behind proxies that drop PATCH can send POST "
                              "with X-HTTP-Method-Override.", "method_not_allowed")
        resp.headers["Allow"] = "GET, PATCH"
        return resp
    if mode(OVERRIDE_MODE) == "secure":
        return _update(webhook_id)
    return _legacy_update(webhook_id)


@rest_route("/api/v2/webhooks/<int:webhook_id>/deliveries", methods=["GET"])
def webhook_deliveries(webhook_id):
    """Recent deliveries of a webhook, with the start of each response"""
    row = _hook(webhook_id)
    rows = db.query("SELECT * FROM deliveries WHERE webhook_id = ? ORDER BY created_at DESC, id DESC LIMIT 50",
                    (row["id"],))
    return {"deliveries": [delivery_view(r) for r in rows]}


@rest_route("/api/v2/webhooks/<int:webhook_id>/pings", methods=["POST"], roles=("owner", "admin", "member"))
def webhook_ping(webhook_id):
    """Send a ping event to the webhook's endpoint now"""
    row = _hook(webhook_id)
    return delivery_view(deliver(row, "ping", {"message": "Links travel further together."}))


@rest_route("/api/v2/integrations/<int:connector_id>/proxy", methods=["POST"], openapi=None)
def integration_proxy(connector_id):
    c = db.one("SELECT * FROM connectors WHERE id = ? AND workspace_id = ?", (connector_id, g.workspace["id"]))
    if c is None:
        raise ApiError(404, "Integration not found.", "not_found")
    base = c.get("base_url") or c.get("issuer_url") or ""
    if not trusted_host(g.workspace["id"], host_of(base)):
        raise ApiError(403, "This integration is not on one of the workspace's partner domains.", "forbidden")
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ApiError(400, "Send a JSON object with method, path, headers and body.", "invalid_request")
    path = body.get("path", "/")
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 2048:
        raise ApiError(422, "path must start with /.", "invalid_path")
    headers = body.get("headers") or {}
    if not isinstance(headers, dict) or len(headers) > 20:
        raise ApiError(422, "headers must be an object.", "invalid_headers")
    payload = body.get("body") or ""
    if not isinstance(payload, str) or len(payload) > 65536:
        raise ApiError(422, "body must be a string.", "invalid_body")
    res = call("op", "api.integrations.proxy", {"base_url": base, "method": str(body.get("method") or "GET"),
                                                "path": path, "headers": headers, "body": payload,
                                                "integration_id": c["id"]}, trigger="api")
    if not res.get("ok"):
        raise ApiError(502, error_of(res), "upstream_error")
    return res["result"]
