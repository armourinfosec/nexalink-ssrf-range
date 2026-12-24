"""Webhooks, automations, chat notifications and the metrics agent: the form actions behind the core pages."""
from __future__ import annotations

import json

from flask import Blueprint, abort, current_app, flash, g, redirect, request, url_for

from .. import db
from ..auth import role_required
from ..views._util import audit, now_iso, scoped, ws_id
from .hooks_common import EVENTS, call, deliver, error_of, event_list, set_origin

bp = Blueprint("hooks_pages", __name__)
METRICS_ATTEMPTS = 3


def _outcome(res: dict, url: str = "") -> dict:
    """What a result panel shows: the endpoint's answer, or the one-line error."""
    result = res.get("result") if isinstance(res.get("result"), dict) else {}
    if res.get("ok"):
        return {"ok": True, "url": url, "status": result.get("status"), "headers": result.get("headers") or {},
                "body": result.get("body") or "", "truncated": bool(result.get("truncated")),
                "elapsed_ms": result.get("elapsed_ms")}
    return {"ok": False, "url": url, "error": error_of(res)}


# -- webhooks -------------------------------------------------------------------------------------------------------
@bp.post("/integrations/webhooks")
@role_required("owner", "admin")
def webhook_create():
    name = request.form.get("name", "").strip()[:80]
    url = request.form.get("url", "").strip()
    chosen = event_list(request.form.getlist("events")) or ["link.created"]
    if not name or not url or len(url) > 2048:
        flash("Enter a name and an endpoint URL.", "error")
        return redirect(url_for("integrations.webhook_new"))
    res = call("baseline", "webhooks.check_endpoint", {"url": url})
    if not res.get("ok"):
        flash(error_of(res), "error")
        return redirect(url_for("integrations.webhook_new"))
    webhook_id = db.execute("INSERT INTO webhooks (workspace_id, name, url, events, active, verified_at, last_status, "
                            "created_by, created_at) VALUES (?, ?, ?, ?, 1, NULL, '', ?, ?)",
                            (ws_id(), name, url, ",".join(chosen), g.user["id"], now_iso()))
    set_origin(webhook_id, "app")
    audit("webhook.created", f"{name} {url}")
    flash("Webhook created. Send a test event or verify the endpoint.")
    return redirect(url_for("integrations.webhook", webhook_id=webhook_id))


@bp.post("/integrations/webhooks/<int:webhook_id>/test")
@role_required("owner", "admin", "member")
def webhook_test(webhook_id):
    hook = scoped("webhooks", webhook_id)
    url = request.form.get("url", "").strip()
    res = call("op", "webhooks.test", {"url": url, "webhook_id": hook["id"]})
    g.hooks_test = _outcome(res, url)
    return current_app.view_functions["integrations.webhook"](webhook_id=webhook_id)


@bp.post("/integrations/webhooks/<int:webhook_id>/verify")
@role_required("owner", "admin", "member")
def webhook_verify(webhook_id):
    hook = scoped("webhooks", webhook_id)
    url = request.form.get("url", "").strip()
    res = call("op", "webhooks.verify", {"url": url, "webhook_id": hook["id"]})
    verified = bool(res.get("ok")) and bool((res.get("result") or {}).get("verified"))
    if verified:
        if url == hook["url"]:
            db.execute("UPDATE webhooks SET verified_at = ? WHERE id = ?", (now_iso(), hook["id"]))
        flash("Verified.")
    else:
        flash("Verification failed.", "error")
    return redirect(url_for("integrations.webhook", webhook_id=webhook_id, tab="verification"))


@bp.post("/integrations/webhooks/<int:webhook_id>/ping")
@role_required("owner", "admin", "member")
def webhook_ping(webhook_id):
    hook = scoped("webhooks", webhook_id)
    d = deliver(hook, "ping", {"message": "Links travel further together."})
    flash("Ping delivered." if d["outcome"] == "delivered" else "Ping failed.",
          "message" if d["outcome"] == "delivered" else "error")
    return redirect(url_for("integrations.delivery", webhook_id=webhook_id, delivery_id=d["id"]))


def _webhook_panel(hook=None, tab=None, **page):
    return {"test": g.get("hooks_test"), "show_ping": tab == "deliveries"}


# -- automations ----------------------------------------------------------------------------------------------------
@bp.post("/automations/actions/<int:action_id>/test")
@role_required("owner", "admin", "member")
def automation_test(action_id):
    action = scoped("automation_actions", action_id)
    params = {"method": request.form.get("method", action["method"]), "url": request.form.get("url", "").strip(),
              "headers": request.form.get("headers", ""), "body": request.form.get("body", ""),
              "action_id": action["id"]}
    res = call("op", "automations.action_test", params)
    status = (res.get("result") or {}).get("status") if res.get("ok") else None
    db.execute("UPDATE automation_actions SET last_run_at = ?, last_status = ? WHERE id = ?",
               (now_iso(), "ok" if status and 200 <= status < 300 else "failed", action["id"]))
    g.hooks_action = dict(_outcome(res, params["url"]), method=str(params["method"]).upper())
    return current_app.view_functions["integrations.automation"](action_id=action_id)


def _automation_panel(action=None, **page):
    return {"run": g.get("hooks_action")}


# -- chat notifications ---------------------------------------------------------------------------------------------
@bp.post("/settings/notifications/channel/test")
@role_required("owner", "admin")
def channel_test():
    url = request.form.get("webhook_url", "").strip()
    res = call("op", "notifications.channel_test", {"webhook_url": url})
    status = (res.get("result") or {}).get("status") if res.get("ok") else None
    ok = bool(status) and 200 <= status < 300
    channel = db.one("SELECT * FROM notification_channels WHERE workspace_id = ? ORDER BY id LIMIT 1", (ws_id(),))
    if channel is None:
        db.execute("INSERT INTO notification_channels (workspace_id, kind, name, webhook_url, events, last_test_at, "
                   "last_status, created_at) VALUES (?, 'chat', '#general', ?, 'monitor.down', ?, ?, ?)",
                   (ws_id(), url if ok else "", now_iso(), "sent" if ok else "failed", now_iso()))
    else:
        db.execute("UPDATE notification_channels SET webhook_url = ?, last_test_at = ?, last_status = ? WHERE id = ?",
                   (url if ok else channel["webhook_url"], now_iso(), "sent" if ok else "failed", channel["id"]))
    g.hooks_channel = _outcome(res, url)
    return current_app.view_functions["settings.notifications"]()


def _channel_panel(channels=None, **page):
    return {"chat": g.get("hooks_channel")}


# -- metrics agent (Admin → Integrations) ----------------------------------------------------------------------------
@bp.post("/admin/integrations/metrics/connect")
@role_required("owner", "admin")
def metrics_connect():
    row = db.one("SELECT * FROM ci_integrations WHERE workspace_id = ? AND kind = 'metrics' ORDER BY id LIMIT 1",
                 (ws_id(),))
    if row is None:
        abort(404)
    raw = request.form.get("port", "").strip()
    if not raw.isdigit() or not 1 <= int(raw) <= 65535:
        flash("Enter the agent's port number.", "error")
        return redirect(url_for("admin.ci"))
    if row["status"] == "connected":
        flash("The metrics agent is already connected.")
        return redirect(url_for("admin.ci"))
    if (row["attempts"] or 0) >= METRICS_ATTEMPTS:
        flash("No connection attempts left today. Try again tomorrow.", "error")
        return redirect(url_for("admin.ci"))
    db.execute("UPDATE ci_integrations SET attempts = attempts + 1 WHERE id = ?", (row["id"],))
    res = call("baseline", "metrics.connect", {"port": int(raw)})
    if res.get("ok") and (res.get("result") or {}).get("connected"):
        settings = db.loads(row.get("settings"), {}) or {}
        settings["port"] = int(raw)
        db.execute("UPDATE ci_integrations SET status = 'connected', connected_at = ?, settings = ? WHERE id = ?",
                   (now_iso(), json.dumps(settings), row["id"]))
        audit("integration.connected", f"metrics agent on port {raw}")
        flash(f"Metrics agent connected on port {raw}.")
    else:
        audit("integration.connect_failed", f"metrics agent on port {raw}")
        left = METRICS_ATTEMPTS - (row["attempts"] or 0) - 1
        flash(f"The metrics agent did not accept the connection on port {raw}. {left} attempt"
              f"{'' if left == 1 else 's'} left today.", "error")
    return redirect(url_for("admin.ci"))


def _metrics_panel(integrations=None, **page):
    rows = [i for i in (integrations or []) if i.get("kind") == "metrics" and i.get("status") != "connected"]
    if not rows:
        return False
    return {"attempts_left": max(0, METRICS_ATTEMPTS - (rows[0].get("attempts") or 0))}


PANELS = [
    ("webhooks.detail", "features/hooks/webhook_panel.html", _webhook_panel),
    ("automations.detail", "features/hooks/automation_panel.html", _automation_panel),
    ("settings.notifications", "features/hooks/channel_panel.html", _channel_panel),
    ("admin.integrations", "features/hooks/metrics_panel.html", _metrics_panel),
]
__all__ = ["bp", "PANELS", "EVENTS"]
