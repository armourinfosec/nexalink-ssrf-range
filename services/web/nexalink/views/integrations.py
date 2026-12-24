"""Webhooks, automations and connectors (the actions that call out are feature modules)."""
from __future__ import annotations

from flask import Blueprint, abort, render_template, request

from .. import db
from ..auth import login_required, role_required
from ._util import scoped, ws_id

bp = Blueprint("integrations", __name__)
EVENTS = ("link.created", "link.updated", "collection.exported", "import.completed", "monitor.down", "feed.item")


@bp.get("/integrations/webhooks")
@login_required
def webhooks():
    rows = db.query("SELECT h.*, (SELECT COUNT(*) FROM deliveries d WHERE d.webhook_id = h.id) AS delivery_count, "
                    "(SELECT COUNT(*) FROM deliveries d WHERE d.webhook_id = h.id AND d.outcome = 'failed') AS failed "
                    "FROM webhooks h WHERE h.workspace_id = ? ORDER BY h.id", (ws_id(),))
    return render_template("integrations/webhooks.html", webhooks=rows)


@bp.get("/integrations/webhooks/new")
@role_required("owner", "admin")
def webhook_new():
    return render_template("integrations/webhook_new.html", events=EVENTS)


@bp.get("/integrations/webhooks/<int:webhook_id>")
@login_required
def webhook(webhook_id):
    hook = scoped("webhooks", webhook_id)
    tab = request.args.get("tab", "settings")
    if tab not in ("settings", "deliveries", "verification"):
        tab = "settings"
    deliveries = db.query("SELECT * FROM deliveries WHERE webhook_id = ? ORDER BY created_at DESC, id DESC LIMIT 50",
                          (webhook_id,))
    return render_template("integrations/webhook.html", hook=hook, deliveries=deliveries, tab=tab, events=EVENTS)


@bp.get("/integrations/webhooks/<int:webhook_id>/deliveries/<int:delivery_id>")
@login_required
def delivery(webhook_id, delivery_id):
    hook = scoped("webhooks", webhook_id)
    d = db.one("SELECT * FROM deliveries WHERE id = ? AND webhook_id = ?", (delivery_id, webhook_id))
    if d is None:
        abort(404)
    return render_template("integrations/delivery.html", hook=hook, d=d)


@bp.get("/automations")
@login_required
def automations():
    rows = db.query("SELECT * FROM automation_actions WHERE workspace_id = ? ORDER BY id", (ws_id(),))
    return render_template("integrations/automations.html", actions=rows)


@bp.get("/automations/actions/<int:action_id>")
@login_required
def automation(action_id):
    action = scoped("automation_actions", action_id)
    action["header_map"] = db.loads(action["headers"], {}) or {}
    return render_template("integrations/automation.html", action=action)


@bp.get("/integrations/connectors")
@login_required
def connectors():
    rows = db.query("SELECT * FROM connectors WHERE workspace_id = ? ORDER BY id", (ws_id(),))
    return render_template("integrations/connectors.html", connectors=rows)


@bp.get("/integrations/connectors/<int:connector_id>")
@login_required
def connector(connector_id):
    c = scoped("connectors", connector_id)
    tab = request.args.get("tab", "connection")
    if tab not in ("connection", "schema", "auth"):
        tab = "connection"
    return render_template("integrations/connector.html", c=c, tab=tab)
