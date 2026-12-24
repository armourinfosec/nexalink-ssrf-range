"""Spaces: team channels where links unfurl (Enterprise workspaces)."""
from __future__ import annotations

from flask import Blueprint, abort, render_template

from .. import db
from ..auth import login_required, workspace_has
from ._util import scoped, users_by_id, ws_id

bp = Blueprint("spaces", __name__)


@bp.get("/spaces")
@login_required
def index():
    if not workspace_has("spaces"):
        return render_template("spaces/upsell.html")
    rows = db.query("SELECT s.*, COUNT(m.id) AS message_count FROM spaces s LEFT JOIN messages m ON m.space_id = s.id "
                    "WHERE s.workspace_id = ? GROUP BY s.id ORDER BY s.name", (ws_id(),))
    return render_template("spaces/list.html", spaces=rows)


@bp.get("/spaces/<int:space_id>")
@login_required
def detail(space_id):
    if not workspace_has("spaces"):
        abort(404)
    space = scoped("spaces", space_id)
    messages = db.query("SELECT * FROM messages WHERE space_id = ? ORDER BY created_at, id", (space_id,))
    for m in messages:
        m["unfurl_data"] = db.loads(m["unfurl"], None)
    others = db.query("SELECT * FROM spaces WHERE workspace_id = ? ORDER BY name", (ws_id(),))
    trusted = db.query("SELECT domain FROM trusted_domains WHERE workspace_id = ? ORDER BY domain", (ws_id(),))
    return render_template("spaces/detail.html", space=space, messages=messages, spaces=others, people=users_by_id(),
                           trusted=trusted)
