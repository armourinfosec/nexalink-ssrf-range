"""Profile, workspace, report branding, notifications and API keys."""
from __future__ import annotations

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .. import auth, cache, db
from ..auth import login_required, role_required
from ._util import audit, now_iso, ws_id

bp = Blueprint("settings", __name__)
WORKSPACE_FLAGS = (("retention_override", "Extended data retention", "Imports and deliveries are kept for 400 days "
                    "instead of 90."),
                   ("priority_support", "Priority support", "Support requests are answered within 2 business hours."),
                   ("white_label", "White label", "Exports and status pages hide the NexaLink name."))


@bp.route("/settings/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not 2 <= len(name) <= 80:
            flash("Enter a name of 2 to 80 characters.", "error")
        else:
            db.execute("UPDATE users SET name = ?, title = ?, phone = ?, timezone = ? WHERE id = ?",
                       (name, request.form.get("title", "")[:80], request.form.get("phone", "")[:40],
                        request.form.get("timezone", "Europe/London")[:60], g.user["id"]))
            flash("Profile saved.")
        return redirect(url_for("settings.profile"))
    avatar = db.one("SELECT * FROM avatars WHERE user_id = ?", (g.user["id"],))
    return render_template("settings/profile.html", avatar=avatar)


@bp.get("/settings/workspace")
@login_required
def workspace():
    slug = g.workspace["slug"]
    flags = [{"key": k, "name": n, "text": t, "on": cache.flag(slug, k)} for k, n, t in WORKSPACE_FLAGS]
    logo = db.one("SELECT * FROM logos WHERE workspace_id = ?", (ws_id(),))
    members = db.scalar("SELECT COUNT(*) FROM memberships WHERE workspace_id = ?", (ws_id(),))
    return render_template("settings/workspace.html", flags=flags, logo=logo, members=members,
                           settings=db.loads(g.workspace.get("settings"), {}) or {})


@bp.route("/settings/branding", methods=["GET", "POST"])
@role_required("owner", "admin")
def branding():
    if request.method == "POST":
        title = request.form.get("report_title", "")[:120]
        accent = request.form.get("accent", "#1f8f3a")[:9]
        header = request.form.get("header_html", "")[:20000]
        footer = request.form.get("footer_html", "")[:20000]
        db.execute("INSERT INTO branding (workspace_id, report_title, accent, header_html, footer_html, updated_at) "
                   "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(workspace_id) DO UPDATE SET report_title = excluded.report_title, "
                   "accent = excluded.accent, header_html = excluded.header_html, footer_html = excluded.footer_html, "
                   "updated_at = excluded.updated_at", (ws_id(), title, accent, header, footer, now_iso()))
        audit("branding.updated", "Report branding changed")
        flash("Report branding saved.")
        return redirect(url_for("settings.branding"))
    row = db.one("SELECT * FROM branding WHERE workspace_id = ?", (ws_id(),)) or {}
    return render_template("settings/branding.html", branding=row)


@bp.get("/settings/notifications")
@login_required
def notifications():
    channels = db.query("SELECT * FROM notification_channels WHERE workspace_id = ? ORDER BY id", (ws_id(),))
    return render_template("settings/notifications.html", channels=channels)


@bp.route("/settings/api-keys", methods=["GET", "POST"])
@login_required
def api_keys():
    new_key = None
    if request.method == "POST":
        if g.role == "viewer":
            abort(403)
        name = request.form.get("name", "").strip() or "API key"
        if db.scalar("SELECT COUNT(*) FROM api_keys WHERE user_id = ? AND revoked_at IS NULL", (g.user["id"],)) >= 10:
            flash("You have 10 active keys. Revoke one first.", "error")
        else:
            new_key = auth.create_api_key(g.user["id"], ws_id(), name)
            audit("api_key.created", name)
    keys = db.query("SELECT k.*, w.name AS workspace_name FROM api_keys k JOIN workspaces w ON w.id = k.workspace_id "
                    "WHERE k.user_id = ? AND k.revoked_at IS NULL ORDER BY k.id DESC", (g.user["id"],))
    return render_template("settings/api_keys.html", keys=keys, new_key=new_key)


@bp.post("/settings/api-keys/<int:key_id>/revoke")
@login_required
def revoke_key(key_id):
    row = db.one("SELECT * FROM api_keys WHERE id = ? AND user_id = ?", (key_id, g.user["id"]))
    if row is None:
        abort(404)
    db.execute("UPDATE api_keys SET revoked_at = ? WHERE id = ?", (now_iso(), key_id))
    flash("Key revoked.")
    return redirect(url_for("settings.api_keys"))
