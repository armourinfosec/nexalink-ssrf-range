"""Workspace administration: members, digest, trusted domains, integrations, audit log."""
from __future__ import annotations

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .. import db
from ..api.soap import SERVICES
from ..auth import role_required
from ._util import audit, now_iso, users_by_id, ws_id
from .auth_views import new_invite_token

bp = Blueprint("admin", __name__)
ROLES = ("owner", "admin", "member", "viewer")


@bp.get("/admin/members")
@role_required("owner", "admin")
def members():
    rows = db.query("SELECT u.*, m.role, m.joined_at FROM memberships m JOIN users u ON u.id = m.user_id "
                    "WHERE m.workspace_id = ? AND u.is_platform_admin = 0 ORDER BY CASE m.role WHEN 'owner' THEN 0 "
                    "WHEN 'admin' THEN 1 WHEN 'member' THEN 2 ELSE 3 END, u.name", (ws_id(),))
    invites = db.query("SELECT * FROM invitations WHERE workspace_id = ? AND accepted_at IS NULL ORDER BY created_at",
                       (ws_id(),))
    return render_template("admin/members.html", members=rows, invites=invites, roles=ROLES)


@bp.post("/admin/members/invite")
@role_required("owner", "admin")
def invite():
    email = request.form.get("email", "").strip().lower()
    role = request.form.get("role", "member")
    if "@" not in email or len(email) > 120 or role not in ROLES or (role == "owner" and g.role != "owner"):
        flash("Enter an e-mail address and a role you may grant.", "error")
        return redirect(url_for("admin.members"))
    token = new_invite_token()
    db.execute("INSERT INTO invitations (token, workspace_id, email, role, invited_by, created_at) VALUES "
               "(?, ?, ?, ?, ?, ?)", (token, ws_id(), email, role, g.user["id"], now_iso()))
    link = request.host_url.rstrip("/") + url_for("auth.invite", token=token)
    db.execute("INSERT INTO outbox (to_addr, subject, body, kind, created_at) VALUES (?, ?, ?, ?, ?)",
               (email, f"{g.user['name']} invited you to {g.workspace['name']} on NexaLink",
                f"Join {g.workspace['name']} on NexaLink: {link}", "invitation", now_iso()))
    audit("member.invited", email)
    flash(f"Invitation sent to {email}.")
    return redirect(url_for("admin.members"))


@bp.get("/admin/digest")
@role_required("owner", "admin")
def digest():
    rows = db.query("SELECT * FROM digests WHERE workspace_id = ? ORDER BY week DESC", (ws_id(),))
    return render_template("admin/digest.html", digests=rows)


@bp.route("/admin/trusted-domains", methods=["GET", "POST"])
@role_required("owner", "admin")
def trusted_domains():
    if request.method == "POST":
        domain = request.form.get("domain", "").strip().lower().rstrip(".")
        if not domain or len(domain) > 120 or not all(c.isalnum() or c in ".-" for c in domain) or "." not in domain:
            flash("Enter a domain name such as partner.example.", "error")
        elif db.one("SELECT id FROM trusted_domains WHERE workspace_id = ? AND domain = ?", (ws_id(), domain)):
            flash("That domain is already trusted.", "error")
        else:
            db.execute("INSERT INTO trusted_domains (workspace_id, domain, added_by, created_at) VALUES (?, ?, ?, ?)",
                       (ws_id(), domain, g.user["id"], now_iso()))
            audit("trusted_domain.added", domain)
            flash(f"{domain} added.")
        return redirect(url_for("admin.trusted_domains"))
    rows = db.query("SELECT * FROM trusted_domains WHERE workspace_id = ? ORDER BY domain", (ws_id(),))
    return render_template("admin/trusted_domains.html", domains=rows, people=users_by_id(),
                           policy=g.workspace.get("policy"))


@bp.post("/admin/trusted-domains/<int:domain_id>/delete")
@role_required("owner", "admin")
def trusted_domain_delete(domain_id):
    row = db.one("SELECT * FROM trusted_domains WHERE id = ? AND workspace_id = ?", (domain_id, ws_id()))
    if row is None:
        abort(404)
    db.execute("DELETE FROM trusted_domains WHERE id = ?", (domain_id,))
    audit("trusted_domain.removed", row["domain"])
    flash(f"{row['domain']} removed.")
    return redirect(url_for("admin.trusted_domains"))


@bp.get("/admin/integrations/ci")
@role_required("owner", "admin")
def ci():
    rows = db.query("SELECT * FROM ci_integrations WHERE workspace_id = ? ORDER BY id", (ws_id(),))
    return render_template("admin/ci.html", integrations=rows)


@bp.get("/admin/integrations/health")
@role_required("owner", "admin")
def health():
    legacy = [s for s in SERVICES.values() if not s.listed]
    current = [s for s in SERVICES.values() if s.listed]
    connectors = db.query("SELECT * FROM connectors WHERE workspace_id = ? ORDER BY id", (ws_id(),))
    hooks = db.query("SELECT h.*, (SELECT COUNT(*) FROM deliveries d WHERE d.webhook_id = h.id AND "
                     "d.outcome = 'failed') AS failed FROM webhooks h WHERE h.workspace_id = ? ORDER BY h.id",
                     (ws_id(),))
    return render_template("admin/health.html", legacy=legacy, current=current, connectors=connectors, hooks=hooks)


@bp.get("/admin/audit")
@role_required("owner", "admin")
def audit_log():
    page = max(1, request.args.get("page", 1, type=int))
    rows = db.query("SELECT * FROM audit_events WHERE workspace_id = ? ORDER BY at DESC, id DESC LIMIT 50 OFFSET ?",
                    (ws_id(), (page - 1) * 50))
    total = db.scalar("SELECT COUNT(*) FROM audit_events WHERE workspace_id = ?", (ws_id(),))
    return render_template("admin/audit.html", events=rows, people=users_by_id(), page=page, total=total)
