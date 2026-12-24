"""Sign-in, sign-out, password reset mail, invitations."""
from __future__ import annotations

import secrets

from urllib.parse import urlsplit

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from werkzeug.security import generate_password_hash

from .. import auth, db
from ._util import now_iso

bp = Blueprint("auth", __name__)


def _safe_next(target: str | None) -> str:
    """Only a path on this site: no scheme, no host, no backslash, no control characters or spaces."""
    if (target and target.startswith("/") and not target.startswith("//") and "\\" not in target
            and not any(ord(c) <= 0x20 or ord(c) == 0x7F for c in target)):
        try:
            parts = urlsplit(target)
        except ValueError:
            return url_for("core.home")
        if not parts.scheme and not parts.netloc:
            return target
    return url_for("core.home")


@bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        user = auth.verify_password(request.form.get("username", ""), request.form.get("password", ""))
        if user is None:
            error = "The username or password is incorrect."
        else:
            auth.start_session(user)
            return redirect(_safe_next(request.form.get("next")))
    elif g.user is not None:
        return redirect(url_for("core.home"))
    return render_template("auth/login.html", error=error, next=request.args.get("next", "")), 401 if error else 200


@bp.post("/logout")
def logout():
    auth.end_session()
    flash("You are signed out.")
    return redirect(url_for("auth.login"))


@bp.route("/forgot", methods=["GET", "POST"])
def forgot():
    sent = False
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = db.one("SELECT * FROM users WHERE lower(email) = ?", (email,))
        if user is not None:
            body = (f"Hello {user['name']},\n\nSomeone asked to reset the password of your NexaLink account. "
                    "Ask your workspace owner to reset it from Admin → Members, or ignore this message if it was "
                    "not you.\n\nNexaLink")
            db.execute("INSERT INTO outbox (to_addr, subject, body, kind, created_at) VALUES (?, ?, ?, ?, ?)",
                       (user["email"], "Reset your NexaLink password", body, "password_reset", now_iso()))
        sent = True
    return render_template("auth/forgot.html", sent=sent)


@bp.route("/invite/<token>", methods=["GET", "POST"])
def invite(token):
    inv = db.one("SELECT i.*, w.name AS workspace_name FROM invitations i JOIN workspaces w ON w.id = i.workspace_id "
                 "WHERE i.token = ? AND i.accepted_at IS NULL", (token,))
    if inv is None:
        abort(404)
    error = None
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        if not (2 <= len(name) <= 80 and 3 <= len(username) <= 40 and len(password) >= 10):
            error = "Enter your name, a username and a password of at least 10 characters."
        elif not all(c.isalnum() or c in "._-" for c in username):
            error = "Usernames use letters, digits, dots, hyphens and underscores."
        elif db.one("SELECT id FROM users WHERE username = ?", (username,)):
            error = "That username is taken."
        else:
            settings = auth._settings()
            uid = db.execute("INSERT INTO users (username, name, email, password_hash, created_at) "
                             "VALUES (?, ?, ?, ?, ?)", (username, name, inv["email"],
                                                         generate_password_hash(password, method=settings.hash_method),
                                                         now_iso()))
            db.execute("INSERT INTO memberships (user_id, workspace_id, role, joined_at) VALUES (?, ?, ?, ?)",
                       (uid, inv["workspace_id"], inv["role"], now_iso()))
            db.execute("UPDATE invitations SET accepted_at = ? WHERE token = ?", (now_iso(), token))
            auth.start_session(db.one("SELECT * FROM users WHERE id = ?", (uid,)))
            return redirect(url_for("core.home"))
    return render_template("auth/invite.html", inv=inv, error=error)


def new_invite_token() -> str:
    return "inv-" + secrets.token_urlsafe(12)
