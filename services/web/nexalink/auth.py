"""Sign-in, server-side sessions, CSRF, roles and API keys (PLAN §3.4)."""
from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import secrets
import time
from datetime import datetime, timezone

from flask import abort, current_app, g, redirect, request, url_for
from werkzeug.security import check_password_hash

from . import db

SESSION_COOKIE = "nexalink_sid"
ANON_COOKIE = "nexalink_anon"
ROLE_ORDER = {"viewer": 0, "member": 1, "admin": 2, "owner": 3}
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _settings():
    return current_app.config["SETTINGS"]


# -- secret box for API keys (WS-Security digests need the key itself) -----------------------------------------------
def _stream(nonce: bytes, length: int) -> bytes:
    key = _settings().secret_key.encode()
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def seal(plain: str) -> str:
    nonce = secrets.token_bytes(12)
    data = plain.encode()
    return base64.b64encode(nonce + bytes(a ^ b for a, b in zip(data, _stream(nonce, len(data))))).decode()


def unseal(sealed: str) -> str:
    raw = base64.b64decode(sealed)
    nonce, data = raw[:12], raw[12:]
    return bytes(a ^ b for a, b in zip(data, _stream(nonce, len(data)))).decode()


# -- identity ---------------------------------------------------------------------------------------------------------
def _membership(user_id: int, workspace_id: int | None):
    if workspace_id is None:
        return None
    return db.one("SELECT m.role, w.* FROM memberships m JOIN workspaces w ON w.id = m.workspace_id "
                  "WHERE m.user_id = ? AND m.workspace_id = ?", (user_id, workspace_id))


def _set_identity(user: dict, workspace_id: int | None, auth: str) -> None:
    g.user = user
    g.auth = auth
    member = _membership(user["id"], workspace_id)
    if member is None:
        first = db.one("SELECT workspace_id FROM memberships WHERE user_id = ? ORDER BY workspace_id LIMIT 1",
                       (user["id"],))
        member = _membership(user["id"], first["workspace_id"]) if first else None
    if member:
        g.role = member.pop("role")
        g.workspace = member
    else:
        g.role, g.workspace = None, None


def api_key_from_request() -> str:
    header = request.headers.get("Authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return request.headers.get("X-NexaLink-Key", "").strip()


def identify_key(key: str) -> bool:
    row = db.one("SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL", (_sha(key),))
    if row is None:
        return False
    user = db.one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if user is None:
        return False
    db.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (now_iso(), row["id"]))
    _set_identity(user, row["workspace_id"], "key")
    g.api_key = row
    return True


def load_identity() -> None:
    g.user = g.workspace = g.role = g.session = g.api_key = None
    g.auth = "none"
    g.new_cookies = []
    key = api_key_from_request()
    if key:
        identify_key(key)
        return
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return
    sess = db.one("SELECT * FROM sessions WHERE id = ?", (_sha(token),))
    if sess is None or sess["expires_at"] < time.time():
        return
    user = db.one("SELECT * FROM users WHERE id = ?", (sess["user_id"],))
    if user is None:
        return
    g.session = sess
    _set_identity(user, sess["workspace_id"], "session")


def verify_password(username: str, password: str) -> dict | None:
    user = db.one("SELECT * FROM users WHERE username = ?", (username.strip().lower(),))
    if user and check_password_hash(user["password_hash"], password):
        return user
    return None


def start_session(user: dict) -> None:
    token = secrets.token_urlsafe(32)
    first = db.one("SELECT workspace_id FROM memberships WHERE user_id = ? ORDER BY "
                   "CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'member' THEN 2 ELSE 3 END, workspace_id "
                   "LIMIT 1", (user["id"],))
    now = time.time()
    hours = _settings().session_hours
    db.execute("INSERT INTO sessions (id, user_id, workspace_id, csrf, created_at, expires_at, user_agent, ip) "
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
               (_sha(token), user["id"], first["workspace_id"] if first else None, secrets.token_urlsafe(24), now,
                now + hours * 3600, request.headers.get("User-Agent", "")[:200], request.remote_addr or ""))
    db.execute("UPDATE users SET last_seen_at = ? WHERE id = ?", (now_iso(), user["id"]))
    g.new_cookies.append((SESSION_COOKIE, token, hours * 3600))


def end_session() -> None:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        db.execute("DELETE FROM sessions WHERE id = ?", (_sha(token),))
    g.new_cookies.append((SESSION_COOKIE, "", 0))


def switch_workspace(workspace_id: int) -> bool:
    if g.session is None or _membership(g.user["id"], workspace_id) is None:
        return False
    db.execute("UPDATE sessions SET workspace_id = ? WHERE id = ?", (workspace_id, g.session["id"]))
    return True


def revoke_sessions(usernames: list[str] | None = None) -> int:
    if usernames is None:
        return db.get_db().execute("DELETE FROM sessions").rowcount
    total = 0
    for name in usernames:
        total += db.get_db().execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username = ?)",
                                     (name,)).rowcount
    return total


# -- CSRF -------------------------------------------------------------------------------------------------------------
def _anon_value() -> str:
    value = request.cookies.get(ANON_COOKIE) or getattr(g, "anon_value", None)
    if not value:
        value = secrets.token_urlsafe(18)
        g.anon_value = value
        g.new_cookies.append((ANON_COOKIE, value, 7200))
    return value


def csrf_token() -> str:
    if g.get("session"):
        return g.session["csrf"]
    return hmac.new(_settings().secret_key.encode(), b"anon:" + _anon_value().encode(), "sha256").hexdigest()[:40]


def csrf_ok() -> bool:
    given = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    if not given:
        return False
    if g.get("session"):
        return hmac.compare_digest(given, g.session["csrf"])
    anon = request.cookies.get(ANON_COOKIE)
    if not anon:
        return False
    want = hmac.new(_settings().secret_key.encode(), b"anon:" + anon.encode(), "sha256").hexdigest()[:40]
    return hmac.compare_digest(given, want)


def needs_csrf() -> bool:
    """Unsafe requests authenticated by the session cookie, and anonymous form posts, carry a CSRF token."""
    if request.method in SAFE_METHODS:
        return False
    if g.auth == "key":
        return False
    if g.auth == "session":
        return True
    return bool(request.form) or request.mimetype == "application/x-www-form-urlencoded"


# -- decorators -------------------------------------------------------------------------------------------------------
def _wants_json() -> bool:
    return request.path.startswith(("/api/", "/graphql", "/soap/")) or request.accept_mimetypes.best == "application/json"


def login_required(fn):
    @functools.wraps(fn)
    def inner(*args, **kwargs):
        if g.user is None:
            if _wants_json():
                abort(401)
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
        if g.workspace is None:
            abort(403)
        return fn(*args, **kwargs)
    return inner


def has_role(*roles: str) -> bool:
    if g.user is None:
        return False
    if g.user.get("is_platform_admin"):
        return True
    return (g.role or "") in roles


def role_required(*roles: str):
    def deco(fn):
        @functools.wraps(fn)
        @login_required
        def inner(*args, **kwargs):
            if not has_role(*roles):
                abort(403)
            return fn(*args, **kwargs)
        return inner
    return deco


def platform_admin_required(fn):
    @functools.wraps(fn)
    @login_required
    def inner(*args, **kwargs):
        if not g.user.get("is_platform_admin"):
            abort(403)
        return fn(*args, **kwargs)
    return inner


def workspace_has(feature: str) -> bool:
    ws = g.get("workspace")
    return bool(ws) and feature in (db.loads(ws.get("features"), []) or [])


# -- API keys ---------------------------------------------------------------------------------------------------------
def create_api_key(user_id: int, workspace_id: int, name: str) -> str:
    key = "nxk_" + secrets.token_urlsafe(24)
    db.execute("INSERT INTO api_keys (user_id, workspace_id, name, prefix, key_hash, secret_enc, created_at) "
               "VALUES (?, ?, ?, ?, ?, ?, ?)", (user_id, workspace_id, name[:60] or "API key", key[:10], _sha(key),
                                                seal(key), now_iso()))
    return key


def user_keys(user_id: int) -> list[dict]:
    return db.query("SELECT * FROM api_keys WHERE user_id = ? AND revoked_at IS NULL", (user_id,))


def actor() -> dict:
    user = g.get("user")
    ws = g.get("workspace")
    return {"user": user["username"] if user else None, "workspace": ws["slug"] if ws else None,
            "roles": [g.role] if g.get("role") else [], "workspace_name": ws["name"] if ws else None}
