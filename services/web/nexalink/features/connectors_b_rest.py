"""REST for monitors, webmentions, the link archive and release approvals:

* POST /api/v2/monitors/check: the monitor list's quick check (the page script adds ?verbose=1 for the inline
  result); without verbose, the plain check other API clients and the batch endpoint use.
* POST /api/v2/webmentions (announced by the Link header of public short-link pages) and its status URL.
* PATCH /api/v2/workspace {"archive": {"port": …}}: connect the workspace's link archive (three attempts).
* POST /api/v2/integrations/ci/approvals: unlock or approve a release on the CI server.
"""
from __future__ import annotations

import functools
import logging
import queue
import re
import threading
import time
from urllib.parse import urlsplit

from flask import Blueprint, current_app, g, request

from .. import db
from ..api.rest import REST_ROUTES, ApiError, rest_route, workspace_field
from ..modes import mode
from ..rpc import BUSY, RpcError, baseline, op

log = logging.getLogger(__name__)
WORKER = "connectors"
bp = Blueprint("connectors_b_rest", __name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS webmention_timing (
    webmention_id INTEGER PRIMARY KEY, received_at REAL NOT NULL, done_at REAL);
CREATE TABLE IF NOT EXISTS link_archives (
    workspace_id INTEGER PRIMARY KEY, status TEXT NOT NULL DEFAULT 'not_connected', port INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0, version TEXT DEFAULT '', connected_at TEXT);
"""
DATASETS = {"mail": ["webmention_timing"], "link_archive": ["link_archives"]}


def seed(conn, dataset: str) -> None:
    if dataset == "link_archive":
        for (ws_id,) in conn.execute("SELECT id FROM workspaces ORDER BY id").fetchall():
            conn.execute("INSERT OR IGNORE INTO link_archives (workspace_id) VALUES (?)", (ws_id,))


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _json_body() -> dict:
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ApiError(400, "Send a JSON object.", "invalid_request")
    return body


STATUS_FOR_KIND = {"invalid": 400, "denied": 422, "refused": 422, "rejected": 403, "not_found": 404,
                   "unavailable": 503, "timeout": 504}


def _api_failure(res: dict, code: str) -> ApiError:
    kind = res.get("error_kind") or "error"
    return ApiError(STATUS_FOR_KIND.get(kind, 422), res.get("error") or BUSY, code)


# -- shared routes ----------------------------------------------------------------------------------------------------
def _share(path: str, method: str, handler, choose=None):
    """Install `handler` for path and method once every feature module is loaded. When another feature module also
    registered that endpoint, `choose()` says whether this request is ours (default: always); otherwise it goes on to
    the other module's handler."""
    @bp.record
    def _install(_state):
        routes = [r for r in REST_ROUTES if r.path == path and method in r.methods]
        mine = [r for r in routes if getattr(r.fn, "_connectors_b", False)]
        others = [r for r in routes if not getattr(r.fn, "_connectors_b", False)]
        if not others or any(getattr(r.fn, "_connectors_b_shared", False) for r in routes):
            return
        theirs = others[0].fn

        @functools.wraps(theirs)
        def dispatch(*args, **kwargs):
            if choose is None or choose():
                return handler(*args, **kwargs)
            return theirs(*args, **kwargs)
        dispatch._connectors_b_shared = True
        for r in mine + others:
            r.fn = dispatch
    handler._connectors_b = True
    return handler


# -- the quick check ---------------------------------------------------------------------------------------------------
def _verbose() -> bool:
    return request.args.get("verbose") == "1"


def _check_body() -> tuple[str, str]:
    body = _json_body()
    url = str(body.get("url") or "").strip()
    keyword = str(body.get("keyword") or "")
    if not url or len(url) > 2048:
        raise ApiError(400, "Send the URL to check as \"url\".", "invalid_url")
    if len(keyword) > 200:
        raise ApiError(400, "Keywords are at most 200 characters.", "invalid_keyword")
    return url, keyword


@rest_route("/api/v2/monitors/check", methods=["POST"], roles=("owner", "admin", "member"), openapi={
    "summary": "Check a URL now (status, response time; with a keyword, Up only when the page contains it)",
    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "required": ["url"], "properties": {
        "url": {"type": "string", "format": "uri"}, "keyword": {"type": "string"}}}}}}})
def monitors_check():
    url, keyword = _check_body()
    if _verbose():
        res = op(WORKER, "api.monitors.check_verbose", {"url": url, "keyword": keyword})
        if not res.get("ok"):
            raise _api_failure(res, "check_failed")
        r = res.get("result") or {}
        out = {"url": url, "status": r.get("status"), "http_status": r.get("http_status"),
               "response_ms": r.get("response_ms")}
        if keyword and "keyword_found" in r:
            out["keyword_found"] = bool(r["keyword_found"])
        return out
    res = op(WORKER, "api.monitors.keyword", {"url": url, "keyword": keyword})
    if not res.get("ok"):
        raise _api_failure(res, "check_failed")
    r = res.get("result") or {}
    return {"url": url, "status": r.get("status"), "response_ms": r.get("response_ms")}


_share("/api/v2/monitors/check", "POST", monitors_check, choose=_verbose)


# -- release approvals ------------------------------------------------------------------------------------------------
PENDING_RELEASE = {"id": "rel-2026-12-24-1", "version": "4.18.0", "requested_by": "leo.martins",
                   "requested_at": "2026-12-24T08:20:00Z"}


@rest_route("/api/v2/integrations/ci/approvals", methods=["POST"], roles=("owner", "admin"), openapi={
    "summary": "Approve a release on the connected CI server",
    "description": "Send the release id and its approval key (or a release token). A pending release is unlocked "
                   "and the answer carries its unlock code.",
    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "required": ["key"], "properties": {
        "release": {"type": "string", "example": PENDING_RELEASE["id"]}, "key": {"type": "string"}}}}}}})
def ci_approvals():
    body = _json_body()
    release = str(body.get("release") or PENDING_RELEASE["id"]).strip()
    key = str(body.get("key") or "").strip()
    if not key:
        raise ApiError(400, "Send the approval key as \"key\".", "invalid_key")
    res = op(WORKER, "api.ci.release_approve", {"release": release, "key": key})
    if not res.get("ok"):
        raise _api_failure(res, "approval_failed")
    return res.get("result") or {}


_share("/api/v2/integrations/ci/approvals", "POST", ci_approvals)


def _approvals_panel(**_page):
    return {"release": PENDING_RELEASE}


# -- webmentions ------------------------------------------------------------------------------------------------------
MODE_WEBMENTIONS = "rest.webmentions"
SHOW_AFTER_S = 5.0          # patched build: every result appears after the same delay, without timings
_SHORT = re.compile(r"^/l/([A-Za-z0-9]{4,16})/?$")
_queue: "queue.Queue[tuple]" = queue.Queue()
_thread_lock = threading.Lock()
_thread: threading.Thread | None = None


def _ensure_processor() -> None:
    global _thread
    with _thread_lock:
        if _thread is None or not _thread.is_alive():
            _thread = threading.Thread(target=_drain, name="webmentions", daemon=True)
            _thread.start()


def _drain() -> None:
    while True:
        app, mention_id = _queue.get()
        try:
            with app.app_context():
                _process(mention_id)
        except Exception:  # noqa: BLE001
            log.exception("webmention %s could not be processed", mention_id)


def _process(mention_id: int) -> None:
    row = db.one("SELECT m.*, w.slug FROM webmentions m JOIN workspaces w ON w.id = m.workspace_id WHERE m.id = ?",
                 (mention_id,))
    if row is None:
        return
    started = time.monotonic()
    try:
        res = op(WORKER, "api.webmentions", {"source": row["source"], "target": row["target"]}, trigger="background",
                 actor={"user": None, "workspace": row["slug"], "roles": [], "workspace_name": None})
    except RpcError:
        res = {"ok": False}
    elapsed = (res.get("meta") or {}).get("elapsed_ms")
    if elapsed is None:
        elapsed = int((time.monotonic() - started) * 1000)
    status = (res.get("result") or {}).get("status") if res.get("ok") else "rejected"
    db.execute("UPDATE webmentions SET status = ?, processing_ms = ? WHERE id = ?",
               ("verified" if status == "verified" else "rejected", int(elapsed), mention_id))
    db.execute("UPDATE webmention_timing SET done_at = ? WHERE webmention_id = ?", (time.time(), mention_id))


def _form_value(name: str) -> str:
    body = request.get_json(silent=True) if request.is_json else None
    if isinstance(body, dict):
        return str(body.get(name) or "").strip()
    return str(request.form.get(name) or "").strip()


@rest_route("/api/v2/webmentions", methods=["POST"], openapi=None, auth=False)
def webmention_receive():
    source, target = _form_value("source"), _form_value("target")
    for name, value in (("source", source), ("target", target)):
        try:
            parts = urlsplit(value)
            ok = parts.scheme in ("http", "https") and bool(parts.hostname) and len(value) <= 2048
        except ValueError:
            ok = False
        if not ok:
            raise ApiError(400, f"\"{name}\" must be an absolute http:// or https:// URL.", f"invalid_{name}")
    m = _SHORT.match(urlsplit(target).path)
    link = db.one("SELECT code, workspace_id FROM short_links WHERE code = ?", (m.group(1),)) if m else None
    if link is None:
        raise ApiError(400, "The target is not a NexaLink short link.", "invalid_target")
    if source == target:
        raise ApiError(400, "The source and the target must differ.", "invalid_source")
    mention_id = db.execute("INSERT INTO webmentions (workspace_id, source, target, status, created_at) "
                            "VALUES (?, ?, ?, 'queued', ?)", (link["workspace_id"], source, target, _now()))
    db.execute("INSERT INTO webmention_timing (webmention_id, received_at) VALUES (?, ?)", (mention_id, time.time()))
    _queue.put((current_app._get_current_object(), mention_id))
    _ensure_processor()
    location = f"/api/v2/webmentions/{mention_id}"
    return {"id": mention_id, "status": "queued", "status_url": location}, 202, {"Location": location}


def _mention_view(row: dict, timing: dict | None) -> dict:
    out = {"id": row["id"], "source": row["source"], "target": row["target"], "status": row["status"]}
    # @region rest-vh-02-webmention-timing-vulnerable
    if mode(MODE_WEBMENTIONS) == "vulnerable":
        if row["status"] != "queued":
            out["processing_ms"] = row["processing_ms"]
        return out
    # @endregion rest-vh-02-webmention-timing-vulnerable
    # @region rest-vh-02-webmention-timing-secure
    # R8: no processing time, and every result is published after the same fixed delay.
    received = (timing or {}).get("received_at") or 0
    if row["status"] != "queued" and time.time() - received < SHOW_AFTER_S:
        out["status"] = "queued"
    return out
    # @endregion rest-vh-02-webmention-timing-secure


@rest_route("/api/v2/webmentions/<int:mention_id>", methods=["GET"], openapi=None, auth=False)
def webmention_status(mention_id):
    row = db.one("SELECT * FROM webmentions WHERE id = ?", (mention_id,))
    if row is None:
        raise ApiError(404, "No such webmention.", "not_found")
    return _mention_view(row, db.one("SELECT * FROM webmention_timing WHERE webmention_id = ?", (mention_id,)))


# -- the link archive -------------------------------------------------------------------------------------------------
ARCHIVE_ATTEMPTS = 3


def _archive(ws_id: int) -> dict:
    row = db.one("SELECT * FROM link_archives WHERE workspace_id = ?", (ws_id,))
    if row is None:
        db.execute("INSERT OR IGNORE INTO link_archives (workspace_id) VALUES (?)", (ws_id,))
        row = db.one("SELECT * FROM link_archives WHERE workspace_id = ?", (ws_id,))
    return row


@workspace_field("archive")
def archive_field(value, ws):
    if not isinstance(value, dict) or "port" not in value:
        raise ApiError(422, "Send the link archive as {\"archive\": {\"port\": <port>}}.", "invalid_archive")
    try:
        port = int(value["port"])
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        raise ApiError(422, "The archive port must be 1 to 65535.", "invalid_archive")
    row = _archive(ws["id"])
    if row["attempts"] >= ARCHIVE_ATTEMPTS:
        raise ApiError(429, "No connection attempts are left for the link archive. Ask NexaLink support to reset "
                            "them.", "archive_attempts")
    db.execute("UPDATE link_archives SET attempts = attempts + 1 WHERE workspace_id = ?", (ws["id"],))
    left = ARCHIVE_ATTEMPTS - row["attempts"] - 1
    try:
        res = baseline(WORKER, "archive.connect", {"port": port, "workspace": ws["slug"]})
    except RpcError as exc:
        raise ApiError(503, exc.message, "unavailable") from None
    result = res.get("result") or {}
    if not (res.get("ok") and result.get("connected")):
        raise ApiError(422, "The link archive did not accept the connection on that port.", "archive_unreachable",
                       {"attempts_left": left})
    db.execute("UPDATE link_archives SET status = 'connected', port = ?, version = ?, connected_at = ? "
               "WHERE workspace_id = ?", (port, str(result.get("version") or ""), _now(), ws["id"]))
    return {"archive": {"status": "connected", "port": port, "version": result.get("version") or "",
                        "attempts_left": left}}


def _archive_panel(**_page):
    ws = g.get("workspace")
    if ws is None:
        return False
    row = _archive(ws["id"])
    return {"archive": row, "attempts_left": max(0, ARCHIVE_ATTEMPTS - row["attempts"])}


PANELS = [("settings.workspace", "features/connectors/b/archive.html", _archive_panel),
          ("admin.integrations", "features/connectors/b/approvals.html", _approvals_panel)]
