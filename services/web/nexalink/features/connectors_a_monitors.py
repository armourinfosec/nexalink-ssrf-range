"""Monitors: New monitor, Bulk check and the keyword check, plus connecting the CI server (Admin → Integrations)."""
from __future__ import annotations

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from nexalink import db, ratelimit
from nexalink.auth import role_required
from nexalink.rpc import RpcError, baseline, op
from nexalink.views._util import audit, now_iso, ws_id

bp = Blueprint("connectors_a_monitors", __name__)

# Rate-limit keys of this module and connectors_a_api start with "cmon."; a restore of the monitors dataset (a reset)
# clears them.
DATASETS = {"monitors": []}
MAX_BULK = 50
INTERVALS = (60, 300, 900)


def seed(conn, dataset):
    if dataset == "monitors":
        ratelimit.reset("cmon.")


def call(operation: str, params: dict) -> dict:
    try:
        return op("connectors", operation, params, trigger="interactive")
    except RpcError as exc:
        return {"ok": False, "error": exc.message, "error_kind": exc.kind}


def _list_page(tab: str):
    rows = db.query("SELECT * FROM monitors WHERE workspace_id = ? ORDER BY name", (ws_id(),))
    pages = db.query("SELECT * FROM status_pages WHERE workspace_id = ? ORDER BY name", (ws_id(),))
    for p in pages:
        p["component_list"] = db.loads(p["components"], []) or []
    return render_template("monitors/list.html", monitors=rows, pages=pages, tab=tab)


@bp.post("/monitors")
@role_required("owner", "admin", "member")
def create():
    name = request.form.get("name", "").strip()[:80]
    url = request.form.get("url", "").strip()
    try:
        interval = int(request.form.get("interval_s", "300"))
    except ValueError:
        interval = 300
    if interval not in INTERVALS:
        interval = 300
    if not name or not url:
        flash("Enter a name and a URL.", "error")
        return redirect(url_for("monitors.new"))
    if not ratelimit.allow("cmon.create", 30, 60):
        flash("You have created many monitors in the last minute. Try again shortly.", "error")
        return redirect(url_for("monitors.new"))
    res = call("monitors.create", {"name": name, "url": url, "interval_s": interval})
    if not res.get("ok"):
        flash(res.get("error") or "We couldn't create the monitor.", "error")
        return redirect(url_for("monitors.new"))
    r = res.get("result") or {}
    status = "up" if r.get("status") == "up" else "down"
    at = now_iso()
    monitor_id = db.execute(
        "INSERT INTO monitors (workspace_id, name, url, kind, keyword, interval_s, status, response_ms, error_class, "
        "last_checked_at, created_by, created_at) VALUES (?, ?, ?, 'http', '', ?, ?, ?, ?, ?, ?, ?)",
        (ws_id(), name, url[:2048], interval, status, r.get("response_ms"), str(r.get("error_class") or ""), at,
         g.user["id"], at))
    db.execute("INSERT INTO monitor_results (monitor_id, at, status, response_ms, error_class) VALUES (?, ?, ?, ?, ?)",
               (monitor_id, at, status, r.get("response_ms"), str(r.get("error_class") or "")))
    audit("monitor.created", name)
    flash(f"Monitor created. {name} is {'up' if status == 'up' else 'down'}.")
    return redirect(url_for("monitors.detail", monitor_id=monitor_id))


@bp.post("/monitors/check")
@role_required("owner", "admin", "member")
def bulk_check():
    urls = [u.strip() for u in request.form.get("urls", "").splitlines() if u.strip()]
    bulk = {"results": [], "error": None}
    if not urls:
        bulk["error"] = "Enter at least one address."
    elif len(urls) > MAX_BULK:
        bulk["error"] = f"Check at most {MAX_BULK} addresses at once."
    elif not ratelimit.allow("cmon.bulk", 60, 60):
        bulk["error"] = "You have run many checks in the last minute. Try again shortly."
    else:
        res = call("monitors.check", {"urls": urls})
        out = res.get("result") if res.get("ok") else res.get("detail")
        if isinstance(out, dict) and isinstance(out.get("results"), list):
            bulk["results"] = out["results"]
        else:
            bulk["error"] = res.get("error") or "The check could not run. Try again later."
    g.connectors_a_bulk = bulk
    return _list_page("bulk")


@bp.post("/monitors/keyword")
@role_required("owner", "admin", "member")
def keyword_check():
    url = request.form.get("url", "").strip()
    keyword = request.form.get("keyword", "")
    found, error = None, None
    if not url or not keyword.strip():
        error = "Enter a page URL and a keyword."
    elif not ratelimit.allow("cmon.keyword", 300, 60):
        error = "You have run many checks in the last minute. Try again shortly."
    else:
        res = call("monitors.keyword", {"url": url, "keyword": keyword})
        if res.get("ok"):
            found = bool((res.get("result") or {}).get("found"))
        elif res.get("error_kind") in ("invalid", "unavailable", "unknown_service", "internal"):
            error = res.get("error") or "The check could not run. Try again later."
        else:
            found = False                       # a page we could not read does not contain the keyword
    return render_template("features/connectors/a/keyword_result.html", url=url, keyword=keyword, found=found,
                           error=error)


@bp.post("/admin/integrations/ci/connect")
@role_required("owner", "admin")
def ci_connect():
    token = request.form.get("token", "").strip()
    row = db.one("SELECT * FROM ci_integrations WHERE workspace_id = ? AND kind = 'ci' ORDER BY id LIMIT 1", (ws_id(),))
    if row is None:
        abort(404)
    if not token:
        flash("Enter the deploy token.", "error")
        return redirect(url_for("admin.ci"))
    try:
        res = baseline("connectors", "ci.connect", {"token": token}, trigger="interactive")
    except RpcError as exc:
        res = {"ok": False, "error": exc.message}
    connected = bool(res.get("ok") and (res.get("result") or {}).get("connected"))
    if connected:
        db.execute("UPDATE ci_integrations SET status = 'connected', connected_at = ?, attempts = attempts + 1 "
                   "WHERE id = ?", (now_iso(), row["id"]))
        audit("ci.connected", row["name"])
        flash("Connected to the CI server.")
    else:
        db.execute("UPDATE ci_integrations SET attempts = attempts + 1 WHERE id = ?", (row["id"],))
        audit("ci.connect_failed", row["name"])
        flash(res.get("error") if not res.get("ok") and res.get("error") else
              "The CI server did not accept that token.", "error")
    return redirect(url_for("admin.ci"))


def _bulk_panel(tab=None, **page):
    bulk = g.get("connectors_a_bulk")
    if tab != "bulk" or bulk is None:
        return False
    return {"bulk": bulk}


PANELS = [("monitors.index", "features/connectors/a/bulk_results.html", _bulk_panel)]
