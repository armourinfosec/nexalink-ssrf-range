"""The learner's side of the range (PLAN §2.4), driven through the outside service's control API
(`X-Outside-Token`):

* Callbacks: every HTTP request and DNS query under `cb.oast.test` (GET and DELETE /v1/callbacks);
* Exploit server: up to 30 files served by `exploit.oast.test` on :80 and :8080, and its access log
  (GET, PUT and DELETE /v1/exploit/files);
* DNS: the learner's own A, AAAA and CNAME records under `zone.oast.test`, and the query log
  (GET /v1/dns, POST and DELETE /v1/dns/records).

Nothing here sends a request to a lab target; the outside service is on the control network only.
"""
from __future__ import annotations

import re

from flask import flash, jsonify, redirect, render_template, request, url_for

from .clients import ServiceError
from .views import _invalidate, _outside, bp

ZONE_SUFFIX = ".zone.oast.test"
RECORD_TYPES = ("A", "AAAA", "CNAME")
MAX_FILES = 30
_LABEL = re.compile(r"^[a-z0-9.-]+$")


def _load(loader, empty: dict) -> tuple[dict, str | None]:
    try:
        return loader(), None
    except ServiceError as exc:
        return dict(empty), str(exc)


def _headers_text(headers) -> str:
    if isinstance(headers, list):
        return "\n".join(str(h) for h in headers)
    return str(headers or "")


def _wants_json() -> bool:
    """The attacker pages also answer in JSON (?format=json or Accept: application/json) for the learner's scripts."""
    return request.args.get("format") == "json" or request.accept_mimetypes.best == "application/json"


# ---------------------------------------------------------------------------
# Callbacks
# ---------------------------------------------------------------------------
@bp.get("/callbacks")
def callbacks_page():
    data, error = _load(lambda: _outside().callbacks(), {"callbacks": []})
    kind = request.args.get("kind", "")
    items = [c for c in (data.get("callbacks") or []) if isinstance(c, dict)]
    counts = {"http": sum(1 for c in items if c.get("kind") == "http"),
              "dns": sum(1 for c in items if c.get("kind") == "dns")}
    if kind in counts:
        items = [c for c in items if c.get("kind") == kind]
    if _wants_json():
        return jsonify({"callbacks": items[:500], "counts": counts, "error": error})   # for the learner's scripts
    for item in items:
        headers = item.get("headers") if isinstance(item.get("headers"), list) else []
        item["header_lines"] = [f"{h[0]}: {h[1]}" for h in headers if isinstance(h, (list, tuple)) and len(h) == 2]
    return render_template("callbacks.html", callbacks=items[:200], counts=counts, kind=kind, error=error,
                           total=counts["http"] + counts["dns"])


@bp.post("/callbacks/clear")
def callbacks_clear():
    try:
        _outside().clear_callbacks()
    except ServiceError as exc:
        flash(f"Could not clear the callbacks: {exc}", "error")
    else:
        flash("Callback log cleared.", "success")
    _invalidate()
    return redirect(url_for("academy.callbacks_page"))


# ---------------------------------------------------------------------------
# Exploit server
# ---------------------------------------------------------------------------
def _exploit_page(form: dict | None = None, status: int = 200):
    data, error = _load(lambda: _outside().files(), {"files": [], "max": MAX_FILES, "access": []})
    files = [f for f in (data.get("files") or []) if isinstance(f, dict)]
    for item in files:
        item["headers_text"] = _headers_text(item.get("headers"))
    selected = request.args.get("path", "")
    if form is None:
        current = next((f for f in files if f.get("path") == selected), None)
        if current is not None:
            form = {"path": current["path"], "status": current.get("status", 200),
                    "headers": current["headers_text"], "body": current.get("body", ""), "editing": True}
        else:
            form = {"path": "/exploit", "status": 200, "headers": "Content-Type: text/html; charset=utf-8",
                    "body": "", "editing": False}
    access = [a for a in (data.get("access") or []) if isinstance(a, dict)][:100]
    if _wants_json() and status == 200:
        return jsonify({"files": files, "access": access, "error": error})
    return render_template("exploit.html", files=files, max_files=data.get("max") or MAX_FILES, access=access,
                           form=form, error=error), status


@bp.get("/exploit")
def exploit_page():
    return _exploit_page()


@bp.post("/exploit/files")
def exploit_save():
    form = {"path": request.form.get("path", "").strip(), "status": request.form.get("status", "200").strip(),
            "headers": request.form.get("headers", "").replace("\r\n", "\n"),
            "body": request.form.get("body", "").replace("\r\n", "\n"), "editing": True}
    try:
        status = int(form["status"] or "200")
    except ValueError:
        flash("The status code must be a number from 100 to 599.", "error")
        return _exploit_page(form, 400)
    try:
        _outside().put_file(form["path"] or "/", status, form["headers"], form["body"])
    except ServiceError as exc:
        flash(f"The file was not saved: {exc}.", "error")
        return _exploit_page(form, 400 if exc.status == 400 else 502)
    flash(f"Saved {form['path'] or '/'}: http://exploit.oast.test{form['path'] or '/'} serves it now.", "success")
    return redirect(url_for("academy.exploit_page", path=form["path"] or "/"))


@bp.post("/exploit/files/delete")
def exploit_delete():
    path = request.form.get("path", "")
    try:
        _outside().delete_file(path)
    except ServiceError as exc:
        flash(f"Could not delete {path}: {exc}", "error")
    else:
        flash(f"Deleted {path}.", "success")
    return redirect(url_for("academy.exploit_page"))


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------
def _dns_page(form: dict | None = None, status: int = 200):
    data, error = _load(lambda: _outside().dns(), {"records": [], "log": []})
    records = [r for r in (data.get("records") or []) if isinstance(r, dict)]
    log = [entry for entry in (data.get("log") or []) if isinstance(entry, dict)][:200]
    form = form or {"name": "", "type": "A", "value": "", "ttl": "0"}
    if _wants_json() and status == 200:
        return jsonify({"records": records, "log": log, "error": error})
    return render_template("dns.html", records=records, log=log, form=form, error=error,
                           record_types=RECORD_TYPES, zone_suffix=ZONE_SUFFIX), status


def full_name(name: str) -> str:
    """`app1` -> `app1.zone.oast.test`; a name already in the zone is kept."""
    name = name.strip().lower().rstrip(".")
    if name == ZONE_SUFFIX[1:] or name.endswith(ZONE_SUFFIX):
        return name
    return name + ZONE_SUFFIX


@bp.get("/dns")
def dns_page():
    return _dns_page()


@bp.post("/dns/records")
def dns_add():
    form = {"name": request.form.get("name", "").strip(), "type": request.form.get("type", "A").strip().upper(),
            "value": request.form.get("value", "").strip(), "ttl": request.form.get("ttl", "0").strip() or "0"}
    name = full_name(form["name"]) if form["name"] else ""
    if not name or not _LABEL.match(name) or len(name) > 200:
        flash("Give the record a name: letters, digits, dots and hyphens (it ends in .zone.oast.test).", "error")
        return _dns_page(form, 400)
    if form["type"] not in RECORD_TYPES:
        flash("The type is A, AAAA or CNAME.", "error")
        return _dns_page(form, 400)
    try:
        ttl = int(form["ttl"])
    except ValueError:
        flash("The TTL is a number of seconds, 0 to 86400.", "error")
        return _dns_page(form, 400)
    try:
        _outside().add_record(name, form["type"], form["value"], ttl,
                              replace=request.form.get("keep_existing") != "1")
    except ServiceError as exc:
        flash(f"The record was not saved: {exc}.", "error")
        return _dns_page(form, 400 if exc.status == 400 else 502)
    flash(f"{name} {form['type']} {form['value']} (TTL {ttl}) saved.", "success")
    return redirect(url_for("academy.dns_page"))


@bp.post("/dns/records/delete")
def dns_delete():
    name = request.form.get("name", "").strip()
    if not name:
        flash("Choose a record to delete.", "error")
        return redirect(url_for("academy.dns_page"))
    try:
        _outside().delete_record(full_name(name))
    except ServiceError as exc:
        flash(f"Could not delete {name}: {exc}", "error")
    else:
        flash(f"Deleted every record of {full_name(name)}.", "success")
    return redirect(url_for("academy.dns_page"))


@bp.post("/dns/clear")
def dns_clear():
    try:
        _outside().delete_record(None)
    except ServiceError as exc:
        flash(f"Could not clear the zone: {exc}", "error")
    else:
        flash("Every record in zone.oast.test and the query log removed.", "success")
    return redirect(url_for("academy.dns_page"))
