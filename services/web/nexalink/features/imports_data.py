"""Data → Imports (CSV, JSON, calendar from a URL) and Data sync (add a remote source): the form actions of the core
pages, and the plan limits shown on both. The fetching happens in the imports service."""
from __future__ import annotations

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .. import cache
from ..auth import login_required, role_required
from . import imports_shared as shared

bp = Blueprint("imports_data", __name__)

KINDS = {"csv": ("csv_url", "imports.csv", "CSV import"), "json": ("source_url", "imports.json", "JSON import"),
         "ics": ("ics_url", "imports.ics", "Team calendar")}
DEFAULT_ROW_QUOTA = 1000


def _run_import(kind: str):
    field, operation, fallback = KINDS[kind]
    url = request.form.get(field, "").strip()
    if not url:
        flash("Enter the URL of the file to import.", "error")
        return redirect(url_for("data.imports"))
    resp = shared.run(operation, {"url": url})
    name = shared.name_from_url(url, fallback)
    if not resp.get("ok"):
        return render_template("features/imports/preview.html", kind=kind, url=url, doc=None, import_id=None,
                               error=resp.get("error") or "The import failed.", excerpt=shared.excerpt_of(resp)), 422
    doc = resp.get("result") or {}
    import_id = shared.save_import(kind, name, url, doc) if doc.get("row_count") else None
    return render_template("features/imports/preview.html", kind=kind, url=url, doc=doc, import_id=import_id,
                           error=None, excerpt="")


@bp.post("/data/imports/csv")
@login_required
@role_required("owner", "admin", "member")
def import_csv():
    return _run_import("csv")


@bp.post("/data/imports/json")
@login_required
@role_required("owner", "admin", "member")
def import_json():
    return _run_import("json")


@bp.post("/data/imports/ics")
@login_required
@role_required("owner", "admin", "member")
def import_ics():
    return _run_import("ics")


@bp.post("/data/sync/sources")
@login_required
@role_required("owner", "admin", "member")
def sync_add():
    name = request.form.get("name", "").strip()
    url = request.form.get("source_url", "").strip()
    schedule = request.form.get("schedule", "daily")
    if not name or not url:
        flash("Enter a name and the source URL.", "error")
        return redirect(url_for("data.sync"))
    resp = shared.run("sync.source_preview", {"url": url})
    if not resp.get("ok"):
        flash(resp.get("error") or "We couldn't preview that source.", "error")
        return redirect(url_for("data.sync"))
    source_id = shared.save_sync_source(name, url, schedule, (resp.get("result") or {}).get("preview", ""))
    flash(f"{name[:80]} saved. It runs {schedule if schedule in shared.SCHEDULES else 'daily'}.")
    return redirect(url_for("data.sync_source", source_id=source_id))


def _limits(**_page):
    slug = g.workspace["slug"]
    return {"row_quota": cache.quota(slug, "imports", DEFAULT_ROW_QUOTA),
            "priority_support": cache.flag(slug, "priority_support")}


def _retention(**_page):
    return {"retention_override": cache.flag(g.workspace["slug"], "retention_override")}


PANELS = [("data.imports", "features/imports/limits_panel.html", _limits),
          ("data.sync", "features/imports/retention_panel.html", _retention)]
