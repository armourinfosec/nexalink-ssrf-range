"""What the export service's browser renders: page screenshots (Exports → Capture screenshot, GraphQL
captureScreenshot), the workspace's SVG logo, HTML reports (preview) and themed collection exports (GraphQL)."""
from __future__ import annotations

import json
from urllib.parse import urlsplit

from flask import Blueprint, flash, g, redirect, request, url_for
from graphql import GraphQLError
from lxml import etree

from .. import db, ratelimit
from ..api.graphql import schema_part
from ..api.rest import ApiError, rest_route
from ..api.soap import parser
from ..auth import has_role, role_required
from ..views._util import audit, now_iso, ws_id
from .export_common import (CAPTURE_LIMIT_KEY, branding_for, collection_for, collection_rows, finish_export,
                            new_export, run_op, slugify)

bp = Blueprint("export_browser", __name__)
PNG, PDF = "image/png", "application/pdf"
SVG_LIMIT = 262144


# -- Exports → Capture screenshot -----------------------------------------------------------------------------------
@bp.post("/exports/screenshot")
@role_required("owner", "admin", "member")
def screenshot():
    url = (request.form.get("page_url") or "").strip()
    width = request.form.get("width") or "1280"
    if not url:
        flash("Enter the address of a page.", "error")
        return redirect(url_for("exports.screenshot"))
    host = urlsplit(url).hostname or url[:60]
    export_id = new_export("screenshot", f"Screenshot · {host}", url[:200], content_type=PNG)
    res = run_op("exports.screenshot", {"page_url": url, "width": width})
    info = finish_export(export_id, ws_id(), res, f"screenshot-{export_id}.png", PNG, binary_key="png_b64")
    if info["status"] == "ready":
        flash("Screenshot captured.")
    else:
        flash(res.get("error") or "We couldn't capture that page.", "error")
    return redirect(url_for("export_common.detail", export_id=export_id))


# -- Settings → Workspace → Upload logo (SVG) -------------------------------------------------------------------------
@bp.post("/settings/workspace/logo")
@role_required("owner", "admin")
def upload_logo():
    upload = request.files.get("logo")
    data = upload.read(SVG_LIMIT + 1) if upload else b""
    if not data:
        flash("Choose an SVG file to upload.", "error")
        return redirect(url_for("settings.workspace"))
    if len(data) > SVG_LIMIT:
        flash("The logo can be up to 256 KB.", "error")
        return redirect(url_for("settings.workspace"))
    try:
        svg = data.decode("utf-8")
        root = etree.fromstring(data, parser())
        if etree.QName(root).localname != "svg":
            raise ValueError
    except (UnicodeDecodeError, etree.XMLSyntaxError, ValueError):
        flash("That file is not a valid SVG image.", "error")
        return redirect(url_for("settings.workspace"))
    res = run_op("branding.svg_logo", {"svg": svg})
    if not res.get("ok"):
        flash(res.get("error") or "We couldn't render that logo.", "error")
        return redirect(url_for("settings.workspace"))
    sizes = (res.get("result") or {}).get("sizes") or {}
    db.execute("INSERT INTO logos (workspace_id, source_url, svg, png_data_uri, updated_at) VALUES (?, '', ?, ?, ?) "
               "ON CONFLICT(workspace_id) DO UPDATE SET source_url = '', svg = excluded.svg, "
               "png_data_uri = excluded.png_data_uri, updated_at = excluded.updated_at",
               (ws_id(), svg, "data:image/png;base64," + sizes.get("128", ""), now_iso()))
    db.execute("INSERT OR REPLACE INTO logo_renders (workspace_id, sizes, updated_at) VALUES (?, ?, ?)",
               (ws_id(), json.dumps(sizes), now_iso()))
    audit("workspace.logo_uploaded", "Workspace logo uploaded (SVG)")
    flash("Logo updated.")
    return redirect(url_for("settings.workspace"))


def _logo_panel(**page):
    row = db.one("SELECT sizes, updated_at FROM logo_renders WHERE workspace_id = ?", (ws_id(),))
    sizes = db.loads(row["sizes"], {}) if row else {}
    if not sizes:
        return False
    return {"renders": sorted(((int(k), v) for k, v in sizes.items()), key=lambda kv: kv[0]),
            "rendered_at": row["updated_at"]}


PANELS = [("settings.workspace", "features/export/logo_panel.html", _logo_panel)]


# -- Reports (preview): POST /api/v2/reports/render ---------------------------------------------------------------------
@rest_route("/api/v2/reports/render", methods=["POST"], openapi=None, roles=("owner",))
def render_report():
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict) or not isinstance(body.get("html", ""), str):
        raise ApiError(400, "Send {\"title\", \"html\"}.", "invalid_request")
    title = str(body.get("title") or "Report").strip()[:200] or "Report"
    html = body.get("html") or ""
    if len(html) > 200000:
        raise ApiError(422, "A report is up to 200,000 characters of HTML.", "too_large")
    export_id = new_export("report", title, "reports:preview", content_type=PDF)
    res = run_op("api.reports.render", {"title": title, "html": html}, trigger="api")
    info = finish_export(export_id, g.workspace["id"], res, f"{slugify(title)}.pdf", PDF)
    if info["status"] != "ready":
        raise ApiError(422, res.get("error") or "Rendering failed.", "render_failed")
    return {"id": export_id, "status": "ready", "title": title, "pages": info.get("pages", 1),
            "download_url": f"/api/v2/exports/{export_id}/download"}


# -- GraphQL: captureScreenshot, exportCollection -----------------------------------------------------------------------
SDL = '''
"A screenshot of a web page, captured by the export service."
type ExportPageCapture {
  id: ID!
  url: String!
  title: String
  width: Int!
  height: Int!
  "The PNG, as a data: URI."
  image: String!
  "Text found on the captured page, for search."
  text: String
  capturedAt: String!
}
"A finished collection export."
type ExportCollectionResult {
  id: ID!
  status: String!
  pages: Int
  sizeBytes: Int
  downloadUrl: String
}
"Theme options for a collection export."
input ExportThemeInput {
  "Accent colour, as #rrggbb."
  accent: String
  "A header template page from the brand CDN, drawn at the top of the export."
  headerTemplateUrl: String @deprecated(reason: "Header templates are retired. Use the workspace's report branding.")
}
extend type Mutation {
  "Capture a screenshot of a public web page (one capture a minute per account)."
  captureScreenshot(url: String!, width: Int = 1280): ExportPageCapture
  "Export a collection as a PDF."
  exportCollection(id: ID!, theme: ExportThemeInput): ExportCollectionResult
}
'''


def _can_export(info) -> None:
    if info.context.user is None or info.context.workspace is None:
        raise GraphQLError("Sign in first.")
    if not has_role("owner", "admin", "member"):
        raise GraphQLError("Your role does not allow this.")


def resolve_capture(_obj, info, url: str, width: int = 1280):
    _can_export(info)
    if not ratelimit.allow(CAPTURE_LIMIT_KEY, 1, 60):
        raise GraphQLError("You can capture one screenshot a minute. Try again shortly.")
    host = urlsplit(url).hostname or url[:60]
    export_id = new_export("screenshot", f"Screenshot · {host}", url[:200], content_type=PNG)
    res = run_op("gql.capture_screenshot", {"url": url, "width": width}, trigger="api")
    info_ = finish_export(export_id, ws_id(), res, f"screenshot-{export_id}.png", PNG, binary_key="png_b64")
    if info_["status"] != "ready":
        raise GraphQLError(res.get("error") or "We couldn't capture that page.")
    result = res.get("result") or {}
    return {"id": export_id, "url": result.get("url") or url, "title": result.get("title"),
            "width": result.get("width", width), "height": result.get("height", 0),
            "image": "data:image/png;base64," + (result.get("png_b64") or ""), "text": result.get("text") or "",
            "capturedAt": now_iso()}


def resolve_export(_obj, info, id: str, theme: dict | None = None):  # noqa: A002 (GraphQL argument name)
    _can_export(info)
    try:
        collection_id = int(id)
    except (TypeError, ValueError):
        raise GraphQLError("Collection not found.") from None
    collection = collection_for(collection_id, ws_id())
    if collection is None:
        raise GraphQLError("Collection not found.")
    theme = theme or {}
    params = {"collection": {"id": collection["id"], "name": collection["name"],
                             "description": collection["description"]},
              "links": collection_rows(collection_id, ws_id()),
              "report_title": branding_for(ws_id())["report_title"],
              "theme": {"accent": theme.get("accent") or "", "header_template_url": theme.get("headerTemplateUrl") or ""}}
    export_id = new_export("pdf", f"{collection['name']} · PDF", f"collection:{collection_id}", content_type=PDF)
    res = run_op("gql.export_collection_theme", params, trigger="api")
    done = finish_export(export_id, ws_id(), res, f"{slugify(collection['name'])}.pdf", PDF)
    if done["status"] != "ready":
        raise GraphQLError(res.get("error") or "The export failed.")
    result = res.get("result") or {}
    return {"id": export_id, "status": "ready", "pages": result.get("pages"), "sizeBytes": result.get("size_bytes"),
            "downloadUrl": f"/api/v2/exports/{export_id}/download"}


schema_part(SDL, resolvers={"Mutation.captureScreenshot": resolve_capture, "Mutation.exportCollection": resolve_export})
