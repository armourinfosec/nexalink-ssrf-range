"""PDF exports of collections (the export page, the API, field selection, callbacks, the API's PDF footer) and the
SOAP DocumentService (RenderDocument with MTOM/XOP, StoreTemplate, RenderStored)."""
from __future__ import annotations

import base64
import threading
from urllib.parse import urljoin, urlsplit

from flask import Blueprint, Response, current_app, flash, g, jsonify, redirect, request, url_for
from lxml import etree
from lxml import html as lxml_html

from .. import auth, db
from ..api.rest import ApiError, rest_route, workspace_field
from ..api.soap import Fault, local, parser, soap_service
from ..auth import role_required
from ..views._util import audit, now_iso, scoped, ws_id
from .export_common import (api_view, branding_for, collection_for, collection_rows, export_record, finish_export,
                            new_export, run_op, slugify)

bp = Blueprint("export_documents", __name__)
PDF = "application/pdf"
EXPORT_FIELDS = ["title", "url", "description"]
DOCUMENTED_FIELDS = ("title", "url", "description", "site_name", "created_at", "notes")
FOOTER_LIMIT = 20000


def _refused_text(res: dict, default: str) -> str:
    return res.get("error") or default


# -- Collections → Export PDF ---------------------------------------------------------------------------------------
@bp.post("/collections/<int:collection_id>/export")
@role_required("owner", "admin", "member")
def export_collection(collection_id):
    collection = scoped("collections", collection_id)
    rows = collection_rows(collection_id, ws_id())
    params = {"collection": {"id": collection["id"], "name": collection["name"],
                             "description": collection["description"]},
              "links": rows, "branding": branding_for(ws_id())}
    export_id = new_export("pdf", f"{collection['name']} · PDF", f"collection:{collection_id}", content_type=PDF)
    res = run_op("exports.collection_pdf", params)
    info = finish_export(export_id, ws_id(), res, f"{slugify(collection['name'])}.pdf", PDF)
    if info["status"] == "ready":
        audit("collection.exported", f"{collection['name']} exported as PDF")
        flash("Your PDF is ready.")
    else:
        flash(_refused_text(res, "The export failed."), "error")
    return redirect(url_for("export_common.detail", export_id=export_id))


# -- PATCH /api/v2/workspace {"branding": {"pdf": {"footer_html": ...}}} ---------------------------------------------
STRIPPED_TAGS = ("link", "img", "object", "embed", "style")


def sanitise_footer(markup: str) -> str:
    """The API footer sanitiser: no <link>, <img>, <object>, <embed> or <style>, and no CSS url()."""
    if not markup.strip():
        return ""
    try:
        root = lxml_html.fragment_fromstring(markup, create_parent="div")
    except (etree.ParserError, ValueError):
        return ""
    for el in list(root.iter(*STRIPPED_TAGS)):
        if el.getparent() is not None:
            el.drop_tree()
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        for name, value in list(el.attrib.items()):
            if "url(" in "".join(value.lower().split()):
                del el.attrib[name]
    inner = (root.text or "") + "".join(lxml_html.tostring(c, encoding="unicode") for c in root)
    return inner.strip()


@workspace_field("branding.pdf.footer_html")
def patch_pdf_footer(value, ws):
    if not isinstance(value, str) or len(value) > FOOTER_LIMIT:
        raise ApiError(422, f"branding.pdf.footer_html is a string of up to {FOOTER_LIMIT} characters.",
                       "invalid_field")
    clean = sanitise_footer(value)
    db.execute("INSERT INTO export_pdf_branding (workspace_id, footer_html, updated_at) VALUES (?, ?, ?) "
               "ON CONFLICT(workspace_id) DO UPDATE SET footer_html = excluded.footer_html, "
               "updated_at = excluded.updated_at", (ws["id"], clean, now_iso()))
    return {"branding": {"pdf": {"footer_html": clean}}}


def _api_branding(workspace_id: int) -> dict:
    b = branding_for(workspace_id)
    row = db.one("SELECT footer_html FROM export_pdf_branding WHERE workspace_id = ?", (workspace_id,)) or {}
    return {"report_title": b["report_title"], "accent": b["accent"], "header_html": "",
            "footer_html": row.get("footer_html") or ""}


def _collection_or_404(collection_id: int) -> dict:
    collection = collection_for(collection_id, g.workspace["id"])
    if collection is None:
        raise ApiError(404, "Collection not found.", "not_found")
    return collection


def _api_failure(res: dict):
    kind = res.get("error_kind") or ""
    if kind in ("invalid_field", "invalid"):
        raise ApiError(422, res.get("error") or "The request is not valid.", kind)
    if kind in ("busy", "unavailable"):
        raise ApiError(503, res.get("error") or "The service is busy. Try again in a moment.", "unavailable")
    raise ApiError(422, res.get("error") or "The export failed.", "export_failed")


# -- POST /api/v2/collections/{id}/exports ----------------------------------------------------------------------------
@rest_route("/api/v2/collections/<int:collection_id>/exports", methods=["POST"], roles=("owner", "admin", "member"),
            openapi={"summary": "Export a collection as PDF now",
                     "description": "Renders the collection with the workspace's PDF branding (the report title, "
                                    "the accent colour and the workspace's `branding.pdf.footer_html`) and returns "
                                    "the finished export.",
                     "requestBody": {"content": {"application/json": {"schema": {
                         "type": "object", "properties": {
                             "format": {"type": "string", "enum": ["pdf"]},
                             "fields": {"type": "array", "items": {"type": "string",
                                                                   "enum": list(DOCUMENTED_FIELDS)}}}}}}},
                     "responses": {"201": {"description": "The export, with its download URL"}}})
def api_collection_exports(collection_id):
    collection = _collection_or_404(collection_id)
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        raise ApiError(400, "Send a JSON object.", "invalid_request")
    if body.get("format", "pdf") != "pdf":
        raise ApiError(422, "The only format is pdf.", "invalid_format")
    fields = body.get("fields") or EXPORT_FIELDS
    if not isinstance(fields, list) or any(f not in DOCUMENTED_FIELDS for f in fields):
        raise ApiError(422, f"fields are some of {', '.join(DOCUMENTED_FIELDS)}.", "invalid_field")
    params = {"collection": {"id": collection["id"], "name": collection["name"],
                             "description": collection["description"]},
              "links": collection_rows(collection_id, g.workspace["id"]), "fields": fields,
              "branding": _api_branding(g.workspace["id"])}
    export_id = new_export("pdf", f"{collection['name']} · PDF", f"collection:{collection_id}", content_type=PDF)
    res = run_op("api.collections.exports", params, trigger="api")
    finish_export(export_id, g.workspace["id"], res, f"{slugify(collection['name'])}.pdf", PDF)
    if not res.get("ok"):
        _api_failure(res)
    view = api_view(export_record(export_id, g.workspace["id"]))
    resp = jsonify(view)
    resp.status_code = 201
    return resp


# -- GET /api/v2/collections/{id}/export.pdf?fields= -------------------------------------------------------------------
@rest_route("/api/v2/collections/<int:collection_id>/export.pdf", methods=["GET"],
            openapi={"summary": "Download a collection as PDF",
                     "parameters": [{"name": "fields", "in": "query", "required": False,
                                     "description": "Comma-separated columns to print: links.title, links.url, "
                                                    "links.description, links.site_name, links.created_at, "
                                                    "links.notes. Default: links.title,links.url,links.description.",
                                     "schema": {"type": "string"}}],
                     "responses": {"200": {"description": "The PDF", "content": {"application/pdf": {}}}}})
def api_collection_pdf(collection_id):
    collection = _collection_or_404(collection_id)
    raw = request.args.get("fields") or "links.title,links.url,links.description"
    fields = [f.strip() for f in raw.split(",") if f.strip()][:12]
    params = {"collection": {"id": collection["id"], "name": collection["name"],
                             "description": collection["description"]},
              "links": collection_rows(collection_id, g.workspace["id"]), "fields": fields,
              "branding": {k: v for k, v in branding_for(g.workspace["id"]).items() if k in ("report_title", "accent")}}
    res = run_op("api.collections.export_pdf", params, trigger="api")
    if not res.get("ok"):
        _api_failure(res)
    pdf = base64.b64decode((res.get("result") or {}).get("pdf_b64") or "")
    return Response(pdf, content_type=PDF,
                    headers={"Content-Disposition": f'attachment; filename="{slugify(collection["name"])}.pdf"'})


# -- POST /api/v2/exports with X-Callback-URL ----------------------------------------------------------------------
def _verified_endpoints(workspace_id: int) -> list[str]:
    return [r["url"] for r in db.query("SELECT url FROM webhooks WHERE workspace_id = ? AND active = 1 AND "
                                       "verified_at IS NOT NULL AND verified_at != ''", (workspace_id,))]


@rest_route("/api/v2/exports", methods=["POST"], roles=("owner", "admin", "member"),
            openapi={"summary": "Queue a collection export",
                     "description": "Exports run in the background. Poll `GET /api/v2/exports/{id}`, or pass "
                                    "`X-Callback-URL` to be notified with a JSON POST when the export is ready.",
                     "parameters": [{"name": "X-Callback-URL", "in": "header", "required": False,
                                     "description": "URL that receives a POST when the export is ready",
                                     "schema": {"type": "string", "format": "uri"}}],
                     "requestBody": {"content": {"application/json": {"schema": {
                         "type": "object", "required": ["collection_id"], "properties": {
                             "collection_id": {"type": "integer"}, "format": {"type": "string", "enum": ["pdf"]}}}}}},
                     "responses": {"202": {"description": "Queued"}}})
def api_queue_export():
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict) or not isinstance(body.get("collection_id"), int):
        raise ApiError(422, "collection_id is required.", "invalid_request")
    if body.get("format", "pdf") != "pdf":
        raise ApiError(422, "The only format is pdf.", "invalid_format")
    collection = _collection_or_404(body["collection_id"])
    workspace_id = g.workspace["id"]
    callback = (request.headers.get("X-Callback-URL") or "").strip()[:2048]
    export_id = new_export("pdf", f"{collection['name']} · PDF", f"collection:{collection['id']}", content_type=PDF)
    params = {"export_id": export_id, "collection": {"id": collection["id"], "name": collection["name"],
                                                     "description": collection["description"]},
              "links": collection_rows(collection["id"], workspace_id),
              "branding": {k: v for k, v in branding_for(workspace_id).items() if k in ("report_title", "accent")},
              "callback_url": callback, "registered": _verified_endpoints(workspace_id),
              "download_url": request.host_url.rstrip("/") + f"/api/v2/exports/{export_id}/download"}
    app = current_app._get_current_object()
    actor = auth.actor()
    filename = f"{slugify(collection['name'])}.pdf"

    def job():
        with app.app_context():
            res = run_op("api.exports.callback", params, trigger="api", actor=actor)
            details = {} if res.get("ok") or not callback else {"callback": {"requested": True, "delivered": False}}
            finish_export(export_id, workspace_id, res, filename, PDF, details=details)

    threading.Thread(target=job, name=f"export-{export_id}", daemon=True).start()
    resp = jsonify({"id": export_id, "status": "queued", "collection_id": collection["id"],
                    "callback_url": callback or None, "status_url": f"/api/v2/exports/{export_id}"})
    resp.status_code = 202
    return resp


# -- SOAP DocumentService -------------------------------------------------------------------------------------------
NS = "urn:nexalink:document"
XOP = "http://www.w3.org/2004/08/xop/include"
PARTNER_ORIGINS = ("http://files.partnerdrive.example", "http://cdn.brightpixel.example")
TEMPLATE_LIMIT = 100000
DOCUMENT_OUT = ('<xsd:element name="DocumentId" type="xsd:string"/><xsd:element name="Pages" type="xsd:int"/>'
                '<xsd:element name="Bytes" type="xsd:int"/><xsd:element name="Document" type="xsd:base64Binary"/>')

documents = soap_service(
    "DocumentService", NS,
    documentation="Render branded PDF documents. Content is HTML, sent inline (base64) or as an MTOM/XOP "
                  "attachment (multipart/related, an xop:Include in Content).")


def _parts(call) -> dict:
    return {cid: {"content_type": p.get("content_type", ""), "b64": base64.b64encode(p.get("data") or b"").decode()}
            for cid, p in (getattr(call, "parts", None) or {}).items()}


def _soap_failure(res: dict):
    kind = res.get("error_kind") or ""
    if kind == "refused":
        raise Fault("Client.InvalidReference", "An xop:Include must reference a MIME part of this message (cid:).")
    if kind in ("invalid", "include_failed"):
        raise Fault("Client", res.get("error") or "The document is not valid.")
    raise Fault("Server", res.get("error") or "The document could not be rendered.")


def _document_reply(res: dict, title: str) -> dict:
    result = res.get("result") or {}
    export_id = new_export("pdf", f"{title[:120]} · Document", "soap:DocumentService", content_type=PDF)
    finish_export(export_id, ws_id(), res, f"{slugify(title)}.pdf", PDF)
    return {"DocumentId": f"doc-{export_id}", "Pages": result.get("pages", 1), "Bytes": result.get("size_bytes", 0),
            "Document": result.get("pdf_b64", "")}


@documents.operation(
    "RenderDocument",
    input_xsd='<xsd:element name="Title" type="xsd:string"/><xsd:element name="Content" type="xsd:base64Binary"/>',
    output_xsd=DOCUMENT_OUT,
    documentation="Render HTML content to a PDF. Content holds base64 HTML, or an xop:Include of an MTOM part.")
def render_document(call):
    title = (call.value("Title") or "Document")[:200]
    content = call.find("Content")
    if content is None:
        raise Fault("Client", "Content is required.")
    include = next((el for el in content.iter() if local(el) == "Include"), None)
    params = {"title": title, "parts": _parts(call)}
    if include is not None:
        params["content"] = {"href": (include.get("href") or "").strip()}
    else:
        params["content"] = {"b64": "".join(content.itertext()).strip()}
    res = run_op("soap.document.render", params, trigger="api")
    if not res.get("ok"):
        _soap_failure(res)
    return _document_reply(res, title)


def _check_template(template: str, origin: str) -> int:
    """Every reference in a partner template must point to its origin; relative ones are resolved against it."""
    try:
        root = etree.fromstring(template.encode("utf-8"), parser())
    except etree.XMLSyntaxError:
        raise Fault("Client", "The template is not well-formed XML.") from None
    host = urlsplit(origin).netloc.lower()
    checked = 0
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        for name, value in el.attrib.items():
            if etree.QName(name).localname not in ("href", "src"):
                continue
            value = value.strip()
            checked += 1
            if value.lower().startswith("cid:"):
                continue
            target = urlsplit(urljoin(origin + "/", value))
            if target.scheme not in ("http", "https") or target.netloc.lower() != host:
                raise Fault("Client", f"The template references {value}, which is not on {origin}.")
    return checked


@documents.operation(
    "StoreTemplate",
    input_xsd='<xsd:element name="Name" type="xsd:string"/><xsd:element name="Origin" type="xsd:anyURI"/>'
              '<xsd:element name="Template" type="xsd:string"/>',
    output_xsd='<xsd:element name="TemplateId" type="xsd:int"/><xsd:element name="References" type="xsd:int"/>',
    documentation="Store a partner document template (XML in the urn:nexalink:document namespace). {{name}} "
                  "placeholders are filled at render time; xop:Include elements pull partner content in. Origin is "
                  "the partner site the template comes from (" + ", ".join(PARTNER_ORIGINS) + "): every href and "
                  "src must point to it, and relative references are resolved against it.")
def store_template(call):
    name = (call.value("Name") or "Template")[:80]
    origin = (call.value("Origin") or "").strip().rstrip("/")
    template = call.value("Template")
    if origin not in PARTNER_ORIGINS:
        raise Fault("Client", "Origin must be one of " + ", ".join(PARTNER_ORIGINS) + ".")
    if not template or len(template) > TEMPLATE_LIMIT:
        raise Fault("Client", f"Template is XML of up to {TEMPLATE_LIMIT} characters.")
    references = _check_template(template, origin)
    template_id = db.execute("INSERT INTO document_templates (workspace_id, name, origin, template, created_by, "
                             "created_at) VALUES (?, ?, ?, ?, ?, ?)",
                             (ws_id(), name, origin, template, g.user["id"], now_iso()))
    return {"TemplateId": template_id, "References": references}


@documents.operation(
    "RenderStored",
    input_xsd='<xsd:element name="TemplateId" type="xsd:int"/><xsd:element name="Title" type="xsd:string" '
              'minOccurs="0"/><xsd:element name="Field" minOccurs="0" maxOccurs="unbounded"><xsd:complexType>'
              '<xsd:simpleContent><xsd:extension base="xsd:string"><xsd:attribute name="name" type="xsd:string"/>'
              '</xsd:extension></xsd:simpleContent></xsd:complexType></xsd:element>',
    output_xsd=DOCUMENT_OUT,
    documentation="Render a stored template to a PDF, with Field values for its placeholders.")
def render_stored(call):
    try:
        template_id = int(call.value("TemplateId"))
    except ValueError:
        raise Fault("Client", "TemplateId is a number.") from None
    row = db.one("SELECT * FROM document_templates WHERE id = ? AND workspace_id = ?", (template_id, ws_id()))
    if row is None:
        raise Fault("Client", "No such template.")
    fields = {(el.get("name") or "")[:40]: "".join(el.itertext())[:2000] for el in call.findall("Field")}
    title = (call.value("Title") or row["name"])[:200]
    res = run_op("soap.document.render_stored", {"title": title, "template": row["template"], "origin": row["origin"],
                                                 "fields": fields, "parts": _parts(call)}, trigger="api")
    if not res.get("ok"):
        _soap_failure(res)
    return _document_reply(res, title)
