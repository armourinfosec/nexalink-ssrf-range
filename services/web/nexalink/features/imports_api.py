"""REST: POST /api/v2/imports (JSON, and the XML body the 1.x importer sends), /api/v2/sync-sources and the
deprecated /api/v1/sync-sources (typed sources, see the SDK changelog 2.13.0)."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from flask import g, request
from lxml import etree

from .. import db, modes
from ..api.rest import ApiError, rest_route
from ..api.soap import parser as hardened_parser
from . import imports_shared as shared

FORMATS = ("csv", "json")
_SOURCE_SCHEMA = {"type": "object", "required": ["source"],
                  "properties": {"name": {"type": "string"}, "format": {"type": "string", "enum": list(FORMATS)},
                                 "source": {"type": "string", "format": "uri"}}}


def _fail(resp: dict):
    kind = resp.get("error_kind")
    message = resp.get("error") or "The import failed."
    if kind == "unavailable":
        raise ApiError(503, message, "unavailable")
    detail = {"excerpt": shared.excerpt_of(resp)} if shared.excerpt_of(resp) else None
    code = {"refused": "source_refused", "unreadable": "unreadable_source", "invalid": "invalid_source"}.get(
        kind, "source_failed")
    raise ApiError(422, message, code, detail)


def _import_answer(resp: dict, fmt: str, name: str, url: str):
    if not resp.get("ok"):
        _fail(resp)
    doc = resp.get("result") or {}
    kind = doc.get("kind") or fmt or "csv"
    import_id = shared.save_import(kind, name, url, doc) if doc.get("row_count") else None
    return {"import": shared.import_view(import_id, kind, name, doc), "columns": doc.get("columns") or [],
            "sample": (doc.get("rows") or [])[:5]}, 201 if import_id else 200


# -- POST /api/v2/imports -----------------------------------------------------------------------------------------
# @region rest-04-xml-branch-vulnerable
_DOTTED_QUAD = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_PRIVATE_PREFIXES = ("0.", "10.", "127.", "169.254.", "192.168.") + tuple(f"172.{n}." for n in range(16, 32))


def _legacy_source_problem(url: str) -> str | None:
    """The 1.x importer's validator, kept for XML clients: private ranges are recognised only as dotted quads."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "source must be a URL"
    if parts.scheme not in ("http", "https"):
        return "source must be an http or https URL"
    host = parts.hostname or ""
    if _DOTTED_QUAD.match(host):
        return "source must not point to a private address" if host.startswith(_PRIVATE_PREFIXES) else None
    if not host or host == "localhost" or host.endswith(".internal") or "." not in host:
        return "source must not point to an internal host"
    return None                                   # 0xac.0x1f.0x5d.0x1e is "a name with dots"


def _xml_branch():
    try:
        root = etree.fromstring(request.get_data(cache=True), hardened_parser())
    except etree.XMLSyntaxError:
        raise ApiError(400, "The XML body is not well-formed.", "invalid_request") from None
    if etree.QName(root).localname != "import":
        raise ApiError(400, "The XML body must be an <import> element.", "invalid_request")
    fields = {etree.QName(el).localname: (el.text or "").strip() for el in root if isinstance(el.tag, str)}
    source, fmt = fields.get("source", ""), fields.get("format", "").lower()
    name = fields.get("name") or shared.name_from_url(source, "API import")
    if not source:
        raise ApiError(422, "<source> is required.", "invalid_source")
    if fmt and fmt not in FORMATS:
        raise ApiError(422, "<format> is csv or json.", "invalid_format")
    if modes.mode("rest.imports.xml") == "vulnerable":
        problem = _legacy_source_problem(source)  # the XML branch never reaches the checked fetch
        if problem:
            raise ApiError(422, problem, "invalid_source")
    resp = shared.run("api.imports.xml", {"source": source, "format": fmt})
    return _import_answer(resp, fmt, name, source)
# @endregion rest-04-xml-branch-vulnerable


@rest_route("/api/v2/imports", methods=["POST"], roles=("owner", "admin", "member"),
            openapi={"summary": "Import CSV or JSON from a URL",
                     "requestBody": {"required": True, "content": {"application/json": {"schema": _SOURCE_SCHEMA}}},
                     "responses": {"201": {"description": "Imported"}, "200": {"description": "No records found"},
                                   "422": {"description": "The source could not be imported"}}})
def imports_create():
    mimetype = (request.mimetype or "").lower()
    if mimetype in ("application/xml", "text/xml"):
        return _xml_branch()
    if mimetype != "application/json":
        raise ApiError(415, "Send a JSON body (application/json). The 1.x importer's application/xml bodies are "
                            "still accepted.", "unsupported_media_type")
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ApiError(400, "Send a JSON object.", "invalid_request")
    source, fmt = body.get("source"), str(body.get("format") or "csv").lower()
    if not isinstance(source, str) or not source.strip():
        raise ApiError(422, "source must be a URL string.", "invalid_source")
    if fmt not in FORMATS:
        raise ApiError(422, "format is csv or json.", "invalid_format")
    name = str(body.get("name") or "").strip() or shared.name_from_url(source, "API import")
    resp = shared.baseline("imports.fetch_document", {"url": source.strip(), "format": fmt})
    return _import_answer(resp, fmt, name, source.strip())


# -- sync sources -------------------------------------------------------------------------------------------------
def _source_view(row: dict) -> dict:
    return {"id": row["id"], "name": row["name"], "source": row["source_url"], "schedule": row["schedule"],
            "last_run_at": row["last_run_at"], "last_status": row["last_status"], "preview": row["preview"]}


def _sync_answer(resp: dict, name: str, url: str, schedule: str):
    if not resp.get("ok"):
        _fail(resp)
    source_id = shared.save_sync_source(name, url, schedule, (resp.get("result") or {}).get("preview", ""))
    return {"source": _source_view(db.one("SELECT * FROM sync_sources WHERE id = ?", (source_id,)))}, 201


def _sync_fields(body) -> tuple[str, str]:
    if not isinstance(body, dict):
        raise ApiError(400, "Send a JSON object.", "invalid_request")
    name = str(body.get("name") or "").strip()
    schedule = str(body.get("schedule") or "daily").lower()
    if not 1 <= len(name) <= 80:
        raise ApiError(422, "name is 1 to 80 characters.", "invalid_name")
    if schedule not in shared.SCHEDULES:
        raise ApiError(422, "schedule is hourly, daily or weekly.", "invalid_schedule")
    return name, schedule


@rest_route("/api/v2/sync-sources", methods=["GET"])
def sync_sources_list():
    """Remote sources the workspace syncs from"""
    rows = db.query("SELECT * FROM sync_sources WHERE workspace_id = ? ORDER BY id", (g.workspace["id"],))
    return {"sources": [_source_view(r) for r in rows]}


@rest_route("/api/v2/sync-sources", methods=["POST"], roles=("owner", "admin", "member"),
            openapi={"summary": "Add a remote sync source (previews it first)",
                     "requestBody": {"required": True, "content": {"application/json": {"schema": {
                         "type": "object", "required": ["name", "source"],
                         "properties": {"name": {"type": "string"},
                                        "schedule": {"type": "string", "enum": list(shared.SCHEDULES)},
                                        "source": {"oneOf": [{"type": "string", "format": "uri"},
                                                             {"type": "object",
                                                              "properties": {"url": {"type": "string"},
                                                                             "headers": {"type": "object"}}}]}}}}}}})
def sync_sources_create():
    body = request.get_json(silent=True)
    name, schedule = _sync_fields(body)
    source = body.get("source")
    # @region rest-08-typed-source-dict-vulnerable
    if modes.mode("rest.sync.typed") == "vulnerable":
        if isinstance(source, str):               # the scheme check only knows the string form
            if urlsplit(source.strip()).scheme.lower() not in ("http", "https"):
                raise ApiError(422, "source must be an http or https URL.", "invalid_source")
            url = source.strip()
        elif isinstance(source, dict):            # {"url": ...} (added for sources with headers) skips it
            url = str(source.get("url") or "").strip()
        else:
            raise ApiError(422, "source is a URL or an object with a url.", "invalid_source")
    # @endregion rest-08-typed-source-dict-vulnerable
    else:
        raw = source.get("url") if isinstance(source, dict) else source
        if not isinstance(raw, str):
            raise ApiError(422, "source is a URL or an object with a url.", "invalid_source")
        url = raw.strip()                         # one URL, whatever its JSON type; the service applies R1–R9
    if not url:
        raise ApiError(422, "source needs a URL.", "invalid_source")
    return _sync_answer(shared.run("api.sync_sources.create", {"url": url}), name, url, schedule)


@rest_route("/api/v1/sync-sources", methods=["GET"])
def v1_sync_sources_list():
    rows = db.query("SELECT * FROM sync_sources WHERE workspace_id = ? ORDER BY id", (g.workspace["id"],))
    return {"sync_sources": [{"id": r["id"], "name": r["name"], "source": {"type": "url", "location": r["source_url"]},
                              "schedule": r["schedule"], "status": r["last_status"]} for r in rows]}


@rest_route("/api/v1/sync-sources", methods=["POST"], roles=("owner", "admin", "member"))
def v1_sync_sources_create():
    body = request.get_json(silent=True)
    name, schedule = _sync_fields(body)
    source = body.get("source")
    if isinstance(source, str):
        kind, location = "url", source
    elif isinstance(source, dict):
        kind, location = source.get("type"), source.get("location")
    else:
        raise ApiError(422, "source is a URL or a typed source object.", "invalid_source")
    if kind != "url":
        raise ApiError(422, "source.type must be url.", "invalid_source_type")
    if not isinstance(location, str) or not location.strip():
        raise ApiError(422, "source.location is required.", "invalid_source")
    location = location.strip()
    resp = shared.run("api.v1.sync_sources", {"url": location})
    if not resp.get("ok"):
        _fail(resp)
    source_id = shared.save_sync_source(name, location, schedule, (resp.get("result") or {}).get("preview", ""))
    row = db.one("SELECT * FROM sync_sources WHERE id = ?", (source_id,))
    return {"sync_source": {"id": row["id"], "name": row["name"], "source": {"type": "url", "location": location},
                            "schedule": row["schedule"], "status": row["last_status"],
                            "preview": row["preview"]}}, 201
