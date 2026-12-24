"""SOAP: ResourceService (the workspace's remote resources) and ImportService (batch and validated imports for
partner systems). The envelopes are parsed by the core (api/soap.py); the fetching happens in the imports service."""
from __future__ import annotations

import time

from flask import g

from .. import db
from ..api.soap import Fault, soap_service
from . import imports_shared as shared

SCHEMA = """
CREATE TABLE IF NOT EXISTS import_service_runs (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, user_id INTEGER, source_url TEXT, at REAL NOT NULL);
"""
DATASETS = {"import_runs": ["import_service_runs"]}
IMPORTS_PER_HOUR = 3


def seed(conn, dataset):
    """The import_runs dataset starts empty (restoring it clears the hourly import count)."""
    return None


def _fault_from(resp: dict, code: str = "Client"):
    if resp.get("error_kind") == "unavailable":
        raise Fault("Server", resp.get("error") or shared.UNAVAILABLE)
    raise Fault(code, resp.get("error") or "The request failed.")


# -- ResourceService ----------------------------------------------------------------------------------------------
resources = soap_service(
    "ResourceService", "urn:nexalink:resources",
    documentation="The remote resources a workspace imports and syncs from (used by the Data pages).")

_RESOURCE = ('<xsd:complexType name="Resource"><xsd:sequence><xsd:element name="Id" type="xsd:string"/>'
             '<xsd:element name="Kind" type="xsd:string"/><xsd:element name="Name" type="xsd:string"/>'
             '<xsd:element name="Url" type="xsd:anyURI"/><xsd:element name="Status" type="xsd:string"/>'
             '</xsd:sequence></xsd:complexType>')
resources.types_xsd = _RESOURCE


@resources.operation(
    "ListResources",
    input_xsd='<xsd:element name="Kind" type="xsd:string" minOccurs="0"/>',
    output_xsd='<xsd:element name="Resources"><xsd:complexType><xsd:sequence><xsd:element name="Resource" '
               'type="tns:Resource" minOccurs="0" maxOccurs="unbounded"/></xsd:sequence></xsd:complexType>'
               '</xsd:element>',
    documentation="List the workspace's import and sync sources.")
def list_resources(call):
    kind = call.value("Kind").lower()
    ws = call.workspace["id"]
    items = []
    if kind in ("", "import"):
        items += [{"Id": f"import-{r['id']}", "Kind": "import", "Name": r["name"], "Url": r["source_url"] or "",
                   "Status": r["status"]}
                  for r in db.query("SELECT * FROM imports WHERE workspace_id = ? AND source_url != '' ORDER BY id",
                                    (ws,))]
    if kind in ("", "sync"):
        items += [{"Id": f"sync-{r['id']}", "Kind": "sync", "Name": r["name"], "Url": r["source_url"],
                   "Status": r["last_status"] or "scheduled"}
                  for r in db.query("SELECT * FROM sync_sources WHERE workspace_id = ? ORDER BY id", (ws,))]
    return {"Resources": {"Resource": items}}


@resources.operation(
    "FetchResource",
    input_xsd='<xsd:element name="Url" type="xsd:anyURI"/>',
    output_xsd='<xsd:element name="Status" type="xsd:int"/><xsd:element name="ContentType" type="xsd:string"/>'
               '<xsd:element name="Length" type="xsd:int"/><xsd:element name="Content" type="xsd:string"/>',
    documentation="Read the current content of a resource.")
def fetch_resource(call):
    url = call.value("Url")
    if not url:
        raise Fault("Client", "Url is required.")
    resp = shared.run("soap.resource.fetch", {"url": url})
    if not resp.get("ok"):
        _fault_from(resp)
    r = resp.get("result") or {}
    return {"Status": r.get("status", 0), "ContentType": r.get("content_type", ""), "Length": r.get("bytes", 0),
            "Content": r.get("content", "")}


# -- ImportService ------------------------------------------------------------------------------------------------
importer = soap_service(
    "ImportService", "urn:nexalink:import",
    documentation="Batch and validated imports of CSV and JSON files for partner systems.")
importer.types_xsd = ('<xsd:complexType name="ImportResult"><xsd:sequence><xsd:element name="Source" '
                      'type="xsd:anyURI"/><xsd:element name="Status" type="xsd:string"/><xsd:element name="Rows" '
                      'type="xsd:int"/><xsd:element name="ImportId" type="xsd:string" minOccurs="0"/>'
                      '</xsd:sequence></xsd:complexType>')
_DIGEST_DOC = " Requires a WS-Security UsernameToken with PasswordDigest, a fresh Nonce and Created."


def _require_digest(call) -> None:
    if (call.security or {}).get("type") != "digest":
        raise Fault("Client.Authentication", "This operation requires a UsernameToken with a PasswordDigest, "
                                             "a Nonce and a Created time.")


def _member(call) -> None:
    if g.get("role") == "viewer":
        raise Fault("Client.Authorization", "Your role does not allow imports.")


@importer.operation(
    "ImportBatch",
    input_xsd='<xsd:element name="Sources"><xsd:complexType><xsd:sequence><xsd:element name="Source" '
              'type="xsd:anyURI" maxOccurs="10"/></xsd:sequence></xsd:complexType></xsd:element>',
    output_xsd='<xsd:element name="Results"><xsd:complexType><xsd:sequence><xsd:element name="Result" '
               'type="tns:ImportResult" maxOccurs="10"/></xsd:sequence></xsd:complexType></xsd:element>',
    documentation="Import up to ten CSV or JSON files in one request.")
def import_batch(call):
    _member(call)
    sources = call.values("Source")
    if not sources:
        raise Fault("Client", "Add at least one Source.")
    resp = shared.run("soap.import.batch", {"sources": sources})
    if not resp.get("ok"):
        _fault_from(resp)
    results = []
    for item in (resp.get("result") or {}).get("results") or []:
        entry = {"Source": item.get("source", ""), "Status": item.get("status", "failed"),
                 "Rows": int(item.get("row_count") or 0)}
        if item.get("status") == "imported" and item.get("row_count"):
            name = shared.name_from_url(entry["Source"], "Batch import")
            entry["ImportId"] = str(shared.save_import(item.get("format") or "csv", name, entry["Source"], item))
        results.append(entry)
    return {"Results": {"Result": results}}


@importer.operation(
    "ValidateSource",
    input_xsd='<xsd:element name="Url" type="xsd:anyURI"/>',
    output_xsd='<xsd:element name="Valid" type="xsd:boolean"/><xsd:element name="Format" type="xsd:string"/>'
               '<xsd:element name="Rows" type="xsd:int"/>',
    documentation="Check that a source can be imported before importing it." + _DIGEST_DOC)
def validate_source(call):
    _require_digest(call)
    _member(call)
    url = call.value("Url")
    if not url:
        raise Fault("Client.Validation", "Url is required.")
    resp = shared.run("soap.import.validate", {"url": url})
    if not resp.get("ok"):
        _fault_from(resp, "Client.Validation")
    r = resp.get("result") or {}
    return {"Valid": True, "Format": r.get("format", ""), "Rows": int(r.get("row_count") or 0)}


@importer.operation(
    "Import",
    input_xsd='<xsd:element name="Url" type="xsd:anyURI"/><xsd:element name="Name" type="xsd:string" '
              'minOccurs="0"/>',
    output_xsd='<xsd:element name="ImportId" type="xsd:string"/><xsd:element name="Format" type="xsd:string"/>'
               '<xsd:element name="Rows" type="xsd:int"/>',
    documentation=f"Import a validated source (at most {IMPORTS_PER_HOUR} per hour per workspace)." + _DIGEST_DOC)
def import_source(call):
    _require_digest(call)
    _member(call)
    url = call.value("Url")
    if not url:
        raise Fault("Client.Validation", "Url is required.")
    ws = call.workspace["id"]
    since = time.time() - 3600
    used = db.scalar("SELECT COUNT(*) FROM import_service_runs WHERE workspace_id = ? AND at > ?", (ws, since)) or 0
    if used >= IMPORTS_PER_HOUR:
        raise Fault("Client.Limit", f"This workspace has used its {IMPORTS_PER_HOUR} imports for this hour.")
    db.execute("INSERT INTO import_service_runs (workspace_id, user_id, source_url, at) VALUES (?, ?, ?, ?)",
               (ws, call.user["id"], url[:2048], time.time()))
    resp = shared.run("soap.import.import", {"url": url})
    if not resp.get("ok"):
        _fault_from(resp, "Client.Validation")
    doc = resp.get("result") or {}
    name = call.value("Name") or shared.name_from_url(url, "Partner import")
    import_id = shared.save_import(doc.get("kind") or "csv", name, url, doc) if doc.get("row_count") else None
    return {"ImportId": str(import_id or ""), "Format": doc.get("kind", ""), "Rows": int(doc.get("row_count") or 0)}
