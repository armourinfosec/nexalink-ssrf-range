"""The SOAP services' operations: ResourceService FetchResource, ImportService ImportBatch, ValidateSource and Import.

web parses the envelopes (services/web/nexalink/features/imports_soap.py) and calls these operations; a business
error comes back as the fault string.
"""
from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlsplit

from nexalink_fetch.clients import curl_fetch, urllib_fetch
from nexalink_fetch.safe import FetchRefused, safe_fetch
from nexalink_worker.runtime import OpError

from .. import documents
from ..documents import Unreadable
from ..fetching import REFUSED, checked, curl_usable, url_param

MAX_SOURCES = 10
CONTENT_CHARS = 65536


def _inet():
    return ipaddress.ip_network(f"{os.environ.get('INET_NET', '203.0.113')}.0/24")


def _resource(status: int, content_type: str, body: bytes) -> dict:
    return {"status": status, "content_type": content_type, "bytes": len(body),
            "content": body[:CONTENT_CHARS].decode("utf-8", "replace")}


# @region soap-01-hidden-operation-vulnerable
def fetch_resource_vulnerable(ctx, params, actor):
    url = url_param(params)
    res = urllib_fetch(url)                  # FetchResource was never wired to a page, so it never got a check
    if res.error and res.error != "HTTPError":
        raise OpError(REFUSED, kind="fetch_failed")
    return _resource(res.status, res.content_type, res.body)
# @endregion soap-01-hidden-operation-vulnerable


# @region soap-01-hidden-operation-secure
def fetch_resource_secure(ctx, params, actor):
    url = url_param(params)
    try:
        res = safe_fetch(url)                # R1–R9: storage's internal port 9001 is never reached
    except FetchRefused:
        raise OpError(REFUSED, kind="refused") from None
    return _resource(res.status, res.content_type, res.body)
# @endregion soap-01-hidden-operation-secure


def _sources(params: dict) -> list[str]:
    sources = [str(s or "").strip() for s in (params.get("sources") or []) if str(s or "").strip()]
    if not sources:
        raise OpError("Add at least one Source.", kind="invalid", status=400)
    if len(sources) > MAX_SOURCES:
        raise OpError(f"A batch holds at most {MAX_SOURCES} sources.", kind="invalid", status=400)
    if any(len(s) > 2048 for s in sources):
        raise OpError("A source URL is too long.", kind="invalid", status=400)
    return sources


def _batch_item(url: str, ok: bool, body: bytes, content_type: str) -> dict:
    if not ok:
        return {"source": url, "status": "failed", "row_count": 0}
    try:
        doc = documents.read_any(body, content_type)
    except Unreadable:
        return {"source": url, "status": "unreadable", "row_count": 0}
    return {"source": url, "status": "imported", "format": doc["kind"], "row_count": doc["row_count"],
            "columns": doc["columns"], "rows": doc["rows"]}


# @region soap-08-batch-sources-vulnerable
def _source_problem(url: str) -> str | None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return "Sources must be http:// or https:// URLs."
    host = parts.hostname or ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and not (ip.is_global or (ip.version == 4 and ip in _inet())):
        return "Sources on private addresses can't be imported."
    if not host or host == "localhost" or host.endswith(".internal") or "." not in host:
        return "Sources on internal hosts can't be imported."
    return None


def import_batch_vulnerable(ctx, params, actor):
    sources = _sources(params)
    problem = _source_problem(sources[0])    # only Sources[0] is validated
    if problem:
        raise OpError(problem, kind="invalid")
    results = []
    for url in sources:                      # every item goes to libcurl with its default protocol list
        res = curl_fetch(url)
        results.append(_batch_item(url, curl_usable(res), res.body, res.content_type))
    return {"results": results}
# @endregion soap-08-batch-sources-vulnerable


# @region soap-08-batch-sources-secure
def import_batch_secure(ctx, params, actor):
    sources = _sources(params)
    results = []
    for url in sources:                      # R1–R9 for every item; one refusal stops the whole batch
        res = checked(url)
        results.append(_batch_item(url, True, res.body, res.content_type))
    return {"results": results}
# @endregion soap-08-batch-sources-secure


# @region soap-vh-04-fault-oracle-vulnerable
CURL_CLASSES = {1: "Unsupported protocol", 3: "Malformed URL", 5: "Could not resolve proxy",
                6: "Could not resolve host", 7: "Could not connect to server", 28: "Timeout was reached",
                35: "TLS handshake failed", 47: "Too many redirects", 52: "Empty reply from server",
                56: "Failure when receiving data", 60: "Certificate problem"}


def validate_source_vulnerable(ctx, params, actor):
    url = url_param(params)
    if urlsplit(url).scheme not in ("http", "https"):
        raise OpError("Validation failed (Unsupported protocol)", kind="validation")
    res = curl_fetch(url, timeout=6, connect_timeout=3)
    if res.error_code:                       # the fault string carries libcurl's error class
        raise OpError(f"Validation failed ({CURL_CLASSES.get(res.error_code, 'Transfer failed')})",
                      kind="validation")
    if res.status >= 400:
        raise OpError(f"Validation failed (HTTP {res.status})", kind="validation")
    try:
        doc = documents.read_any(res.body, res.content_type)
    except Unreadable:
        raise OpError("Validation failed (Not a CSV or JSON document)", kind="validation") from None
    return {"valid": True, "format": doc["kind"], "row_count": doc["row_count"], "columns": doc["columns"]}


def import_source_vulnerable(ctx, params, actor):
    url = url_param(params)
    if urlsplit(url).scheme not in ("http", "https"):
        raise OpError("Import failed", kind="import_failed")
    res = curl_fetch(url)                    # no destination check here either
    if res.error_code or res.status >= 400:
        raise OpError("Import failed", kind="import_failed")
    try:
        return documents.read_any(res.body, res.content_type)
    except Unreadable:
        raise OpError("Import failed (Not a CSV or JSON document)", kind="unreadable") from None
# @endregion soap-vh-04-fault-oracle-vulnerable


# @region soap-vh-04-fault-oracle-secure
def validate_source_secure(ctx, params, actor):
    url = url_param(params)
    try:
        res = safe_fetch(url).require_ok()  # R2–R4: the unlisted host is refused before any connection
    except FetchRefused:
        raise OpError("Validation failed", kind="refused") from None   # R8: one fault string for every failure
    try:
        doc = documents.read_any(res.body, res.content_type)
    except Unreadable:
        raise OpError("Validation failed", kind="validation") from None
    return {"valid": True, "format": doc["kind"], "row_count": doc["row_count"], "columns": doc["columns"]}


def import_source_secure(ctx, params, actor):
    url = url_param(params)
    try:
        res = safe_fetch(url).require_ok()
    except FetchRefused:
        raise OpError("Import failed", kind="refused") from None
    try:
        return documents.read_any(res.body, res.content_type)
    except Unreadable:
        raise OpError("Import failed", kind="unreadable") from None
# @endregion soap-vh-04-fault-oracle-secure


def register(worker):
    worker.lab_op("soap.resource.fetch", "soap-01-hidden-operation", fetch_resource_vulnerable, fetch_resource_secure)
    worker.lab_op("soap.import.batch", "soap-08-batch-sources", import_batch_vulnerable, import_batch_secure)
    worker.lab_op("soap.import.validate", "soap-vh-04-fault-oracle", validate_source_vulnerable,
                  validate_source_secure)
    worker.lab_op("soap.import.import", "soap-vh-04-fault-oracle", import_source_vulnerable, import_source_secure)
