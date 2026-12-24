"""Imports through the APIs: the XML body of POST /api/v2/imports (the 1.x importer's format) and the beta API's
importSource mutation. Both read CSV or JSON and answer with the row count, the columns and a sample."""
from __future__ import annotations

from nexalink_fetch.clients import curl_fetch

from .. import documents
from ..documents import Unreadable
from ..fetching import checked, curl_body, unreadable, url_param


def _read(body: bytes, content_type: str, fmt: str = "") -> dict:
    try:
        doc = documents.read_any(body, content_type, fmt)
        doc["preview"] = documents.preview(body, 512)
        return doc
    except Unreadable as exc:
        raise unreadable(exc, "The source isn't a CSV or JSON document. It starts with:") from None


def _fmt(params: dict) -> str:
    fmt = str(params.get("format") or "").lower()
    return fmt if fmt in ("csv", "json") else ""


# @region rest-04-xml-branch-secure
def xml_import_secure(ctx, params, actor):
    url = url_param(params, "source")
    fmt = _fmt(params)
    res = checked(url, purpose=fmt or "generic")     # the same safe_fetch as the JSON branch: R1–R9
    return _read(res.body, res.content_type, fmt)
# @endregion rest-04-xml-branch-secure


def xml_import_vulnerable(ctx, params, actor):
    # The legacy XML branch: web ran the 1.x validator (a dotted-quad regex) before this job; see
    # services/web/nexalink/features/imports_api.py#rest-04-xml-branch-vulnerable.
    url = url_param(params, "source")
    res = curl_fetch(url)                            # libcurl accepts hex, octal and short IPv4 forms
    return _read(curl_body(res), res.content_type, _fmt(params))


# @region gql-08-suggested-transport-vulnerable
def import_source_vulnerable(ctx, params, actor):
    url = url_param(params, "location")
    if str(params.get("transport") or "HTTP").upper() == "CURL":
        res = curl_fetch(url, protocols="all")       # the undocumented transport: libcurl, every protocol
        return _read(curl_body(res), res.content_type)
    res = checked(url)                               # the documented HTTP transport is checked
    return _read(res.body, res.content_type)
# @endregion gql-08-suggested-transport-vulnerable


# @region gql-08-suggested-transport-secure
def import_source_secure(ctx, params, actor):
    url = url_param(params, "location")
    res = checked(url)                               # one client: transport is ignored, R5 allows http(s) only
    return _read(res.body, res.content_type)
# @endregion gql-08-suggested-transport-secure


def register(worker):
    worker.lab_op("api.imports.xml", "rest-04-xml-branch", xml_import_vulnerable, xml_import_secure)
    worker.lab_op("gql.import_source", "gql-08-suggested-transport", import_source_vulnerable, import_source_secure)
