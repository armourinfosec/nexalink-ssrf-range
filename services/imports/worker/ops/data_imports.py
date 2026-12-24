"""Data → Imports: CSV from URL, JSON from URL and calendar subscriptions (POST /data/imports/{csv,json,ics}).

Each import fetches one URL and hands the bytes to the readers in worker.documents. The page shows the first rows
(CSV, calendar) or the parsed JSON tree; a body that is not the expected document is shown as an excerpt.
"""
from __future__ import annotations

import ipaddress
import os
import re
from urllib.parse import urlsplit

from nexalink_fetch.clients import curl_fetch, urllib_fetch
from nexalink_worker.runtime import OpError

from .. import documents
from ..documents import Unreadable
from ..fetching import checked, curl_body, unreadable, url_param, urllib_body

PURPOSE = {"csv": "csv", "json": "json", "ics": "calendar"}


def _inet():
    prefix = os.environ.get("INET_NET", "203.0.113")
    return ipaddress.ip_network(f"{prefix}.0/24")


def _read(kind: str, body: bytes) -> dict:
    reader = {"csv": documents.read_csv, "json": documents.read_json, "ics": documents.read_ics}[kind]
    try:
        return reader(body)
    except Unreadable as exc:
        raise unreadable(exc) from None


# @region cld-02-role-credentials-vulnerable
def json_import_vulnerable(ctx, params, actor):
    url = url_param(params)
    res = curl_fetch(url)                    # libcurl with its defaults: every protocol, any destination
    return _read("json", curl_body(res))     # the JSON tree preview shows whatever came back
# @endregion cld-02-role-credentials-vulnerable


# @region cld-02-role-credentials-secure
def json_import_secure(ctx, params, actor):
    url = url_param(params)
    res = checked(url, purpose="json")       # safe_fetch: R1–R9, so 169.254.169.254 is never reached
    return _read("json", res.body)
# @endregion cld-02-role-credentials-secure


# @region flt-04-percent-encoded-host-vulnerable
_NUMERIC_LABEL = re.compile(r"^(?:0x[0-9a-f]*|[0-9]+)$")


def _calendar_url_problem(url: str) -> str | None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return "Enter an http:// or https:// calendar URL."
    host = parts.hostname or ""          # urlsplit keeps "%31%32%37.0.0.1" exactly as written
    if not host:
        return "Enter a calendar URL with a host name."
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not (ip.is_global or (ip.version == 4 and ip in _inet())):
            return "Calendars on private addresses can't be subscribed to."
        return None
    if all(_NUMERIC_LABEL.match(label) for label in host.rstrip(".").split(".")):
        return "Enter a valid host name."       # 2130706433, 0x7f.1, 127.1, 127.0.0.1. and friends
    if host == "localhost" or host.endswith((".internal", ".localhost", ".local")) or "." not in host:
        return "Calendars on internal hosts can't be subscribed to."
    return None                          # a "name": nothing is decoded, so nothing more is checked


def calendar_import_vulnerable(ctx, params, actor):
    url = url_param(params)
    problem = _calendar_url_problem(url)
    if problem:
        raise OpError(problem, kind="invalid")
    res = urllib_fetch(url)              # urllib.request unquotes the host and connects to 127.0.0.1
    return _read("ics", urllib_body(res))
# @endregion flt-04-percent-encoded-host-vulnerable


# @region flt-04-percent-encoded-host-secure
def calendar_import_secure(ctx, params, actor):
    url = url_param(params)
    res = checked(url, purpose="calendar")   # R1 refuses a percent-encoded host; the request is rebuilt from parts
    return _read("ics", res.body)
# @endregion flt-04-percent-encoded-host-secure


# @region sch-01-file-scheme-vulnerable
def csv_import_vulnerable(ctx, params, actor):
    url = url_param(params)
    parts = urlsplit(url)
    host = parts.hostname or ""
    if host:                             # network URLs (http, https, ftp) must not name an internal host
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if (ip is not None and not (ip.is_global or (ip.version == 4 and ip in _inet()))) or host == "localhost" \
                or host.endswith(".internal") or "." not in host:
            raise OpError("Files on internal hosts can't be imported.", kind="invalid")
    res = urllib_fetch(url)              # the scheme is never checked: urllib.request also opens file: URLs
    return _read("csv", urllib_body(res))
# @endregion sch-01-file-scheme-vulnerable


# @region sch-01-file-scheme-secure
def csv_import_secure(ctx, params, actor):
    url = url_param(params)
    res = checked(url, purpose="csv")    # R5: only http and https; urllib.request is not used
    return _read("csv", res.body)
# @endregion sch-01-file-scheme-secure


def fetch_document(ctx, params, actor):
    """Baseline: the checked fetch behind the JSON body of POST /api/v2/imports."""
    url = url_param(params)
    fmt = str(params.get("format") or "").lower()
    if fmt not in ("csv", "json"):
        raise OpError("Choose csv or json as the format.", kind="invalid", status=400)
    res = checked(url, purpose=fmt)
    try:
        return documents.read_any(res.body, res.content_type, fmt)
    except Unreadable as exc:
        raise unreadable(exc) from None


def register(worker):
    worker.lab_op("imports.json", "cld-02-role-credentials", json_import_vulnerable, json_import_secure)
    worker.lab_op("imports.ics", "flt-04-percent-encoded-host", calendar_import_vulnerable, calendar_import_secure)
    worker.lab_op("imports.csv", "sch-01-file-scheme", csv_import_vulnerable, csv_import_secure)
    worker.baseline_op("imports.fetch_document", fetch_document)
