"""PDF documents rendered with WeasyPrint 70, and the requests the export service makes for them with requests:
collection exports (DOC-01, REST-09, REST-VH-04), export callbacks (REST-03) and the SOAP DocumentService
(SOAP-05 RenderDocument, SOAP-INS-01 RenderStored)."""
from __future__ import annotations

import base64
import json
import re
import secrets
from html import escape
from urllib.parse import unquote, urljoin

import requests
from lxml import etree
from lxml import html as lxml_html

from nexalink_fetch import safe
from nexalink_fetch.safe import FetchRefused
from nexalink_worker import OpError

from ._engine import (collection_document, decode, default_fetcher, policy_fetcher, raise_if_refused, refuse,
                      render_pdf, simple_document)

EXPORT_FIELDS = ["title", "url", "description"]                       # the collection export's columns
DOCUMENTED_FIELDS = ("title", "url", "description", "site_name", "created_at", "notes")   # ?fields= in the API docs
XOP_NS = "http://www.w3.org/2004/08/xop/include"
CALLBACK_TIMEOUT = (4, 6)
INCLUDE_TIMEOUT = (4, 8)


def _collection(params: dict) -> tuple[dict, list[dict], dict]:
    collection = params.get("collection") or {}
    rows = [r for r in (params.get("links") or []) if isinstance(r, dict)][:500]
    branding = params.get("branding") or {}
    if not collection.get("name"):
        raise OpError("That collection could not be exported.", kind="invalid")
    return collection, rows, branding


# -- DOC-01: the collection PDF with the workspace's report branding ----------------------------------------------------
# @region doc-01-vulnerable
def doc01_vulnerable(ctx, params, actor):
    collection, rows, branding = _collection(params)
    markup = collection_document(collection, rows, EXPORT_FIELDS, branding)   # footer HTML stored as given
    return render_pdf(markup, default_fetcher())          # WeasyPrint's own fetcher: whatever the markup asks for
# @endregion doc-01-vulnerable


# @region doc-01-secure
def doc01_secure(ctx, params, actor):
    collection, rows, branding = _collection(params)
    markup = collection_document(collection, rows, EXPORT_FIELDS, branding)
    result = render_pdf(markup, policy_fetcher())         # stylesheets, images and attachments obey the policy
    raise_if_refused(ctx)
    return result
# @endregion doc-01-secure


# -- REST-VH-04: POST /api/v2/collections/{id}/exports with branding.pdf.footer_html --------------------------------
def _api_fields(params: dict) -> list[str]:
    fields = [f for f in (params.get("fields") or EXPORT_FIELDS) if f in DOCUMENTED_FIELDS]
    return fields or list(EXPORT_FIELDS)


# @region rest-vh-04-vulnerable
def restvh04_vulnerable(ctx, params, actor):
    collection, rows, branding = _collection(params)
    # branding.footer_html is the API footer, already through the sanitiser (no <link>, <img>, <object>, <embed>,
    # <style> or url()); WeasyPrint still embeds <a rel="attachment" href> as a file attachment
    markup = collection_document(collection, rows, _api_fields(params), branding)
    return render_pdf(markup, default_fetcher())
# @endregion rest-vh-04-vulnerable


# @region rest-vh-04-secure
def restvh04_secure(ctx, params, actor):
    collection, rows, branding = _collection(params)
    markup = collection_document(collection, rows, _api_fields(params), branding)
    result = render_pdf(markup, policy_fetcher())         # whatever the markup, every fetch obeys the policy
    raise_if_refused(ctx)
    return result
# @endregion rest-vh-04-secure


# -- REST-09: GET /api/v2/collections/{id}/export.pdf?fields= ----------------------------------------------------------
def _selected(params: dict) -> list[str]:
    fields = []
    for name in params.get("fields") or EXPORT_FIELDS:
        name = str(name).strip()
        name = name[6:] if name.startswith("links.") else name
        if name and name not in fields:
            fields.append(name)
    return fields[:12] or list(EXPORT_FIELDS)


def _unknown(name: str, choices) -> None:
    listed = ", ".join("links." + c for c in sorted(choices))
    raise OpError(f"Unknown field: links.{name}. Choose from: {listed}.", kind="invalid_field", status=422)


# @region rest-09-vulnerable
def rest09_vulnerable(ctx, params, actor):
    collection, rows, branding = _collection(params)
    fields = _selected(params)
    known = set().union(*(r.keys() for r in rows)) if rows else set(DOCUMENTED_FIELDS)
    for name in fields:
        if name not in known:                             # any column of the link and its cached preview
            _unknown(name, known)
    raw = tuple(f for f in fields if f.endswith("_html"))  # HTML fields go into the template as HTML
    markup = collection_document(collection, rows, fields, {"report_title": branding.get("report_title"),
                                                           "accent": branding.get("accent")}, raw_fields=raw)
    return render_pdf(markup, default_fetcher())
# @endregion rest-09-vulnerable


# @region rest-09-secure
def rest09_secure(ctx, params, actor):
    collection, rows, branding = _collection(params)
    fields = _selected(params)
    for name in fields:
        if name not in DOCUMENTED_FIELDS:                 # only the documented fields, always escaped
            _unknown(name, DOCUMENTED_FIELDS)
    markup = collection_document(collection, rows, fields, {"report_title": branding.get("report_title"),
                                                           "accent": branding.get("accent")})
    result = render_pdf(markup, policy_fetcher())
    raise_if_refused(ctx)
    return result
# @endregion rest-09-secure


# -- REST-03: POST /api/v2/exports with X-Callback-URL ----------------------------------------------------------------
def _export_and_payload(params: dict) -> tuple[dict, bytes]:
    collection, rows, branding = _collection(params)
    markup = collection_document(collection, rows, EXPORT_FIELDS, {"report_title": branding.get("report_title"),
                                                                   "accent": branding.get("accent")})
    result = render_pdf(markup, policy_fetcher())
    payload = {"event": "export.completed",
               "export": {"id": params.get("export_id"), "status": "ready", "format": "pdf",
                          "pages": result["pages"], "size_bytes": result["size_bytes"],
                          "download_url": params.get("download_url", "")}}
    return result, json.dumps(payload).encode()


def _with_callback(result: dict, callback: dict) -> dict:
    pdf = result.pop("pdf_b64")
    result["callback"] = callback
    result["pdf_b64"] = pdf
    return result


# @region rest-03-vulnerable
def rest03_vulnerable(ctx, params, actor):
    result, payload = _export_and_payload(params)
    url = str(params.get("callback_url") or "").strip()
    if not url:
        return _with_callback(result, {"requested": False})
    try:                                                   # the header names the destination: any URL at all
        resp = requests.post(url, data=payload, headers={"Content-Type": "application/json",
                                                         "User-Agent": "NexaLink-Exports/4.18"},
                             timeout=CALLBACK_TIMEOUT)
        callback = {"requested": True, "delivered": resp.status_code < 400, "status": resp.status_code}
    except requests.RequestException:
        callback = {"requested": True, "delivered": False, "status": None}
    return _with_callback(result, callback)
# @endregion rest-03-vulnerable


# @region rest-03-secure
def _normal(url: str) -> str:
    return url.strip().rstrip("/").lower()


def rest03_secure(ctx, params, actor):
    url = str(params.get("callback_url") or "").strip()
    registered = {_normal(u) for u in params.get("registered") or [] if isinstance(u, str)}
    if url and _normal(url) not in registered:
        # R9: a destination from a request header is used only if the workspace registered and verified it
        refuse(ctx, url, "unregistered", "callback")
    result, payload = _export_and_payload(params)
    if not url:
        return _with_callback(result, {"requested": False})
    try:
        resp = safe.safe_fetch(url, "POST", {"Content-Type": "application/json", "User-Agent": "NexaLink-Exports/4.18"},
                               payload, purpose="generic")
    except FetchRefused:
        raise OpError(safe.USER_MESSAGE, kind="refused") from None
    return _with_callback(result, {"requested": True, "delivered": resp.status < 400, "status": resp.status})
# @endregion rest-03-secure


# -- SOAP DocumentService: XOP includes -------------------------------------------------------------------------------
def _part(params: dict, href: str) -> tuple[bytes, str]:
    cid = unquote(href[4:]).strip().strip("<>")
    part = (params.get("parts") or {}).get(cid)
    if not isinstance(part, dict):
        raise OpError(f"The message has no part {cid}.", kind="invalid")
    try:
        return base64.b64decode(part.get("b64") or "", validate=False), str(part.get("content_type") or "")
    except ValueError:
        raise OpError(f"The part {cid} is not valid.", kind="invalid") from None


def _get(url: str) -> tuple[bytes, str]:
    """An XOP reference fetched as a URL (requests, redirects followed)."""
    try:
        resp = requests.get(url, timeout=INCLUDE_TIMEOUT, headers={"User-Agent": "NexaLink-Documents/4.18"})
    except requests.RequestException:
        raise OpError("A referenced part could not be loaded.", kind="include_failed") from None
    return resp.content[:2 * 1024 * 1024], resp.headers.get("Content-Type", "")


def _as_html(data: bytes, ctype: str) -> str:
    text = decode(data)
    if "html" in ctype.lower() or re.search(r"<\s*(html|body|div|p|h1|table)\b", text[:2000], re.I):
        try:
            root = lxml_html.document_fromstring(text)
        except (etree.ParserError, ValueError):
            return f"<pre>{escape(text)}</pre>"
        for el in list(root.iter("script", "style", "link", "meta", "title")):
            if el.getparent() is not None:
                el.drop_tree()
        body = root.find("body")
        node = body if body is not None else root
        inner = (escape(node.text or "") + "".join(lxml_html.tostring(c, encoding="unicode") for c in node))
        return f"<div class='included'>{inner}</div>"
    return f"<pre>{escape(text)}</pre>"


def _document_result(title: str, body_html: str) -> dict:
    return render_pdf(simple_document(title, f"<h1>{escape(title)}</h1>{body_html}"), policy_fetcher())


def _content(params: dict) -> tuple[str, str]:
    content = params.get("content") or {}
    return str(content.get("href") or "").strip(), str(content.get("b64") or "")


# @region soap-05-vulnerable
def soap05_vulnerable(ctx, params, actor):
    title = str(params.get("title") or "Document")[:200]
    href, inline = _content(params)
    if href.lower().startswith("cid:"):
        data, ctype = _part(params, href)
    elif href:
        data, ctype = _get(href)                           # any href is fetched as a URL
    else:
        data, ctype = _inline(inline), "text/html"
    return _document_result(title, _as_html(data, ctype))
# @endregion soap-05-vulnerable


# @region soap-05-secure
def soap05_secure(ctx, params, actor):
    title = str(params.get("title") or "Document")[:200]
    href, inline = _content(params)
    if href and not href.lower().startswith("cid:"):
        # XOP: an xop:Include names a MIME part of this message (cid:), never a resource to fetch
        refuse(ctx, href, "scheme", "xop")
    data, ctype = _part(params, href) if href else (_inline(inline), "text/html")
    return _document_result(title, _as_html(data, ctype))
# @endregion soap-05-secure


def _inline(value: str) -> bytes:
    try:
        return base64.b64decode(value or "", validate=False)
    except ValueError:
        raise OpError("The content is not valid base64.", kind="invalid") from None


# -- SOAP-INS-01: RenderStored ----------------------------------------------------------------------------------------
def _template(params: dict):
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    origin = str(params.get("origin") or "").rstrip("/") + "/"
    try:
        return etree.fromstring(str(params.get("template") or "").encode("utf-8"), parser, base_url=origin), origin
    except etree.XMLSyntaxError:
        raise OpError("The stored template is not valid XML.", kind="invalid") from None


def _includes(root) -> list:
    return [el for el in root.iter() if isinstance(el.tag, str) and etree.QName(el).localname == "Include"
            and etree.QName(el).namespace in (XOP_NS, None)]


def _fill(root, fields: dict) -> None:
    def sub(text):
        if not text or "{{" not in text:
            return text
        return re.sub(r"\{\{\s*([A-Za-z0-9_.-]{1,40})\s*\}\}", lambda m: str(fields.get(m.group(1), "")), text)
    for el in root.iter():
        if isinstance(el.tag, str):
            el.text, el.tail = sub(el.text), sub(el.tail)


def _template_html(root, included: list[str]) -> str:
    tag = secrets.token_hex(8)
    for i, el in enumerate(_includes(root)):
        marker = etree.Element("div")
        marker.text = f"@@include-{tag}-{i}@@"
        marker.tail = el.tail
        if el.getparent() is not None:
            el.getparent().replace(el, marker)
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        el.tag = etree.QName(el).localname
        for name in [a for a in el.attrib if a.startswith("{")]:
            del el.attrib[name]
    etree.cleanup_namespaces(root)
    markup = "".join(etree.tostring(c, method="html", encoding="unicode") for c in root)
    markup = escape(root.text or "") + markup
    for i, html in enumerate(included):
        markup = markup.replace(f"@@include-{tag}-{i}@@", html)
    return markup


def _fields(params: dict) -> dict:
    return {str(k)[:40]: escape(str(v)[:2000]) for k, v in (params.get("fields") or {}).items()}


# @region soap-ins-01-vulnerable
def soapins01_vulnerable(ctx, params, actor):
    root, origin = _template(params)
    _fill(root, _fields(params))
    included = []
    for el in _includes(root):
        href = (el.get("href") or "").strip()
        if href.lower().startswith("cid:"):
            data, ctype = _part(params, href)
        else:
            # resolved per XML Base: the nearest xml:base wins over the partner origin the template was checked with
            data, ctype = _get(urljoin(el.base or origin, href))
        included.append(_as_html(data, ctype))
    title = str(params.get("title") or "Document")[:200]
    return _document_result(title, _template_html(root, included))
# @endregion soap-ins-01-vulnerable


# @region soap-ins-01-secure
def soapins01_secure(ctx, params, actor):
    root, origin = _template(params)
    _fill(root, _fields(params))
    included = []
    for el in _includes(root):                            # checked again at every render (R9)
        href = (el.get("href") or "").strip()
        if not href.lower().startswith("cid:"):
            refuse(ctx, urljoin(el.base or origin, href), "scheme", "xop")   # XOP references are cid: only
        data, ctype = _part(params, href)
        included.append(_as_html(data, ctype))
    title = str(params.get("title") or "Document")[:200]
    return _document_result(title, _template_html(root, included))
# @endregion soap-ins-01-secure


def register(worker) -> None:
    worker.lab_op("exports.collection_pdf", "doc-01-pdf-attachment", doc01_vulnerable, doc01_secure)
    worker.lab_op("api.collections.export_pdf", "rest-09-field-selection-pdf", rest09_vulnerable, rest09_secure)
    worker.lab_op("api.collections.exports", "rest-vh-04-attachment-link", restvh04_vulnerable, restvh04_secure)
    worker.lab_op("api.exports.callback", "rest-03-callback-header", rest03_vulnerable, rest03_secure)
    worker.lab_op("soap.document.render", "soap-05-xop-include", soap05_vulnerable, soap05_secure)
    worker.lab_op("soap.document.render_stored", "soap-ins-01-xml-base-template", soapins01_vulnerable,
                  soapins01_secure)
