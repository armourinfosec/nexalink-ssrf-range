"""Pages and documents rendered by the server-side Chromium 156 (Playwright 1.66.1): screenshots (DOC-02,
GQL-VH-02), the SVG logo (DOC-03), HTML reports (REST-INS-04) and collection exports with a header template
(GQL-INS-03). One browser per job, one job at a time; every render ends within RENDER_LIMIT_S."""
from __future__ import annotations

import os
import re
import tempfile
from html import escape
from urllib.parse import urlsplit

from lxml import etree
from lxml import html as lxml_html

from nexalink_fetch import safe
from nexalink_fetch.safe import FetchRefused
from nexalink_worker import OpError

from ._engine import (NAV_TIMEOUT_MS, b64, chromium, frame_texts, new_page, page_pdf, pdf_pages,
                      raise_if_refused, refuse, screenshot, settle)

WIDTHS = (390, 1280)
LOGO_SIZES = (64, 128, 512)
HEADER_TEMPLATE_HOSTS = ("cdn.brightpixel.example",)


def _width(params: dict, allowed=WIDTHS, default: int = 1280) -> int:
    try:
        width = int(params.get("width") or default)
    except (TypeError, ValueError):
        width = default
    if allowed and width not in allowed:
        width = default
    return max(320, min(width, 1920))


def _url(params: dict, key: str = "url") -> str:
    url = str(params.get(key) or "").strip()
    if not url or len(url) > 2048:
        raise OpError("Enter the address of a web page.", kind="invalid")
    return url


def _public_or_refuse(ctx, url: str) -> None:
    """The address must be on the internet: resolved and classified by the destination policy (R1–R3)."""
    try:
        safe.check_url(url)
    except FetchRefused as exc:
        refuse(ctx, url, exc.reason, "export")


def _goto(page, url: str):
    try:
        return page.goto(url, wait_until="load", timeout=NAV_TIMEOUT_MS)
    except Exception:  # noqa: BLE001  (timeouts, unreachable hosts: one answer)
        raise OpError("We couldn't capture that page.", kind="capture_failed") from None


def _capture(ctx, page, width: int) -> dict:
    settle(page)
    png, height = screenshot(page, width)
    return {"title": (page.title() or "")[:300], "url": page.url, "width": width, "height": height,
            "text": frame_texts(page), "png_b64": b64(png)}


# -- DOC-02: Exports → Capture screenshot ---------------------------------------------------------------------------
# @region doc-02-vulnerable
def doc02_vulnerable(ctx, params, actor):
    url, width = _url(params, "page_url"), _width(params)
    _public_or_refuse(ctx, url)                            # the page itself must be on the internet ...
    with chromium(ctx, through_policy=False) as browser:   # ... and then the browser loads whatever it asks for
        page = new_page(ctx, browser, width)
        _goto(page, url)
        return _capture(ctx, page, width)
# @endregion doc-02-vulnerable


# @region doc-02-secure
def doc02_secure(ctx, params, actor):
    url, width = _url(params, "page_url"), _width(params)
    _public_or_refuse(ctx, url)
    with chromium(ctx, through_policy=True) as browser:    # frames, subresources and redirects: the policy proxy
        page = new_page(ctx, browser, width)
        _goto(page, url)
        result = _capture(ctx, page, width)
    raise_if_refused(ctx)
    return result
# @endregion doc-02-secure


# -- DOC-03: Settings → Workspace → Upload logo (SVG) -----------------------------------------------------------------
def _svg(params: dict) -> str:
    svg = str(params.get("svg") or "")
    if not svg.strip() or len(svg) > 262144:
        raise OpError("Upload an SVG file of up to 256 KB.", kind="invalid")
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    try:
        root = etree.fromstring(svg.encode("utf-8"), parser)
    except etree.XMLSyntaxError:
        raise OpError("That file is not a valid SVG image.", kind="invalid") from None
    if etree.QName(root).localname != "svg":
        raise OpError("That file is not a valid SVG image.", kind="invalid")
    return svg


def _renders(ctx, page, load) -> dict:
    sizes = {}
    for size in LOGO_SIZES:
        page.set_viewport_size({"width": size, "height": size})
        load(size)
        settle(page)
        sizes[str(size)] = b64(page.screenshot(type="png", omit_background=True, timeout=NAV_TIMEOUT_MS))
    return sizes


# @region doc-03-vulnerable
def doc03_vulnerable(ctx, params, actor):
    svg = _svg(params)
    fd, path = tempfile.mkstemp(prefix="logo-", suffix=".svg", dir="/tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(svg)
        with chromium(ctx, through_policy=False) as browser:
            page = new_page(ctx, browser, 512, 512)
            # the upload is opened as a document: its scripts run and foreignObject may hold iframes
            sizes = _renders(ctx, page, lambda size: page.goto("file://" + path, wait_until="load",
                                                               timeout=NAV_TIMEOUT_MS))
            text = frame_texts(page)
    finally:
        os.unlink(path)
    return {"text": text, "sizes": sizes}
# @endregion doc-03-vulnerable


# @region doc-03-secure
SVG_REFERENCE_ATTRS = ("href", "{http://www.w3.org/1999/xlink}href", "src", "data")


def _references(svg: str) -> list[str]:
    """Every address the SVG names (attributes and CSS url()), to tell the owner which ones cannot be fetched."""
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    root = etree.fromstring(svg.encode("utf-8"), parser)
    found = []
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        for attr in SVG_REFERENCE_ATTRS:
            value = (el.get(attr) or "").strip()
            if value and not value.startswith(("#", "data:")):
                found.append(value)
        style_text = (el.text or "") if etree.QName(el).localname == "style" else ""
        for css in (el.get("style") or "", style_text):
            found += [m.strip("'\" ") for m in re.findall(r"url\(([^)]*)\)", css)
                      if not m.strip("'\" ").startswith(("#", "data:"))]
    return found


def doc03_secure(ctx, params, actor):
    svg = _svg(params)
    for ref in _references(svg):
        if not ref.lower().startswith(("http://", "https://")):
            refuse(ctx, ref, "scheme", "export")
        try:
            safe.check_url(ref)                                # R1–R3 for every address in the document
        except FetchRefused as exc:
            refuse(ctx, ref, exc.reason, "export")
    data_uri = "data:image/svg+xml;base64," + b64(svg.encode("utf-8"))
    with chromium(ctx, through_policy=True) as browser:
        # an image document: no scripts, no subresources; and nothing else leaves but through the policy proxy
        page = new_page(ctx, browser, 512, 512, offline=True)
        sizes = _renders(ctx, page, lambda size: page.set_content(
            "<!doctype html><html><body style='margin:0;background:transparent'>"
            f"<img src='{data_uri}' width='{size}' height='{size}' style='display:block;object-fit:contain'>"
            "</body></html>", wait_until="load", timeout=NAV_TIMEOUT_MS))
        text = frame_texts(page)
    raise_if_refused(ctx)
    return {"text": text, "sizes": sizes}
# @endregion doc-03-secure


# -- GQL-VH-02: captureScreenshot(url:) -------------------------------------------------------------------------------
def _top_level_guard(ctx, refusals: list):
    """The route check: navigations of the top-level frame must go to the internet."""
    def guard(route, request):
        if request.is_navigation_request() and request.frame.parent_frame is None:
            try:
                safe.check_url(request.url)
            except FetchRefused as exc:
                refusals.append((request.url, exc.reason))
                return route.abort("blockedbyclient")
        return route.continue_()
    return guard


def _final_check(ctx, page, refusals: list) -> None:
    if refusals:
        refuse(ctx, refusals[0][0], refusals[0][1], "export")
    try:
        safe.check_url(page.url)                           # where the top-level frame ended up, after redirects
    except FetchRefused as exc:
        refuse(ctx, page.url, exc.reason, "export")


# @region gql-vh-02-vulnerable
def gqlvh02_vulnerable(ctx, params, actor):
    url, width = _url(params), _width(params, allowed=None)
    refusals: list = []
    with chromium(ctx, through_policy=False) as browser:
        page = new_page(ctx, browser, width)
        page.route("**/*", _top_level_guard(ctx, refusals))   # navigations of the top frame only
        _try_goto(page, url, refusals)
        _final_check(ctx, page, refusals)
        return _capture(ctx, page, width)
# @endregion gql-vh-02-vulnerable


# @region gql-vh-02-secure
def gqlvh02_secure(ctx, params, actor):
    url, width = _url(params), _width(params, allowed=None)
    refusals: list = []
    with chromium(ctx, through_policy=True) as browser:     # every request: navigations, frames, subresources
        page = new_page(ctx, browser, width)
        page.route("**/*", _top_level_guard(ctx, refusals))
        _try_goto(page, url, refusals)
        _final_check(ctx, page, refusals)
        result = _capture(ctx, page, width)
    raise_if_refused(ctx)
    return result
# @endregion gql-vh-02-secure


def _try_goto(page, url: str, refusals: list) -> None:
    """Navigate; a navigation the route check aborted is reported by _final_check, anything else is one error."""
    try:
        page.goto(url, wait_until="load", timeout=NAV_TIMEOUT_MS)
    except Exception:  # noqa: BLE001
        if not refusals:
            raise OpError("We couldn't capture that page.", kind="capture_failed") from None


# -- REST-INS-04: Reports (preview), POST /api/v2/reports/render --------------------------------------------------------
INTERNAL_ADDRESS = re.compile(
    r"(?i)(localhost|\b127\.|\b0\.0\.0\.0|\b0x[0-9a-f]+|169\.254\.|\b10\.\d|\b192\.168\.|\b172\.(1[6-9]|2\d|3[01])\."
    r"|\.internal\b|\[[0-9a-f:.]*\]|metadata)")


def sanitise_report(markup: str) -> str:
    """The report sanitiser: attributes that name an internal address are removed (static, before rendering)."""
    if not markup.strip():
        return markup
    try:
        root = lxml_html.document_fromstring(markup)
    except (etree.ParserError, ValueError):
        return ""
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        for name, value in list(el.attrib.items()):
            if INTERNAL_ADDRESS.search(value):
                del el.attrib[name]
    return lxml_html.tostring(root, encoding="unicode", doctype="<!doctype html>")


def _report(ctx, params, through_policy: bool) -> dict:
    title = str(params.get("title") or "Report")[:200]
    markup = sanitise_report(str(params.get("html") or "")[:200000])
    with chromium(ctx, through_policy=through_policy) as browser:
        page = new_page(ctx, browser, 1024, 1400)
        page.set_content(markup or "<p></p>", wait_until="load", timeout=NAV_TIMEOUT_MS)   # scripts run
        settle(page)
        page.wait_for_timeout(250)
        settle(page)
        text = frame_texts(page)
        pdf = page_pdf(page)
    return {"title": title, "pages": pdf_pages(pdf), "size_bytes": len(pdf), "text": text, "pdf_b64": b64(pdf)}


# @region rest-ins-04-vulnerable
def restins04_vulnerable(ctx, params, actor):
    # the sanitiser sees the markup, not what its scripts build; the browser loads every frame they add
    return _report(ctx, params, through_policy=False)
# @endregion rest-ins-04-vulnerable


# @region rest-ins-04-secure
def restins04_secure(ctx, params, actor):
    result = _report(ctx, params, through_policy=True)     # every request the page makes obeys the policy
    raise_if_refused(ctx)
    return result
# @endregion rest-ins-04-secure


# -- GQL-INS-03: exportCollection(theme: {headerTemplateUrl}) ---------------------------------------------------------
def _collection_page(params: dict, header_url: str) -> str:
    collection = params.get("collection") or {}
    rows = [r for r in params.get("links") or [] if isinstance(r, dict)][:500]
    accent = str((params.get("theme") or {}).get("accent") or "#1f8f3a")
    accent = accent if re.fullmatch(r"#[0-9a-fA-F]{3,8}", accent) else "#1f8f3a"
    title = escape(str(collection.get("name") or "Collection"))
    header = (f"<iframe class='tpl' src='{escape(header_url, quote=True)}'></iframe>" if header_url
              else f"<div class='brand'>{escape(str(params.get('report_title') or 'NexaLink'))}</div>")
    items = "".join(f"<tr><td>{escape(str(r.get('title') or ''))}</td><td>{escape(str(r.get('url') or ''))}</td></tr>"
                    for r in rows)
    return ("<!doctype html><html><head><meta charset='utf-8'><style>"
            "body{font-family:'DejaVu Sans',sans-serif;font-size:12px;color:#1f2933;margin:0}"
            f"header{{border-bottom:3px solid {accent};margin-bottom:16px}}"
            "iframe.tpl{width:100%;height:240px;border:0;display:block}.brand{font-weight:bold;padding:12px 0}"
            f"h1{{color:{accent};font-size:22px}}table{{width:100%;border-collapse:collapse}}"
            "td{border-bottom:1px solid #e5e7eb;padding:6px;vertical-align:top;word-break:break-all}"
            f"</style></head><body><header>{header}</header><h1>{title}</h1><p>{len(rows)} links</p>"
            f"<table>{items}</table></body></html>")


def _export_collection(ctx, params, header_url: str, through_policy: bool) -> dict:
    with chromium(ctx, through_policy=through_policy) as browser:
        page = new_page(ctx, browser, 1024, 1400)
        page.set_content(_collection_page(params, header_url), wait_until="load", timeout=NAV_TIMEOUT_MS)
        settle(page)
        text = frame_texts(page)
        pdf = page_pdf(page)
    return {"pages": pdf_pages(pdf), "size_bytes": len(pdf), "text": text, "pdf_b64": b64(pdf)}


def _header_url(params: dict) -> str:
    return str((params.get("theme") or {}).get("header_template_url") or "").strip()[:2048]


# @region gql-ins-03-vulnerable
def gqlins03_vulnerable(ctx, params, actor):
    url = _header_url(params)
    if url:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or (parts.hostname or "") not in HEADER_TEMPLATE_HOSTS:
            raise OpError("Header templates must come from the brand CDN.", kind="invalid")
    # only the address as given is checked: the CDN's redirect, and whatever the template frames, are not
    return _export_collection(ctx, params, url, through_policy=False)
# @endregion gql-ins-03-vulnerable


# @region gql-ins-03-secure
def gqlins03_secure(ctx, params, actor):
    url = _header_url(params)
    if url:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or (parts.hostname or "") not in HEADER_TEMPLATE_HOSTS:
            raise OpError("Header templates must come from the brand CDN.", kind="invalid")
    result = _export_collection(ctx, params, url, through_policy=True)   # every hop and every frame: R1 to R6
    raise_if_refused(ctx)
    return result
# @endregion gql-ins-03-secure


def register(worker) -> None:
    worker.lab_op("exports.screenshot", "doc-02-server-browser", doc02_vulnerable, doc02_secure)
    worker.lab_op("branding.svg_logo", "doc-03-svg-logo", doc03_vulnerable, doc03_secure)
    worker.lab_op("gql.capture_screenshot", "gql-vh-02-frame-credentials", gqlvh02_vulnerable, gqlvh02_secure)
    worker.lab_op("api.reports.render", "rest-ins-04-report-presign", restins04_vulnerable, restins04_secure)
    worker.lab_op("gql.export_collection_theme", "gql-ins-03-header-template", gqlins03_vulnerable, gqlins03_secure)
