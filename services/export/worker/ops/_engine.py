"""What the export operations share: WeasyPrint documents, the server-side Chromium, the text a render produced and
refusals.

Every result puts its small fields and `text` (what the document or the page showed, frames and attachments included)
before the binary (`pdf_b64`, `png_b64`), so the output a job reports stays readable within its size limit.
"""
from __future__ import annotations

import base64
import os
import re
import time
from contextlib import contextmanager
from html import escape
from urllib.parse import urlsplit

from lxml import etree
from lxml import html as lxml_html

from nexalink_fetch import safe
from nexalink_fetch.proxy import PolicyProxy
from nexalink_worker import OpError

CHROMIUM = os.environ.get("CHROMIUM_PATH", "/usr/bin/chromium")
RENDER_LIMIT_S = 30.0            # one render, launch to last byte
NAV_TIMEOUT_MS = 15000
IDLE_TIMEOUT_MS = 6000
TEXT_LIMIT = 65536               # characters of rendered text kept per result
MAX_SCREENSHOT_HEIGHT = 3000
# No background traffic of the browser's own (updates, safe browsing, DNS over HTTPS, prefetch): only what the
# page asks for leaves the browser, so in the patched build every request it makes is one the policy decides on.
CHROMIUM_ARGS = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                 "--disable-background-networking", "--disable-component-update", "--disable-domain-reliability",
                 "--disable-client-side-phishing-detection", "--disable-sync", "--disable-default-apps",
                 "--disable-extensions", "--no-pings", "--metrics-recording-only", "--mute-audio", "--hide-scrollbars",
                 # LocalNetworkAccessChecks: a headless renderer cannot answer Chromium's local-network permission
                 # prompt, so render services switch the check off (where requests may go is decided below, by the
                 # policy proxy in the patched build)
                 "--disable-features=DnsOverHttps,OptimizationHints,MediaRouter,Translate,AutofillServerCommunication,"
                 "NetworkTimeServiceQuerying,LocalNetworkAccessChecks",
                 "--dns-prefetch-disable"]
FRAME_TEXT_JS = ("() => { const d = document; if (d.body) { return d.body.innerText || ''; }"
                 " return d.documentElement ? (d.documentElement.textContent || '') : ''; }")
_INVISIBLE = ("script", "style", "head", "title", "template", "noscript")


# -- refusals ---------------------------------------------------------------------------------------------------------
def refuse(ctx, url: str, reason: str, client: str):
    """Record a refusal made by the operation itself and end the job as refused (R8: one message)."""
    ctx.recorder.record(client=client, url=str(url)[:512], connected=None, error=f"refused:{reason}", refused=reason)
    raise OpError(safe.USER_MESSAGE, kind="refused")


def refused_requests(ctx) -> list[dict]:
    return [f for f in ctx.recorder.fetches if f.get("refused")]


def raise_if_refused(ctx) -> None:
    """A patched render that had to refuse any request ends as refused: what the user asked for is not what we drew."""
    if refused_requests(ctx):
        raise OpError(safe.USER_MESSAGE, kind="refused")


# -- text -------------------------------------------------------------------------------------------------------------
def html_text(markup: str) -> str:
    """The visible text of an HTML document or fragment."""
    if not markup or not markup.strip():
        return ""
    try:
        root = lxml_html.document_fromstring(markup)
    except (etree.ParserError, ValueError):
        return re.sub(r"<[^>]+>", " ", markup)
    for el in list(root.iter(*_INVISIBLE)):
        if el.getparent() is not None:
            el.drop_tree()
    return re.sub(r"[ \t\r\f\v]+", " ", root.text_content()).strip()


def decode(body: bytes) -> str:
    return (body or b"").decode("utf-8", "replace")


def clip(text: str, limit: int = TEXT_LIMIT) -> str:
    return text if len(text) <= limit else text[:limit]


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def pdf_pages(pdf: bytes) -> int:
    return max(1, len(re.findall(rb"/Type\s*/Page(?![s\w])", pdf)))


# -- WeasyPrint -------------------------------------------------------------------------------------------------------
def weasy_fetcher(inner):
    """A URLFetcher that keeps what each fetch returned, by render phase: resources while laying out, attachments
    while writing the PDF (WeasyPrint embeds `<link rel=attachment>` and `<a rel=attachment>` then)."""
    from weasyprint.urls import URLFetcher, URLFetcherResponse

    class Collecting(URLFetcher):
        def __init__(self):
            super().__init__(timeout=8)
            self.phase = "layout"
            self.attachments: list[tuple[str, bytes]] = []

        def fetch(self, url, headers=None):
            resp = inner.fetch(url, headers)
            try:
                body = resp.read() or b""
            finally:
                resp.close()
            if isinstance(body, str):
                body = body.encode("utf-8")
            if self.phase == "write":
                self.attachments.append((url, body[:2 * 1024 * 1024]))
            ctype = resp.headers.get("Content-Type", "application/octet-stream") if resp.headers else \
                "application/octet-stream"
            return URLFetcherResponse(resp.url, body, {"Content-Type": ctype}, resp.status)

    return Collecting()


def render_pdf(markup: str, inner_fetcher, base_url: str | None = None) -> dict:
    """WeasyPrint `markup` with `inner_fetcher` deciding every request. Returns pages, text, attachments and the PDF."""
    from weasyprint import HTML

    fetcher = weasy_fetcher(inner_fetcher)
    document = HTML(string=markup, base_url=base_url, url_fetcher=fetcher).render()
    fetcher.phase = "write"
    pdf = document.write_pdf()
    attachments = [{"name": (url.rstrip("/").rsplit("/", 1)[-1] or "attachment")[:120], "bytes": len(body)}
                   for url, body in fetcher.attachments]
    text = html_text(markup)
    for url, body in fetcher.attachments:
        text += "\n\n[attachment]\n" + decode(body)
    return {"pages": len(document.pages), "size_bytes": len(pdf), "attachments": attachments, "text": clip(text),
            "pdf_b64": b64(pdf)}


def default_fetcher():
    """The fetcher WeasyPrint ships with: every scheme it knows, redirects followed, no destination check."""
    from weasyprint.urls import URLFetcher
    return URLFetcher(timeout=8)


def policy_fetcher():
    return safe.policy_url_fetcher()


# -- documents --------------------------------------------------------------------------------------------------------
DOC_CSS = """
@page { size: A4; margin: 20mm 16mm 22mm; @bottom-right { content: "Page " counter(page) " of " counter(pages);
  font-size: 8pt; color: #6b7280; } }
body { font-family: "DejaVu Sans", sans-serif; font-size: 10pt; color: #1f2933; }
h1 { font-size: 18pt; margin: 0 0 4pt; color: ACCENT; }
.meta { color: #6b7280; font-size: 9pt; margin: 0 0 14pt; }
table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-size: 8.5pt; color: #6b7280; border-bottom: 1.5pt solid ACCENT; padding: 4pt 6pt; }
td { vertical-align: top; border-bottom: 0.5pt solid #e5e7eb; padding: 5pt 6pt; word-break: break-word; }
.doc-header { border-bottom: 0.5pt solid #e5e7eb; margin-bottom: 12pt; padding-bottom: 6pt; font-size: 9pt; }
.doc-footer { border-top: 0.5pt solid #e5e7eb; margin-top: 18pt; padding-top: 6pt; font-size: 8.5pt; color: #4b5563; }
"""
FIELD_LABELS = {"title": "Title", "url": "Address", "description": "Description", "site_name": "Site",
                "created_at": "Added", "notes": "Notes", "description_html": "Description"}


def _accent(value: str) -> str:
    value = (value or "").strip()
    return value if re.fullmatch(r"#[0-9a-fA-F]{3,8}", value) else "#1f8f3a"


def collection_document(collection: dict, rows: list[dict], fields: list[str], branding: dict,
                        raw_fields: tuple = ()) -> str:
    """The HTML of a collection export. Branding header and footer HTML are placed as given (the workspace owns
    them); `raw_fields` are cell values that are HTML already."""
    accent = _accent(branding.get("accent", ""))
    title = branding.get("report_title") or "NexaLink"
    head = "".join(f"<th>{escape(FIELD_LABELS.get(f, f.replace('_', ' ').title()))}</th>" for f in fields)
    body = []
    for row in rows:
        cells = []
        for f in fields:
            value = row.get(f)
            value = "" if value is None else str(value)
            cells.append(f"<td>{value if f in raw_fields else escape(value)}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    header = branding.get("header_html") or ""
    footer = branding.get("footer_html") or ""
    return ("<!doctype html><html><head><meta charset='utf-8'>"
            f"<title>{escape(collection.get('name', 'Collection'))}</title>"
            f"<style>{DOC_CSS.replace('ACCENT', accent)}</style></head><body>"
            + (f"<div class='doc-header'>{header}</div>" if header else "")
            + f"<h1>{escape(collection.get('name', 'Collection'))}</h1>"
            f"<p class='meta'>{escape(title)} · {len(rows)} links · exported {time.strftime('%d %b %Y')}</p>"
            + (f"<p>{escape(collection.get('description') or '')}</p>" if collection.get("description") else "")
            + f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"
            + (f"<div class='doc-footer'>{footer}</div>" if footer else "")
            + "</body></html>")


def simple_document(title: str, body_html: str) -> str:
    return ("<!doctype html><html><head><meta charset='utf-8'>"
            f"<title>{escape(title)}</title><style>{DOC_CSS.replace('ACCENT', '#1f8f3a')}</style></head><body>"
            f"{body_html}</body></html>")


# -- Chromium ---------------------------------------------------------------------------------------------------------
@contextmanager
def chromium(ctx, through_policy: bool):
    """One browser for one job. In the patched build every request it makes goes through a per-job policy proxy
    (`--proxy-bypass-list=<-loopback>` so even loopback does), which refuses what the policy refuses."""
    from playwright.sync_api import sync_playwright

    args = list(CHROMIUM_ARGS)
    proxy = None
    ctx.page_requests = set()
    if through_policy:
        proxy = PolicyProxy(purpose="document").start()
        args += [proxy.server_arg, "--proxy-bypass-list=<-loopback>"]
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROMIUM, args=args, timeout=NAV_TIMEOUT_MS)
            try:
                yield browser
            finally:
                browser.close()
    finally:
        if proxy is not None:
            proxy.stop()
        _drop_browser_background(ctx)


def _asked(ctx) -> set[str]:
    """URLs the pages asked for, and host:port of each (a refused CONNECT is recorded as host:port)."""
    asked = {u.split("#", 1)[0] for u in getattr(ctx, "page_requests", ()) or ()}
    for url in list(asked):
        parts = urlsplit(url)
        if parts.hostname:
            asked.add(f"{parts.hostname}:{parts.port or (443 if parts.scheme == 'https' else 80)}")
    return asked


def _drop_browser_background(ctx) -> None:
    """The browser's own housekeeping requests (update checks) are not the page's: keep them out of the job's record,
    so a refusal means the page asked for something the policy refuses."""
    if getattr(ctx, "page_requests", None) is None:
        return
    asked = _asked(ctx)
    ctx.recorder.fetches[:] = [f for f in ctx.recorder.fetches
                               if not (f.get("client") in ("policy_proxy", "safe_fetch") and f.get("url") not in asked)]


def new_page(ctx, browser, width: int = 1280, height: int = 900, offline: bool = False):
    """A page whose responses are recorded with the address the browser actually connected to."""
    context = browser.new_context(viewport={"width": width, "height": height}, offline=offline,
                                  java_script_enabled=True, service_workers="block")
    page = context.new_page()

    def on_response(resp):
        try:
            addr = resp.server_addr() or {}
        except Exception:  # noqa: BLE001
            addr = {}
        if resp.url.startswith(("http://", "https://")):
            ctx.recorder.record(client="chromium", url=resp.url[:512], connected=addr.get("ipAddress"),
                                port=addr.get("port"), status=resp.status)

    def on_failed(req):
        if req.url.startswith(("http://", "https://")):
            ctx.recorder.record(client="chromium", url=req.url[:512], connected=None,
                                error=str(req.failure or "failed")[:80])

    page.on("request", lambda req: ctx.page_requests.add(req.url))
    page.on("response", on_response)
    page.on("requestfailed", on_failed)
    return page


def settle(page) -> None:
    """Let the page finish what it loads (frames, script-built frames, fetches) within the render limit."""
    try:
        page.wait_for_load_state("networkidle", timeout=IDLE_TIMEOUT_MS)
    except Exception:  # noqa: BLE001  (a page that never goes idle is still drawn)
        pass


def frame_texts(page) -> str:
    out = []
    for frame in page.frames:
        try:
            text = frame.evaluate(FRAME_TEXT_JS)
        except Exception:  # noqa: BLE001  (a detached frame)
            continue
        if text and text.strip():
            out.append(text.strip())
    return clip("\n\n".join(out))


def screenshot(page, width: int) -> tuple[bytes, int]:
    height = page.evaluate("() => Math.max(document.documentElement ? document.documentElement.scrollHeight : 0,"
                           " document.body ? document.body.scrollHeight : 0, 1)")
    height = max(1, min(int(height or 1), MAX_SCREENSHOT_HEIGHT))
    png = page.screenshot(type="png", full_page=True, clip={"x": 0, "y": 0, "width": width, "height": height},
                          timeout=NAV_TIMEOUT_MS)
    return png, height


def page_pdf(page) -> bytes:
    return page.pdf(format="A4", print_background=True,
                    margin={"top": "16mm", "bottom": "16mm", "left": "14mm", "right": "14mm"})
