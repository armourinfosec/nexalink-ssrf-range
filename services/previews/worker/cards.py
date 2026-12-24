"""Preview cards: the title, Open Graph and description tags of a page, or the start of a body that is not HTML."""
from __future__ import annotations

import re
from html.parser import HTMLParser

DESCRIPTION_CHARS = 300        # a card's description
EXCERPT_CHARS = 2000           # the longer excerpt the GraphQL preview and diagnostics return
TITLE_CHARS = 200
_SKIP = ("script", "style", "noscript", "template", "svg")
_CHROME = ("header", "nav", "footer", "aside")
_WS = re.compile(r"\s+")


def squeeze(text: str) -> str:
    return _WS.sub(" ", text or "").strip()


class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.meta: dict[str, str] = {}
        self.text: list[str] = []
        self._in_title = False
        self._skip = 0
        self._chrome = 0

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = (a.get("property") or a.get("name") or "").strip().lower()
            if key and "content" in a:
                self.meta.setdefault(key, a["content"])
        elif tag in _SKIP:
            self._skip += 1
        elif tag in _CHROME:
            self._chrome += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag in _SKIP and self._skip:
            self._skip -= 1
        elif tag in _CHROME and self._chrome:
            self._chrome -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip and not self._chrome:
            self.text.append(data)


def is_html(content_type: str, text: str) -> bool:
    ctype = (content_type or "").split(";")[0].strip().lower()
    if ctype in ("text/html", "application/xhtml+xml"):
        return True
    return not ctype and text.lstrip()[:15].lower().startswith(("<!doctype html", "<html"))


def decode(body: bytes, content_type: str) -> str:
    m = re.search(r"charset=([\w-]+)", content_type or "", re.I)
    try:
        return body.decode(m.group(1) if m else "utf-8", "replace")
    except LookupError:
        return body.decode("utf-8", "replace")


def parse(body: bytes, content_type: str) -> dict:
    """{title, description, site_name, image_url, text}: `text` is the readable text (the main content of a page)."""
    text = decode(body, content_type)
    if not is_html(content_type, text):
        plain = squeeze(text)
        return {"title": "", "description": plain[:DESCRIPTION_CHARS], "site_name": "", "image_url": "",
                "text": plain}
    page = _Page()
    try:
        page.feed(text)
        page.close()
    except Exception:  # noqa: BLE001 - a broken page still gets whatever was read
        pass
    meta = page.meta
    readable = squeeze(" ".join(page.text))
    title = meta.get("og:title") or meta.get("twitter:title") or page.title
    description = meta.get("og:description") or meta.get("description") or meta.get("twitter:description") \
        or readable
    return {"title": squeeze(title)[:TITLE_CHARS], "description": squeeze(description)[:DESCRIPTION_CHARS],
            "site_name": squeeze(meta.get("og:site_name", ""))[:100], "image_url": meta.get("og:image", "")[:500],
            "text": readable}


def card(body: bytes, content_type: str) -> dict:
    """The preview card shown in NexaLink."""
    data = parse(body, content_type)
    data.pop("text")
    data["content_type"] = (content_type or "").split(";")[0].strip().lower()
    return data


def page_title(body: bytes, content_type: str) -> str:
    """The <title> of a page (the document title, not its Open Graph title), as a browser tab shows it."""
    text = decode(body, content_type)
    if not is_html(content_type, text):
        return ""
    page = _Page()
    try:
        page.feed(text)
        page.close()
    except Exception:  # noqa: BLE001
        pass
    return squeeze(page.title)[:TITLE_CHARS]
