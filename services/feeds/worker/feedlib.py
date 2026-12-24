"""What every feeds operation shares: the approved publishers, the plain requests client the feed fetchers have
always used, reading a feed with feedparser (from bytes only, never from a URL or a file name), and the shapes of
the answers the web app shows."""
from __future__ import annotations

import base64
import calendar
import html
import io
import re
import socket
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import feedparser
import requests
import urllib3

from nexalink_fetch import policy as policy_mod
from nexalink_fetch.safe import USER_MESSAGE
from nexalink_worker.runtime import OpError

USER_AGENT = "NexaLink-Feeds/2.14 (+https://nexalink.example/bot)"
ACCEPT = "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.9, */*;q=0.5"
TIMEOUT = (5, 10)
MAX_BYTES = 2 * 1024 * 1024
EXCERPT = 1024
MAX_ITEMS = 60

# Feeds may be added by URL only from these publishers (the "Add feed" page lists them).
APPROVED = {
    "www.northwind-news.example": "Northwind News",
    "northwind-news.example": "Northwind News",
    "www.harbor-weekly.example": "Harbor Weekly",
    "harbor-weekly.example": "Harbor Weekly",
}
PUBLISHERS = {"NORTHWIND": ("Northwind News", "http://www.northwind-news.example"),
              "HARBOR": ("Harbor Weekly", "http://www.harbor-weekly.example")}
FEED_TYPES = ("application/rss+xml", "application/atom+xml", "application/feed+json", "application/rdf+xml")

_POLICY = None          # tests install their own destination policy here


def policy():
    return _POLICY or policy_mod.load()


# -- errors the web app shows ---------------------------------------------------------------------------------------
def refused() -> OpError:
    return OpError(USER_MESSAGE, kind="refused")


def unreachable() -> OpError:
    return OpError(USER_MESSAGE, kind="network")


def not_approved() -> OpError:
    return OpError("Feeds can be added by URL from approved publishers only. To follow another website, use "
                   "Discover from a website.", kind="not_approved")


def invalid(message: str) -> OpError:
    return OpError(message, kind="invalid", status=400)


def not_a_feed(body: bytes) -> OpError:
    return OpError("Not a valid feed. The server returned: " + excerpt(body), kind="not_a_feed")


def excerpt(body: bytes, limit: int = EXCERPT) -> str:
    return body[:limit].decode("utf-8", "replace")


def text_param(params: dict, name: str, limit: int = 2048) -> str:
    value = params.get(name)
    value = "" if value is None else str(value).strip()
    if len(value) > limit:
        raise invalid("That address is too long.")
    return value


# -- the plain client -------------------------------------------------------------------------------------------------
@dataclass
class Fetched:
    status: int
    headers: dict
    body: bytes
    url: str
    redirects: int = 0

    @property
    def content_type(self) -> str:
        for key, value in self.headers.items():
            if key.lower() == "content-type":
                return value
        return ""

    @classmethod
    def of(cls, result) -> "Fetched":
        """From a nexalink_fetch FetchResult."""
        return cls(result.status, dict(result.headers), result.body, result.url, len(result.redirects))


def _session() -> requests.Session:
    session = requests.Session()
    session.trust_env = False
    session.headers.update({"User-Agent": USER_AGENT, "Accept": ACCEPT})
    return session


def prepare(url: str, hooks: dict | None = None) -> requests.PreparedRequest:
    """The request exactly as requests will send it (its URL is the one urllib3 connects to)."""
    try:
        return _session().prepare_request(requests.Request("GET", url, hooks=hooks or {}))
    except (requests.exceptions.RequestException, ValueError, UnicodeError):
        raise invalid("Enter an address that starts with http:// or https://.") from None


def send(prepared: requests.PreparedRequest, allow_redirects: bool = True) -> Fetched:
    session = _session()
    try:
        with session.send(prepared, timeout=TIMEOUT, allow_redirects=allow_redirects, stream=True) as resp:
            body = _read(resp)
            return Fetched(resp.status_code, dict(resp.headers), body, resp.url, len(resp.history))
    except (requests.exceptions.RequestException, urllib3.exceptions.HTTPError, ValueError, UnicodeError):
        raise unreachable() from None
    finally:
        session.close()


def get(url: str, allow_redirects: bool = True, hooks: dict | None = None) -> Fetched:
    """requests.get as the feed fetchers use it: no destination checks of its own."""
    return send(prepare(url, hooks), allow_redirects=allow_redirects)


def _read(resp) -> bytes:
    chunks, size = [], 0
    for chunk in resp.iter_content(65536):
        size += len(chunk)
        if size > MAX_BYTES:
            break
        chunks.append(chunk)
    return b"".join(chunks)[:MAX_BYTES]


def public_destination(url: str) -> bool:
    """Where a redirect goes: http or https, an allowed port, and every address the name has is allowed."""
    pol = policy()
    try:
        target = urllib3.util.parse_url(url)
    except (urllib3.exceptions.LocationParseError, ValueError):
        return False
    if (target.scheme or "").lower() not in pol.schemes or not target.host:
        return False
    port = target.port or pol.default_port(target.scheme.lower())
    if port not in pol.ports:
        return False
    try:
        infos = socket.getaddrinfo(target.host.strip("[]"), port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    return bool(infos) and all(pol.allows_address(info[4][0]) for info in infos)


# -- feeds ---------------------------------------------------------------------------------------------------------
def _iso(parsed_time) -> str:
    if not parsed_time:
        return ""
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(calendar.timegm(parsed_time)))
    except (TypeError, ValueError, OverflowError):
        return ""


def _plain(value, limit: int) -> str:
    text = re.sub(r"<[^>]+>", " ", str(value or ""))
    return re.sub(r"\s+", " ", html.unescape(text)).strip()[:limit]


def _length(value) -> int:
    try:
        return max(0, int(str(value).strip()))
    except (TypeError, ValueError):
        return 0


def parse_feed(body: bytes, content_type: str = "", base: str = "") -> dict | None:
    """Read RSS, Atom or RDF from bytes. feedparser gets a stream: given a str or bytes it would treat a value that
    looks like a URL or a file name as one to open. Returns None when the bytes are not a feed."""
    headers = {"content-type": content_type or "application/xml"}
    if base:
        headers["content-location"] = base
    parsed = feedparser.parse(io.BytesIO(body), response_headers=headers)
    if not parsed.get("version") and not parsed.entries:
        return None
    items = []
    for entry in parsed.entries[:MAX_ITEMS]:
        enclosures = [{"url": str(e.get("href") or "")[:2048], "type": str(e.get("type") or "")[:100],
                       "length": _length(e.get("length"))}
                      for e in (entry.get("enclosures") or []) if e.get("href")][:5]
        items.append({
            "title": _plain(entry.get("title"), 300) or "Untitled",
            "link": str(entry.get("link") or "")[:2048],
            "summary": _plain(entry.get("summary"), 600),
            "guid": str(entry.get("id") or entry.get("link") or "")[:512],
            "published": _iso(entry.get("published_parsed") or entry.get("updated_parsed")),
            "enclosures": enclosures,
        })
    feed = parsed.feed or {}
    has_next = any((link.get("rel") == "next") for link in (feed.get("links") or []))
    return {"title": _plain(feed.get("title"), 200), "link": str(feed.get("link") or "")[:2048], "items": items,
            "has_next": has_next}


def feed_answer(got: Fetched, url: str, publisher: str = "") -> dict:
    """A feed to add: its title, address and items; or the 'not a valid feed' error with what came back."""
    parsed = parse_feed(got.body, got.content_type, got.url)
    if parsed is None:
        raise not_a_feed(got.body)
    host = (urlsplit(url).hostname or "") if url else ""
    publisher = publisher or APPROVED.get(host, "")
    return {"feed": {"title": parsed["title"] or publisher or host or "Untitled feed", "url": url,
                     "site_url": parsed["link"], "publisher": publisher},
            "items": parsed["items"]}


# -- web pages ------------------------------------------------------------------------------------------------------
class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.links, self.text = "", [], []
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag == "link":
            self.links.append({k.lower(): (v or "") for k, v in attrs})
        elif tag == "title":
            self._in_title = True
        elif tag in ("script", "style", "head", "template", "noscript"):
            self._skip += 1

    def handle_startendtag(self, tag, attrs):
        if tag.lower() == "link":
            self.links.append({k.lower(): (v or "") for k, v in attrs})

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        elif tag in ("script", "style", "head", "template", "noscript") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip:
            self.text.append(data)


def discovery(got: Fetched, site_url: str) -> dict:
    """The feeds a page announces with <link rel="alternate">; or, when it announces none, its title and the start
    of its text (shown as "No feed found on <title>: <excerpt>")."""
    ctype = got.content_type.split(";", 1)[0].strip().lower()
    if ctype in FEED_TYPES or ctype.endswith("xml"):
        parsed = parse_feed(got.body, got.content_type, got.url)
        if parsed is not None:
            return {"site": {"title": parsed["title"] or site_url, "url": site_url},
                    "feeds": [{"title": parsed["title"] or "Feed", "url": site_url,
                               "type": ctype or "application/xml"}], "excerpt": ""}
    page = _Page()
    try:
        page.feed(got.body[:MAX_BYTES].decode("utf-8", "replace"))
        page.close()
    except Exception:  # noqa: BLE001 - a broken page is still a page
        pass
    feeds, seen = [], set()
    for link in page.links:
        rels = (link.get("rel") or "").lower().split()
        kind = (link.get("type") or "").lower().strip()
        href = link.get("href") or ""
        if "alternate" in rels and kind in FEED_TYPES and href:
            url = urljoin(got.url or site_url, href)
            if url not in seen:
                seen.add(url)
                feeds.append({"title": (link.get("title") or "").strip()[:200] or "Feed", "url": url[:2048],
                              "type": kind})
    title = re.sub(r"\s+", " ", page.title).strip()[:200]
    text = re.sub(r"\s+", " ", " ".join(page.text)).strip()
    host = urlsplit(site_url).hostname or site_url
    return {"site": {"title": title or host, "url": site_url}, "feeds": feeds[:20],
            "excerpt": "" if feeds else text[:600]}


# -- media ----------------------------------------------------------------------------------------------------------
TEXT_TYPES = ("text/", "application/json", "application/xml", "application/xhtml+xml", "application/rss+xml",
              "application/atom+xml", "application/ld+json")


def media(got: Fetched, declared_type: str = "") -> dict:
    """What the media preview shows: the file's type and size, the picture for an image, the start of the text for
    a transcript or another text file, and the details only for audio and video."""
    ctype = (got.content_type or declared_type or "").split(";", 1)[0].strip().lower()
    out = {"status": got.status, "content_type": ctype or "application/octet-stream", "size": len(got.body),
           "kind": "file", "data_uri": None, "text": None}
    if not 200 <= got.status < 300:
        out["kind"] = "unavailable"
        return out
    if ctype.startswith("image/"):
        out["kind"] = "image"
        if len(got.body) <= 512 * 1024 and ctype in ("image/png", "image/jpeg", "image/gif", "image/webp"):
            out["data_uri"] = f"data:{ctype};base64," + base64.b64encode(got.body).decode()
    elif ctype.startswith("audio/"):
        out["kind"] = "audio"
    elif ctype.startswith("video/"):
        out["kind"] = "video"
    elif ctype.startswith(TEXT_TYPES):
        out["kind"] = "text"
        out["text"] = got.body[:2048].decode("utf-8", "replace")
    return out


# -- API pages ------------------------------------------------------------------------------------------------------
def origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def page_url(feed_url: str, page: int) -> str:
    """The publisher's address for one page of a feed's archive (RFC 5005 style paging with ?page=)."""
    return feed_url + ("&" if "?" in feed_url else "?") + f"page={int(page)}"


def page_answer(got: Fetched) -> dict:
    parsed = parse_feed(got.body, got.content_type, got.url)
    if parsed is None:
        raise not_a_feed(got.body)
    return {"items": parsed["items"], "has_next": parsed["has_next"]}


def refresh_answer(got: Fetched, source: str) -> dict:
    parsed = parse_feed(got.body, got.content_type, got.url)
    if parsed is None:
        return {"status": "failed", "source": source, "items": [], "title": "",
                "detail": "Not a valid feed. The server returned: " + excerpt(got.body)}
    return {"status": "ok", "source": source, "items": parsed["items"], "title": parsed["title"],
            "detail": f"{len(parsed['items'])} items"}


def test_answer(got: Fetched) -> dict:
    return {"url": got.url, "status": got.status, "content_type": got.content_type,
            "body": got.body[:4096].decode("utf-8", "replace")}


def validation(got: Fetched) -> dict:
    parsed = parse_feed(got.body, got.content_type, got.url)
    if parsed is None:
        hops = got.redirects
        raise OpError(f"Not a valid feed after {hops} redirect{'s' if hops != 1 else ''}. The server returned: "
                      + excerpt(got.body), kind="not_a_feed", detail={"redirects": hops})
    return {"valid": True, "title": parsed["title"], "items": len(parsed["items"]), "redirects": got.redirects,
            "url": got.url}


def publisher_origin(value) -> tuple[str, str]:
    key = str(value or "").upper()
    if key not in PUBLISHERS:
        raise invalid("Choose Northwind News or Harbor Weekly.")
    return PUBLISHERS[key]


def feed_path(value) -> str:
    path = str(value or "").strip()
    if not path.startswith("/") or len(path) > 512 or any(ord(c) < 0x21 or ord(c) == 0x7F for c in path):
        raise invalid("The path starts with / and has no spaces, for example /feed.xml.")
    return path
