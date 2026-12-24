"""The partner sites' published feeds, built from the same synthetic data NexaLink's workspaces were set up with
(services/web/data/seed/feeds.json, copied into the image): every feed URL a workspace subscribes to, the site page
it was found on, an article page for every item and the media files its enclosures point at. Paths a site already
serves keep their own page; these routes are added after them."""
from __future__ import annotations

import base64
import datetime as _dt
import json
import os
import re
from email.utils import format_datetime
from pathlib import Path
from urllib.parse import urlsplit

from nexalink_common import httpd
from nexalink_common.httpd import Response

SEED_PATH = Path(os.environ.get("PARTNERS_FEEDS", "/opt/nexalink/seed/feeds.json"))
# A 64x40 stock photo (synthetic gradient) for every image enclosure.
JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA0JCgsKCA0LCgsODg0PEyAVExISEyccHhcgLikxMC4pLSwzOko+MzZGNywtQFdBRkxOUlNSMj5aYVpQ"
    "YEpRUk//2wBDAQ4ODhMREyYVFSZPNS01T09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0//wAARCAAoAEAD"
    "ASIAAhEBAxEB/8QAGAABAQEBAQAAAAAAAAAAAAAAAgABBAX/xAAVEAEBAAAAAAAAAAAAAAAAAAABAP/EABcBAQEBAQAAAAAAAAAAAAAAAAQFAwb/"
    "xAAWEQEBAQAAAAAAAAAAAAAAAAAAAgH/2gAMAwEAAhEDEQA/APNCQWhIKhWpcagkFoSCPWlRrAmFBMLCtKjWBMKCQR60qNcQSC0JBVK1z0awJhQT"
    "CPWlRrAmFBILCtJjUEgtCQR60qNcITCqqlOeggmFVYUVBBIKqPRUGEgqo9FQ/9k=")
# One second of silence: MPEG-1 Layer III, 128 kbit/s, 44.1 kHz, 38 frames of 417 bytes.
MP3 = (b"\xff\xfb\x90\x64" + bytes(413)) * 38
PAGE_STYLE = ("body{font:16px/1.6 Georgia,serif;max-width:760px;margin:24px auto;padding:0 16px;color:#222}"
              "header{border-bottom:2px solid #222;margin-bottom:16px}a{color:#0b5394}.muted{color:#777;font-size:14px}")


def load_seed(path: Path = SEED_PATH) -> dict:
    """The feeds, items and enclosures. A missing or broken file stops the service: the sites would be half empty."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return {key: data[key] for key in ("feeds", "feed_items", "enclosures")}


def esc(value) -> str:
    return (str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            .replace("'", "&#x27;"))


def rfc822(iso: str) -> str:
    return format_datetime(_dt.datetime.fromisoformat(iso.replace("Z", "+00:00")), usegmt=True)


def page(title: str, site: str, body: str, head: str = "") -> Response:
    doc = (f"<!doctype html><html lang=en><head><meta charset=utf-8><title>{esc(title)}</title>{head}"
           f"<meta name=viewport content='width=device-width,initial-scale=1'><style>{PAGE_STYLE}</style></head>"
           f"<body><header><h2>{esc(site)}</h2></header>{body}</body></html>")
    return Response(doc.encode(), 200, None, "text/html; charset=utf-8")


class Syndication:
    def __init__(self, seed: dict):
        self.feeds = seed["feeds"]
        url_of = {f["id"]: f["feed_url"] for f in self.feeds}
        # Keyed by feed URL: workspaces that follow the same feed see the items of one published document.
        self.items: dict[str, list[dict]] = {}
        for item in sorted(seed["feed_items"], key=lambda i: (i["published_at"], i["id"]), reverse=True):
            self.items.setdefault(url_of[item["feed_id"]], []).append(item)
        self.enclosures: dict[int, list[dict]] = {}
        for enclosure in seed["enclosures"]:
            self.enclosures.setdefault(enclosure["item_id"], []).append(enclosure)

    def feed_for(self, url: str) -> dict | None:
        return next((f for f in self.feeds if f["feed_url"] == url), None)

    # -- documents -----------------------------------------------------------------------------------------------
    def rss_items(self, feed: dict) -> str:
        out = []
        for item in self.items.get(feed["feed_url"], []):
            enclosures = "".join(f'<enclosure url="{esc(e["url"])}" type="{esc(e["type"])}" length="{e["length"]}"/>'
                                 for e in self.enclosures.get(item["id"], []))
            out.append(f"<item><title>{esc(item['title'])}</title><link>{esc(item['link'])}</link>"
                       f"<guid isPermaLink=\"true\">{esc(item['guid'])}</guid><pubDate>{rfc822(item['published_at'])}"
                       f"</pubDate><description>{esc(item['summary'])}</description>{enclosures}</item>")
        return "".join(out)

    def rss(self, feed: dict, before: str = "") -> Response:
        doc = (f'<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel><title>{esc(feed["title"])}'
               f"</title><link>{esc(feed['site_url'])}</link><description>{esc(feed['publisher'])}</description>"
               f"<language>en-gb</language>{before}{self.rss_items(feed)}</channel></rss>\n")
        return Response(doc.encode(), 200, None, "application/rss+xml; charset=utf-8")

    def atom(self, feed: dict) -> Response:
        items = self.items.get(feed["feed_url"], [])
        updated = items[0]["published_at"] if items else feed["last_fetched_at"]
        entries = []
        for item in items:
            links = "".join(f'<link rel="enclosure" href="{esc(e["url"])}" type="{esc(e["type"])}" '
                            f'length="{e["length"]}"/>' for e in self.enclosures.get(item["id"], []))
            entries.append(f"<entry><title>{esc(item['title'])}</title><link href=\"{esc(item['link'])}\"/>{links}"
                           f"<id>{esc(item['guid'])}</id><updated>{item['published_at']}</updated>"
                           f"<summary>{esc(item['summary'])}</summary></entry>")
        doc = (f'<?xml version="1.0" encoding="utf-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom">'
               f"<title>{esc(feed['title'])}</title><link href=\"{esc(feed['site_url'])}\"/>"
               f"<link rel=\"self\" href=\"{esc(feed['feed_url'])}\"/><id>{esc(feed['feed_url'])}</id>"
               f"<updated>{updated}</updated><author><name>{esc(feed['publisher'])}</name></author>"
               f"{''.join(entries)}</feed>\n")
        return Response(doc.encode(), 200, None, "application/atom+xml; charset=utf-8")

    def document(self, feed: dict) -> Response:
        return self.atom(feed) if feed["feed_url"].endswith(".atom") else self.rss(feed)

    def site_page(self, feed: dict) -> Response:
        kind = "application/atom+xml" if feed["feed_url"].endswith(".atom") else "application/rss+xml"
        head = f'<link rel="alternate" type="{kind}" title="{esc(feed["title"])}" href="{esc(feed["feed_url"])}">'
        rows = "".join(f"<li><a href='{esc(i['link'])}'>{esc(i['title'])}</a> <span class=muted>"
                       f"{i['published_at'][:10]}</span></li>" for i in self.items.get(feed["feed_url"], [])[:20])
        return page(feed["title"], feed["publisher"], f"<h1>{esc(feed['title'])}</h1><ul>{rows}</ul>", head)

    def article(self, feed: dict, item: dict) -> Response:
        head = (f'<meta name="description" content="{esc(item["summary"])}">'
                f'<meta property="og:type" content="article"><meta property="og:title" content="{esc(item["title"])}">'
                f'<meta property="og:description" content="{esc(item["summary"])}">'
                f'<meta property="og:url" content="{esc(item["link"])}">'
                f'<meta property="og:site_name" content="{esc(feed["publisher"])}">'
                f'<link rel="canonical" href="{esc(item["link"])}">')
        body = (f"<article><h1>{esc(item['title'])}</h1><p class=muted>{item['published_at'][:10]} · "
                f"{esc(feed['publisher'])}</p><p>{esc(item['summary'])}</p></article>")
        return page(f"{item['title']} | {feed['publisher']}", feed["publisher"], body, head)

    # -- routes --------------------------------------------------------------------------------------------------
    def install(self, sites: dict[str, httpd.App]) -> None:
        """Add the routes to the site of each URL's host (after the routes the site already has)."""
        def add(url: str, handler) -> None:
            parts = urlsplit(url)
            site = sites.get(parts.hostname or "")
            if site is not None:
                site.route("GET,HEAD", re.escape(parts.path or "/"))(lambda req, _h=handler: _h())

        published: set[str] = set()
        for feed in self.feeds:
            if feed["feed_url"] in published:
                continue
            published.add(feed["feed_url"])
            add(feed["feed_url"], lambda f=feed: self.document(f))
            add(feed["site_url"], lambda f=feed: self.site_page(f))
            for item in self.items.get(feed["feed_url"], []):
                add(item["link"], lambda f=feed, i=item: self.article(f, i))
                for enclosure in self.enclosures.get(item["id"], []):
                    body = JPEG if enclosure["type"] == "image/jpeg" else MP3
                    add(enclosure["url"], lambda b=body, t=enclosure["type"]: Response(
                        b, 200, {"Cache-Control": "public, max-age=86400"}, t))
