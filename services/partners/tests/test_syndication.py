"""The partner sites serve what NexaLink's seeded workspaces point at: every seeded feed, its site page, every item's
article and every enclosure, plus the status summary and health URLs the seeded monitors and status pages poll."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

import pytest

from service.app import build_app
from service.syndication import load_seed

SEED = load_seed()
ATOM = "{http://www.w3.org/2005/Atom}"


@pytest.fixture
def web(serve):
    return serve(build_app(SEED))


def fetch(web, url, method="GET"):
    parts = urlsplit(url)
    return web.request(method, parts.path + (f"?{parts.query}" if parts.query else ""), host_header=parts.hostname)


def test_the_seed_is_the_web_seed():
    assert len(SEED["feeds"]) == 12 and len(SEED["feed_items"]) == 180 and len(SEED["enclosures"]) == 57


@pytest.mark.parametrize("feed", SEED["feeds"], ids=lambda f: f"feed-{f['id']}")
def test_every_seeded_feed_is_served_and_parses(web, feed):
    status, headers, body = fetch(web, feed["feed_url"])
    assert status == 200, feed["feed_url"]
    root = ET.fromstring(body)                    # the sites' own synthetic XML
    if feed["feed_url"].endswith(".atom"):
        assert headers["Content-Type"].startswith("application/atom+xml")
        assert root.tag == ATOM + "feed" and root.find(ATOM + "entry") is not None
    else:
        assert headers["Content-Type"].startswith("application/rss+xml")
        assert root.tag == "rss" and root.find("channel/item") is not None
    status, headers, page = fetch(web, feed["site_url"])
    assert status == 200 and headers["Content-Type"].startswith("text/html"), feed["site_url"]


def test_seeded_items_and_enclosures_are_in_their_feeds(web):
    items = {i["id"]: i for i in SEED["feed_items"]}
    feeds = {f["id"]: f for f in SEED["feeds"]}
    for item in SEED["feed_items"]:
        assert item["link"] in fetch(web, feeds[item["feed_id"]]["feed_url"])[2].decode(), item["link"]
    for enclosure in SEED["enclosures"]:
        item = items[enclosure["item_id"]]
        body = fetch(web, feeds[item["feed_id"]]["feed_url"])[2].decode()
        assert enclosure["url"] in body, enclosure["url"]


def test_harbor_weekly_feed_keeps_this_weeks_stories_first(web):
    root = ET.fromstring(fetch(web, "http://www.harbor-weekly.example/rss.xml")[2])
    links = [item.findtext("link") for item in root.iter("item")]
    assert links[0] == "http://harbor-weekly.example/news/tracker-week-51" and len(links) > 5


def test_every_item_link_is_an_article_page(web):
    for item in SEED["feed_items"]:
        status, headers, body = fetch(web, item["link"])
        assert status == 200 and headers["Content-Type"].startswith("text/html"), item["link"]
        assert f'<meta property="og:title" content="{item["title"]}">' in body.decode(), item["link"]


def test_every_enclosure_is_served_with_its_type(web):
    for enclosure in SEED["enclosures"]:
        status, headers, body = fetch(web, enclosure["url"])
        assert status == 200 and headers["Content-Type"] == enclosure["type"], enclosure["url"]
        if enclosure["type"] == "image/jpeg":
            assert body[:3] == b"\xff\xd8\xff" and body[-2:] == b"\xff\xd9"
        else:
            assert body[:2] == b"\xff\xfb"        # an MPEG-1 Layer III frame
        assert fetch(web, enclosure["url"], "HEAD")[0] == 200


def test_status_summary_and_health_urls_answer(web):
    doc = json.loads(fetch(web, "http://status.statusbeam.example/api/v2/summary.json")[2])
    names = {c["name"] for c in doc["components"]}
    assert {"Partner SSO", "Acme CRM", "PartnerDrive", "Survey platform", "Open data mirror"} <= names
    assert doc["status"]["indicator"] in ("none", "minor") and doc["page"]["url"] == "http://status.statusbeam.example"
    status, _h, body = fetch(web, "http://id.partner-sso.example/health")
    assert status == 200 and json.loads(body)["status"] == "ok"
    for url in ("http://www.harbor-weekly.example/data", "http://www.northwind-news.example/markets"):
        assert fetch(web, url)[0] == 200, url


def test_unknown_paths_still_404(web):
    assert fetch(web, "http://www.northwind-news.example/feeds/nothing.xml")[0] == 404
    assert fetch(web, "http://cdn.brightpixel.example/images/unknown.jpg")[0] == 404
    assert fetch(web, "http://video.vidcast.example/media/episode-1.mp3")[0] == 404


def test_pages_stay_in_character(web):
    for feed in SEED["feeds"]:
        for url in (feed["feed_url"], feed["site_url"]):
            text = fetch(web, url)[2].decode().lower()
            for word in ("lab", "ssrf", "flag", "exploit", "vulnerab", "training", "academy", "attack", "seed"):
                assert not re.search(rf"\b{word}", text), (url, word)
