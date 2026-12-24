"""The partner sites: virtual hosts, articles with Open Graph tags, feeds, redirects, files, hooks, SSO discovery,
oEmbed and status."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

import pytest

from service.app import ARTICLES, SITES, build_app


@pytest.fixture
def web(serve):
    return serve(build_app())


def get(web, host, path, method="GET", body=None):
    return web.request(method, path, body=body, host_header=host)


def test_every_site_answers_and_unknown_hosts_get_404(web):
    for site in SITES:
        assert get(web, site, "/")[0] == 200, site
        assert get(web, site, "/healthz")[0] == 200, site
    assert get(web, "evil.example", "/")[0] == 404
    assert get(web, "203.0.113.30", "/")[0] == 404
    assert get(web, "203.0.113.30", "/healthz")[0] == 200
    assert get(web, "WWW.Northwind-News.example.:80", "/")[0] == 200


@pytest.mark.parametrize("host", ["www.northwind-news.example", "northwind-news.example"])
def test_northwind_articles_have_open_graph_tags(web, host):
    for slug, title, _d, summary in ARTICLES:
        status, headers, body = get(web, host, f"/articles/{slug}")
        text = body.decode()
        assert status == 200 and headers["Content-Type"].startswith("text/html")
        assert f"<title>{title} | Northwind News</title>" in text
        assert f'<meta property="og:title" content="{title}">' in text
        assert f'<meta property="og:description" content="{summary}">' in text
        assert 'property="og:image" content="http://cdn.brightpixel.example/img/' in text
        assert 'rel="alternate" type="application/rss+xml"' in text
    assert get(web, host, "/articles/nope")[0] == 404


def test_feeds_are_valid_rss(web):
    # Harbor Weekly's feed: this week's 5 stories, then the earlier issues NexaLink's workspaces already hold.
    from service.syndication import load_seed
    harbor_total = 5 + sum(1 for item in load_seed()["feed_items"] if item["feed_id"] == 3)
    for host, path, count in (("www.northwind-news.example", "/feed.xml", len(ARTICLES)),
                              ("harbor-weekly.example", "/rss.xml", harbor_total),
                              ("www.harbor-weekly.example", "/rss.xml", harbor_total)):
        status, headers, body = get(web, host, path)
        assert status == 200 and "rss" in headers["Content-Type"]
        channel = ET.fromstring(body).find("channel")
        items = channel.findall("item")
        assert len(items) == count and all(i.findtext("link").startswith("http://") for i in items)
        assert all(re.match(r"\w{3}, \d{2} \w{3} 2026", i.findtext("pubDate")) for i in items)


def test_open_redirects(web):
    status, headers, _b = get(web, "www.northwind-news.example", "/out?url=http://169.254.169.254/latest/meta-data/")
    assert status == 302 and headers["Location"] == "http://169.254.169.254/latest/meta-data/"
    status, headers, _b = get(web, "cdn.brightpixel.example", "/r?u=http://admin.nexalink.internal/")
    assert status == 302 and headers["Location"] == "http://admin.nexalink.internal/"
    for method in ("GET", "PUT", "POST"):
        status, headers, _b = get(web, "id.partner-sso.example", "/continue?to=http://169.254.169.254/latest/api/token",
                                  method=method, body=b"" if method != "GET" else None)
        assert status == 307 and headers["Location"] == "http://169.254.169.254/latest/api/token"
    assert get(web, "www.northwind-news.example", "/out")[0] == 400


def test_cdn_images_are_procedural_pngs(web):
    status, headers, body = get(web, "cdn.brightpixel.example", "/img/northwind-freight-outlook-2027.png")
    assert status == 200 and headers["Content-Type"] == "image/png" and body.startswith(b"\x89PNG\r\n\x1a\n")
    assert body == get(web, "cdn.brightpixel.example", "/img/northwind-freight-outlook-2027.png")[2]
    assert body != get(web, "cdn.brightpixel.example", "/img/other.png")[2]
    assert get(web, "cdn.brightpixel.example", "/img/../x.png")[0] == 404


def test_partnerdrive_files(web):
    host = "files.partnerdrive.example"
    status, headers, body = get(web, host, "/files/contacts.csv")
    lines = body.decode().splitlines()
    assert status == 200 and lines[0] == "name,email,phone,company" and len(lines) == 7
    assert all(",+44 117 496 0" in line for line in lines[1:])
    links = json.loads(get(web, host, "/files/links.json")[2])["links"]
    assert len(links) == 11 and all(link["url"].startswith("http://") for link in links)
    ics = get(web, host, "/files/team-calendar.ics")[2].decode()
    assert ics.startswith("BEGIN:VCALENDAR\r\n") and ics.count("BEGIN:VEVENT") == 2
    assert get(web, host, "/files/missing.txt")[0] == 404


def test_acmecrm_accepts_any_post(web):
    first = json.loads(get(web, "hooks.acmecrm.example", "/nexalink/7", "POST", b'{"a":1}')[2])
    second = json.loads(get(web, "hooks.acmecrm.example", "/anything", "POST", b"x")[2])
    assert first["received"] and second["received"] and first["id"] != second["id"]


def test_sso_discovery(web):
    doc = json.loads(get(web, "id.partner-sso.example", "/.well-known/openid-configuration")[2])
    assert doc["issuer"] == "http://id.partner-sso.example" and doc["jwks_uri"].endswith("/jwks.json")


def test_vidcast_oembed(web):
    status, _h, body = get(web, "video.vidcast.example", "/oembed?url=http://video.vidcast.example/v/clip42&format=json")
    doc = json.loads(body)
    assert status == 200 and doc["type"] == "video" and "embed/clip42" in doc["html"]
    assert get(web, "video.vidcast.example", "/oembed?url=http://elsewhere.example/v/1")[0] == 404
    assert "application/json+oembed" in get(web, "video.vidcast.example", "/v/clip42")[2].decode()


def test_statusbeam(web):
    doc = json.loads(get(web, "status.statusbeam.example", "/api/status.json")[2])
    assert doc["status"]["indicator"] == "none" and len(doc["components"]) == 3


def test_no_training_wording(web):
    for site in SITES:
        text = get(web, site, "/")[2].decode().lower()
        for word in ("lab", "ssrf", "flag", "exploit", "vulnerab", "training", "academy", "attack"):
            assert not re.search(rf"\b{word}", text), (site, word)
