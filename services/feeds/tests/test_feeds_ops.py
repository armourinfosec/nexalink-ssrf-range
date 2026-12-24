"""The feeds operations, both builds of each lab, in the feeds image with no network at all:

    docker run --rm --network none ... nexalink-ssrf-range/feeds:1.0 python -m pytest -q /opt/nexalink/tests

Listeners run on 127.0.0.1 ("internal": refused by the test policy), 127.0.0.2 and 127.0.0.3 ("public"), port 18080,
and the real ingest console on 127.0.0.1:8003. Names resolve through a fake getaddrinfo, which also plays the
rebinding name (public on the first lookup, internal after).
"""
from __future__ import annotations

import json
import socket
import threading
import time
import types
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from nexalink_common import httpd
from nexalink_fetch import policy as policy_mod
from nexalink_fetch.policy import Policy
from nexalink_worker.runtime import OpError
from worker import console, feedlib
from worker.ops import apis, feeds

PORT = 18080
INTERNAL = "127.0.0.1"
PUBLIC = "127.0.0.2"
OTHER = "127.0.0.3"
MARK = "internal-only-7f3a"
KEY = "pubkey-test-0042"
SEEN: list[dict] = []
PNG = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde\x00"
       b"\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\xc9\xfe\x92\xef\x00\x00\x00\x00IEND\xaeB`\x82")


def rss(base: str) -> bytes:
    return (f'<?xml version="1.0"?><rss version="2.0"><channel><title>Port notes</title><link>{base}/</link>'
            f'<description>Notes</description>'
            f'<item><title>First</title><link>{base}/a</link><guid>a</guid>'
            f'<pubDate>Tue, 22 Dec 2026 07:00:00 GMT</pubDate>'
            f'<enclosure url="{base}/img.png" type="image/png" length="{len(PNG)}"/></item>'
            f'<item><title>Second</title><link>{base}/b</link><guid>b</guid></item>'
            f'</channel></rss>').encode()


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", ctype="text/html; charset=utf-8", extra=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        server = self.server.server_address[0]
        parts = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(parts.query))
        SEEN.append({"server": server, "path": self.path, "host": self.headers.get("Host")})
        if parts.path == "/out":
            return self._send(302, extra=[("Location", query.get("url", "/"))])
        if parts.path == "/r307":
            return self._send(307, extra=[("Location", query.get("to", "/"))])
        if server == INTERNAL:
            return self._send(200, f"<html><head><title>Ops</title></head><body><p>{MARK}</p></body></html>".encode())
        if parts.path == "/feed.xml":
            return self._send(200, rss(f"http://{self.headers.get('Host')}"), "application/rss+xml")
        if parts.path == "/img.png":
            return self._send(200, PNG, "image/png")
        if parts.path == "/page":
            return self._send(200, b'<html><head><title>Harbour page</title><link rel="alternate" '
                                   b'type="application/rss+xml" title="Harbour feed" href="/feed.xml"></head>'
                                   b"<body>Hello</body></html>")
        return self._send(200, b"<html><head><title>Public page</title></head><body><p>A public page.</p>"
                               b"</body></html>")


NAMES = {"www.northwind-news.example": PUBLIC, "pub.test": PUBLIC, "other.test": OTHER, "inside.test": INTERNAL}
LOOKUPS: dict[str, int] = {}
_real_getaddrinfo = socket.getaddrinfo


def fake_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    name = str(host).lower()
    if name.endswith(".rebind.test"):
        count = LOOKUPS.get(name, 0)
        LOOKUPS[name] = count + 1
        address = PUBLIC if count < 1 else INTERNAL
    elif name in NAMES:
        address = NAMES[name]
    else:
        try:
            socket.inet_pton(socket.AF_INET, name)
            address = name
        except OSError:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known") from None
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, int(port or 0)))]


@pytest.fixture(scope="module", autouse=True)
def network():
    servers = []
    for address in (INTERNAL, PUBLIC, OTHER):
        srv = ThreadingHTTPServer((address, PORT), Site)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    fake_worker = types.SimpleNamespace(slots={console.KEY_SLOT: KEY}, started_at=time.time())
    console_server = httpd.serve(console.app(fake_worker), INTERNAL, console.PORT)
    with open(next(c for c in policy_mod._CANDIDATES if c and __import__("os").path.isfile(c)),
              encoding="utf-8") as fh:
        data = json.load(fh)
    data.update({"allow_networks": ["127.0.0.0/8"], "deny_addresses": [INTERNAL], "ports": [80, 443, 8080, PORT],
                 "connect_timeout_s": 2, "total_timeout_s": 4})
    feedlib._POLICY = Policy.from_dict(data)
    socket.getaddrinfo = fake_getaddrinfo
    yield
    socket.getaddrinfo = _real_getaddrinfo
    feedlib._POLICY = None
    for srv in servers + [console_server]:
        srv.shutdown()


@pytest.fixture(autouse=True)
def clear():
    SEEN.clear()
    yield


CTX = types.SimpleNamespace(mode="vulnerable", secure=False)


def refused(fn, params):
    with pytest.raises(OpError) as exc:
        fn(CTX, params, {})
    assert exc.value.kind == "refused" and exc.value.message == "We couldn't fetch that URL."
    return exc.value


def internal_reached() -> bool:
    return any(s["server"] == INTERNAL for s in SEEN)


# -- feedparser gets bytes, never a URL or a file name -------------------------------------------------------------
def test_feed_bodies_are_never_opened_as_files_or_urls():
    assert feedlib.parse_feed(b"/etc/hostname") is None
    assert feedlib.parse_feed(f"http://{PUBLIC}:{PORT}/feed.xml".encode()) is None
    assert not SEEN


def test_external_entities_are_not_resolved():
    doc = (f'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY f SYSTEM "file:///etc/passwd">'
           f'<!ENTITY h SYSTEM "http://{PUBLIC}:{PORT}/xxe">]><rss version="2.0"><channel><title>T &f; &h;</title>'
           f'<item><title>x</title></item></channel></rss>').encode()
    parsed = feedlib.parse_feed(doc)
    assert parsed is None or "root:" not in json.dumps(parsed)
    assert not SEEN


# -- FLT-07 --------------------------------------------------------------------------------------------------------
TRICK = "http://127.0.0.1:8003\\@www.northwind-news.example/"


def test_flt07_the_two_parsers_disagree():
    assert urllib.parse.urlsplit(TRICK).hostname == "www.northwind-news.example"
    assert feedlib.prepare(TRICK).url.startswith("http://127.0.0.1:8003/")


def test_flt07_vulnerable_reaches_the_console():
    with pytest.raises(OpError) as exc:
        feeds.add_feed_vulnerable(CTX, {"feed_url": TRICK}, {})
    assert exc.value.kind == "not_a_feed" and KEY in exc.value.message
    assert exc.value.message.startswith("Not a valid feed. The server returned: ")


def test_flt07_secure_refuses_the_backslash():
    refused(feeds.add_feed_secure, {"feed_url": TRICK})
    refused(feeds.add_feed_secure, {"feed_url": "http://127.0.0.1:8003@www.northwind-news.example/"})


@pytest.mark.parametrize("fn", [feeds.add_feed_vulnerable, feeds.add_feed_secure])
def test_flt07_both_builds_add_an_approved_feed_and_refuse_others(fn):
    out = fn(CTX, {"feed_url": f"http://www.northwind-news.example:{PORT}/feed.xml"}, {})
    assert out["feed"]["title"] == "Port notes" and out["feed"]["publisher"] == "Northwind News"
    assert [i["title"] for i in out["items"]] == ["First", "Second"]
    assert out["items"][0]["enclosures"][0]["type"] == "image/png"
    with pytest.raises(OpError) as exc:
        fn(CTX, {"feed_url": f"http://pub.test:{PORT}/feed.xml"}, {})
    assert exc.value.kind == "not_approved"


# -- RBD-01 --------------------------------------------------------------------------------------------------------
def test_rbd01_vulnerable_is_rebound_between_check_and_use():
    out = feeds.discover_vulnerable(CTX, {"site_url": f"http://v1.rebind.test:{PORT}/customers/export"}, {})
    assert MARK in out["excerpt"] and out["site"]["title"] == "Ops" and not out["feeds"]


def test_rbd01_vulnerable_check_itself_is_correct():
    for url in (f"http://inside.test:{PORT}/", f"http://{INTERNAL}:{PORT}/",
                f"http://{INTERNAL}:{PORT}\\@pub.test:{PORT}/", f"http://pub.test:9/"):
        with pytest.raises(OpError) as exc:
            feeds.discover_vulnerable(CTX, {"site_url": url}, {})
        assert exc.value.kind in ("not_public", "not_found"), url
    assert not internal_reached()


def test_rbd01_secure_connects_to_the_address_it_checked():
    url = f"http://s1.rebind.test:{PORT}/customers/export"
    out = feeds.discover_secure(CTX, {"site_url": url}, {})
    assert MARK not in json.dumps(out) and out["site"]["title"] == "Public page"
    refused(feeds.discover_secure, {"site_url": url})         # the second lookup answers internal: refused
    assert not internal_reached()


@pytest.mark.parametrize("fn", [feeds.discover_vulnerable, feeds.discover_secure])
def test_rbd01_both_builds_find_announced_feeds(fn):
    out = fn(CTX, {"site_url": f"http://pub.test:{PORT}/page"}, {})
    assert out["feeds"] == [{"title": "Harbour feed", "url": f"http://pub.test:{PORT}/feed.xml",
                             "type": "application/rss+xml"}]


# -- DOC-04 --------------------------------------------------------------------------------------------------------
def test_doc04_vulnerable_fetches_the_enclosure_as_given():
    out = feeds.media_preview_vulnerable(CTX, {"url": f"http://inside.test:{PORT}/partners/syndication",
                                               "type": "audio/mpeg"}, {})
    assert out["kind"] == "text" and MARK in out["text"]


def test_doc04_secure_checks_the_enclosure_at_use():
    refused(feeds.media_preview_secure, {"url": f"http://inside.test:{PORT}/partners/syndication"})
    assert not internal_reached()


@pytest.mark.parametrize("fn", [feeds.media_preview_vulnerable, feeds.media_preview_secure])
def test_doc04_both_builds_preview_an_image(fn):
    out = fn(CTX, {"url": f"http://pub.test:{PORT}/img.png", "type": "image/png"}, {})
    assert out["kind"] == "image" and out["data_uri"].startswith("data:image/png;base64,")
    assert out["size"] == len(PNG)


def test_subscribe_checks_the_feed_address():
    out = feeds.subscribe(CTX, {"feed_url": f"http://pub.test:{PORT}/feed.xml"}, {})
    assert out["items"][0]["enclosures"][0]["url"] == f"http://pub.test:{PORT}/img.png"
    refused(feeds.subscribe, {"feed_url": f"http://inside.test:{PORT}/feed.xml"})


# -- REST-05 -------------------------------------------------------------------------------------------------------
FEED = f"http://pub.test:{PORT}/feed.xml"
VIA_REDIRECT = f"http://pub.test:{PORT}/out?url=http://inside.test:{PORT}/feeds/ingest"


def test_rest05_vulnerable_follows_the_cursor_and_its_redirect():
    with pytest.raises(OpError) as exc:
        apis.items_page_vulnerable(CTX, {"feed_url": FEED, "page": 2, "next": VIA_REDIRECT}, {})
    assert exc.value.kind == "not_a_feed" and MARK in exc.value.message
    with pytest.raises(OpError) as exc:
        apis.items_page_vulnerable(CTX, {"feed_url": FEED, "page": 2, "next": f"http://inside.test:{PORT}/x"}, {})
    assert exc.value.kind == "invalid_cursor"


def test_rest05_secure_uses_only_its_own_page_address():
    refused(apis.items_page_secure, {"feed_url": FEED, "page": 2, "next": VIA_REDIRECT})
    assert not SEEN


@pytest.mark.parametrize("fn", [apis.items_page_vulnerable, apis.items_page_secure])
def test_rest05_both_builds_read_the_next_page(fn):
    out = fn(CTX, {"feed_url": FEED, "page": 2, "next": feedlib.page_url(FEED, 2)}, {})
    assert [i["title"] for i in out["items"]] == ["First", "Second"] and out["has_next"] is False


# -- SOAP-06 -------------------------------------------------------------------------------------------------------
def test_soap06_vulnerable_refresh_reads_the_unchecked_mirror():
    out = apis.refresh_vulnerable(CTX, {"feed_url": FEED, "mirror_url": f"http://inside.test:{PORT}/publishers"}, {})
    assert out["status"] == "failed" and MARK in out["detail"]


def test_soap06_secure_refresh_checks_the_mirror():
    refused(apis.refresh_secure, {"feed_url": FEED, "mirror_url": f"http://inside.test:{PORT}/publishers"})
    assert not internal_reached()


@pytest.mark.parametrize("fn", [apis.refresh_vulnerable, apis.refresh_secure])
def test_soap06_both_builds_refresh_from_a_public_mirror(fn):
    out = fn(CTX, {"feed_url": FEED, "mirror_url": f"http://other.test:{PORT}/feed.xml"}, {})
    assert out["status"] == "ok" and out["detail"] == "2 items" and out["source"].startswith("http://other.test")


def test_soap06_register_validates_the_endpoint():
    assert apis.register_endpoint(CTX, {"endpoint": FEED}, {})["feed"]["title"] == "Port notes"
    with pytest.raises(OpError) as exc:
        apis.register_endpoint(CTX, {"endpoint": f"http://inside.test:{PORT}/feed.xml"}, {})
    assert exc.value.kind == "refused"


# -- GQL-02 --------------------------------------------------------------------------------------------------------
def test_gql02_vulnerable_test_fetches_anything():
    out = apis.feed_source_test_vulnerable(CTX, {"url": f"http://inside.test:{PORT}/latest/user-data"}, {})
    assert out["status"] == 200 and MARK in out["body"]


def test_gql02_secure_test_refuses_internal_addresses():
    refused(apis.feed_source_test_secure, {"url": f"http://inside.test:{PORT}/latest/user-data"})
    refused(apis.feed_source_test_secure, {"url": "http://169.254.169.254/latest/user-data"})


# -- GQL-05 --------------------------------------------------------------------------------------------------------
@pytest.fixture()
def publisher_on_test_port(monkeypatch):
    monkeypatch.setitem(feedlib.PUBLISHERS, "NORTHWIND", ("Northwind News", f"http://pub.test:{PORT}"))


def test_gql05_vulnerable_follows_the_publishers_redirect(publisher_on_test_port):
    path = f"/out?url=http://inside.test:{PORT}/editorial"
    with pytest.raises(OpError) as exc:
        apis.add_publisher_feed_vulnerable(CTX, {"publisher": "NORTHWIND", "path": path}, {})
    assert exc.value.kind == "not_a_feed" and MARK in exc.value.message


def test_gql05_secure_checks_every_redirect(publisher_on_test_port):
    refused(apis.add_publisher_feed_secure, {"publisher": "NORTHWIND",
                                             "path": f"/out?url=http://inside.test:{PORT}/editorial"})
    assert not internal_reached()


@pytest.mark.parametrize("fn", [apis.add_publisher_feed_vulnerable, apis.add_publisher_feed_secure])
def test_gql05_both_builds_add_a_feed_by_path(fn, publisher_on_test_port):
    out = fn(CTX, {"publisher": "NORTHWIND", "path": "/feed.xml"}, {})
    assert out["feed"]["url"] == f"http://pub.test:{PORT}/feed.xml" and len(out["items"]) == 2
    for bad in ("feed.xml", "@inside.test/", "/a b", None):
        with pytest.raises(OpError) as exc:
            fn(CTX, {"publisher": "NORTHWIND", "path": bad}, {})
        assert exc.value.kind == "invalid"


# -- SOAP-VH-03 ----------------------------------------------------------------------------------------------------
START = f"http://www.northwind-news.example:{PORT}/out?url="


def test_vh03_hook_refuses_a_302_to_an_internal_address():
    with pytest.raises(OpError) as exc:
        apis.validate_feed_vulnerable(CTX, {"feed_url": START + f"http://inside.test:{PORT}/syndication/key"}, {})
    assert exc.value.kind == "redirect_refused" and exc.value.detail == {"redirects": 1}
    assert not internal_reached()


def test_vh03_vulnerable_hook_skips_a_307():
    hop = urllib.parse.quote(f"http://other.test:{PORT}/r307?to=http://inside.test:{PORT}/syndication/key", safe="")
    with pytest.raises(OpError) as exc:
        apis.validate_feed_vulnerable(CTX, {"feed_url": START + hop}, {})
    assert exc.value.kind == "not_a_feed" and MARK in exc.value.message
    assert exc.value.message.startswith("Not a valid feed after 2 redirects.")


def test_vh03_secure_checks_307_like_any_redirect():
    hop = urllib.parse.quote(f"http://other.test:{PORT}/r307?to=http://inside.test:{PORT}/syndication/key", safe="")
    refused(apis.validate_feed_secure, {"feed_url": START + hop})
    assert not internal_reached()


@pytest.mark.parametrize("fn", [apis.validate_feed_vulnerable, apis.validate_feed_secure])
def test_vh03_both_builds_validate_an_approved_feed_and_refuse_others(fn):
    out = fn(CTX, {"feed_url": f"http://www.northwind-news.example:{PORT}/feed.xml"}, {})
    assert out == {"valid": True, "title": "Port notes", "items": 2, "redirects": 0,
                   "url": f"http://www.northwind-news.example:{PORT}/feed.xml"}
    with pytest.raises(OpError) as exc:
        fn(CTX, {"feed_url": f"http://pub.test:{PORT}/feed.xml"}, {})
    assert exc.value.kind == "not_approved"


# -- the console and the registrations ----------------------------------------------------------------------------
def test_console_answers_every_path_on_loopback_only():
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for path in ("/", "/%5C@www.northwind-news.example/", "/status"):
        body = opener.open(f"http://127.0.0.1:{console.PORT}{path}", timeout=3).read().decode()
        assert KEY in body and body.index(KEY) < 1024
    with pytest.raises(OSError):
        socket.create_connection((PUBLIC, console.PORT), timeout=1)


def test_every_lab_operation_is_registered_once():
    worker = types.SimpleNamespace(ops={}, labs={})

    def lab_op(name, lab, vulnerable, secure):
        assert name not in worker.ops and vulnerable is not secure
        worker.ops[name] = lab

    def baseline_op(name, fn):
        assert name not in worker.ops
        worker.ops[name] = None

    worker.lab_op, worker.baseline_op = lab_op, baseline_op
    feeds.register(worker)
    apis.register(worker)
    assert worker.ops == {
        "feeds.add": "flt-07-parser-differential", "feeds.discover": "rbd-01-check-then-resolve",
        "feeds.media_preview": "doc-04-feed-enclosure", "feeds.subscribe": None,
        "api.feeds.items_page": "rest-05-cursor-next", "soap.subscription.refresh": "soap-06-mirror-endpoint",
        "soap.feed.validate": "soap-vh-03-307-hop", "gql.feed_source_test": "gql-02-nested-test",
        "gql.add_publisher_feed": "gql-05-input-path", "soap.subscription.register": None}
