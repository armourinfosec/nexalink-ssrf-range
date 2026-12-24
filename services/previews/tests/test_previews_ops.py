"""The previews service's lab operations, vulnerable and patched, in the previews image with no network at all.

Run by ./nexalink test (suite "Previews labs") with a resolver of the test's own on 127.0.0.1:53 and listeners on
127.0.0.1, 127.0.0.2 and ::1:

    docker run --rm --network none --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 ... \
        python -m pytest -q /opt/nexalink/tests/test_previews_ops.py

The real destination policy refuses every loopback address, so each patched operation is refused here. The
"same result in both builds" tests use a policy that allows 127.0.0.2 (as if it were a public site).
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import socketserver
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSRecord

from nexalink_fetch import policy as policy_mod
from nexalink_fetch.policy import Policy
from nexalink_worker.runtime import OpError
from worker import cards, console
from worker.debugsrv import DebugServer
from worker.ops import api, graphql, links, referrers, spaces

TOKEN = "q7d3k2mzv5w4x6n8p9ra"
USER_DATA = ("#cloud-config\n# nexalink previews node bootstrap\nwrite_files:\n  - path: /etc/nexalink/node.conf\n"
             "    permissions: '0640'\n    content: |\n      service = previews\n      environment = production\n"
             "      region = eu-west-2\n      fleet_registry = https://fleet.nexalink.internal/v2/register\n"
             f"      registration_token = {TOKEN}\nruncmd:\n  - [ systemctl, enable, --now, nexalink-previews ]\n")
PAGE = ("<!doctype html><html><head><title>Board audit · {t}</title><meta property='og:site_name' content='Ops'>"
        "</head><body><header><b>Ops Console</b><a href='/'>Overview</a></header><main><h1>Audit digest</h1>"
        "<p>Digest reference: <code>{t}</code></p></main><footer>internal</footer><style>body{{margin:0}}</style>"
        "</body></html>")
ARTICLE = ("<html><head><title>Freight outlook | News</title><meta property='og:title' content='Freight outlook'>"
           "<meta property='og:description' content='Volumes grow by 2%.'><meta property='og:site_name' "
           "content='Northwind News'></head><body><p>Text</p></body></html>")
SEEN: list[dict] = []


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _send(self, status, body="", ctype="text/html; charset=utf-8", extra=()):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        SEEN.append({"path": self.path, "server": self.server.server_address[0], "host": self.headers.get("Host")})
        if self.path == "/latest/user-data":
            return self._send(200, USER_DATA, "text/plain")
        if self.path.startswith("/out?url="):
            return self._send(302, "", extra=[("Location", self.path[len("/out?url="):])])
        if self.path == "/article":
            return self._send(200, ARTICLE)
        if self.path == "/console.json":
            return self._send(200, json.dumps({"service": "unfurl", "service_token": TOKEN}), "application/json")
        return self._send(200, PAGE.format(t=TOKEN))


class V4(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class V6(V4):
    address_family = socket.AF_INET6


def hex6(addr: str) -> str:
    packed = ipaddress.IPv6Address(addr).packed
    return ":".join(f"{packed[i] << 8 | packed[i + 1]:x}" for i in range(0, 16, 2))


ZONE: dict[str, list[tuple[str, str]]] = {}
COUNTS: dict[str, int] = {}


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        req = DNSRecord.parse(data)
        reply = req.reply()
        name, qtype = str(req.q.qname).rstrip(".").lower(), QTYPE[req.q.qtype]
        if name.endswith(".rebind.test"):           # first A answer public, then loopback
            if qtype == "A":
                n = COUNTS.get(name, 0)
                COUNTS[name] = n + 1
                reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("198.51.100.7" if n == 0 else "127.0.0.1"), ttl=0))
        elif name in ZONE:
            for rtype, value in ZONE[name]:
                if rtype == qtype == "A":
                    reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A(value), ttl=0))
                elif rtype == qtype == "AAAA":
                    reply.add_answer(RR(req.q.qname, QTYPE.AAAA, rdata=AAAA(hex6(value)), ttl=0))
        else:
            reply.header.rcode = RCODE.NXDOMAIN
        sock.sendto(reply.pack(), self.client_address)


@pytest.fixture(scope="session")
def port():
    p = 80                                       # a port the real policy allows, so refusals are about addresses
    servers = [V4(("127.0.0.1", p), Site), V4(("127.0.0.2", p), Site), V6(("::1", p), Site),
               socketserver.ThreadingUDPServer(("127.0.0.1", 53), DNS)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield p
    for s in servers:
        s.shutdown()


@pytest.fixture(autouse=True)
def fresh():
    SEEN.clear()
    ZONE.clear()


@pytest.fixture
def public_127_0_0_2(monkeypatch):
    """A policy under which 127.0.0.2 is a public site (for the benign comparisons)."""
    path = next(c for c in policy_mod._CANDIDATES if c and os.path.isfile(c))
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    data.update({"allow_networks": ["127.0.0.2/32"], "deny_addresses": []})
    monkeypatch.setattr(policy_mod, "_cached", Policy.from_dict(data))


CTX = SimpleNamespace(slot=lambda name, default="": default, output=lambda text: None)


def refused(fn, params) -> OpError:
    with pytest.raises(OpError) as err:
        fn(CTX, params, {})
    return err.value


# -- cards ------------------------------------------------------------------------------------------------------------
def test_cards_read_open_graph_then_the_main_text_then_a_plain_body():
    card = cards.card(ARTICLE.encode(), "text/html")
    assert (card["title"], card["description"], card["site_name"]) == \
        ("Freight outlook", "Volumes grow by 2%.", "Northwind News")
    page = cards.card(PAGE.format(t=TOKEN).encode(), "text/html; charset=utf-8")
    assert page["title"] == f"Board audit · {TOKEN}"
    assert page["description"].startswith("Audit digest Digest reference:") and "Overview" not in page["description"]
    plain = cards.card(USER_DATA.encode(), "text/plain")
    assert len(plain["description"]) <= 300 and f"registration_token = {TOKEN}" in plain["description"]


# -- CLD-01 ---------------------------------------------------------------------------------------------------------
def test_cld01_vulnerable_preview_shows_user_data_and_secure_refuses(port):
    url = f"http://127.0.0.1:{port}/latest/user-data"
    out = links.preview_vulnerable(CTX, {"url": url}, {})
    assert f"registration_token = {TOKEN}" in out["description"]
    assert refused(links.preview_secure, {"url": url}).kind == "refused"
    assert refused(links.preview_secure, {"url": "http://169.254.169.254/latest/user-data"}).kind == "refused"


# -- FLT-01 ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("host", ["127.1", "0", "0.0.0.0", "127.0.0.2", "[::1]", "[::]"])
def test_flt01_the_denylist_misses_other_loopback_names(port, host):
    for blocked in ("localhost", "127.0.0.1"):
        assert refused(links.refresh_vulnerable, {"url": f"http://{blocked}:{port}/console.json"}).kind == "refused"
    out = links.refresh_vulnerable(CTX, {"url": f"http://{host}:{port}/console.json"}, {})
    assert TOKEN in out["description"]
    assert refused(links.refresh_secure, {"url": f"http://{host}:{port}/console.json"}).kind == "refused"


def test_flt01_console_serves_the_token_on_loopback():
    worker = SimpleNamespace(slots={console.TOKEN_SLOT: TOKEN}, engine="requests", versions={"requests": "2"})
    app = console.app(worker)
    from nexalink_common import httpd
    srv = httpd.serve(app, "127.0.0.1", 0)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/", timeout=3) as r:
            body = r.read().decode()
        assert json.loads(body)["service_token"] == TOKEN and body.index(TOKEN) < 80
    finally:
        srv.shutdown()


# -- RED-01 ---------------------------------------------------------------------------------------------------------
def test_red01_trusted_domain_redirect_is_followed_only_by_the_vulnerable_build(port):
    ZONE["news.partner.test"] = [("A", "127.0.0.1")]
    url = f"http://news.partner.test:{port}/out?url=http://127.0.0.2:{port}/audit/latest"
    params = {"url": url, "trusted_domains": ["news.partner.test"]}
    out = spaces.unfurl_vulnerable(CTX, params, {})
    assert TOKEN in out["description"] and SEEN[-1]["server"] == "127.0.0.2"
    for fn in (spaces.unfurl_vulnerable, spaces.unfurl_secure):
        assert refused(fn, {"url": f"http://127.0.0.2:{port}/", "trusted_domains": ["news.partner.test"]}).kind \
            == "untrusted"
    assert refused(spaces.unfurl_secure, params).kind == "refused"


def test_red01_secure_checks_every_hop(port, public_127_0_0_2):
    url = f"http://127.0.0.2:{port}/out?url=http://127.0.0.1:{port}/audit/latest"
    assert refused(spaces.unfurl_secure, {"url": url, "trusted_domains": ["127.0.0.2"]}).detail["reason"] == "address"
    article = {"url": f"http://127.0.0.2:{port}/article", "trusted_domains": ["127.0.0.2"]}
    assert spaces.unfurl_vulnerable(CTX, article, {}) == spaces.unfurl_secure(CTX, article, {})


# -- HDR-01 ---------------------------------------------------------------------------------------------------------
def test_hdr01_vulnerable_fetches_the_referrer_home_page_and_secure_fetches_nothing(port):
    out = referrers.site_title_vulnerable(CTX, {"url": f"http://127.0.0.1:{port}/blog/post?x=1"}, {})
    assert SEEN[-1]["path"] == "/" and out["title"] == f"Board audit · {TOKEN}"
    SEEN.clear()
    assert refused(referrers.site_title_secure, {"url": f"http://127.0.0.1:{port}/blog/post"}).kind == "refused"
    assert SEEN == []


# -- REST-01 and GQL-01 ---------------------------------------------------------------------------------------------
def test_rest01_and_gql01_return_the_raw_body_only_in_the_vulnerable_build(port):
    url = f"http://127.0.0.1:{port}/audit/latest"
    assert TOKEN in api.preview_raw_vulnerable(CTX, {"url": url}, {})["body"]
    assert TOKEN in graphql.diagnostics_vulnerable(CTX, {"url": url}, {})["body"]
    for fn in (api.preview_raw_secure, graphql.diagnostics_secure, api.preview_documented):
        assert refused(fn, {"url": url}).kind == "refused"


def test_benign_results_are_the_same_in_both_builds(port, public_127_0_0_2):
    url = {"url": f"http://127.0.0.2:{port}/article"}
    assert api.preview_raw_vulnerable(CTX, url, {}) == api.preview_raw_secure(CTX, url, {})
    assert links.preview_vulnerable(CTX, url, {}) == links.preview_secure(CTX, url, {})
    assert links.refresh_vulnerable(CTX, url, {}) == links.refresh_secure(CTX, url, {})
    assert graphql.preview_vulnerable(CTX, url, {}) == graphql.preview_secure(CTX, url, {})
    assert graphql.fetch_source_vulnerable(CTX, url, {}) == graphql.fetch_source_secure(CTX, url, {})
    a, b = graphql.diagnostics_vulnerable(CTX, url, {}), graphql.diagnostics_secure(CTX, url, {})
    assert {k: v for k, v in a.items() if k != "elapsed_ms"} == {k: v for k, v in b.items() if k != "elapsed_ms"}


# -- REST-VH-01 -----------------------------------------------------------------------------------------------------
def test_restvh01_each_layer_refuses_with_its_own_kind(port):
    ZONE["inside.zone.test"] = [("A", "127.0.0.1")]
    cases = {f"http://[::ffff:127.0.0.1]:{port}/": "rule", f"http://127.0.0.1:{port}/": "rule",
             f"http://2130706433:{port}/": "rule", f"http://0x7f.1:{port}/": "rule",
             "http://inside.zone.test/" + "x" * 60: "length", f"http://inside.zone.test:{port}/vault": "private",
             f"http://ｉｎｓｉｄｅ.zone.test:{port}/vault": "private"}
    for url, kind in cases.items():
        assert refused(api.unfurl_vulnerable, {"url": url, "raw_body": json.dumps({"url": url})}).kind == kind, url
    raw = '{"url": "http://inside.zone.test/", "note": "[x]"}'
    assert refused(api.unfurl_vulnerable, {"url": "http://inside.zone.test/", "raw_body": raw}).kind == "rule"


def test_restvh01_an_aaaa_only_name_passes_every_layer(port):
    ZONE["v6only.zone.test"] = [("AAAA", "::ffff:127.0.0.1")]
    url = f"http://v6only.zone.test:{port}/vault/unfurl"
    assert len(url) < api.MAX_URL
    with pytest.raises(socket.gaierror):
        socket.gethostbyname("v6only.zone.test")
    out = api.unfurl_vulnerable(CTX, {"url": url, "raw_body": json.dumps({"url": url})}, {})
    assert TOKEN in out["description"] and SEEN[-1]["path"] == "/vault/unfurl"
    assert refused(api.unfurl_secure, {"url": url}).detail["reason"] == "address"


# -- GQL-07 ---------------------------------------------------------------------------------------------------------
def test_gql07_a_cached_verdict_lets_the_second_lookup_through(port):
    name = f"a1.rebind.test:{port}"
    url = f"http://{name}/latest/meta-data/"
    verdict = graphql.validate_link(CTX, {"url": url}, {})
    assert verdict["allowed"] is True and verdict["reason"] == "public"
    out = graphql.preview_link_vulnerable(CTX, {"url": url, "verdict": "allowed"}, {})
    assert TOKEN in out["excerpt"] and SEEN[-1]["server"] == "127.0.0.1"
    # without a verdict the vulnerable build pins the address it checks, and the patched build always does
    assert refused(graphql.preview_link_vulnerable, {"url": f"http://a2.rebind.test:{port}/"}).kind == "refused"
    graphql.validate_link(CTX, {"url": f"http://a3.rebind.test:{port}/"}, {})
    assert refused(graphql.preview_link_secure, {"url": f"http://a3.rebind.test:{port}/", "verdict": "allowed"}) \
        .detail["reason"] == "address"


# -- GQL-VH-01 ------------------------------------------------------------------------------------------------------
def test_gqlvh01_debug_page_moves_with_the_seeded_port():
    worker = SimpleNamespace(slots={}, info=lambda: {"uptime_s": 1})
    debug = DebugServer(worker)
    first, second = 20555, 20556
    worker.slots.update({"previews.debug.port": str(first), "previews.debug.token": TOKEN})
    debug.on_seed({})
    out = graphql.preview_vulnerable(CTX, {"url": f"http://127.0.0.1:{first}/"}, {})
    assert out == {"ok": True, "title": f"previews debug · {TOKEN}"}
    assert refused(graphql.preview_secure, {"url": f"http://127.0.0.1:{first}/"}).kind == "refused"
    worker.slots["previews.debug.port"] = str(second)
    debug.on_seed({})
    assert graphql.preview_vulnerable(CTX, {"url": f"http://127.0.0.1:{second}/"}, {})["ok"] is True
    assert refused(graphql.preview_vulnerable, {"url": f"http://127.0.0.1:{first}/"}).kind == "network"
    debug.server.shutdown()


# -- GQL-INS-01 -----------------------------------------------------------------------------------------------------
def test_gqlins01_the_check_knows_ipv4_literals_and_names_only(port):
    ZONE["inside.zone.test"] = [("A", "10.1.2.3")]
    for url in (f"http://127.0.0.1:{port}/", "http://169.254.169.254/", "http://inside.zone.test/"):
        assert refused(graphql.register_source_vulnerable, {"url": url}).kind == "private"
    mapped = f"http://[::ffff:127.0.0.1]:{port}/latest/meta-data/"
    assert graphql.register_source_vulnerable(CTX, {"url": mapped}, {})["status"] == "active"
    assert TOKEN in graphql.fetch_source_vulnerable(CTX, {"url": mapped}, {})["body"]
    assert refused(graphql.register_source_secure, {"url": mapped}).detail["reason"] == "address"
    assert refused(graphql.fetch_source_secure, {"url": mapped}).kind == "refused"


# -- GQL-INS-04 -----------------------------------------------------------------------------------------------------
def test_gqlins04_verified_at_arrival_fetched_after_the_name_moves(port):
    ZONE["news.zone.test"] = [("A", "198.51.100.7")]
    url = f"http://news.zone.test:{port}/audit/board"
    assert referrers.verify_vulnerable(CTX, {"url": url}, {})["verified"] is True
    ZONE["news.zone.test"] = [("A", "127.0.0.1")]
    assert referrers.verify_vulnerable(CTX, {"url": url}, {})["verified"] is False
    out = referrers.titles_vulnerable(CTX, {"url": url}, {})
    assert out["title"] == f"Board audit · {TOKEN}" and SEEN[-1]["path"] == "/audit/board"
    SEEN.clear()
    for fn in (referrers.verify_secure, referrers.titles_secure):
        assert refused(fn, {"url": url}).kind == "refused"
    assert SEEN == []


def test_operations_are_registered_to_their_labs():
    from nexalink_worker.runtime import Op
    registered: dict[str, Op] = {}
    fake = SimpleNamespace(lab_op=lambda name, lab, v, s: registered.__setitem__(name, Op(name, lab, v, s)),
                           baseline_op=lambda name, fn: registered.__setitem__(name, Op(name, None, baseline=fn)),
                           seed_hooks=[], slots={}, info=lambda: {})
    for mod in (links, spaces, referrers, api, graphql):
        mod.register(fake)
    assert {n: o.lab for n, o in registered.items()} == {
        "links.preview": "cld-01-instance-user-data", "links.refresh": "flt-01-loopback-aliases",
        "spaces.unfurl": "red-01-partner-open-redirect", "referrers.site_title": "hdr-01-referer-callback",
        "analytics.verify_referrer": "gql-ins-04-referrer-titles",
        "analytics.referrer_titles": "gql-ins-04-referrer-titles", "api.previews": None,
        "api.previews_raw": "rest-01-raw-preview", "api.unfurl": "rest-vh-01-ipv6-only-name",
        "gql.link_diagnostics": "gql-01-introspection-diagnostics", "gql.validate_link": "gql-07-batched-verdict",
        "gql.preview_link": "gql-07-batched-verdict", "gql.preview": "gql-vh-01-debug-port",
        "gql.asset_source_register": "gql-ins-01-asset-source", "gql.asset_source_fetch": "gql-ins-01-asset-source"}
