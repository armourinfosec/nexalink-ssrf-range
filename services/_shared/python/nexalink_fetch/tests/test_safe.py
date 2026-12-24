"""nexalink_fetch: the destination policy, safe_fetch (R1–R9), the vulnerable-code clients and the policy proxy.

Runs in the previews image with no network at all, a resolver of its own on 127.0.0.1:53 and unprivileged low ports
(`./nexalink test`, suite "Shared request library: Python"):

    docker run --rm --network none --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 \
        -v services/_shared/policy.json:/opt/nexalink/policy.json:ro ... \
        python -m pytest -q /opt/nexalink/lib/nexalink_fetch/tests/test_safe.py

The real policy refuses every loopback address, so the fetch tests use a policy that allows 127.0.0.0/8 except
127.0.0.1 ("internal"), with listeners on 127.0.0.1, 127.0.0.2 and 127.0.0.3. The real policy is tested on its own.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import socketserver
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pycurl
import pytest
from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSRecord

from nexalink_fetch import clients, policy as policy_mod, safe
from nexalink_fetch.policy import Policy, unwrap
from nexalink_fetch.proxy import BLOCKED_PAGE, PolicyProxy
from nexalink_fetch.safe import USER_MESSAGE, FetchRefused, check_url, safe_fetch
from nexalink_worker.recorder import Recorder


def _policy_file() -> str:
    for candidate in policy_mod._CANDIDATES:
        if candidate and os.path.isfile(candidate):
            return candidate
    raise AssertionError("policy.json is not installed")


def _test_policy(**overrides) -> Policy:
    with open(_policy_file(), encoding="utf-8") as fh:
        data = json.load(fh)
    data.update({"allow_networks": ["127.0.0.0/8"], "deny_addresses": ["127.0.0.1"], "connect_timeout_s": 2,
                 "total_timeout_s": 4, "max_bytes": 4096})
    data.update(overrides)
    return Policy.from_dict(data)


POL = _test_policy()

# -- listeners on several loopback addresses --------------------------------------------------------------------------
SEEN: list[dict] = []


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", ctype="text/plain", extra=(), length=True):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in extra:
            self.send_header(k, v)
        if length:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _go(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        addr, port = self.server.server_address[:2]
        SEEN.append({"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                     "body": body, "server": addr, "port": port})
        parts = self.path.split("/")
        if self.path.startswith("/redirect/"):          # /redirect/<code>/<quoted target>
            return self._send(int(parts[2]), extra=[("Location", urllib.parse.unquote("/".join(parts[3:])))])
        if self.path.startswith("/hop/"):               # /hop/<n>: n more redirects, then 200
            n = int(parts[2])
            if n > 0:
                return self._send(302, extra=[("Location", f"/hop/{n - 1}")])
            return self._send(200, b"end of the chain")
        if self.path.startswith("/big/"):
            return self._send(200, b"a" * int(parts[2]))
        if self.path.startswith("/stream/"):           # no Content-Length: the body ends when the connection closes
            return self._send(200, b"b" * int(parts[2]), length=False)
        if self.path.startswith("/ctype/"):
            return self._send(200, b"typed", ctype=urllib.parse.unquote(parts[2]))
        if self.path.startswith("/status/"):
            return self._send(int(parts[2]), b"status page")
        if self.path.startswith("/slow/"):
            time.sleep(float(parts[2]))
            return self._send(200, b"late")
        out = f"{self.command} {self.path} via {addr}:{port}".encode() + (b" body=" + body if body else b"")
        return self._send(200, out)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _go


class V4Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def hex_groups(addr: str) -> str:
    """dnslib parses only the hex form of an IPv6 address (Python prints IPv4-mapped ones as ::ffff:a.b.c.d)."""
    packed = ipaddress.IPv6Address(addr).packed
    return ":".join(f"{packed[i] << 8 | packed[i + 1]:x}" for i in range(0, 16, 2))


# -- an authoritative resolver on 127.0.0.1:53 (the container's only resolver) ------------------------------------
ZONE = {
    "ok.test": {"A": ["127.0.0.2"]},
    "ok3.test": {"A": ["127.0.0.3"]},
    "internal.test": {"A": ["127.0.0.1"]},
    "mixed.test": {"A": ["127.0.0.2", "127.0.0.1"]},
    "dual.test": {"A": ["127.0.0.2"], "AAAA": ["::1"]},
    "mapped.test": {"AAAA": ["::ffff:127.0.0.1"]},           # AAAA only, IPv4-mapped internal address
    "mapped-ok.test": {"AAAA": ["::ffff:127.0.0.2"]},        # AAAA only, IPv4-mapped allowed address
    "v6.test": {"AAAA": ["::1"]},
    "nat64.test": {"AAAA": ["64:ff9b::7f00:2"]},             # NAT64 form of the allowed 127.0.0.2
    "metadata.test": {"A": ["169.254.169.254"]},
}
QUERIES: dict[str, int] = {}


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        req = DNSRecord.parse(data)
        reply = req.reply()
        name = str(req.q.qname).rstrip(".").lower()
        qtype = QTYPE[req.q.qtype]
        QUERIES[f"{name}/{qtype}"] = QUERIES.get(f"{name}/{qtype}", 0) + 1
        if name.endswith(".rebind.test"):
            if qtype == "A":   # first answer allowed, every later answer the internal address
                first = QUERIES[f"{name}/A"] == 1
                reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("127.0.0.2" if first else "127.0.0.1"), ttl=0))
        elif name in ZONE:
            for value in ZONE[name].get(qtype, []):
                rdata = A(value) if qtype == "A" else AAAA(hex_groups(value))
                reply.add_answer(RR(req.q.qname, getattr(QTYPE, qtype), rdata=rdata, ttl=0))
        else:
            reply.header.rcode = RCODE.NXDOMAIN
        sock.sendto(reply.pack(), self.client_address)


@pytest.fixture(scope="session", autouse=True)
def servers():
    made = [V4Server((addr, port), Site) for addr, port in
            [("127.0.0.1", 80), ("127.0.0.2", 80), ("127.0.0.3", 80), ("127.0.0.2", 8080), ("127.0.0.2", 81)]]
    made.append(socketserver.ThreadingUDPServer(("127.0.0.1", 53), DNS))
    for s in made:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield
    for s in made:
        s.shutdown()


@pytest.fixture(autouse=True)
def clean():
    SEEN.clear()
    yield


def hits(server: str) -> list[dict]:
    return [s for s in SEEN if s["server"] == server]


def refused(url: str, reason: str, pol: Policy = POL, **kw) -> FetchRefused:
    with pytest.raises(FetchRefused) as info:
        safe_fetch(url, policy=pol, **kw)
    exc = info.value
    assert exc.reason == reason, (url, exc.reason, exc.detail)
    assert str(exc) == USER_MESSAGE                       # R8: one message, whatever the reason
    return exc


# == the real policy ===============================================================================================
REAL = policy_mod.load(_policy_file(), inet_net="203.0.113")


@pytest.mark.parametrize("address", ["203.0.113.10", "203.0.113.1", "203.0.113.254", "::ffff:203.0.113.10",
                                     "::ffff:cb00:710a"])
def test_real_policy_allows_the_simulated_internet(address):
    assert REAL.allows_address(address)


@pytest.mark.parametrize("address", [
    "203.0.113.40", "203.0.113.101", "203.0.113.104", "203.0.113.107",            # corpsim and the workers
    "127.0.0.1", "127.0.0.2", "127.255.255.254", "0.0.0.0", "0.1.2.3",              # loopback, "this network"
    "10.0.0.1", "10.77.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.1",         # RFC 1918
    "169.254.169.254", "169.254.0.1", "100.64.0.1", "100.127.255.254",              # link-local, CGNAT
    "192.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.10",                        # special-purpose, other TEST-NETs
    "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",                 # multicast, reserved, broadcast
    "8.8.8.8", "1.1.1.1",                                                             # the real internet
    "::", "::1", "fe80::1", "fd00::1", "fc00::1", "ff02::1", "2001:db8::1", "2606:4700::1111",
    "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
    "::127.0.0.1", "::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "2002:a9fe:a9fe::",
    "2001:0:4136:e378:8000:63bf:80ff:fffe", "2001:0:4136:e378:8000:63bf:5601:5601",
    "64:ff9b::cb00:710a", "2002:cb00:710a::", "::cb00:710a",                       # IPv6 forms of an allowed address
    "fe80::1%eth0", "not-an-address", "",
])
def test_real_policy_refuses_everything_else(address):
    assert not REAL.allows_address(address)


def test_real_policy_values():
    assert REAL.schemes == ("http", "https") and REAL.ports == (80, 443, 8080)
    assert REAL.max_redirects == 3 and REAL.connect_timeout_s == 5 and REAL.total_timeout_s == 10
    assert REAL.max_bytes == 2 * 1024 * 1024
    assert set(REAL.content_types) == {"image", "feed", "json", "csv", "calendar", "html", "document", "generic"}
    assert REAL.allows_content_type("image", "image/png") and not REAL.allows_content_type("image", "text/html")
    assert REAL.allows_content_type("feed", "application/rss+xml; charset=utf-8")
    assert REAL.allows_content_type("json", "application/json") and not REAL.allows_content_type("json", "text/html")
    assert REAL.allows_content_type("generic", "anything/at-all") and REAL.allows_content_type("document", "")


def test_inet_net_comes_from_the_environment(monkeypatch):
    other = policy_mod.load(_policy_file(), inet_net="198.51.100")
    assert other.allows_address("198.51.100.10") and not other.allows_address("198.51.100.40")
    assert not other.allows_address("203.0.113.10")
    monkeypatch.setenv("INET_NET", "192.0.2")
    env = Policy.from_dict({"allow_networks": ["${INET_NET}.0/24"], "deny_addresses": ["${INET_NET}.40"]})
    assert env.allows_address("192.0.2.10") and not env.allows_address("192.0.2.40")
    monkeypatch.delenv("INET_NET")
    default = Policy.from_dict({"allow_networks": ["${INET_NET}.0/24"]})
    assert default.allows_address("203.0.113.10")


def test_the_installed_policy_is_the_default():
    assert policy_mod.load().allow_networks == policy_mod.load(_policy_file()).allow_networks


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://127.0.0.2/", "http://169.254.169.254/latest/meta-data/",
                                 "http://[::ffff:169.254.169.254]/", "http://[fd00:ec2::254]/", "http://10.0.0.1/",
                                 "http://metadata.test/", "http://ok.test/"])
def test_real_policy_refuses_internal_destinations_before_connecting(url):
    refused(url, "address", REAL)
    assert SEEN == []


def test_real_policy_checks_a_simulated_internet_address():
    parts, ip = check_url("http://203.0.113.10:8080/feed.xml", REAL)
    assert ip == "203.0.113.10" and parts.port == 8080 and parts.path == "/feed.xml"
    with pytest.raises(FetchRefused) as info:
        check_url("http://203.0.113.10:6379/", REAL)
    assert info.value.reason == "port"


@pytest.mark.parametrize("address,inner", [
    ("::ffff:127.0.0.1", "127.0.0.1"), ("::127.0.0.1", "127.0.0.1"), ("64:ff9b::7f00:1", "127.0.0.1"),
    ("2002:7f00:1::", "127.0.0.1"), ("2002:a9fe:a9fe:1234::1", "169.254.169.254"),
    ("2001:0:4136:e378:8000:63bf:80ff:fffe", "127.0.0.1"), ("10.1.2.3", "10.1.2.3"), ("::1", "::1"), ("::", "::"),
    ("fe80::1%eth0", "fe80::1"),
])
def test_unwrap_every_embedding(address, inner):
    assert str(unwrap(address)) == inner


def test_unwrap_refuses_garbage():
    assert unwrap("example.com") is None and unwrap("127.1") is None and unwrap("") is None


# == R1: one strict parser ========================================================================================
@pytest.mark.parametrize("url,reason", [
    ("http://user:pass@ok.test/", "userinfo"), ("http://ok.test@127.0.0.1/", "userinfo"),
    ("http://@ok.test/", "userinfo"), ("http://ok.test%40127.0.0.1/", "host"),
    ("http://ok.test\\@127.0.0.1/", "parse"), ("http:\\\\ok.test\\", "parse"), ("http://ok.test\\evil/", "parse"),
    ("http://ok.test/\r\nX-Injected: 1", "parse"), ("http://ok.test/%0d%0a", None), ("http://ok.test/a b", "parse"),
    ("http://ok.test/\t", "parse"), (" http://ok.test/", "parse"), ("http://ok.test/\x00", "parse"),
    ("http://ok.test/\x7f", "parse"), ("http://ök.test/", "parse"), ("http://127。0。0。1/", "parse"),
    ("http:///path", "host"), ("http://:80/", "host"), ("http://", "host"), ("http://?x", "host"),
    ("http://%31%32%37.0.0.1/", "host"), ("http://%6f%6b.test/", "host"),
    ("http://2130706433/", "host"), ("http://0177.0.0.1/", "host"), ("http://0x7f.0.0.1/", "host"),
    ("http://0x7f000001/", "host"), ("http://127.1/", "host"), ("http://017700000001/", "host"),
    ("http://0/", "host"), ("http://127.0.0.01/", "host"), ("http://127.0.0.256/", "host"),
    ("http://1.2.3.4.5/", "host"), ("http://127.0.0.1.nip.io.1/", "host"),
    ("http://ok.test./", "host"), ("http://127.0.0.2./", "host"), ("http://ok..test/", "host"),
    ("http://-ok.test/", "host"), ("http://ok_test/", "host"), ("http://ok.test:80:80/", "port"),
    ("http://[::1/", "parse"), ("http://[::1%25eth0]/", "host"), ("http://[fe80::1%eth0]/", "host"),
    ("http://[not-v6]/", "host"), ("http://[127.0.0.2]/", "host"), ("http://[::1]x/", "port"),
    ("http://ok.test:81/", "port"), ("http://ok.test:22/", "port"), ("http://ok.test:0/", "port"),
    ("http://ok.test:99999/", "port"), ("http://ok.test:+80/", "port"), ("http://ok.test:80a/", "port"),
    ("http://ok.test:/", "port"), ("http://ok.test: 80/", "parse"), ("http://ok.test:0080/", "port"),
    ("file:///etc/passwd", "scheme"), ("file:/etc/passwd", "scheme"), ("FILE:///etc/passwd", "scheme"),
    ("gopher://ok.test:80/_GET%20/", "scheme"), ("GOPHER://ok.test/_x", "scheme"), ("dict://ok.test:80/info", "scheme"),
    ("ftp://ok.test/", "scheme"), ("ldap://ok.test/", "scheme"), ("tftp://ok.test/x", "scheme"),
    ("jar:http://ok.test/a.jar!/", "scheme"), ("data:text/plain,hi", "scheme"), ("javascript:alert(1)", "scheme"),
    ("netdoc:///etc/passwd", "scheme"), ("ws://ok.test/", "scheme"), ("//ok.test/", "parse"), ("ok.test", "parse"),
    ("", "parse"), ("http://ok.test/" + "a" * 2100, "parse"),
])
def test_r1_refuses_ambiguous_and_foreign_urls(url, reason):
    if reason is None:           # percent-encoded CR/LF in the path is data, sent as it is
        assert safe_fetch(url, policy=POL).status == 200
        assert hits("127.0.0.2")[0]["path"].lower() == "/%0d%0a"   # still encoded (requests upper-cases it)
        return
    refused(url, reason)
    assert SEEN == []


def test_r1_the_request_is_built_from_the_parsed_parts():
    result = safe_fetch("HTTP://OK.TEST/a/b?x=1&y=%2F#fragment", policy=POL)
    seen = hits("127.0.0.2")[0]
    assert seen["path"] == "/a/b?x=1&y=%2F"                 # no fragment, the query kept as it was
    assert seen["headers"]["host"] == "ok.test"              # lower-cased, default port left out
    assert result.url == "http://ok.test/a/b?x=1&y=%2F" and result.connected == "127.0.0.2"


def test_r1_ports_in_the_policy_are_allowed():
    result = safe_fetch("http://ok.test:8080/p", policy=POL)
    assert result.status == 200 and result.text.startswith("GET /p via 127.0.0.2:8080")
    assert SEEN[0]["headers"]["host"] == "ok.test:8080"
    assert safe_fetch("http://127.0.0.2/literal", policy=POL).text.startswith("GET /literal via 127.0.0.2:80")
    assert safe_fetch("http://[::ffff:127.0.0.2]/mapped", policy=POL).text.startswith("GET /mapped via 127.0.0.2")


def test_r1_methods_and_headers():
    refused("http://ok.test/", "parse", method="GET /x HTTP/1.1\r\n")
    refused("http://ok.test/", "parse", headers={"X-A": "1\r\nX-B: 2"})
    refused("http://ok.test/", "parse", headers={"X-A\r\nX-B": "2"})
    assert SEEN == []


# == R2, R3: resolve once, refuse when any address is denied ============================================================
@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://0.0.0.0/", "http://[::]/", "http://[::1]/", "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:7f00:1]/", "http://[::127.0.0.1]/", "http://[0:0:0:0:0:ffff:127.0.0.1]/",
    "http://[64:ff9b::7f00:1]/", "http://[2002:7f00:1::]/", "http://[2001:0:4136:e378:8000:63bf:80ff:fffe]/",
    "http://[64:ff9b::7f00:2]/", "http://[::7f00:2]/", "http://[2002:7f00:2::]/",            # wrap an allowed one
    "http://internal.test/", "http://mixed.test/", "http://dual.test/", "http://mapped.test/", "http://v6.test/",
    "http://nat64.test/", "http://metadata.test/", "http://169.254.169.254/",
])
def test_r2_r3_internal_destinations_are_refused(url):
    refused(url, "address")
    assert SEEN == []                                        # nothing was contacted: not even the allowed address


def test_r2_unknown_names_are_refused():
    refused("http://nowhere.test/", "resolve")
    refused("http://localhost-but-not-resolvable/", "resolve")


def test_r2_an_aaaa_only_mapped_name_is_classified_and_pinned_as_ipv4():
    result = safe_fetch("http://mapped-ok.test/aaaa", policy=POL)
    assert result.connected == "127.0.0.2" and hits("127.0.0.2")[0]["headers"]["host"] == "mapped-ok.test"


def test_r4_dns_rebinding_cannot_change_the_connected_address():
    name = "first.rebind.test"
    result = safe_fetch(f"http://{name}/pinned", policy=POL)
    assert result.status == 200 and result.connected == "127.0.0.2"
    assert QUERIES[f"{name}/A"] == 1                        # one lookup, no second resolution anywhere
    assert [s["server"] for s in SEEN] == ["127.0.0.2"] and SEEN[0]["headers"]["host"] == name
    # the resolver now answers the internal address: a second lookup would have reached it
    again = {ai[4][0] for ai in socket.getaddrinfo(name, 80, socket.AF_INET, socket.SOCK_STREAM)}
    assert again == {"127.0.0.1"}
    refused(f"http://{name}/second-time", "address")        # and the next use is checked again (R9)
    assert hits("127.0.0.1") == []


def test_r4_a_redirect_to_a_rebinding_name_is_resolved_once_for_that_hop():
    name = "hop.rebind.test"
    target = urllib.parse.quote(f"http://{name}/after", safe="")
    result = safe_fetch(f"http://ok.test/redirect/302/{target}", policy=POL)
    assert result.connected == "127.0.0.2" and QUERIES[f"{name}/A"] == 1 and hits("127.0.0.1") == []


def test_check_url_validates_without_fetching():
    parts, ip = check_url("http://ok.test:8080/save?x=1", POL)
    assert (parts.scheme, parts.host, parts.port, parts.path, parts.query, ip) == \
        ("http", "ok.test", 8080, "/save", "x=1", "127.0.0.2")
    assert SEEN == []
    for url, reason in [("http://internal.test/", "address"), ("file:///etc/passwd", "scheme"),
                        ("http://2130706433/", "host")]:
        with pytest.raises(FetchRefused) as info:
            check_url(url, POL)
        assert info.value.reason == reason


# == R6: redirects by hand ==========================================================================================
def _redirect(code: int, target: str, host: str = "ok.test") -> str:
    return f"http://{host}/redirect/{code}/" + urllib.parse.quote(target, safe="")


@pytest.mark.parametrize("target,reason", [
    ("http://127.0.0.1/", "address"), ("http://internal.test/", "address"), ("http://[::1]/", "address"),
    ("http://[::ffff:127.0.0.1]/", "address"), ("http://169.254.169.254/latest/meta-data/", "address"),
    ("http://mapped.test/", "address"), ("http://2130706433/", "host"), ("http://0x7f.1/", "host"),
    ("file:///etc/passwd", "scheme"), ("gopher://ok.test:80/_x", "scheme"), ("dict://ok.test:80/x", "scheme"),
    ("ftp://ok.test/", "scheme"), ("http://ok.test:22/", "port"), ("http://user@ok.test/", "userinfo"),
    ("http://ok.test\\@127.0.0.1/", "parse"),
])
@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_r6_every_redirect_hop_is_checked(target, reason, code):
    refused(_redirect(code, target), reason)
    assert [s["server"] for s in SEEN] == ["127.0.0.2"]      # only the first, allowed hop was contacted


def test_r6_relative_and_cross_host_redirects_are_followed():
    result = safe_fetch(_redirect(302, "/final"), policy=POL)
    assert result.status == 200 and result.redirects == ["http://ok.test/final"]
    result = safe_fetch(_redirect(301, "http://ok3.test/other"), policy=POL)
    assert result.connected == "127.0.0.3" and result.url == "http://ok3.test/other"


def test_r6_at_most_max_redirects():
    result = safe_fetch("http://ok.test/hop/3", policy=POL)
    assert result.status == 200 and len(result.redirects) == 3
    SEEN.clear()
    refused("http://ok.test/hop/4", "redirect")
    assert len(SEEN) == 4                                    # the fourth Location is never requested
    refused("http://ok.test/hop/1", "redirect", _test_policy(max_redirects=0))


def test_r6_redirects_are_not_followed_when_asked():
    result = safe_fetch(_redirect(302, "http://127.0.0.1/"), policy=POL, follow_redirects=False)
    assert result.status == 302 and result.headers["Location"] == "http://127.0.0.1/" and hits("127.0.0.1") == []


@pytest.mark.parametrize("code,method,expect_method,keeps_body", [
    (303, "POST", "GET", False), (303, "PUT", "GET", False), (302, "POST", "GET", False), (301, "POST", "GET", False),
    (307, "POST", "POST", True), (308, "POST", "POST", True), (302, "PUT", "PUT", True),
])
def test_r6_method_changes_like_a_browser(code, method, expect_method, keeps_body):
    safe_fetch(_redirect(code, "/landed"), method=method, body="secret=1",
               headers={"Content-Type": "application/x-www-form-urlencoded"}, policy=POL)
    last = SEEN[-1]
    assert last["path"] == "/landed" and last["method"] == expect_method
    assert (last["body"] == b"secret=1") is keeps_body
    assert ("content-type" in last["headers"]) is keeps_body


CREDENTIALS = {"Authorization": "Bearer abc", "Cookie": "session=xyz", "X-Api-Key": "k-123",
               "Proxy-Authorization": "Basic eA==", "Accept": "application/json", "User-Agent": "NexaLink-test"}


def test_r6_credentials_and_custom_headers_are_dropped_when_the_origin_changes():
    safe_fetch(_redirect(302, "http://ok3.test/elsewhere"), headers=CREDENTIALS, policy=POL)
    first, second = SEEN
    assert first["headers"]["authorization"] == "Bearer abc" and first["headers"]["x-api-key"] == "k-123"
    assert "proxy-authorization" not in first["headers"]   # hop-by-hop, never forwarded
    for name in ("authorization", "cookie", "x-api-key", "proxy-authorization"):
        assert name not in second["headers"]
    assert second["headers"]["accept"] == "application/json" and second["headers"]["user-agent"] == "NexaLink-test"
    assert second["headers"]["host"] == "ok3.test"


@pytest.mark.parametrize("target", ["http://ok.test:8080/port", "http://127.0.0.2/same-ip", "https://ok.test/scheme"])
def test_r6_a_different_port_scheme_or_host_spelling_is_a_new_origin(target):
    try:
        safe_fetch(_redirect(307, target), headers=CREDENTIALS, policy=POL)
    except FetchRefused as exc:                 # no TLS listener: the https hop fails, after the headers were decided
        assert target.startswith("https") and exc.reason == "network"
    for seen in SEEN[1:]:
        assert "authorization" not in seen["headers"] and "cookie" not in seen["headers"]


def test_r6_same_origin_redirects_keep_the_headers():
    safe_fetch(_redirect(302, "/same"), headers=CREDENTIALS, policy=POL)
    assert SEEN[1]["headers"]["authorization"] == "Bearer abc" and SEEN[1]["headers"]["cookie"] == "session=xyz"


# == R7: limits ======================================================================================================
def test_r7_the_body_is_capped():
    assert len(safe_fetch("http://ok.test/big/4096", policy=POL).body) == 4096
    refused("http://ok.test/big/4097", "limit")
    refused("http://ok.test/stream/9000", "limit")           # no Content-Length: counted while streaming
    assert len(safe_fetch("http://ok.test/stream/100", policy=POL).body) == 100


@pytest.mark.parametrize("purpose,ctype,ok", [
    ("image", "image/png", True), ("image", "image/svg+xml", True), ("image", "text/html", False),
    ("image", "application/octet-stream", False), ("feed", "application/rss+xml; charset=utf-8", True),
    ("feed", "text/html", False), ("json", "application/json", True), ("json", "text/plain", False),
    ("csv", "text/csv", True), ("csv", "image/png", False), ("calendar", "text/calendar", True),
    ("html", "text/html; charset=utf-8", True), ("html", "application/json", False),
    ("generic", "application/x-anything", True), ("document", "font/woff2", True),
])
def test_r7_content_type_per_purpose(purpose, ctype, ok):
    url = "http://ok.test/ctype/" + urllib.parse.quote(ctype, safe="")
    if ok:
        assert safe_fetch(url, purpose=purpose, policy=POL).body == b"typed"
    else:
        refused(url, "type", purpose=purpose)


def test_r7_timeouts():
    started = time.monotonic()
    refused("http://ok.test/slow/3", "limit", _test_policy(total_timeout_s=1, connect_timeout_s=1))
    assert time.monotonic() - started < 2.5


def test_r7_connection_failures_are_network():
    refused("http://127.0.0.4/", "network")                  # allowed address, nothing listening
    refused("https://ok.test/", "network")                   # https is allowed, but there is no TLS listener


def test_statuses_are_returned_and_require_ok_refuses():
    result = safe_fetch("http://ok.test/status/404", policy=POL)
    assert result.status == 404 and not result.ok
    with pytest.raises(FetchRefused) as info:
        result.require_ok()
    assert info.value.reason == "status" and str(info.value) == USER_MESSAGE
    assert safe_fetch("http://ok.test/x", policy=POL).require_ok().ok


# == R8 ================================================================================================================
def test_r8_unknown_reasons_become_network_and_the_message_never_changes():
    exc = FetchRefused("something-else", "detail for the logs")
    assert exc.reason == "network" and str(exc) == USER_MESSAGE and exc.args == (USER_MESSAGE,)
    assert set(safe.REASONS) == {"scheme", "parse", "userinfo", "host", "resolve", "address", "port", "redirect",
                                 "limit", "type", "network", "status"}


# == recording (the validator's evidence) ============================================================================
def test_fetches_and_refusals_are_recorded():
    rec = Recorder()
    with rec.active():
        safe_fetch("http://ok.test/recorded", policy=POL)
        with pytest.raises(FetchRefused):
            safe_fetch("http://internal.test/", policy=POL)
    connected = [f for f in rec.fetches if f.get("client") == "urllib3"]
    assert connected and connected[0]["connected"] == "127.0.0.2" and connected[0]["host"] == "ok.test"
    refusals = [f for f in rec.fetches if f.get("client") == "safe_fetch"]
    assert refusals and refusals[0]["refused"] == "address" and refusals[0]["connected"] is None
    assert "127.0.0.1" not in {f.get("connected") for f in rec.fetches}


# == the policy proxy (server-side Chromium) =========================================================================
def _via_proxy(port: int, method: str, target: str, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, target, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def test_proxy_forwards_allowed_requests_and_refuses_the_rest():
    rec = Recorder()
    with rec.active():
        proxy = PolicyProxy(policy=POL).start()
    try:
        assert proxy.port and proxy.server_arg == f"--proxy-server=http://127.0.0.1:{proxy.port}"
        status, headers, body = _via_proxy(proxy.port, "GET", "http://ok.test/page")
        assert status == 200 and body.startswith(b"GET /page via 127.0.0.2:80")
        status, _, body = _via_proxy(proxy.port, "POST", "http://ok.test/form", body=b"a=1",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert status == 200 and body.endswith(b"body=a=1")
        for target in ("http://internal.test/", "http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/",
                       "http://2130706433/", "http://[::1]/", "file:///etc/passwd", "/relative-only"):
            status, headers, body = _via_proxy(proxy.port, "GET", target)
            assert status == 403 and body == BLOCKED_PAGE, target
        # redirects go back to the browser, which asks again for the next hop
        status, headers, _ = _via_proxy(proxy.port, "GET", _redirect(302, "http://127.0.0.1/"))
        assert status == 302 and headers["Location"] == "http://127.0.0.1/"
        status, _, _ = _via_proxy(proxy.port, "GET", "http://127.0.0.1/")
        assert status == 403
        status, _, _ = _via_proxy(proxy.port, "CONNECT", "ok.test:443")
        assert status == 405
        status, _, _ = _via_proxy(proxy.port, "GET", "http://ok.test/ws",
                                  headers={"Upgrade": "websocket", "Connection": "Upgrade"})
        assert status == 403
        status, _, _ = _via_proxy(proxy.port, "GET", "http://ok.test/big/9000")
        assert status == 403
    finally:
        proxy.stop()
    assert hits("127.0.0.1") == []
    assert [s["path"] for s in SEEN] == ["/page", "/form", _redirect(302, "http://127.0.0.1/")[len("http://ok.test"):],
                                         "/big/9000"]
    # recorded into the recorder of the job that started the proxy, from the proxy's own threads
    assert {f["connected"] for f in rec.fetches if f.get("client") == "urllib3"} == {"127.0.0.2"}
    assert {f["refused"] for f in rec.fetches if f.get("client") == "safe_fetch"} == {"address", "host", "limit"}
    assert [f["refused"] for f in rec.fetches if f.get("client") == "policy_proxy"] == ["scheme"] * 4
    assert len(proxy.fetched) == 3 and len(proxy.refused) == 11


def test_proxy_context_manager_stops():
    with PolicyProxy(policy=POL) as proxy:
        port = proxy.port
        assert _via_proxy(port, "GET", "http://ok.test/cm")[0] == 200
    with pytest.raises(OSError):
        _via_proxy(port, "GET", "http://ok.test/cm")


# == the clients vulnerable code uses (recorded, not policed) ======================================================
def test_protocol_mask():
    assert clients.protocol_mask(None) is None
    assert clients.protocol_mask("http,https") == pycurl.PROTO_HTTP | pycurl.PROTO_HTTPS
    assert clients.protocol_mask("HTTP, gopher") == pycurl.PROTO_HTTP | pycurl.PROTO_GOPHER
    assert clients.protocol_mask("all") == pycurl.PROTO_ALL
    with pytest.raises(ValueError):
        clients.protocol_mask("http,bogus")


def test_curl_fetch_reaches_what_it_is_given_and_records_it():
    rec = Recorder()
    with rec.active():
        result = clients.curl_fetch("http://127.0.0.1/curl")
    assert result.status == 200 and result.text.startswith("GET /curl via 127.0.0.1:80")
    assert (result.primary_ip, result.primary_port, result.error_code) == ("127.0.0.1", 80, 0)
    assert result.content_type == "text/plain" and result.effective_url == "http://127.0.0.1/curl"
    entry = [f for f in rec.fetches if f.get("client") == "pycurl"][0]
    assert entry["connected"] == "127.0.0.1" and entry["connected_port"] == 80 and entry["status"] == 200


def test_curl_fetch_redirects_and_protocols():
    first = clients.curl_fetch(_redirect(302, "http://127.0.0.1/inside"))
    assert first.status == 302 and first.headers["location"] == "http://127.0.0.1/inside"
    followed = clients.curl_fetch(_redirect(302, "http://127.0.0.1/inside"), follow=True)
    assert followed.status == 200 and followed.primary_ip == "127.0.0.1"
    assert followed.effective_url == "http://127.0.0.1/inside"
    blocked = clients.curl_fetch(_redirect(302, "gopher://127.0.0.1:80/_x"), follow=True, redir_protocols="http,https")
    assert blocked.error_code == pycurl.E_UNSUPPORTED_PROTOCOL
    local = clients.curl_fetch("file:///etc/hostname")
    assert local.error_code == 0 and local.body            # libcurl's default reads files
    refused_file = clients.curl_fetch("file:///etc/hostname", protocols="http,https")
    assert refused_file.error_code == pycurl.E_UNSUPPORTED_PROTOCOL and refused_file.body == b""


def test_curl_fetch_methods_body_and_cap():
    posted = clients.curl_fetch("http://127.0.0.2/post", method="POST", body=b"k=v",
                                headers={"X-Test": "1"})
    assert posted.text.endswith("body=k=v") and SEEN[-1]["headers"]["x-test"] == "1"
    assert clients.curl_fetch("http://127.0.0.2/put", method="PUT", body="z").text.startswith("PUT /put")
    head = clients.curl_fetch("http://127.0.0.2/head", method="HEAD")
    assert head.status == 200 and head.body == b""
    capped = clients.curl_fetch("http://127.0.0.2/big/10000", max_bytes=100)
    assert capped.truncated and len(capped.body) <= 100 and capped.error == ""
    down = clients.curl_fetch("http://127.0.0.4/")
    assert down.error_code == pycurl.E_COULDNT_CONNECT and down.status == 0


def test_urllib_fetch_keeps_the_default_handlers_and_records():
    rec = Recorder()
    with rec.active():
        page = clients.urllib_fetch("http://127.0.0.1/urllib")
        local = clients.urllib_fetch("file:///etc/hostname")
        missing = clients.urllib_fetch("http://127.0.0.2/status/404")
        down = clients.urllib_fetch("http://127.0.0.4/")
        followed = clients.urllib_fetch(_redirect(302, "http://127.0.0.1/after"))
    assert page.status == 200 and page.body.startswith(b"GET /urllib via 127.0.0.1")
    assert local.body and local.error == ""
    assert missing.status == 404 and missing.body == b"status page"
    assert down.status == 0 and down.error
    assert followed.status == 200 and followed.url == "http://127.0.0.1/after"
    clients_seen = {f.get("client") for f in rec.fetches}
    assert {"urllib", "http.client"} <= clients_seen
    assert "127.0.0.1" in {f.get("connected") for f in rec.fetches if f.get("client") == "http.client"}
