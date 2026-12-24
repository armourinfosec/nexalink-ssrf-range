"""Engine behaviour the labs rely on, re-checked in the pinned Python worker image (PLAN §2.9, §8 "Engine
behaviour"). An engine update that changes one of these quirks fails here, loudly.

Run by ./nexalink test in the previews image with no network at all (loopback only), a resolver on 127.0.0.1 and
unprivileged low ports:

    docker run --rm --network none --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 ... \
        python -m pytest -q /opt/nexalink/lib/engine_tests/test_engine_python.py
"""
from __future__ import annotations

import ipaddress
import socket
import socketserver
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO

import pycurl
import pytest
import requests
import urllib3
from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSRecord

# -- loopback listeners ----------------------------------------------------------------------------------------------
SEEN: list[dict] = []


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        SEEN.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()), "body": body,
                     "server": self.server.server_address[0], "port": self.server.server_address[1]})
        if self.path.startswith("/redirect/"):
            code, _, target = self.path[len("/redirect/"):].partition("/")
            self.send_response(int(code))
            self.send_header("Location", urllib.parse.unquote(target))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        out = f"{self.command} {self.path} via {self.server.server_address[0]}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _go


class V6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    daemon_threads = True


class V4Server(ThreadingHTTPServer):
    daemon_threads = True


class RawCapture(socketserver.BaseRequestHandler):
    """A plain TCP listener that records the bytes it receives (gopher and dict targets)."""
    received: list[bytes] = []

    def handle(self):
        self.request.settimeout(2)
        data = b""
        try:
            while True:
                chunk = self.request.recv(4096)
                if not chunk:
                    break
                data += chunk
                if b"QUIT" in data:
                    break
                if data.startswith(b"CLIENT"):
                    self.request.sendall(b"-ERR unknown command\r\n")
        except OSError:
            pass
        RawCapture.received.append(data)
        try:
            self.request.sendall(b"+OK\r\n")
        except OSError:
            pass


class RawServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def hex_groups(addr: str) -> str:
    """dnslib parses only the hex form of an IPv6 address (Python prints IPv4-mapped ones as ::ffff:a.b.c.d)."""
    packed = ipaddress.IPv6Address(addr).packed
    return ":".join(f"{packed[i] << 8 | packed[i + 1]:x}" for i in range(0, 16, 2))


# -- an authoritative resolver on 127.0.0.1:53 (the container's only resolver) ------------------------------------
REBIND: dict[str, int] = {}


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        req = DNSRecord.parse(data)
        reply = req.reply()
        name = str(req.q.qname).rstrip(".").lower()
        qtype = QTYPE[req.q.qtype]
        if name == "aaaa-only.test":
            if qtype == "AAAA":
                reply.add_answer(RR(req.q.qname, QTYPE.AAAA, rdata=AAAA(hex_groups("::ffff:127.0.0.1")), ttl=0))
        elif name.endswith(".rebind.test") and qtype == "A":
            n = REBIND.get(name, 0)
            REBIND[name] = n + 1
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("127.0.0.2" if n == 0 else "127.0.0.1"), ttl=0))
        elif name == "public.test" and qtype == "A":
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("127.0.0.1"), ttl=0))
        elif name not in ("aaaa-only.test", "public.test") and not name.endswith(".rebind.test"):
            reply.header.rcode = RCODE.NXDOMAIN
        sock.sendto(reply.pack(), self.client_address)


@pytest.fixture(scope="session")
def servers():
    v4 = V4Server(("127.0.0.1", 0), Echo)
    port = v4.server_address[1]
    v6 = V6Server(("::1", port), Echo)
    raw = RawServer(("127.0.0.1", 0), RawCapture)
    dns = socketserver.ThreadingUDPServer(("127.0.0.1", 53), DNS)
    for s in (v4, v6, raw, dns):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield {"port": port, "raw": raw.server_address[1]}
    for s in (v4, v6, raw, dns):
        s.shutdown()


def via_requests(url, **kw):
    return requests.request(kw.pop("method", "GET"), url, timeout=3, **kw)


def via_urllib(url):
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=3) as r:
        return r.read().decode()


def via_curl(url, setup=None):
    buf = BytesIO()
    c = pycurl.Curl()
    c.setopt(pycurl.URL, url)
    c.setopt(pycurl.WRITEDATA, buf)
    c.setopt(pycurl.TIMEOUT, 3)
    c.setopt(pycurl.NOPROXY, "*")
    if setup:
        setup(c)
    try:
        c.perform()
        return buf.getvalue().decode("utf-8", "replace"), c.getinfo(pycurl.PRIMARY_IP)
    finally:
        c.close()


NUMERIC_FORMS = ["2130706433", "0177.0.0.1", "0x7f.0.0.1", "0x7f000001", "127.1", "017700000001"]


# -- address forms ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("form", NUMERIC_FORMS + ["0"])
def test_ipaddress_refuses_numeric_forms_that_getaddrinfo_accepts(form):
    with pytest.raises(ValueError):
        ipaddress.ip_address(form)
    resolved = {ai[4][0] for ai in socket.getaddrinfo(form, 80, socket.AF_INET, socket.SOCK_STREAM)}
    assert resolved == ({"0.0.0.0"} if form == "0" else {"127.0.0.1"})


@pytest.mark.parametrize("form", NUMERIC_FORMS)
def test_every_python_client_connects_to_numeric_forms(servers, form):
    url = f"http://{form}:{servers['port']}/numeric"
    assert via_requests(url).text.startswith("GET /numeric via 127.0.0.1")
    assert via_urllib(url).startswith("GET /numeric via 127.0.0.1")
    assert via_curl(url)[0].startswith("GET /numeric via 127.0.0.1")


@pytest.mark.parametrize("host", ["0", "0.0.0.0", "[::]"])
def test_unspecified_addresses_reach_loopback(servers, host):
    assert via_requests(f"http://{host}:{servers['port']}/zero").status_code == 200


def test_percent_encoded_host(servers):
    url = f"http://%31%32%37.0.0.1:{servers['port']}/pct"
    assert urllib.parse.urlsplit(url).hostname == "%31%32%37.0.0.1"
    assert via_requests(url).text.startswith("GET /pct via 127.0.0.1")
    assert via_urllib(url).startswith("GET /pct via 127.0.0.1")
    assert via_curl(url)[0].startswith("GET /pct via 127.0.0.1")


@pytest.mark.parametrize("host", ["127.0.0.1.", "127.0.0.1%2e"])
def test_trailing_dot_forms_are_names_for_the_resolver(servers, host):
    # Measured in the pinned image (differs from the plan's first probe, which had a resolver that answered them):
    # with the range's resolver (authoritative, no recursion) a trailing-dot address is a name and does not resolve,
    # so no lab relies on it.
    url = f"http://{host}:{servers['port']}/dot"
    with pytest.raises(pycurl.error):
        via_curl(url)
    with pytest.raises(Exception):
        via_requests(url)


@pytest.mark.parametrize("host", ["[::1]", "[0:0:0:0:0:0:0:1]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]"])
def test_ipv6_forms_connect_with_every_client(servers, host):
    url = f"http://{host}:{servers['port']}/v6"
    assert via_requests(url).status_code == 200
    assert via_urllib(url).startswith("GET /v6")
    assert via_curl(url)[0].startswith("GET /v6")


def test_ipaddress_classifies_mapped_addresses():
    assert ipaddress.ip_address("::ffff:127.0.0.1").is_loopback
    assert ipaddress.ip_address("::ffff:127.0.0.1").is_private
    assert ipaddress.ip_address("::ffff:a9fe:a9fe").is_link_local
    assert ipaddress.ip_address("::ffff:a9fe:a9fe").ipv4_mapped == ipaddress.ip_address("169.254.169.254")
    # the documentation block that plays the internet counts as private: the policy names it explicitly
    assert not ipaddress.ip_address("203.0.113.10").is_global


# -- parser differentials --------------------------------------------------------------------------------------------
def test_backslash_at_parser_differential(servers):
    url = f"http://127.0.0.1:{servers['port']}\\@allowed.example/"
    assert urllib.parse.urlsplit(url).hostname == "allowed.example"
    parsed = urllib3.util.parse_url(url)
    assert (parsed.host, parsed.port) == ("127.0.0.1", servers["port"])
    assert parsed.path == "/%5C@allowed.example/"
    assert via_requests(url).text.startswith("GET /%5C@allowed.example/ via 127.0.0.1")


def test_userinfo_before_the_host(servers):
    url = f"http://allowed.example@127.0.0.1:{servers['port']}/ui"
    assert via_requests(url).text.startswith("GET /ui via 127.0.0.1")
    assert via_curl(url)[0].startswith("GET /ui via 127.0.0.1")


@pytest.mark.parametrize("sep", ["#", "?"])
def test_fragment_and_query_at_signs_agree(sep):
    url = f"http://127.0.0.1:8081{sep}@allowed.example/"
    assert urllib.parse.urlsplit(url).hostname == "127.0.0.1"
    assert urllib3.util.parse_url(url).host == "127.0.0.1"


# -- libcurl protocols and schemes -------------------------------------------------------------------------------------
def test_libcurl_protocols():
    protocols = set(pycurl.version_info()[8])
    assert {"dict", "file", "ftp", "gopher", "http", "https"} <= protocols
    assert pycurl.version_info()[1].startswith("8.14.1")


def test_gopher_carries_raw_bytes(servers):
    RawCapture.received.clear()
    via_curl(f"gopher://127.0.0.1:{servers['raw']}/_SET%20nexalink.flags.ws.x%201%0D%0AQUIT%0D%0A")
    assert RawCapture.received[-1].startswith(b"SET nexalink.flags.ws.x 1\r\nQUIT\r\n")


def test_gopher_writes_a_complete_http_post(servers):
    body = '{"role":"platform_admin"}'
    raw = (f"POST /internal/promote HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
           f"Content-Length: {len(body)}\r\n\r\n{body}")
    SEEN.clear()
    try:
        via_curl(f"gopher://127.0.0.1:{servers['port']}/_" + urllib.parse.quote(raw, safe=""))
    except pycurl.error:
        pass
    assert SEEN[-1]["method"] == "POST" and SEEN[-1]["path"] == "/internal/promote"
    assert SEEN[-1]["body"] == body.encode()


def test_dict_sends_client_then_one_command(servers):
    RawCapture.received.clear()
    try:
        via_curl(f"dict://127.0.0.1:{servers['raw']}/SET:nexalink.flags.ws7.beta:1")
    except pycurl.error:
        pass
    data = RawCapture.received[-1]
    assert data.startswith(b"CLIENT libcurl 8.14.1\r\n")
    assert b"SET nexalink.flags.ws7.beta 1\r\n" in data


def test_scheme_case(servers):
    # libcurl compares schemes case-insensitively: FILE:// and GOPHER:// work, and an upper-case gopher URL carries
    # CR/LF too (measured in the pinned image; the plan's first probe saw it refused).
    assert via_curl("FiLe:///etc/hostname")[0]
    RawCapture.received.clear()
    try:
        via_curl(f"GOPHER://127.0.0.1:{servers['raw']}/_A%0D%0AQUIT%0D%0A")
    except pycurl.error:
        pass
    assert RawCapture.received[-1].startswith(b"A\r\nQUIT\r\n")


def redirect_url(servers, code, target):
    return f"http://127.0.0.1:{servers['port']}/redirect/{code}/" + urllib.parse.quote(target, safe="")


def test_libcurl_redirects_to_other_protocols(servers):
    gopher = f"gopher://127.0.0.1:{servers['raw']}/_SET%20x%201%0D%0AQUIT%0D%0A"

    def follow(c):
        c.setopt(pycurl.FOLLOWLOCATION, 1)

    def http_only(c):
        follow(c)
        c.setopt(pycurl.PROTOCOLS, pycurl.PROTO_HTTP | pycurl.PROTO_HTTPS)
        c.setopt(pycurl.REDIR_PROTOCOLS, pycurl.PROTO_ALL)

    def redir_all(c):
        follow(c)
        c.setopt(pycurl.REDIR_PROTOCOLS, pycurl.PROTO_ALL)

    for target in (gopher, "file:///etc/hostname", f"dict://127.0.0.1:{servers['raw']}/INFO"):
        with pytest.raises(pycurl.error):
            via_curl(redirect_url(servers, 302, target), follow)
        with pytest.raises(pycurl.error):
            via_curl(redirect_url(servers, 302, target), http_only)
    RawCapture.received.clear()
    try:
        via_curl(redirect_url(servers, 302, gopher), redir_all)
    except pycurl.error:
        pass
    assert RawCapture.received and RawCapture.received[-1].startswith(b"SET x 1\r\n")
    assert via_curl(redirect_url(servers, 302, "file:///etc/hostname"), redir_all)[0]


# -- requests redirects --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("code,method", [(302, "GET"), (303, "GET"), (307, "PUT"), (308, "PUT")])
def test_requests_redirect_methods(servers, code, method):
    SEEN.clear()
    target = f"http://127.0.0.1:{servers['port']}/landed"
    r = via_requests(redirect_url(servers, code, target), method="PUT", data=b"body",
                     headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"})
    assert r.status_code == 200
    landed = SEEN[-1]
    assert landed["method"] == method
    if method == "PUT":
        assert landed["body"] == b"body"
        assert landed["headers"].get("X-aws-ec2-metadata-token-ttl-seconds") == "21600"


def test_requests_drops_authorization_on_host_change(servers):
    SEEN.clear()
    target = f"http://[::1]:{servers['port']}/other-host"
    via_requests(redirect_url(servers, 307, target), headers={"Authorization": "Bearer x", "X-Custom": "kept"})
    assert "Authorization" not in SEEN[-1]["headers"]
    assert SEEN[-1]["headers"].get("X-Custom") == "kept"


def test_requests_refuses_a_redirect_to_gopher_and_urllib_to_file(servers):
    with pytest.raises(requests.exceptions.InvalidSchema):
        via_requests(redirect_url(servers, 302, f"gopher://127.0.0.1:{servers['raw']}/_x"))
    with pytest.raises(urllib.error.HTTPError):
        via_urllib(redirect_url(servers, 302, "file:///etc/hostname"))


def test_urllib_request_reads_files():
    assert via_urllib("file:///etc/hostname")


# -- resolution --------------------------------------------------------------------------------------------------------
def test_aaaa_only_name_fails_gethostbyname_but_requests_connects(servers):
    with pytest.raises(socket.gaierror):
        socket.gethostbyname("aaaa-only.test")
    families = {ai[4][0] for ai in socket.getaddrinfo("aaaa-only.test", 80, 0, socket.SOCK_STREAM)}
    assert families == {"::ffff:127.0.0.1"}
    assert via_requests(f"http://aaaa-only.test:{servers['port']}/mapped").text.startswith("GET /mapped")


def test_check_then_resolve_sees_two_answers(servers):
    name = "t1.rebind.test"
    first = socket.gethostbyname(name)
    assert first == "127.0.0.2"
    SEEN.clear()
    via_requests(f"http://{name}:{servers['port']}/second-lookup")
    assert SEEN[-1]["server"] == "127.0.0.1"


def test_real_names_do_not_resolve():
    with pytest.raises(socket.gaierror):
        socket.getaddrinfo("example.com", 80)


# -- parsers ---------------------------------------------------------------------------------------------------------
def test_feedparser_resolves_no_external_entity(servers):
    import feedparser
    SEEN.clear()
    doc = (f'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY ext SYSTEM "http://127.0.0.1:{servers["port"]}/xxe">'
           f'<!ENTITY file SYSTEM "file:///etc/hostname">]><rss version="2.0"><channel><title>&ext;&file;</title>'
           f'<item><title>x</title><enclosure url="http://127.0.0.1/e.mp3" type="audio/mpeg"/></item></channel></rss>')
    parsed = feedparser.parse(doc.encode())
    assert not SEEN, "feedparser made a request"
    assert open("/etc/hostname").read().strip() not in parsed.feed.get("title", "")
    assert parsed.entries[0].enclosures[0]["href"] == "http://127.0.0.1/e.mp3"


def test_graphql_scalar_paths_and_suggestions():
    from graphql import (GraphQLArgument, GraphQLField, GraphQLNonNull, GraphQLObjectType, GraphQLScalarType,
                         GraphQLSchema, GraphQLString, graphql_sync, parse, validate)
    from graphql.validation import NoSchemaIntrospectionCustomRule, specified_rules
    calls = []

    def value(v):
        calls.append("parse_value")
        return v

    def literal(node, _vars=None):
        calls.append("parse_literal")
        return node.value

    url = GraphQLScalarType("URL", parse_value=value, parse_literal=literal)
    query = GraphQLObjectType("Query", {"importSource": GraphQLField(
        GraphQLString, args={"location": GraphQLArgument(GraphQLNonNull(url))}, resolve=lambda *_a, **k: k["location"])})
    schema = GraphQLSchema(query)
    graphql_sync(schema, '{ importSource(location: "x") }')
    assert calls and set(calls) == {"parse_literal"}
    calls.clear()
    graphql_sync(schema, "query($u: URL!) { importSource(location: $u) }", variable_values={"u": "y"})
    assert calls and set(calls) == {"parse_value"}
    errors = validate(schema, parse("{ __schema { types { name } } }"),
                      [*specified_rules, NoSchemaIntrospectionCustomRule])
    assert errors
    errors = validate(schema, parse("{ importSourc }"), [*specified_rules, NoSchemaIntrospectionCustomRule])
    assert "Did you mean 'importSource'?" in errors[0].message


def test_lxml_hardened_parser_resolves_nothing(servers):
    from lxml import etree
    SEEN.clear()
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    doc = (f'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY ext SYSTEM "http://127.0.0.1:{servers["port"]}/xxe">]>'
           f'<r>&ext;</r>').encode()
    root = etree.fromstring(doc, parser)
    assert not SEEN, "lxml made a request"
    assert "".join(root.itertext()) in ("", "&ext;")   # the reference stays unresolved
