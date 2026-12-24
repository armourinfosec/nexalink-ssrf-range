"""The hooks service's lab operations, both builds of each, in the hooks image with no network at all:

    docker run --rm --network none ... nexalink-ssrf-range/hooks:1.0 python -m pytest -q /opt/nexalink/tests

Test sites listen on 127.0.0.1 ("internal": refused by the test policy and by the service's own checks), 127.0.0.2
and 127.0.0.3 ("public"), port 18080, and the real dispatcher console on 127.0.0.1:8001. Names resolve through a fake
getaddrinfo, which also plays a rebinding name (public on the first lookup, internal after) and a stored name that
was repointed after it was saved.
"""
from __future__ import annotations

import ipaddress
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
from worker import console, hooklib
from worker.ops import api, automations, graphql, notifications, soap, webhooks

PORT = 18080
INTERNAL = "127.0.0.1"
PUBLIC = "127.0.0.2"
OTHER = "127.0.0.3"
MARK = "internal-only-5c1e"
SECRET = "whsec-test-0042"
TOKEN = "imds-token-test-7731"
SEEN: list[dict] = []
OUT: list[str] = []
REAL_INTERNAL = hooklib.INTERNAL_NETWORKS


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

    def _handle(self):
        server = self.server.server_address[0]
        parts = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(parts.query))
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        SEEN.append({"server": server, "method": self.command, "path": self.path, "host": self.headers.get("Host"),
                     "headers": dict(self.headers.items()), "body": body})
        if parts.path == "/r307":
            return self._send(307, extra=[("Location", query.get("to", "/"))])
        if parts.path == "/slow":
            time.sleep(1.5)
            return self._send(404, b"not found")
        if parts.path == "/verify":
            return self._send(200, query.get("nexalink_challenge", "").encode(), "text/plain")
        if server == INTERNAL:
            if parts.path == "/latest/api/token":
                if self.command != "PUT" or not self.headers.get("X-aws-ec2-metadata-token-ttl-seconds"):
                    return self._send(400, b"", "text/plain")
                return self._send(200, TOKEN.encode(), "text/plain")
            if parts.path.startswith("/latest/meta-data/"):
                if self.headers.get("X-aws-ec2-metadata-token") != TOKEN:
                    return self._send(401, b"", "text/plain")
                return self._send(200, b"nexalink-hooks-svc", "text/plain")
            return self._send(200, f"<html><body><p>Relay key: <code>{MARK}</code></p></body></html>".encode())
        if parts.path.startswith("/latest/"):
            return self._send(404, b"not found", "text/plain")
        if parts.path == "/.well-known/openid-configuration":
            return self._send(200, json.dumps({"issuer": f"http://{self.headers.get('Host')}"}).encode(),
                              "application/json")
        return self._send(200, json.dumps({"received": True}).encode(), "application/json")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle


NAMES = {"pub.test": PUBLIC, "other.test": OTHER, "inside.test": INTERNAL, "moved.test": INTERNAL}
LOOKUPS: dict[str, int] = {}
_real_getaddrinfo = socket.getaddrinfo


def fake_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    name = str(host).lower()
    if name.endswith(".rebind.test"):
        count = LOOKUPS.get(name, 0)
        LOOKUPS[name] = count + 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC if count < 1 else INTERNAL, int(port or 0)))]
    if name in NAMES:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (NAMES[name], int(port or 0)))]
    try:
        socket.inet_pton(socket.AF_INET, name)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (name, int(port or 0)))]
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, name)
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (name, int(port or 0), 0, 0))]
    except OSError:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known") from None


@pytest.fixture(scope="module", autouse=True)
def network():
    servers = []
    for address in (INTERNAL, PUBLIC, OTHER):
        srv = ThreadingHTTPServer((address, PORT), Site)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    fake_worker = types.SimpleNamespace(slots={"hooks.console.delivery_signing_secret": SECRET},
                                        started_at=time.time())
    console_server = httpd.serve(console.build(fake_worker), INTERNAL, console.PORT)
    data = json.loads(open(next(c for c in policy_mod._CANDIDATES if c and __import__("os").path.isfile(c)),
                           encoding="utf-8").read())
    data.update({"allow_networks": ["127.0.0.0/8"], "deny_addresses": [INTERNAL], "ports": [80, 443, 8080, PORT],
                 "connect_timeout_s": 2, "total_timeout_s": 4})
    saved = policy_mod._cached
    policy_mod._cached = Policy.from_dict(data)
    # the service's own checks: in this test only 127.0.0.1 is internal (the real list is tested on its own)
    hooklib.INTERNAL_NETWORKS = (ipaddress.ip_network("127.0.0.1/32"),)
    socket.getaddrinfo = fake_getaddrinfo
    yield
    socket.getaddrinfo = _real_getaddrinfo
    hooklib.INTERNAL_NETWORKS = REAL_INTERNAL
    policy_mod._cached = saved
    for srv in servers + [console_server]:
        srv.shutdown()


@pytest.fixture(autouse=True)
def clear():
    SEEN.clear()
    OUT.clear()
    yield


CTX = types.SimpleNamespace(mode="vulnerable", secure=False,
                            slot=lambda name, default="": {"hooks.console.delivery_signing_secret": SECRET}.get(
                                name, default),
                            output=OUT.append)
ACTOR = {"workspace": "larkspur-logistics", "role": "owner"}


def run(fn, params):
    return fn(CTX, params, ACTOR)


def refused(fn, params):
    with pytest.raises(OpError) as exc:
        run(fn, params)
    assert exc.value.kind == "refused" and exc.value.message == "We couldn't fetch that URL."
    return exc.value


def internal_reached() -> bool:
    return any(s["server"] == INTERNAL for s in SEEN)


def public(path: str = "/hooks/in", host: str = PUBLIC) -> str:
    return f"http://{host}:{PORT}{path}"


# -- the service's own address classification -----------------------------------------------------------------------
def test_internal_address_unwraps_mapped_forms_and_keeps_the_internet_public(monkeypatch):
    monkeypatch.setattr(hooklib, "INTERNAL_NETWORKS", REAL_INTERNAL)
    for address in ("127.0.0.1", "10.1.2.3", "172.31.93.20", "192.168.1.1", "169.254.169.254", "100.64.0.1",
                    "::1", "::ffff:172.31.93.20", "::ffff:ac1f:5d14", "fd00::1", "0.0.0.0", "not-an-ip"):
        assert hooklib.internal_address(address), address
    for address in ("203.0.113.10", "198.51.100.7", "2001:db8::1"):
        assert not hooklib.internal_address(address), address


def test_resolve_public_refuses_any_internal_answer():
    assert hooklib.resolve_public("pub.test", PORT) == [PUBLIC]
    with pytest.raises(OpError) as exc:
        hooklib.resolve_public("inside.test", PORT)
    assert exc.value.kind == "refused"
    with pytest.raises(OpError) as exc:
        hooklib.resolve_public("nowhere.test", PORT)
    assert exc.value.kind == "resolve"


# -- the console ---------------------------------------------------------------------------------------------------
def test_console_shows_the_signing_secret_on_loopback():
    answer = hooklib.plain_request("GET", f"http://{INTERNAL}:{console.PORT}/")
    assert answer.status == 200 and f"Delivery signing secret: <code>{SECRET}</code>" in answer.text
    assert hooklib.plain_request("GET", f"http://{INTERNAL}:{console.PORT}/healthz").status == 200


# -- BAS-01 webhook test delivery ----------------------------------------------------------------------------------
def test_bas01_vulnerable_shows_the_console():
    out = run(webhooks.test_vulnerable, {"url": f"http://{INTERNAL}:{console.PORT}/"})
    assert out["status"] == 200 and SECRET in out["body"]


def test_bas01_secure_refuses_loopback():
    refused(webhooks.test_secure, {"url": f"http://{INTERNAL}:{console.PORT}/"})
    refused(webhooks.test_secure, {"url": f"http://localhost:{console.PORT}/"})


def test_bas01_benign_is_the_same():
    seen = [run(fn, {"url": public()}) for fn in (webhooks.test_vulnerable, webhooks.test_secure)]
    assert [(s["status"], s["body"]) for s in seen] == [(200, '{"received": true}')] * 2
    sent = json.loads(SEEN[-1]["body"])
    assert sent["type"] == "link.created" and sent["test"] is True
    assert SEEN[-1]["headers"]["X-NexaLink-Signature"].startswith("t=")


# -- CLD-03 automation action with method and headers --------------------------------------------------------------
def token_action(url):
    return {"method": "PUT", "url": url, "headers": "X-aws-ec2-metadata-token-ttl-seconds: 21600", "body": ""}


def test_cld03_vulnerable_sends_put_with_the_ttl_header():
    out = run(automations.action_test_vulnerable, token_action(f"http://{INTERNAL}:{PORT}/latest/api/token"))
    assert out["status"] == 200 and out["body"] == TOKEN
    out = run(automations.action_test_vulnerable,
              {"method": "GET", "url": f"http://{INTERNAL}:{PORT}/latest/meta-data/iam/security-credentials/",
               "headers": f"X-aws-ec2-metadata-token: {TOKEN}"})
    assert out["body"] == "nexalink-hooks-svc"


def test_cld03_secure_refuses_the_address_whatever_the_method():
    refused(automations.action_test_secure, token_action(f"http://{INTERNAL}:{PORT}/latest/api/token"))
    refused(automations.action_test_secure, {"method": "GET", "url": f"http://inside.test:{PORT}/"})
    assert not internal_reached()


def test_cld03_benign_is_the_same():
    params = {"method": "POST", "url": public(), "headers": "Content-Type: application/json", "body": '{"a": 1}'}
    seen = [run(fn, params)["body"] for fn in (automations.action_test_vulnerable, automations.action_test_secure)]
    assert seen == ['{"received": true}'] * 2 and SEEN[-1]["body"] == b'{"a": 1}'


# -- FLT-03 chat channel test, IPv4-only lookup that fails open -----------------------------------------------------
MAPPED = f"http://[::ffff:7f00:1]:{PORT}/support/tokens"


def test_flt03_the_quirk():
    assert socket.gethostbyname("::ffff:7f00:1") == "127.0.0.1"          # the address itself would be caught …
    with pytest.raises(OSError):
        socket.gethostbyname("[")                                        # … but the check looks up "["


def test_flt03_vulnerable_checks_ipv4_but_sends_to_the_mapped_literal():
    with pytest.raises(OpError) as exc:
        run(notifications.channel_test_vulnerable, {"webhook_url": f"http://{INTERNAL}:{PORT}/support/tokens"})
    assert exc.value.kind == "refused"
    out = run(notifications.channel_test_vulnerable, {"webhook_url": MAPPED})
    assert out["status"] == 200 and MARK in out["body"]


def test_flt03_secure_unwraps_the_mapped_address():
    refused(notifications.channel_test_secure, {"webhook_url": MAPPED})
    refused(notifications.channel_test_secure, {"webhook_url": f"http://{INTERNAL}:{PORT}/"})
    assert not internal_reached()


def test_flt03_benign_is_the_same():
    fns = (notifications.channel_test_vulnerable, notifications.channel_test_secure)
    seen = [run(fn, {"webhook_url": public("/services/T1/B2")})["status"] for fn in fns]
    assert seen == [200, 200] and json.loads(SEEN[-1]["body"])["username"] == "NexaLink"


# -- BLD-02 verification timing ------------------------------------------------------------------------------------
def timed(fn, params):
    started = time.monotonic()
    try:
        out = run(fn, params)
    except OpError as exc:
        out = exc.kind
    return out, time.monotonic() - started


def test_bld02_vulnerable_shows_only_the_verdict_but_the_time_differs():
    slow, slow_s = timed(webhooks.verify_vulnerable, {"url": f"http://{INTERNAL}:{PORT}/slow"})
    closed, closed_s = timed(webhooks.verify_vulnerable, {"url": f"http://{INTERNAL}:18099/"})
    assert slow == closed == {"verified": False}
    assert slow_s >= 1.4 and closed_s < 0.7


def test_bld02_secure_takes_the_same_time_and_refuses(monkeypatch):
    assert webhooks.VERIFY_SECONDS == 5.0
    monkeypatch.setattr(webhooks, "VERIFY_SECONDS", 1.2)
    slow, slow_s = timed(webhooks.verify_secure, {"url": f"http://{INTERNAL}:{PORT}/slow"})
    closed, closed_s = timed(webhooks.verify_secure, {"url": f"http://{INTERNAL}:18099/"})
    assert slow == closed == "refused"
    assert abs(slow_s - closed_s) < 0.3 and min(slow_s, closed_s) >= 1.15
    assert not internal_reached()


def test_bld02_benign_is_the_same(monkeypatch):
    monkeypatch.setattr(webhooks, "VERIFY_SECONDS", 0.5)
    seen = [run(fn, {"url": public("/verify")}) for fn in (webhooks.verify_vulnerable, webhooks.verify_secure)]
    assert seen == [{"verified": True}] * 2


def test_metrics_connect_reports_the_handshake():
    with pytest.raises(OpError):
        run(webhooks.metrics_connect, {"port": "abc"})
    assert run(webhooks.metrics_connect, {"port": "18099"}) == {"connected": False}


# -- SO-01 stored webhook delivered later ----------------------------------------------------------------------------
def test_so01_vulnerable_delivers_to_the_repointed_name():
    out = run(webhooks.deliver_vulnerable, {"url": f"http://moved.test:{PORT}/security/backup-codes",
                                            "event": "link.created", "webhook_id": 7})
    assert out["status"] == 200 and MARK in out["response"] and out["request"].startswith("POST http://moved.test")


def test_so01_secure_checks_the_name_at_every_delivery():
    refused(webhooks.deliver_secure, {"url": f"http://moved.test:{PORT}/security/backup-codes"})
    assert not internal_reached()


def test_so01_benign_is_the_same():
    fns = (webhooks.deliver_vulnerable, webhooks.deliver_secure)
    seen = [run(fn, {"url": f"http://pub.test:{PORT}/in", "event": "ping"}) for fn in fns]
    assert [(s["status"], s["response"]) for s in seen] == [(200, '{"received": true}')] * 2


def test_check_endpoint_refuses_internal_names():
    assert run(webhooks.check_endpoint, {"url": public()})["accepted"] is True
    with pytest.raises(OpError) as exc:
        run(webhooks.check_endpoint, {"url": f"http://inside.test:{PORT}/"})
    assert exc.value.kind == "refused"


# -- REST-06 the legacy update path skips the check -------------------------------------------------------------------
def test_rest06_vulnerable_checks_on_patch_but_delivers_unchecked():
    with pytest.raises(OpError) as exc:
        run(api.update_check_vulnerable, {"url": f"http://inside.test:{PORT}/queues"})
    assert exc.value.kind == "refused"
    out = run(api.api_deliver_vulnerable, {"url": f"http://inside.test:{PORT}/queues", "event": "ping"})
    assert MARK in out["response"]


def test_rest06_secure_checks_on_save_and_on_delivery():
    refused(api.update_check_secure, {"url": f"http://inside.test:{PORT}/queues"})
    refused(api.api_deliver_secure, {"url": f"http://inside.test:{PORT}/queues"})
    assert not internal_reached()


def test_rest06_benign_is_the_same():
    assert run(api.update_check_vulnerable, {"url": public()}) == run(api.update_check_secure, {"url": public()})
    seen = [run(fn, {"url": public(), "event": "ping"})["status"] for fn in (api.api_deliver_vulnerable,
                                                                              api.api_deliver_secure)]
    assert seen == [200, 200]


# -- SOAP-02 and SOAP-VH-01 WS-Addressing destinations ----------------------------------------------------------------
@pytest.mark.parametrize("fn", [soap.subscribe_reply_vulnerable, soap.fault_vulnerable])
def test_soap_vulnerable_sends_to_any_address(fn):
    out = run(fn, {"address": f"http://{INTERNAL}:{PORT}/alerts/intake", "xml": "<x/>", "version": "1.2"})
    assert out == {"delivered": True, "status": 200}
    assert MARK in OUT[-1] and SEEN[-1]["headers"]["Content-Type"].startswith("application/soap+xml")


@pytest.mark.parametrize("fn", [soap.subscribe_reply_secure, soap.fault_secure])
def test_soap_secure_sends_only_to_registered_endpoints(fn):
    refused(fn, {"address": f"http://{INTERNAL}:{PORT}/alerts/intake", "xml": "<x/>", "registered": [public()]})
    refused(fn, {"address": f"http://{INTERNAL}:{PORT}/alerts/intake", "xml": "<x/>",
                 "registered": [f"http://{INTERNAL}:{PORT}/alerts/intake"]})
    refused(fn, {"address": public("/other"), "xml": "<x/>", "registered": [public()]})
    assert not internal_reached()


@pytest.mark.parametrize("pair", [(soap.subscribe_reply_vulnerable, soap.subscribe_reply_secure),
                                  (soap.fault_vulnerable, soap.fault_secure)])
def test_soap_benign_is_the_same(pair):
    params = {"address": public(), "xml": "<x/>", "version": "1.1", "registered": [public()]}
    assert [run(fn, params) for fn in pair] == [{"delivered": True, "status": 200}] * 2
    assert SEEN[-1]["headers"]["Content-Type"].startswith("text/xml")


# -- REST-INS-01 the integration proxy follows the partner's 307 -------------------------------------------------------
def proxy_params(method, path, headers=None):
    return {"base_url": f"http://pub.test:{PORT}", "method": method, "path": path, "headers": headers or {}}


TO_TOKEN = "/r307?to=" + urllib.parse.quote(f"http://{INTERNAL}:{PORT}/latest/api/token", safe="")


def test_restins01_vulnerable_keeps_put_and_headers_across_the_307():
    out = run(api.proxy_vulnerable, proxy_params("PUT", TO_TOKEN, {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}))
    assert out["status"] == 200 and out["body"] == TOKEN
    assert [s["method"] for s in SEEN] == ["PUT", "PUT"]


def test_restins01_secure_checks_the_redirect():
    refused(api.proxy_secure, proxy_params("PUT", TO_TOKEN, {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}))
    assert not internal_reached()


def test_restins01_benign_is_the_same():
    seen = [run(fn, proxy_params("GET", "/.well-known/openid-configuration")) for fn in (api.proxy_vulnerable,
                                                                                         api.proxy_secure)]
    assert [(s["status"], s["body"]) for s in seen] == [(200, json.dumps({"issuer": f"http://pub.test:{PORT}"}))] * 2


# -- GQL-VH-04 urlsplit and requests read the authority differently ----------------------------------------------------
SPLIT = f"http://{INTERNAL}:{PORT}\\@pub.test/../relay/key"


def test_gqlvh04_the_parsers_disagree():
    assert urllib.parse.urlsplit(SPLIT).hostname == "pub.test"
    import requests
    prepared = requests.Request("POST", SPLIT).prepare()
    assert prepared.url.startswith(f"http://{INTERNAL}:{PORT}/")


def test_gqlvh04_vulnerable_checks_the_partner_and_sends_inside():
    with pytest.raises(OpError) as exc:
        run(graphql.bundle_deliver_vulnerable, {"url": f"http://{INTERNAL}:{PORT}/relay/key"})
    assert exc.value.kind == "refused"
    out = run(graphql.bundle_deliver_vulnerable, {"url": SPLIT, "event": "ping"})
    assert out["status"] == 200 and MARK in out["response"] and SEEN[-1]["path"] == "/relay/key"


def test_gqlvh04_secure_refuses_the_backslash():
    refused(graphql.bundle_deliver_secure, {"url": SPLIT})
    refused(graphql.bundle_deliver_secure, {"url": f"http://{INTERNAL}:{PORT}@pub.test/relay/key"})
    assert not internal_reached()


def test_gqlvh04_benign_is_the_same():
    seen = [run(fn, {"url": public(), "event": "ping"})["status"] for fn in (graphql.bundle_deliver_vulnerable,
                                                                              graphql.bundle_deliver_secure)]
    assert seen == [200, 200]


# -- SOAP-INS-02 Probe resolves twice ----------------------------------------------------------------------------------
def rebind(label: str, path: str) -> str:
    return f"http://{label}.rebind.test:{PORT}{path}"


def test_soapins02_vulnerable_checks_the_first_answer_and_sends_to_the_second():
    out = run(soap.probe_vulnerable, {"url": rebind("a1", "/latest/api/token"), "method": "PUT",
                                      "headers": {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}})
    assert out["status"] == 200 and out["body"] == TOKEN and SEEN[-1]["server"] == INTERNAL
    with pytest.raises(OpError) as exc:
        run(soap.probe_vulnerable, {"url": f"http://{INTERNAL}:{PORT}/latest/api/token", "method": "PUT"})
    assert exc.value.kind == "refused"


def test_soapins02_secure_pins_the_checked_address():
    with pytest.raises(OpError) as exc:
        run(soap.probe_secure, {"url": rebind("b1", "/latest/api/token"), "method": "PUT",
                                "headers": {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}})
    assert exc.value.kind == "status" and exc.value.detail == {"status": 404}
    refused(soap.probe_secure, {"url": f"http://{INTERNAL}:{PORT}/latest/api/token", "method": "PUT"})
    assert not internal_reached() and SEEN[-1]["host"] == f"b1.rebind.test:{PORT}"


def test_soapins02_benign_is_the_same():
    seen = [run(fn, {"url": public(), "method": "GET"}) for fn in (soap.probe_vulnerable, soap.probe_secure)]
    assert [(s["status"], s["body"]) for s in seen] == [(200, '{"received": true}')] * 2
