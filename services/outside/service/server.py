"""The simulated internet's attacker side: exploit server, callback listener and authoritative DNS (PLAN §2.4).

  exploit.oast.test                          files the learner edits in the academy (:80 and :8080)
  <anything>.cb.oast.test                    every HTTP request and DNS query is logged
  <a.b.c.d>.ip.oast.test, <a-b-c-d>.ip.oast.test   resolve to the address they contain
  <label>[-<k>].<a-b-c-d>.<w-x-y-z>.rebind.oast.test   first k A answers a.b.c.d, then w.x.y.z (TTL 0)
  <name>.zone.oast.test                      A, AAAA and CNAME records the learner creates
  partner names under .example               the third-party sites (partners service)
The DNS server never recurses and has no forwarders: any other name is NXDOMAIN.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socketserver
import threading
import time
import urllib.request
from collections import deque

from dnslib import AAAA, CNAME, QTYPE, RCODE, RR, SOA, A, DNSRecord

from nexalink_common import httpd, secretsfd
from nexalink_common.httpd import HTTPError, Response

INET = os.environ.get("INET_NET", "203.0.113")
CONTROL = os.environ.get("CONTROL_NET", "172.31.94")
OUTSIDE_IP = f"{INET}.10"
PARTNERS_IP = f"{INET}.30"
SECRETS = secretsfd.load(("OUTSIDE_TOKEN", "TARGET_TOKEN"))
VALIDATOR = os.environ.get("VALIDATOR_CONTROL_URL", "http://validator:7100")

PARTNER_NAMES = (
    "northwind-news.example", "www.northwind-news.example", "cdn.brightpixel.example", "files.partnerdrive.example",
    "hooks.acmecrm.example", "id.partner-sso.example", "video.vidcast.example", "status.statusbeam.example",
    "harbor-weekly.example", "www.harbor-weekly.example",
)
MAX_FILES = 30

# Re-entrant: the DNS answers log under LOCK and take an id from next_id(), which locks too.
LOCK = threading.RLock()
FILES: dict[str, dict] = {}
CALLBACKS: deque = deque(maxlen=500)
DNS_LOG: deque = deque(maxlen=500)
ACCESS: deque = deque(maxlen=300)
ZONE: dict[str, list[dict]] = {}
REBIND_COUNTERS: dict[str, int] = {}
_seq = [0]
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def next_id() -> int:
    with LOCK:
        _seq[0] += 1
        return _seq[0]


def default_files() -> None:
    FILES.clear()
    FILES["/"] = {"path": "/", "status": 200, "headers": ["Content-Type: text/html; charset=utf-8"],
                  "body": "<!doctype html><title>exploit.oast.test</title><p>Your exploit server. Edit its files on "
                          "the academy's Exploit server page.</p>"}


def send_event(event: str, source_ip: str, obj: str, detail: dict) -> None:
    body = json.dumps({"target": "outside", "event": event, "object": obj, "source_ip": source_ip,
                       "at": time.time(), "detail": detail}).encode()
    req = urllib.request.Request(VALIDATOR + "/v1/events", data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "X-Target-Token": SECRETS.get("TARGET_TOKEN", "")})

    def go():
        try:
            with _opener.open(req, timeout=3) as resp:
                resp.read()
        except OSError:
            pass
    threading.Thread(target=go, daemon=True).start()


# -- DNS ----------------------------------------------------------------------------------------------------------
_DASHED = re.compile(r"^(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})$")


def _addr(label: str) -> str | None:
    m = _DASHED.match(label)
    if not m:
        return None
    try:
        return str(ipaddress.IPv4Address(".".join(m.groups())))
    except ValueError:
        return None


def ip_name(labels: list[str]) -> str | None:
    """labels before ip.oast.test: the last four numeric labels, or one dashed label (the last one that is)."""
    if len(labels) >= 4 and all(lab.isdigit() for lab in labels[-4:]):
        try:
            return str(ipaddress.IPv4Address(".".join(labels[-4:])))
        except ValueError:
            return None
    for lab in reversed(labels):
        addr = _addr(lab)
        if addr:
            return addr
    return None


def answer(qname: str, qtype: str, source: str) -> tuple[int, list, int]:
    """(rcode, [(type, value, ttl)], authoritative?)"""
    name = qname.rstrip(".").lower()
    if name in PARTNER_NAMES:
        return RCODE.NOERROR, ([("A", PARTNERS_IP, 300)] if qtype in ("A", "ANY") else []), 1
    if name == "oast.test" or name == "exploit.oast.test":
        return RCODE.NOERROR, ([("A", OUTSIDE_IP, 60)] if qtype in ("A", "ANY") else []), 1
    if name.endswith(".cb.oast.test") or name == "cb.oast.test":
        with LOCK:
            DNS_LOG.appendleft({"id": next_id(), "at": time.time(), "name": name, "type": qtype, "source": source})
            CALLBACKS.appendleft({"id": next_id(), "kind": "dns", "at": time.time(), "source": source, "name": name,
                                  "type": qtype})
        send_event("callback.dns", source, name, {"type": qtype})
        return RCODE.NOERROR, ([("A", OUTSIDE_IP, 0)] if qtype in ("A", "ANY") else []), 1
    if name.endswith(".ip.oast.test"):
        addr = ip_name(name[: -len(".ip.oast.test")].split("."))
        if not addr:
            return RCODE.NXDOMAIN, [], 1
        return RCODE.NOERROR, ([("A", addr, 0)] if qtype in ("A", "ANY") else []), 1
    if name.endswith(".rebind.oast.test"):
        labels = name[: -len(".rebind.oast.test")].split(".")
        if len(labels) < 3:
            return RCODE.NXDOMAIN, [], 1
        first, second = _addr(labels[-2]), _addr(labels[-1])
        if not first or not second:
            return RCODE.NXDOMAIN, [], 1
        k = 1
        m = re.match(r"^.*-(\d{1,2})$", labels[0])
        if m:
            k = max(1, int(m.group(1)))
        if qtype not in ("A", "ANY"):
            return RCODE.NOERROR, [], 1
        with LOCK:
            count = REBIND_COUNTERS.get(name, 0)
            REBIND_COUNTERS[name] = count + 1
            DNS_LOG.appendleft({"id": next_id(), "at": time.time(), "name": name, "type": qtype, "source": source,
                                "answer": first if count < k else second})
        return RCODE.NOERROR, [("A", first if count < k else second, 0)], 1
    if name.endswith(".zone.oast.test") or name == "zone.oast.test":
        with LOCK:
            records = list(ZONE.get(name, []))
            DNS_LOG.appendleft({"id": next_id(), "at": time.time(), "name": name, "type": qtype, "source": source})
        if not records:
            return RCODE.NXDOMAIN, [], 1
        out = [(r["type"], r["value"], r["ttl"]) for r in records
               if r["type"] == qtype or r["type"] == "CNAME" or qtype == "ANY"]
        return RCODE.NOERROR, out, 1
    if name.endswith(".oast.test"):
        return RCODE.NXDOMAIN, [], 1
    return RCODE.NXDOMAIN, [], 0


def handle_dns(data: bytes, source: str) -> bytes | None:
    try:
        request = DNSRecord.parse(data)
    except Exception:  # noqa: BLE001
        return None
    reply = request.reply()
    reply.header.ra = 0
    q = request.q
    qtype = QTYPE[q.qtype]
    rcode, records, auth = answer(str(q.qname), qtype, source)
    reply.header.aa = auth
    reply.header.rcode = rcode
    for rtype, value, ttl in records:
        if rtype == "AAAA":   # dnslib parses only the hex form (an IPv4-mapped address prints as ::ffff:a.b.c.d)
            packed = ipaddress.IPv6Address(value).packed
            value = ":".join(f"{packed[i] << 8 | packed[i + 1]:x}" for i in range(0, 16, 2))
        rdata = {"A": A, "AAAA": AAAA, "CNAME": CNAME}[rtype](value)
        reply.add_answer(RR(q.qname, getattr(QTYPE, rtype), rdata=rdata, ttl=ttl))
    if not records and auth:
        reply.add_auth(RR("oast.test", QTYPE.SOA, ttl=0,
                          rdata=SOA("ns1.oast.test", "hostmaster.oast.test", (1, 3600, 600, 86400, 0))))
    return reply.pack()


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        out = handle_dns(data, self.client_address[0])
        if out:
            sock.sendto(out, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            head = self.request.recv(2)
            if len(head) < 2:
                return
            data = self.request.recv(int.from_bytes(head, "big"))
        except OSError:
            return
        out = handle_dns(data, self.client_address[0])
        if out:
            self.request.sendall(len(out).to_bytes(2, "big") + out)


class ThreadedUDP(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


class ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


# -- HTTP: exploit server and callbacks ---------------------------------------------------------------------------
web = httpd.App("outside", "nginx")


def _log_request(req, host: str, kind: str) -> dict:
    entry = {"id": next_id(), "kind": "http", "at": time.time(), "source": req.client_ip, "host": host,
             "port": req.server_port, "method": req.method, "path": req.raw_path,
             "headers": [[k, v] for k, v in req.headers.items()], "body": req.body[:8192].decode("utf-8", "replace")}
    with LOCK:
        if kind == "callback":
            CALLBACKS.appendleft(entry)
        ACCESS.appendleft({k: entry[k] for k in ("id", "at", "source", "host", "port", "method", "path")})
    return entry


def serve_exploit(req) -> Response:
    host = (req.header("Host") or "").split(":")[0].lower()
    if host.endswith(".cb.oast.test") or host == "cb.oast.test":
        _log_request(req, host, "callback")
        send_event("callback.http", req.client_ip, host, {"method": req.method, "path": req.raw_path})
        return Response(b"ok\n", 200, {"Content-Type": "text/plain"})
    _log_request(req, host, "exploit")
    with LOCK:
        item = FILES.get(req.path) or FILES.get(req.path.rstrip("/") or "/")
        item = dict(item) if item else None
    if item is None:
        return Response(b"<!doctype html><title>404 Not Found</title><h1>Not Found</h1>", 404,
                        {"Content-Type": "text/html"})
    headers: dict = {}
    for line in item.get("headers", []):
        if ":" in line:
            k, _, v = line.partition(":")
            headers.setdefault(k.strip(), []).append(v.strip())
    flat = {k: (v[0] if len(v) == 1 else v) for k, v in headers.items()}
    return Response(item.get("body", "").encode(), int(item.get("status", 200)), flat)


web.fallback = serve_exploit

# -- control API (academy and validator only, on the control network) ---------------------------------------------
control = httpd.App("outside-control")


def check(req):
    httpd.require_token(req, "X-Outside-Token", SECRETS.get("OUTSIDE_TOKEN", ""))


@control.route("GET", r"/healthz")
def health(req):
    return {"ok": True, "service": "outside"}


@control.route("GET", r"/v1/exploit/files")
def files_list(req):
    check(req)
    with LOCK:
        return {"files": sorted(FILES.values(), key=lambda f: f["path"]), "max": MAX_FILES, "access": list(ACCESS)[:100]}


@control.route("PUT", r"/v1/exploit/files")
def files_put(req):
    check(req)
    body = req.json()
    path = str(body.get("path") or "/")
    if not path.startswith("/") or len(path) > 200 or any(c in path for c in "?#\r\n "):
        raise HTTPError(400, "the path must start with / and contain no spaces, ? or #")
    try:
        status = int(body.get("status") or 200)
    except ValueError:
        raise HTTPError(400, "status must be a number")
    if not 100 <= status <= 599:
        raise HTTPError(400, "status must be 100-599")
    headers = [h for h in str(body.get("headers") or "").replace("\r", "").split("\n") if h.strip()]
    if any(":" not in h for h in headers):
        raise HTTPError(400, "each header line is Name: value")
    content = str(body.get("body") or "")
    if len(content) > 65536:
        raise HTTPError(400, "a file body is at most 64 KB")
    with LOCK:
        if path not in FILES and len(FILES) >= MAX_FILES:
            raise HTTPError(400, f"at most {MAX_FILES} files")
        FILES[path] = {"path": path, "status": status, "headers": headers, "body": content}
    return {"ok": True}


@control.route("DELETE", r"/v1/exploit/files")
def files_delete(req):
    check(req)
    with LOCK:
        FILES.pop(req.query.get("path", ""), None)
        if "/" not in FILES:
            default_files()
    return {"ok": True}


@control.route("GET", r"/v1/callbacks")
def callbacks(req):
    check(req)
    with LOCK:
        return {"callbacks": list(CALLBACKS)}


@control.route("DELETE", r"/v1/callbacks")
def callbacks_clear(req):
    check(req)
    with LOCK:
        CALLBACKS.clear()
    return {"ok": True}


@control.route("GET", r"/v1/dns")
def dns_state(req):
    check(req)
    with LOCK:
        records = [dict(r, name=n) for n, rs in sorted(ZONE.items()) for r in rs]
        return {"records": records, "log": list(DNS_LOG)[:200]}


@control.route("POST", r"/v1/dns/records")
def dns_add(req):
    check(req)
    body = req.json()
    name = str(body.get("name") or "").strip().lower().rstrip(".")
    if not name.endswith(".zone.oast.test") or not re.fullmatch(r"[a-z0-9.-]+", name) or len(name) > 200:
        raise HTTPError(400, "names end in .zone.oast.test (letters, digits, dots and hyphens)")
    rtype = str(body.get("type") or "A").upper()
    value = str(body.get("value") or "").strip()
    try:
        ttl = int(body.get("ttl", 0))
    except ValueError:
        raise HTTPError(400, "ttl must be a number")
    if not 0 <= ttl <= 86400:
        raise HTTPError(400, "ttl must be 0-86400")
    try:
        if rtype == "A":
            value = str(ipaddress.IPv4Address(value))
        elif rtype == "AAAA":
            value = str(ipaddress.IPv6Address(value))
        elif rtype == "CNAME":
            if not re.fullmatch(r"[a-z0-9.-]+", value.lower()):
                raise ValueError
            value = value.lower().rstrip(".") + "."
        else:
            raise HTTPError(400, "type is A, AAAA or CNAME")
    except ValueError:
        raise HTTPError(400, f"not a valid {rtype} value")
    with LOCK:
        if body.get("replace", True):
            ZONE[name] = [r for r in ZONE.get(name, []) if r["type"] != rtype and rtype != "CNAME"]
        ZONE.setdefault(name, []).append({"type": rtype, "value": value, "ttl": ttl})
    return {"ok": True}


@control.route("DELETE", r"/v1/dns/records")
def dns_delete(req):
    check(req)
    with LOCK:
        if req.query.get("name"):
            ZONE.pop(req.query["name"].lower().rstrip("."), None)
        else:
            ZONE.clear()
            DNS_LOG.clear()
    return {"ok": True}


@control.route("POST", r"/v1/contains")
def contains(req):
    """Echo rule: does any learner-supplied exploit file or DNS record contain this value?"""
    check(req)
    value = str(req.json().get("value") or "")
    if len(value) < 6:
        return {"found": False}
    with LOCK:
        hay = [json.dumps(f) for f in FILES.values()] + [json.dumps(r) for rs in ZONE.values() for r in rs]
    return {"found": any(value in h for h in hay)}


@control.route("POST", r"/v1/reset")
def reset(req):
    check(req)
    with LOCK:
        default_files()
        CALLBACKS.clear()
        DNS_LOG.clear()
        ACCESS.clear()
        ZONE.clear()
        REBIND_COUNTERS.clear()
    return {"ok": True}


def main() -> None:
    default_files()
    inet = httpd.interface_address(INET)
    control_addr = httpd.interface_address(CONTROL)
    for server in (ThreadedUDP((inet, 53), UDPHandler), ThreadedTCP((inet, 53), TCPHandler)):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    httpd.serve(web, inet, 8080)
    httpd.serve(control, control_addr, 7300)
    print(f"outside: DNS and HTTP on {inet}, control on {control_addr}:7300", flush=True)
    httpd.serve(web, inet, 80, background=False)


if __name__ == "__main__":
    main()
