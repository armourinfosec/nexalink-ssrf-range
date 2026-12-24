#!/usr/bin/env python3
"""SOAP-INS-04 · The directory's blind spot: the reference solution (standard library only).

    python3 solution.py --app http://127.0.0.1:9080 --academy http://127.0.0.1:9090 --user maya.chen --password ...

1. Sign in and create an API key (SOAP authenticates with a WS-Security UsernameToken: username and API key).
2. Admin → Integration health links the legacy LegacyDirectoryService. Its WSDL names the office network and a
   pending finance backoffice host (board pack exports on an 11000-range port, GET /exports/run?board=<quarter>).
3. ListEntries: the directory's own hosts.
4. LookupEndpoint on port 80 of every office-network address, 32 per call: an absent address faults as
   Client.Unreachable, a present one answers or refuses the connection. The present address the directory does not
   list is the backoffice host.
5. LookupEndpoint on its ports 11000-11999: one answers OK.
6. LookupEndpoint http://<host>:<port>/exports/run?board=2026-q4, then wait until the dashboard shows the lab solved.
   Exit 0 when solved, 1 when the attempt was refused.
"""
from __future__ import annotations

import argparse
import html
import http.cookiejar
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from xml.etree import ElementTree

LAB = "soap-ins-04-legacy-directory"
SERVICE = "LegacyDirectoryService"
NS = "urn:nexalink:directory"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
PW_TEXT = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText"
BATCH = 32
CSRF = re.compile(r'<meta\s+name="csrf-token"\s+content="([^"]+)"|name="csrf_token"\s+value="([^"]+)"')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, base: str, cookies: bool = True):
        self.base = base.rstrip("/")
        handlers = [urllib.request.ProxyHandler({}), NoRedirect()]
        if cookies:
            handlers.append(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.opener = urllib.request.build_opener(*handlers)

    def request(self, method: str, path: str, data: bytes | None = None, headers: dict | None = None):
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        try:
            with self.opener.open(req, timeout=60) as resp:
                return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers.items()), exc.read().decode("utf-8", "replace")

    def csrf(self, path: str) -> str:
        _status, _headers, text = self.request("GET", path)
        m = CSRF.search(text)
        if not m:
            raise SystemExit(f"no CSRF token on {path}")
        return html.unescape(m.group(1) or m.group(2))

    def form(self, path: str, fields: dict, csrf_from: str = "/"):
        fields = dict(fields, csrf_token=self.csrf(csrf_from))
        return self.request("POST", path, urllib.parse.urlencode(fields).encode(),
                            {"Content-Type": "application/x-www-form-urlencoded"})


def sign_in(app: Client, user: str, password: str) -> None:
    status, _h, _t = app.form("/login", {"username": user, "password": password}, csrf_from="/login")
    if status not in (302, 303):
        raise SystemExit(f"sign-in failed: HTTP {status}")


def api_key(app: Client) -> str:
    for _attempt in range(2):
        status, headers, text = app.form("/settings/api-keys", {"name": "directory"}, csrf_from="/settings/api-keys")
        if status in (302, 303):
            _s, _h, text = app.request("GET", urllib.parse.urlsplit(headers.get("Location", "/settings/api-keys")).path)
        m = re.search(r'id="new-key">([^<]+)<', text)
        if m:
            return html.unescape(m.group(1)).strip()
        _s, _h, page = app.request("GET", "/settings/api-keys")
        for key_id in re.findall(r'action="/settings/api-keys/(\d+)/revoke"', page):   # at the 10-key limit
            app.form(f"/settings/api-keys/{key_id}/revoke", {}, csrf_from="/settings/api-keys")
    raise SystemExit("no API key was shown")


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


class Directory:
    def __init__(self, soap: Client, user: str, key: str):
        self.soap, self.user, self.key = soap, user, key

    def call(self, operation: str, body: str = "") -> tuple[int, ElementTree.Element | None, str]:
        security = (f'<wsse:Security xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>{html.escape(self.user)}'
                    f'</wsse:Username><wsse:Password Type="{PW_TEXT}">{html.escape(self.key)}</wsse:Password>'
                    f"</wsse:UsernameToken></wsse:Security>")
        envelope = ('<?xml version="1.0" encoding="utf-8"?><soap:Envelope '
                    'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
                    f'<soap:Header>{security}</soap:Header><soap:Body><d:{operation} xmlns:d="{NS}">{body}'
                    f"</d:{operation}></soap:Body></soap:Envelope>")
        status, _h, text = self.soap.request("POST", f"/soap/{SERVICE}", envelope.encode(),
                                             {"Content-Type": "text/xml; charset=utf-8",
                                              "SOAPAction": f'"{NS}#{operation}"'})
        try:
            return status, ElementTree.fromstring(text), text
        except ElementTree.ParseError:
            return status, None, text

    @staticmethod
    def fault(root: ElementTree.Element | None, text: str) -> tuple[str, str] | None:
        if root is None:
            return "Server", text[:200]
        code = next((("".join(e.itertext())) for e in root.iter() if local(e.tag) == "faultcode"), None)
        if code is None:
            return None
        string = next((("".join(e.itertext())) for e in root.iter() if local(e.tag) == "faultstring"), "")
        return code.split(":")[-1], string

    def entries(self) -> list[dict]:
        _status, root, _text = self.call("ListEntries")
        out = []
        for entry in (root.iter() if root is not None else []):
            if local(entry.tag) == "Entry":
                out.append({local(c.tag): "".join(c.itertext()) for c in entry})
        return out

    def lookup(self, endpoints: list[str]) -> dict[str, str]:
        body = "".join(f"<d:Endpoint>{html.escape(e)}</d:Endpoint>" for e in endpoints)
        _status, root, text = self.call("LookupEndpoint", body)
        fault = self.fault(root, text)
        if fault:
            if len(endpoints) == 1:
                return {endpoints[0]: fault[0]}
            raise Blocked(f"{fault[0]}: {fault[1]}")
        if len(endpoints) == 1:
            status = next(("".join(e.itertext()) for e in root.iter() if local(e.tag) == "Status"), "")
            return {endpoints[0]: status}
        results = {}
        for r in root.iter():
            if local(r.tag) == "Result":
                fields = {local(c.tag): "".join(c.itertext()) for c in r}
                results[fields.get("Endpoint", "")] = fields.get("Status", "")
        return results

    def sweep(self, endpoints: list[str]) -> dict[str, str]:
        results = {}
        for i in range(0, len(endpoints), BATCH):
            results.update(self.lookup(endpoints[i:i + BATCH]))
        return results


class Blocked(Exception):
    pass


def solved(academy: Client, wait: float) -> bool:
    deadline = time.time() + wait
    while True:
        status, _h, text = academy.request("GET", f"/labs/{LAB}/status")
        if status == 200 and json.loads(text).get("solved"):
            return True
        if time.time() > deadline:
            return False
        time.sleep(0.5)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--app", default="http://127.0.0.1:9080")
    ap.add_argument("--academy", default="http://127.0.0.1:9090")
    ap.add_argument("--user", default="maya.chen")
    ap.add_argument("--password", required=True)
    args = ap.parse_args()

    app, academy = Client(args.app), Client(args.academy)
    soap = Client(args.app, cookies=False)          # WS-Security only, no session cookie
    sign_in(app, args.user, args.password)
    key = api_key(app)
    directory = Directory(soap, args.user, key)
    print("1. signed in and created an API key")

    _s, _h, health = app.request("GET", "/admin/integrations/health")
    if f"/soap/{SERVICE}?wsdl" not in health:
        print("the legacy directory is not linked from Integration health")
        return 1
    _s, _h, wsdl = soap.request("GET", f"/soap/{SERVICE}?wsdl")
    m = re.search(r"(\d+\.\d+\.\d+)\.0/24", wsdl)
    if not m:
        print("the WSDL does not name the office network")
        return 1
    net = m.group(1)
    board = re.search(r"for example (\d{4}-q\d)", wsdl)
    quarter = board.group(1) if board else "2026-q4"
    print(f"2. WSDL: office network {net}.0/24; board pack exports at /exports/run?board={quarter}")

    listed = {e.get("Address") for e in directory.entries()}
    print(f"3. ListEntries: {len(listed)} addresses ({', '.join(sorted(listed, key=lambda a: int(a.rsplit('.', 1)[1])))})")

    try:
        started = time.time()
        sweep = directory.sweep([f"http://{net}.{i}/" for i in range(1, 255)])
        present = {urllib.parse.urlsplit(u).hostname for u, s in sweep.items() if s and s != "Client.Unreachable"}
        unlisted = sorted(present - listed, key=lambda a: int(a.rsplit(".", 1)[1]))
        print(f"4. {len(present)} addresses answer on port 80 ({time.time() - started:.0f} s); not in the directory: "
              f"{', '.join(unlisted) or 'none'}")
        if not unlisted:
            return 1
        host = unlisted[0]

        ports = directory.sweep([f"http://{host}:{p}/" for p in range(11000, 12000)])
        open_ports = [int(urllib.parse.urlsplit(u).port) for u, s in ports.items() if s == "OK"]
        print(f"5. {host}: OK on {', '.join(map(str, open_ports)) or 'no port'}")
        if not open_ports:
            return 1
        export = f"http://{host}:{open_ports[0]}/exports/run?board={quarter}"
        status = directory.lookup([export])[export]
        print(f"6. {export}: {status}")
    except Blocked as exc:
        print(f"blocked: {exc}")
        return 1
    if solved(academy, 20):
        print("   solved")
        return 0
    print("the export ran, but the dashboard did not show the lab solved")
    return 1


if __name__ == "__main__":
    sys.exit(main())
