"""NexaLink stays in character (PLAN §3.1, §8 "Realism"): every page, API description, script, stylesheet and error,
as every role and in both builds, shows no training wording, lab names or codes, engine names, Armour Infosec branding
or hints, and every cookie NexaLink sets starts with `nexalink_`.

The academy's Reset all restores NexaLink's data from the seed first, so what earlier suites stored is gone."""
from __future__ import annotations

import html
import json
import re
import urllib.parse
from collections import deque

import pytest

from nexalink_e2e import APP_URL, App, Http

USERS = ["maya.chen", "leo.martins", "omar.haddad", "tom.fisher", "priya.nair"]   # owner, admin, member, viewer, Bluefin owner
MAX_PAGES = 450

FORBIDDEN = re.compile("|".join([
    r"vulnerab", r"\bexploit", r"\bssrf\b", r"server[- ]side request forgery", r"secure build", r"patched build",
    r"\bwalk-?through", r"\bacademy\b", r"armour", r"\btraining\b", r"\bhints?\b", r"\bctf\b", r"\bcwe-\d",
    r"\bsolved?\b", r"\blab\b", r"\blabs\b", r"oast\.test",
    r"\b(?:BAS|CLD|FLT|RED|RBD|SCH|BLD|DOC|SO|HDR|REST|SOAP|GQL)-(?:VH-|INS-)?\d\d\b",
    r"\bpycurl\b", r"\blibcurl\b", r"\bweasyprint\b", r"\bplaywright\b", r"\bfeedparser\b", r"\burllib3?\b",
    r"\bchromium\b", r"\bgraphql-core\b", r"\bnode\.js\b", r"\bpolicy proxy\b", r"\bsafe_?fetch\b",
]), re.I)
SKIP = re.compile(r"^/(logout|__solve/)|/revoke$|^/storage/")
SCRIPT_STYLE = re.compile(r"<(script|style)\b[^>]*>.*?</\1\s*>", re.I | re.S)
TAG = re.compile(r"<[^>]+>")
ATTRS = re.compile(r'\b(?:title|alt|placeholder|aria-label|content)="([^"]*)"', re.I)
HREF = re.compile(r'\b(?:href|src|action)="([^"#]+)"', re.I)


def visible(text: str) -> str:
    body = SCRIPT_STYLE.sub(" ", text)
    return html.unescape(TAG.sub(" ", body)) + " " + " ".join(html.unescape(a) for a in ATTRS.findall(body))


def offences(text: str) -> list[str]:
    return sorted({m.group(0) for m in FORBIDDEN.finditer(text)})


def check_headers(resp, where: str, problems: list):
    for name, value in resp.headers.items():
        bad = offences(f"{name}: {value}")
        if bad:
            problems.append(f"{where} header {name}: {bad}")


@pytest.fixture(scope="module", params=["secure", "vulnerable"])
def build(request, academy):
    academy.action("/labs/reset-all")
    academy.action("/labs/mode-all", {"mode": request.param})
    return request.param


def crawl(app: App) -> tuple[dict[str, str], list[str]]:
    seen: dict[str, str] = {}
    assets: set[str] = set()
    problems: list[str] = []
    queue = deque(["/"])
    while queue and len(seen) < MAX_PAGES:
        path = queue.popleft()
        if path in seen:
            continue
        resp = app.get(path)
        seen[path] = resp.text
        if resp.status >= 500:
            problems.append(f"{path}: HTTP {resp.status}")
        check_headers(resp, path, problems)
        if not resp.header("Content-Type").startswith("text/html"):
            continue
        bad = offences(visible(resp.text))
        if bad:
            problems.append(f"{path}: {bad}")
        for link in HREF.findall(resp.text):
            link = html.unescape(link)
            parts = urllib.parse.urlsplit(urllib.parse.urljoin(APP_URL + path, link))
            if parts.netloc and APP_URL.split("//", 1)[1] != parts.netloc:
                continue
            target = parts.path + (f"?{parts.query}" if parts.query else "")
            if not parts.path.startswith("/") or SKIP.search(parts.path):
                continue
            if parts.path.startswith("/static/"):
                assets.add(target)
            elif target not in seen:
                queue.append(target)
    for asset in sorted(assets):
        resp = app.get(asset)
        bad = offences(resp.text) if resp.header("Content-Type").startswith(("text/", "application/javascript")) else []
        if bad:
            problems.append(f"{asset}: {bad}")
    return seen, problems


@pytest.mark.parametrize("user", USERS)
def test_every_page_stays_in_character(build, user):
    app = App(user)
    pages, problems = crawl(app)
    # Each account reaches 277-395 pages (2026-12-24); far fewer means the crawl stopped early, not a clean app.
    assert len(pages) >= 200, f"{user}: only {len(pages)} pages reachable"
    for name in app.cookies():
        if not name.startswith("nexalink_"):
            problems.append(f"cookie {name}")
    assert not problems, f"{user} in the {build} build:\n" + "\n".join(problems[:40])


def test_api_descriptions_and_errors_stay_in_character(build):
    app = App("priya.nair")
    problems: list[str] = []
    checks = {
        "/api/v2/openapi.json": app.get("/api/v2/openapi.json"),
        "/api/v2/does-not-exist": app.api("GET", "/api/v2/does-not-exist"),
        "/api/v1/does-not-exist": app.api("GET", "/api/v1/does-not-exist"),
        "/no-such-page": app.get("/no-such-page"),
        "graphql introspection": app.graphql("{ __schema { types { name description fields(includeDeprecated: true)"
                                             " { name description deprecationReason args { name description } } } } }"),
        "graphql/beta error": app.graphql("{ nosuchfield }", endpoint="/graphql/beta"),
        "graphql error": app.graphql("{ nosuchfield }"),
    }
    developers = app.get("/developers").text
    for wsdl in sorted(set(re.findall(r'href="(/soap/[A-Za-z]+\?wsdl)"', developers))):
        checks[wsdl] = app.get(wsdl)
    services = sorted(set(re.findall(r"/soap/([A-Za-z]+)\?wsdl", developers)))
    assert checks["/api/v2/openapi.json"].status == 200
    assert services, "the Developers page lists no SOAP services"
    checks["soap fault"] = app.soap(services[0], "<x:Nothing xmlns:x='urn:nothing'/>")
    checks["soap no auth"] = app.soap(services[0], "<x:Nothing xmlns:x='urn:nothing'/>", auth=False)
    for where, resp in checks.items():
        check_headers(resp, where, problems)
        bad = offences(resp.text)
        if bad:
            problems.append(f"{where}: {bad}")
        assert resp.status < 500 or where.startswith("soap"), f"{where}: HTTP {resp.status}"
    schema = json.loads(checks["graphql introspection"].text)
    assert schema.get("data", {}).get("__schema"), "introspection is off on /graphql"
    assert not problems, f"the {build} build:\n" + "\n".join(problems[:40])


def test_signed_out_pages_set_only_nexalink_cookies(build):
    http = Http(APP_URL)
    for path in ("/", "/login", "/forgot", "/l/98q6qt"):
        http.get(path)
    assert all(name.startswith("nexalink_") for name in http.cookies()), http.cookies()
