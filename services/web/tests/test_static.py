"""Static guards: which modules may open connections, realism of everything a user sees, token-shaped seed values,
cookie names and the brand colours."""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from conftest import login

WEB = Path(__file__).resolve().parent.parent
PKG = WEB / "nexalink"
NETWORK_MODULES = {"requests", "pycurl", "urllib.request", "http.client", "socket", "urllib3", "httpx", "aiohttp",
                   "ssl", "smtplib", "ftplib", "xmlrpc.client", "asyncio", "subprocess", "ctypes", "http.server",
                   "socketserver", "telnetlib", "multiprocessing.connection"}
ALLOWED = {"rpc.py": {"urllib.request"}, "cache.py": {"socket"}}


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                found.add(a.name)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module)
            for a in node.names:
                found.add(f"{node.module}.{a.name}")
        elif isinstance(node, ast.Call):
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
            if name in ("import_module", "__import__") and node.args and isinstance(node.args[0], ast.Constant):
                found.add(str(node.args[0].value))
    return found


def _hits(found: set[str]) -> set[str]:
    return {m for m in NETWORK_MODULES for f in found if f == m or f.startswith(m + ".")}


def test_only_rpc_and_cache_open_connections():
    seen = {}
    for path in sorted(PKG.rglob("*.py")):
        rel = path.relative_to(PKG).as_posix()
        hits = _hits(_imports(path))
        allowed = ALLOWED.get(rel, set())
        assert hits <= allowed, f"{rel} imports {sorted(hits - allowed)}; only rpc.py and cache.py open connections"
        seen[rel] = hits
    assert seen["rpc.py"] == {"urllib.request"} and seen["cache.py"] == {"socket"}


def test_the_guard_catches_each_form(tmp_path):
    sample = tmp_path / "x.py"
    sample.write_text("import requests\nfrom urllib import request\nfrom http.client import HTTPConnection\n"
                      "import importlib\nimportlib.import_module('socket')\n")
    assert _hits(_imports(sample)) == {"requests", "urllib.request", "http.client", "socket"}


FORBIDDEN = re.compile(
    r"\b(vulnerab\w*|insecure|secure (build|mode|version)|labs?|ssrf|training|exercises?|armour|infosec|academy|"
    r"solved?|pentest\w*|ctf|exploit\w*|attacker|hints?|rust|pycurl|libcurl|urllib|weasyprint|chromium|playwright|"
    r"feedparser|lxml|gunicorn|flask|werkzeug|jinja|node\.?js|php|imds|validator|walkthrough|intentionally|"
    r"__solve|notify\.js|deliberate\w*)\b|169\.254\.", re.I)


def _texts():
    for root in (PKG / "templates", PKG / "static", WEB / "data" / "seed"):
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.suffix in (".html", ".xml", ".css", ".js", ".svg", ".json", ".txt"):
                yield path, path.read_text(encoding="utf-8")


def test_nothing_a_user_sees_mentions_training_or_engines():
    problems = []
    for path, text in _texts():
        for m in FORBIDDEN.finditer(text):
            problems.append(f"{path.relative_to(WEB)}: {m.group(0)!r}")
    assert not problems, "\n".join(problems[:40])


def test_rendered_pages_are_in_character(as_user, client):
    pages = ["/", "/links", "/links/1", "/integrations/webhooks/1", "/integrations/connectors/2?tab=auth",
             "/monitors", "/feeds/1", "/exports", "/settings/workspace", "/settings/branding", "/admin/members",
             "/admin/integrations/health", "/developers", "/developers/graphql", "/developers/sdk/changelog"]
    c = as_user("maya.chen")
    for path in pages:
        html = c.get(path).get_data(as_text=True)
        m = FORBIDDEN.search(re.sub(r"<[^>]+>", " ", html))
        assert m is None, (path, m.group(0))
    for path in ("/login", "/forgot", "/invite/inv-larkspur-warehouse", "/api/v2/openapi.json", "/nope"):
        body = client.get(path).get_data(as_text=True)
        m = FORBIDDEN.search(re.sub(r"<[^>]+>", " ", body))
        assert m is None, (path, m.group(0))


TOKEN_SHAPES = re.compile(r"[a-z2-7]{20,}|[0-9a-fA-F]{32,}")


def test_seed_and_templates_hold_no_token_shaped_strings():
    for path, text in _texts():
        m = TOKEN_SHAPES.search(text)
        assert m is None, f"{path.relative_to(WEB)} holds a token-shaped string {m.group(0)!r}"


def test_seed_files_are_synthetic():
    domains = set()
    for path in sorted((WEB / "data" / "seed").glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(data, dict) and all(isinstance(v, list) for v in data.values()), path.name
        text = path.read_text(encoding="utf-8")
        domains |= set(re.findall(r"https?://([a-z0-9.-]+)", text))
        domains |= set(re.findall(r"@([a-z0-9.-]+)", text))
        for row in data.get("users", []):
            assert row["password"] in ("member", "platform")
            assert "password_hash" not in row
        assert "api_keys" not in data and "sessions" not in data
    assert domains and all(d.endswith((".example", ".internal")) for d in domains), sorted(domains)


def test_cookie_names(as_user, client):
    client.get("/login")
    c = as_user("maya.chen")
    c.get("/")
    names = {ck.key for ck in c._cookies.values()} | {ck.key for ck in client._cookies.values()}
    assert names and all(n.startswith("nexalink_") for n in names), names


def test_brand_colours_and_logo():
    css = (PKG / "static" / "css" / "app.css").read_text()
    assert "#1f8f3a" in css.lower() and "#17702d" in css.lower()
    assert (PKG / "static" / "img" / "logo.svg").read_text().lstrip().startswith("<svg")


def test_login_page_through_a_real_sign_in(app):
    login(app.test_client(), "maya.chen")
