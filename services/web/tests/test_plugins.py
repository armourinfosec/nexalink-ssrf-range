"""The plug-in system: discovery, schema and datasets, panels, events, and the worker RPC and cache clients
(against a fake worker and a fake cache on 127.0.0.x)."""
from __future__ import annotations

import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import REDIS_PASSWORD, SERVICE_KEY, build_app, login, session_csrf
from example_feature import CALLS
from nexalink import cache, db, rpc
from nexalink.config import WORKER_OCTET
from nexalink.features import discover
from nexalink.panels import SLOTS


def test_discover_imports_feature_modules_in_name_order():
    mods = discover()
    names = [m.__name__.rsplit(".", 1)[1] for m in mods]
    assert names == sorted(names) and not any(n.startswith("_") for n in names)


def test_feature_schema_tables_exist(app):
    with app.app_context():
        tables = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"example_notes", "example_link_tags", "links", "users", "api_keys", "sessions"} <= tables


def test_panels_render_in_their_slots(as_user):
    c = as_user("maya.chen")
    home = c.get("/").get_data(as_text=True)
    assert "data-example-panel" in home and "Notes: 2" in home
    link = c.get("/links/1").get_data(as_text=True)
    assert "Tags on 1: 1" in link
    c.post("/workspaces/switch", data={"workspace_id": "3", "csrf_token": session_csrf(c)})
    with c.application.app_context():
        fern = db.scalar("SELECT MIN(id) FROM links WHERE workspace_id = 3")
    assert "data-example-link" not in c.get(f"/links/{fern}").get_data(as_text=True)   # context returned False


def test_every_template_slot_is_declared():
    import pathlib
    import re
    root = pathlib.Path(__file__).resolve().parent.parent / "nexalink" / "templates"
    used = set()
    for path in root.rglob("*.html"):
        used |= set(re.findall(r"panels\('([a-z.]+)'", path.read_text()))
    assert used <= set(SLOTS) and used


def test_events_reach_subscribers_and_a_failing_one_is_isolated(as_user):
    c = as_user("omar.haddad")
    resp = c.post("/links", data={"url": "http://www.northwind-news.example/y", "csrf_token": session_csrf(c)})
    assert resp.status_code == 302
    assert CALLS and CALLS[-1][0:2] == ("event", "link.created")


def test_seed_restore_is_repeatable_and_passwords_follow_the_environment(tmp_path):
    first = build_app(tmp_path)
    login(first.test_client(), "maya.chen")
    changed = build_app(tmp_path, NEXALINK_LAB_PASSWORD="Another-Member-Pass-2")
    login(changed.test_client(), "maya.chen", "Another-Member-Pass-2")
    c = changed.test_client()
    from conftest import csrf_of, MEMBER_PASSWORD
    tok = csrf_of(c.get("/login"))
    assert c.post("/login", data={"username": "maya.chen", "password": MEMBER_PASSWORD,
                                  "csrf_token": tok}).status_code == 401


def test_seed_counts(app):
    want = {"workspaces": 3, "users": 14, "collections": 9, "links": 64, "webhooks": 8, "deliveries": 120,
            "connectors": 6, "imports": 10, "import_rows": 400, "feeds": 12, "feed_items": 180, "monitors": 10,
            "status_pages": 2, "exports": 15, "short_links": 30, "audit_events": 200, "api_keys": 0}
    with app.app_context():
        got = {t: db.scalar(f"SELECT COUNT(*) FROM {t}") for t in want}
        assert got == want
        assert db.scalar("SELECT COUNT(*) FROM monitor_results WHERE monitor_id = 1") >= 7 * 12
        assert db.one("SELECT * FROM workspaces WHERE slug = 'bluefin'")["policy"] == "trusted_domains_only"
        assert db.one("SELECT base_url FROM connectors WHERE id = 2")["base_url"] == "http://id.partner-sso.example"
        assert db.scalar("SELECT COUNT(*) FROM trusted_domains WHERE workspace_id = 2 AND "
                         "domain = 'www.northwind-news.example'") == 1
        assert db.scalar("SELECT COUNT(DISTINCT webhook_id) FROM deliveries") == 8
        assert db.scalar("SELECT COUNT(*) FROM deliveries d JOIN webhooks w ON w.id = d.webhook_id "
                         "WHERE w.url NOT LIKE 'http://hooks.acmecrm.example/%'") == 0
        roles = {r["username"]: r["role"] for r in db.query(
            "SELECT u.username, m.role FROM memberships m JOIN users u ON u.id = m.user_id "
            "JOIN workspaces w ON w.id = m.workspace_id WHERE w.slug IN ('larkspur', 'bluefin')")}
        assert roles["maya.chen"] == "owner" and roles["leo.martins"] == "admin" and roles["sam.okafor"] == "viewer"
        assert db.scalar("SELECT is_platform_admin FROM users WHERE username = 'ops.platform'") == 1


# -- worker RPC and cache, against fakes on 127.0.0.x --------------------------------------------------------------
class _Worker(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Worker.seen.append((self.path, self.headers.get("X-NexaLink-Service-Key"), body))
        status, out = 200, {"ok": True, "result": {"title": "Fetched"}}
        if self.path.endswith("/refuse"):
            status, out = 422, {"ok": False, "error": {"code": "blocked", "message": "That address is not allowed."}}
        if self.path.endswith("/empty"):
            status, out = 502, None
        raw = b"" if out is None else json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_a):
        pass


@pytest.fixture
def fake_worker():
    _Worker.seen = []
    srv = ThreadingHTTPServer((f"127.0.0.{WORKER_OCTET['previews']}", 7000), _Worker)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield _Worker
    srv.shutdown()
    srv.server_close()


def test_rpc_op_and_baseline_carry_the_service_key_and_actor(app, fake_worker):
    with app.test_request_context("/"):
        from flask import g
        from nexalink import auth
        g.new_cookies = []
        user = db.one("SELECT * FROM users WHERE username = 'priya.nair'")
        auth._set_identity(user, 2, "session")
        out = rpc.op("previews", "unfurl", {"url": "http://www.northwind-news.example/"})
        assert out == {"ok": True, "result": {"title": "Fetched"}}
        rpc.baseline("previews", "unfurl", {"url": "http://www.northwind-news.example/"})
        refused = rpc.op("previews", "refuse", {})
        assert refused["ok"] is False and refused["error"]["code"] == "blocked"
        with pytest.raises(rpc.RpcError) as err:
            rpc.op("previews", "empty", {})
        assert err.value.message == rpc.BUSY
        with pytest.raises(rpc.RpcError):
            rpc.op("hooks", "deliver", {})               # nothing listens on 127.0.0.102
        with pytest.raises(rpc.RpcError):
            rpc.op("nosuch", "x", {})
    path, key, body = fake_worker.seen[0]
    assert path == "/v1/ops/unfurl" and key == SERVICE_KEY
    assert body["actor"] == {"user": "priya.nair", "workspace": "bluefin", "roles": ["owner"],
                             "workspace_name": "Bluefin Analytics"}
    assert body["trigger"] == "interactive" and body["params"]["url"] == "http://www.northwind-news.example/"
    assert len(body["request_ref"]) == 12
    assert fake_worker.seen[1][0] == "/v1/baseline/unfurl" and fake_worker.seen[1][2]["trigger"] == "background"


class _Redis(socketserver.StreamRequestHandler):
    seen: list = []
    values = {"nexalink.flags.larkspur.white_label": "1", "nexalink.quota.larkspur.imports": "40"}

    def handle(self):
        while True:
            line = self.rfile.readline()
            if not line:
                return
            n = int(line[1:])
            args = []
            for _ in range(n):
                size = int(self.rfile.readline()[1:])
                args.append(self.rfile.read(size + 2)[:-2].decode())
            _Redis.seen.append(args)
            if args[0] == "AUTH":
                self.wfile.write(b"+OK\r\n" if args[1:] == ["web", REDIS_PASSWORD] else b"-WRONGPASS\r\n")
            elif args[0] == "GET":
                v = _Redis.values.get(args[1])
                self.wfile.write(b"$-1\r\n" if v is None else b"$%d\r\n%s\r\n" % (len(v), v.encode()))


@pytest.fixture
def fake_cache():
    _Redis.seen = []
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    srv = socketserver.ThreadingTCPServer(("127.0.0.60", 6379), _Redis)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield _Redis
    srv.shutdown()
    srv.server_close()


def test_cache_reads_flags_and_quotas_as_user_web(app, fake_cache):
    with app.app_context():
        assert cache.flag("larkspur", "white_label") is True
        assert cache.flag("larkspur", "priority_support") is False
        assert cache.quota("larkspur", "imports", 25) == 40
        assert cache.quota("bluefin", "imports", 25) == 25
    assert fake_cache.seen[0] == ["AUTH", "web", REDIS_PASSWORD]
    assert all(cmd[0] in ("AUTH", "GET") for cmd in fake_cache.seen)


def test_cache_down_falls_back(app):
    with app.app_context():
        assert cache.get("nexalink.flags.larkspur.white_label") is None
        assert cache.quota("larkspur", "imports", 25) == 25


def test_home_page_uses_cache_quotas(as_user, fake_cache):
    html = as_user("maya.chen").get("/").get_data(as_text=True)
    assert 'max="40"' in html
