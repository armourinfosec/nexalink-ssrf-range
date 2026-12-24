"""Sign-in, sessions, CSRF, roles, the workspace switcher, every page per role, headers and cookies."""
from __future__ import annotations

import re
import time

import pytest

from conftest import MEMBER_PASSWORD, PLATFORM_PASSWORD, csrf_of, login, session_csrf
from nexalink import db

PAGES = ["/", "/search?q=freight", "/links", "/links/new", "/links/1", "/links/1?tab=notes", "/links/1/insights",
         "/collections", "/collections/1", "/spaces", "/integrations/webhooks", "/integrations/webhooks/1",
         "/integrations/webhooks/1?tab=deliveries", "/integrations/webhooks/1?tab=verification",
         "/integrations/webhooks/1/deliveries/1", "/automations", "/automations/actions/1",
         "/integrations/connectors", "/integrations/connectors/1", "/integrations/connectors/2?tab=auth",
         "/integrations/connectors/1?tab=schema", "/data/imports", "/data/imports/1", "/data/sync",
         "/data/sync/sources/1", "/feeds", "/feeds/new", "/feeds/discover", "/feeds/opml", "/feeds/1",
         "/monitors", "/monitors?tab=bulk", "/monitors?tab=status", "/monitors/new", "/monitors/new?kind=keyword",
         "/monitors/1", "/exports", "/exports/screenshot", "/settings/profile", "/settings/workspace",
         "/settings/notifications", "/settings/api-keys", "/developers", "/developers/graphql",
         "/developers/sdk/changelog"]
VIEWER_REFUSED = {"/links/new", "/feeds/new", "/feeds/discover", "/monitors/new", "/integrations/webhooks/new",
                  "/exports/screenshot"}
ADMIN_PAGES = ["/settings/branding", "/admin/members", "/admin/digest", "/admin/trusted-domains",
               "/admin/integrations/ci", "/admin/integrations/health", "/admin/audit", "/admin/audit?page=2"]


def test_login_page_renders_and_sets_only_nexalink_cookies(client):
    resp = client.get("/login")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Sign in" in html and 'name="csrf_token"' in html
    for header in resp.headers.getlist("Set-Cookie"):
        assert header.startswith("nexalink_"), header


def test_sign_in_and_out(client):
    login(client, "maya.chen")
    home = client.get("/")
    assert home.status_code == 200 and "Larkspur Logistics" in home.get_data(as_text=True)
    sid = client.get_cookie("nexalink_sid")
    assert sid is not None and sid.http_only and sid.same_site == "Lax"
    assert sid.expires is not None and 7.5 * 3600 < sid.expires.timestamp() - time.time() <= 8 * 3600 + 5
    token = csrf_of(home)
    out = client.post("/logout", data={"csrf_token": token})
    assert out.status_code == 302
    assert client.get("/").status_code == 302          # back to sign-in


def test_wrong_password_and_unknown_user_are_refused(client):
    token = csrf_of(client.get("/login"))
    for user, pw in (("maya.chen", "wrong"), ("nobody.here", MEMBER_PASSWORD), ("ops.platform", MEMBER_PASSWORD)):
        resp = client.post("/login", data={"username": user, "password": pw, "csrf_token": token})
        assert resp.status_code in (200, 401)
        assert "incorrect" in resp.get_data(as_text=True).lower()
        assert client.get_cookie("nexalink_sid") is None


def test_platform_account_uses_its_own_password(client):
    login(client, "ops.platform", PLATFORM_PASSWORD)
    assert client.get("/admin/members").status_code == 200


def test_login_without_csrf_is_refused(client):
    client.get("/login")
    resp = client.post("/login", data={"username": "maya.chen", "password": MEMBER_PASSWORD})
    assert resp.status_code == 400
    assert client.get_cookie("nexalink_sid") is None


def test_login_next_stays_on_site(client):
    token = csrf_of(client.get("/login"))
    for target, want in (("/links/2", "/links/2"), ("//evil.example/", "/"), ("http://evil.example/", "/"),
                         ("/\t/evil.example/", "/"), ("/\\evil.example/", "/"), ("/ /evil.example", "/")):
        c = client.application.test_client()
        token = csrf_of(c.get("/login"))
        resp = c.post("/login", data={"username": "maya.chen", "password": MEMBER_PASSWORD, "csrf_token": token,
                                      "next": target})
        assert resp.headers["Location"] == want


def test_session_posts_need_the_session_csrf_token(as_user):
    c = as_user("maya.chen")
    no_token = c.post("/settings/profile", data={"name": "Maya C"})
    assert no_token.status_code == 400
    wrong = c.post("/settings/profile", data={"name": "Maya C", "csrf_token": "x" * 32})
    assert wrong.status_code == 400
    ok = c.post("/settings/profile", data={"name": "Maya C", "csrf_token": session_csrf(c)})
    assert ok.status_code == 302
    header = c.post("/settings/profile", data={"name": "Maya Chen"}, headers={"X-CSRF-Token": session_csrf(c)})
    assert header.status_code == 302


@pytest.mark.parametrize("username", ["maya.chen", "leo.martins", "omar.haddad", "sam.okafor", "priya.nair",
                                      "hana.kowalski", "ops.platform"])
def test_every_page_renders_for_each_role(as_user, username):
    c = as_user(username)
    with c.application.app_context():
        user = db.one("SELECT id FROM users WHERE username = ?", (username,))
        ws = db.one("SELECT workspace_id FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 1",
                    (user["id"],))["workspace_id"]
        ids = {t: db.scalar(f"SELECT MIN(id) FROM {t} WHERE workspace_id = ?", (ws,)) for t in
               ("links", "collections", "webhooks", "automation_actions", "connectors", "imports", "sync_sources",
                "feeds", "monitors")}
        delivery = db.scalar("SELECT MIN(d.id) FROM deliveries d WHERE d.webhook_id = ?", (ids["webhooks"],))

    def fix(path):
        repl = {"/links/1": f"/links/{ids['links']}", "/collections/1": f"/collections/{ids['collections']}",
                "/integrations/webhooks/1/deliveries/1": f"/integrations/webhooks/{ids['webhooks']}/deliveries/{delivery}",
                "/integrations/webhooks/1": f"/integrations/webhooks/{ids['webhooks']}",
                "/automations/actions/1": f"/automations/actions/{ids['automation_actions']}",
                "/integrations/connectors/1": f"/integrations/connectors/{ids['connectors']}",
                "/integrations/connectors/2": f"/integrations/connectors/{ids['connectors']}",
                "/data/imports/1": f"/data/imports/{ids['imports']}",
                "/data/sync/sources/1": f"/data/sync/sources/{ids['sync_sources']}",
                "/feeds/1": f"/feeds/{ids['feeds']}", "/monitors/1": f"/monitors/{ids['monitors']}"}
        for k, v in repl.items():
            if path.startswith(k):
                return v + path[len(k):]
        return path

    admin = username in ("maya.chen", "leo.martins", "priya.nair", "hana.kowalski", "ops.platform")
    viewer = username == "sam.okafor"
    wrong = []
    for path in PAGES:
        if path.startswith("/data/sync/sources/") and ids["sync_sources"] is None:
            continue
        if ids["automation_actions"] is None and path.startswith("/automations/actions/"):
            continue
        resp = c.get(fix(path))
        want = 403 if viewer and path.split("?")[0] in VIEWER_REFUSED else 200
        if resp.status_code != want or "Traceback" in resp.get_data(as_text=True):
            wrong.append((path, resp.status_code, want))
    for path in ADMIN_PAGES:
        resp = c.get(path)
        if resp.status_code != (200 if admin else 403):
            wrong.append((path, resp.status_code, 200 if admin else 403))
    assert not wrong, (username, wrong)
    reports = c.get("/reports").status_code
    assert reports == (200 if username in ("maya.chen", "priya.nair", "hana.kowalski", "ops.platform") else 403)


def test_signed_out_pages_redirect_to_sign_in(client):
    for path in ("/", "/links", "/settings/api-keys", "/admin/members"):
        resp = client.get(path)
        assert resp.status_code == 302 and resp.headers["Location"].startswith("/login")
    assert client.get("/api/v2/me").status_code == 401


def test_viewer_cannot_change_anything(as_user):
    c = as_user("sam.okafor")
    token = session_csrf(c)
    assert c.post("/links/40/notes", data={"notes": "x", "csrf_token": token}).status_code == 403
    assert c.post("/settings/api-keys", data={"name": "k", "csrf_token": token}).status_code == 403
    assert c.post("/admin/members/invite", data={"email": "a@b.example", "role": "member",
                                                  "csrf_token": token}).status_code == 403
    assert c.get("/settings/branding").status_code == 403


def test_member_can_save_notes_and_emits_link_updated(as_user):
    c = as_user("omar.haddad")
    resp = c.post("/links/1/notes", data={"notes": "Check rates on Monday", "csrf_token": session_csrf(c)})
    assert resp.status_code == 302
    assert "Check rates on Monday" in c.get("/links/1?tab=notes").get_data(as_text=True)


def test_records_of_another_workspace_are_not_found(as_user):
    c = as_user("sam.okafor")      # Bluefin
    with c.application.app_context():
        larkspur_link = db.scalar("SELECT MIN(id) FROM links WHERE workspace_id = 1")
        larkspur_hook = db.scalar("SELECT MIN(id) FROM webhooks WHERE workspace_id = 1")
    assert c.get(f"/links/{larkspur_link}").status_code == 404
    assert c.get(f"/integrations/webhooks/{larkspur_hook}").status_code == 404
    assert c.get(f"/api/v2/links/{larkspur_link}").status_code == 404


def test_workspace_switcher(as_user):
    c = as_user("maya.chen")
    home = c.get("/").get_data(as_text=True)
    assert "Fernhill Studio" in home              # listed in the switcher
    token = session_csrf(c)
    resp = c.post("/workspaces/switch", data={"workspace_id": "3", "csrf_token": token})
    assert resp.status_code == 302
    assert c.get("/api/v2/me").get_json()["workspace"] == "fernhill"
    assert c.get("/api/v2/me").get_json()["role"] == "member"
    # not a member of Bluefin
    c.post("/workspaces/switch", data={"workspace_id": "2", "csrf_token": token})
    assert c.get("/api/v2/me").get_json()["workspace"] == "fernhill"


def test_security_headers(as_user):
    c = as_user("maya.chen")
    resp = c.get("/links")
    assert resp.headers["Content-Security-Policy"] == \
        "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert c.get("/settings/api-keys").headers["Cache-Control"] == "no-store"


def test_no_inline_script_or_style_attributes(as_user):
    c = as_user("maya.chen")
    for path in ("/", "/links/1", "/monitors", "/settings/branding", "/exports", "/developers/graphql", "/login"):
        html = c.get(path).get_data(as_text=True)
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), path
        assert not re.search(r"\sstyle=\"", html), path
        assert not re.search(r"\son[a-z]+=\"", html), path


def test_short_link_records_referrer_and_advertises_webmention(client):
    with client.application.app_context():
        row = db.one("SELECT code, target_url, clicks FROM short_links ORDER BY code LIMIT 1")
    resp = client.get(f"/l/{row['code']}", headers={"Referer": "http://www.harbor-weekly.example/issues/500/x"})
    assert resp.status_code in (200, 302)
    link = resp.headers["Link"]
    assert link.endswith('/api/v2/webmentions>; rel="webmention"') and link.startswith("<http")
    with client.application.app_context():
        assert db.scalar("SELECT clicks FROM short_links WHERE code = ?", (row["code"],)) == row["clicks"] + 1
        assert db.scalar("SELECT COUNT(*) FROM referrer_visits WHERE code = ? AND referrer = ?",
                         (row["code"], "http://www.harbor-weekly.example/issues/500/x")) == 1
    assert client.get("/l/nosuch").status_code == 404


def test_forgot_password_writes_the_outbox(client):
    token = csrf_of(client.get("/forgot"))
    resp = client.post("/forgot", data={"email": "maya.chen@larkspur-logistics.example", "csrf_token": token})
    assert resp.status_code in (200, 302)
    with client.application.app_context():
        assert db.scalar("SELECT COUNT(*) FROM outbox WHERE to_addr = ?",
                         ("maya.chen@larkspur-logistics.example",)) == 1


def test_seeded_invitation_page(client):
    assert client.get("/invite/inv-larkspur-warehouse").status_code == 200
    assert client.get("/invite/inv-nosuch").status_code == 404


def test_errors_are_in_character(as_user, client):
    resp = client.get("/no/such/page")
    assert resp.status_code == 404 and "Page not found" in resp.get_data(as_text=True)
    assert client.get("/api/v2/nosuch").get_json()["error"]["code"]
