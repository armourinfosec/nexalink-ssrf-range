"""API keys, REST (v1 and v2), the OpenAPI document and the plug-in REST registry."""
from __future__ import annotations

import re

from conftest import csrf_of, new_key, session_csrf
from nexalink import db


def bearer(key):
    return {"Authorization": f"Bearer {key}"}


def test_api_keys_are_created_at_run_time_shown_once_and_revocable(as_user):
    c = as_user("maya.chen")
    with c.application.app_context():
        assert db.scalar("SELECT COUNT(*) FROM api_keys") == 0          # never seeded
    resp = c.post("/settings/api-keys", data={"name": "Reporting script", "csrf_token": session_csrf(c)},
                  follow_redirects=True)
    html = resp.get_data(as_text=True)
    keys = re.findall(r"nxk_[A-Za-z0-9_-]{32}", html)
    assert len(set(keys)) == 1, "the new key is shown once"
    key = keys[0]
    with c.application.app_context():
        row = db.one("SELECT * FROM api_keys")
        assert key not in (row["key_hash"], row["secret_enc"]) and row["prefix"] == key[:10]
    assert key not in c.get("/settings/api-keys").get_data(as_text=True)
    anon = c.application.test_client()
    me = anon.get("/api/v2/me", headers=bearer(key))
    assert me.status_code == 200 and me.get_json()["username"] == "maya.chen"
    assert anon.get("/api/v2/me", headers={"X-NexaLink-Key": key}).get_json()["workspace"] == "larkspur"
    c.post(f"/settings/api-keys/{row['id']}/revoke", data={"csrf_token": session_csrf(c)})
    assert anon.get("/api/v2/me", headers=bearer(key)).status_code == 401


def test_viewer_cannot_create_keys_and_a_user_holds_at_most_ten(as_user, app):
    viewer = as_user("sam.okafor")
    assert viewer.post("/settings/api-keys", data={"name": "x", "csrf_token": session_csrf(viewer)}).status_code == 403
    c = as_user("leo.martins")
    for i in range(11):
        c.post("/settings/api-keys", data={"name": f"k{i}", "csrf_token": session_csrf(c)})
    with app.app_context():
        assert db.scalar("SELECT COUNT(*) FROM api_keys WHERE revoked_at IS NULL") == 10


def test_bad_key_is_401(client):
    assert client.get("/api/v2/me", headers=bearer("nxk_" + "a" * 32)).status_code == 401
    assert client.get("/api/v2/me").get_json()["error"]["code"] == "unauthorized"


def test_key_requests_need_no_csrf_but_session_requests_do(app, as_user):
    key = new_key(app, "maya.chen")
    c = app.test_client()
    resp = c.patch("/api/v2/workspace", json={"timezone": "Europe/Dublin"}, headers=bearer(key))
    assert resp.status_code == 200, resp.get_data(as_text=True)
    s = as_user("maya.chen")
    assert s.patch("/api/v2/workspace", json={"timezone": "UTC"}).status_code == 400
    ok = s.patch("/api/v2/workspace", json={"timezone": "UTC"}, headers={"X-CSRF-Token": session_csrf(s)})
    assert ok.status_code == 200 and ok.get_json()["settings"]["timezone"] == "UTC"


def test_core_rest_endpoints(app):
    key = new_key(app, "priya.nair")
    c = app.test_client()
    h = bearer(key)
    links = c.get("/api/v2/links", headers=h).get_json()
    assert links and all(isinstance(x, dict) for x in (links["links"] if isinstance(links, dict) else links))
    for path in ("/api/v2/collections", "/api/v2/webhooks", "/api/v2/feeds", "/api/v2/monitors", "/api/v2/imports",
                 "/api/v2/workspace", "/api/v1/me"):
        resp = c.get(path, headers=h)
        assert resp.status_code == 200, path
    with app.app_context():
        link = db.scalar("SELECT MIN(id) FROM links WHERE workspace_id = 2")
        coll = db.scalar("SELECT MIN(id) FROM collections WHERE workspace_id = 2")
    assert c.get(f"/api/v2/links/{link}", headers=h).get_json()["id"] == link
    assert c.get(f"/api/v2/collections/{coll}", headers=h).status_code == 200
    assert c.get("/api/v2/links/999999", headers=h).status_code == 404


def test_workspace_patch_roles_fields_and_unknown_keys(app):
    owner, member = new_key(app, "maya.chen"), new_key(app, "omar.haddad")
    c = app.test_client()
    assert c.patch("/api/v2/workspace", json={"name": "Larkspur"}, headers=bearer(member)).status_code == 403
    resp = c.patch("/api/v2/workspace", json={"example": {"colour": "#1f8f3a"}}, headers=bearer(owner))
    assert resp.status_code == 200 and resp.get_json()["example"] == {"colour": "#1f8f3a"}
    bad = c.patch("/api/v2/workspace", json={"example": {"colour": "green"}}, headers=bearer(owner))
    assert bad.status_code == 422 and bad.get_json()["error"]["code"] == "invalid_colour"
    unknown = c.patch("/api/v2/workspace", json={"nosuch": 1}, headers=bearer(owner))
    assert unknown.status_code == 422 and unknown.get_json()["error"]["code"] == "unknown_field"
    assert c.patch("/api/v2/workspace", json={"name": "X"}, headers=bearer(owner)).status_code == 422


def test_openapi_lists_documented_v2_routes_only(client):
    doc = client.get("/api/v2/openapi.json").get_json()
    assert doc["openapi"].startswith("3.") and doc["info"]["title"] == "NexaLink API"
    paths = doc["paths"]
    assert "/api/v2/example/notes" in paths and paths["/api/v2/example/notes"]["get"]["summary"] == \
        "List the workspace's notes"
    assert "/api/v2/example/notes/{note_id}" in paths
    assert paths["/api/v2/example/notes/{note_id}"]["delete"]["parameters"][0]["schema"]["type"] == "integer"
    assert "/api/v2/example/hidden" not in paths and "/api/v2/example/public" not in paths
    assert "/api/v2/openapi.json" not in paths
    assert not any(p.startswith("/api/v1") for p in paths)
    assert "/api/v2/me" in paths and "patch" in paths["/api/v2/workspace"]
    assert client.get("/api/v1/openapi.json").status_code == 404


def test_feature_rest_routes(app):
    c = app.test_client()
    member, owner = new_key(app, "omar.haddad"), new_key(app, "maya.chen")
    notes = c.get("/api/v2/example/notes", headers=bearer(member)).get_json()
    assert [n["body"] for n in notes["notes"]] == ["Check the carrier contract", "Call the port office"]
    assert notes["mode"] == "vulnerable"
    nid = notes["notes"][0]["id"]
    assert c.delete(f"/api/v2/example/notes/{nid}", headers=bearer(member)).status_code == 403
    assert c.delete(f"/api/v2/example/notes/{nid}", headers=bearer(owner)).get_json() == {"deleted": nid}
    assert c.delete(f"/api/v2/example/notes/{nid}", headers=bearer(owner)).status_code == 404
    assert c.post("/api/v2/example/hidden", headers=bearer(member)).get_json() == {"hidden": True}
    assert c.post("/api/v2/example/hidden").status_code == 401
    assert c.post("/api/v2/example/public").get_json() == {"anonymous": True}
    assert c.get("/api/v1/example/legacy", headers=bearer(member)).get_json() == {"legacy": True}


def test_rate_limit_is_per_account(app):
    c = app.test_client()
    a, b = new_key(app, "omar.haddad"), new_key(app, "jonas.weber")
    assert [c.post("/api/v2/example/limited", headers=bearer(a)).status_code for _ in range(3)] == [200, 200, 429]
    assert c.post("/api/v2/example/limited", headers=bearer(b)).status_code == 200


def test_core_get_and_feature_post_share_a_path(as_user):
    c = as_user("omar.haddad")
    assert c.get("/links").status_code == 200
    resp = c.post("/links", data={"url": "http://www.northwind-news.example/x", "csrf_token": session_csrf(c)})
    assert resp.status_code == 302 and "/links/" in resp.headers["Location"]


def test_anonymous_form_posts_need_the_anon_csrf_token(client):
    resp = client.post("/forgot", data={"email": "x@y.example"})
    assert resp.status_code == 400
    token = csrf_of(client.get("/forgot"))
    assert client.post("/forgot", data={"email": "x@y.example", "csrf_token": token}).status_code == 200
