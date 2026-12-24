"""The internal API (port 9000 only, X-Lab-Control-Token) and the port split between product and internal API."""
from __future__ import annotations

from conftest import CONTROL_TOKEN, login, session_csrf
from nexalink import db

H = {"X-Lab-Control-Token": CONTROL_TOKEN}


def test_internal_api_answers_only_on_port_9000(client, internal):
    assert client.get("/internal/info", headers=H).status_code == 404
    assert client.post("/internal/modes", json={"modes": {}}, headers=H).status_code == 404
    assert internal.get("/internal/info", headers=H).status_code == 200
    assert internal.get("/login").status_code == 404           # the product is not on the control address
    assert internal.get("/api/v2/openapi.json").status_code == 404
    assert internal.get("/healthz").get_json()["ok"] is True
    assert client.get("/healthz").status_code == 200


def test_token_is_required(internal):
    for headers in ({}, {"X-Lab-Control-Token": "wrong"}, {"X-Lab-Control-Token": ""}):
        assert internal.get("/internal/info", headers=headers).status_code == 403
        assert internal.post("/internal/datasets/restore", json={"datasets": []}, headers=headers).status_code == 403


def test_info_lists_datasets_and_default_mode(internal):
    info = internal.get("/internal/info", headers=H).get_json()
    assert info["default_mode"] == "vulnerable"
    assert {"accounts", "links", "webhooks", "feeds", "monitors", "example"} <= set(info["datasets"])


def test_modes_are_set_and_read_by_features(app, internal):
    from conftest import new_key
    key = new_key(app, "maya.chen")
    c = app.test_client()
    assert c.get("/api/v2/example/notes", headers={"Authorization": f"Bearer {key}"}).get_json()["mode"] == \
        "vulnerable"
    resp = internal.post("/internal/modes", json={"modes": {"example.notes": "secure"}}, headers=H)
    assert resp.status_code == 200 and resp.get_json()["modes"]["example.notes"] == "secure"
    assert c.get("/api/v2/example/notes", headers={"Authorization": f"Bearer {key}"}).get_json()["mode"] == "secure"
    assert internal.post("/internal/modes", json={"modes": {"example.notes": "off"}}, headers=H).status_code == 400
    assert internal.post("/internal/modes", json={"modes": "secure"}, headers=H).status_code == 400
    assert internal.get("/internal/info", headers=H).get_json()["modes"] == {"example.notes": "secure"}


def test_dataset_restore_puts_back_core_and_feature_rows(app, internal, as_user):
    c = as_user("maya.chen")
    c.post("/links/1/notes", data={"notes": "changed", "csrf_token": session_csrf(c)})
    with app.app_context():
        db.execute("DELETE FROM example_notes")
        db.execute("DELETE FROM example_link_tags")
        db.execute("DELETE FROM webhooks")
        links_before = db.scalar("SELECT COUNT(*) FROM links")
    resp = internal.post("/internal/datasets/restore", json={"datasets": ["links", "example"]}, headers=H)
    assert resp.status_code == 200 and resp.get_json()["restored"] == ["links", "example"]
    with app.app_context():
        assert db.scalar("SELECT notes FROM links WHERE id = 1") == ""
        assert db.scalar("SELECT COUNT(*) FROM links") == links_before == 64
        assert db.scalar("SELECT COUNT(*) FROM example_notes") == 3
        assert db.scalar("SELECT COUNT(*) FROM example_link_tags") == 1
        assert db.scalar("SELECT COUNT(*) FROM webhooks") == 0         # not restored
    internal.post("/internal/datasets/restore", json={"datasets": []}, headers=H)
    with app.app_context():
        assert db.scalar("SELECT COUNT(*) FROM webhooks") == 8
    bad = internal.post("/internal/datasets/restore", json={"datasets": ["nosuch"]}, headers=H)
    assert bad.status_code == 400 and bad.get_json()["error"]["code"] == "unknown_dataset"
    assert internal.post("/internal/datasets/restore", json={"datasets": "links"}, headers=H).status_code == 400


def test_restore_keeps_sign_in_working(app, internal, as_user):
    c = as_user("maya.chen")
    internal.post("/internal/datasets/restore", json={"datasets": ["accounts"]}, headers=H)
    login(app.test_client(), "maya.chen")
    login(app.test_client(), "ops.platform")
    del c


def test_sessions_revoke(app, internal, as_user):
    maya, leo = as_user("maya.chen"), as_user("leo.martins")
    resp = internal.post("/internal/sessions/revoke", json={"users": ["maya.chen"]}, headers=H)
    assert resp.get_json()["revoked"] == 1
    assert maya.get("/").status_code == 302 and leo.get("/").status_code == 200
    internal.post("/internal/sessions/revoke", json={"all": True}, headers=H)
    assert leo.get("/").status_code == 302
    assert internal.post("/internal/sessions/revoke", json={}, headers=H).status_code == 400
