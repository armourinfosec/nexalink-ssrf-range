"""The Ops Console: value pages, plan and role actions, alert intake, events, reset and the control API."""
from __future__ import annotations

import re

import pytest

from service.app import OBJECTS, VALUE_PAGES, State, build_app, build_control
from service.kit import NOT_PROVISIONED, Events

KEY = "control-key-for-tests"


@pytest.fixture
def state(events):
    return State(Events("admin", sink=events.append))


@pytest.fixture
def console(state, serve):
    return serve(build_app(state))


@pytest.fixture
def control(state, serve):
    return serve(build_control(state, KEY))


def seed(control, slots):
    return control.json("POST", "/v1/control/seed", {"slots": slots}, headers={"X-NexaLink-Control-Key": KEY})


@pytest.mark.parametrize("path,slot", sorted(VALUE_PAGES.items()))
def test_every_value_page_shows_its_slot_inside_a_page(console, control, path, slot):
    status, before = console.text(path)
    assert status == 200 and NOT_PROVISIONED in before
    value = f"VAL_{slot}_0189"   # test values are never token-shaped
    assert seed(control, {slot: value})[0] == 200
    status, text = console.text(path)
    assert status == 200 and value in text
    assert len(text) > len(value) + 200, "the value sits inside a realistic page"
    assert text.index(value) < 1500, "the value is in the first part of the page (excerpts show only that)"


def test_board_audit_value_is_in_the_title(console, control):
    seed(control, {"admin.audit.board_title": "BOARD_0189_TITLE"})
    _s, text = console.text("/audit/board")
    title = re.search(r"<title>(.*?)</title>", text).group(1)
    assert "BOARD_0189_TITLE" in title


def test_values_only_on_their_own_page(console, control):
    seed(control, {"admin.relay.key": "RELAY_0189_KEY"})
    for path in VALUE_PAGES:
        if path != "/relay/key":
            assert "RELAY_0189_KEY" not in console.text(path)[1]


def test_any_host_header_is_served(console):
    for host in ("admin.nexalink.internal", "d1.203-0-113-10.172-31-93-20.rebind.oast.test", "172.31.93.20", "x"):
        assert console.get("/status", host_header=host)[0] == 200


def test_upgrade_changes_the_plan_on_get_and_emits_an_event(console, events, state):
    status, text = console.text("/workspaces/larkspur-sandbox/upgrade?plan=enterprise")
    assert status == 200 and "Enterprise" in text
    assert state.workspaces["larkspur-sandbox"]["plan"] == "enterprise"
    ev = events[-1]
    assert (ev["target"], ev["event"], ev["object"]) == ("admin", "workspace.plan_changed", "larkspur-sandbox")
    assert ev["detail"] == {"plan": "enterprise", "previous": "starter"}
    assert ev["source_ip"] == "127.0.0.1" and ev["request_line"].startswith("GET /workspaces/larkspur-sandbox/upgrade")


def test_upgrade_rejects_unknown_plans_and_workspaces(console, events):
    assert console.get("/workspaces/larkspur-sandbox/upgrade?plan=platinum")[0] == 400
    assert console.get("/workspaces/nope/upgrade?plan=team")[0] == 404
    assert not events


def role(console, user="jonas.weber", body=None, headers=None):
    hdrs = {"Content-Type": "application/json", "X-Requested-By": "ops-console"}
    hdrs.update(headers or {})
    return console.request("POST", f"/api/v1/accounts/{user}/role", body if body is not None else
                           b'{"role": "platform_admin"}', hdrs)


def test_role_change_needs_json_and_the_console_header(console, events, state):
    assert role(console, headers={"Content-Type": "application/x-www-form-urlencoded"})[0] == 415
    assert role(console, headers={"X-Requested-By": "someone"})[0] == 403
    assert console.request("POST", "/api/v1/accounts/jonas.weber/role", b'{"role":"platform_admin"}',
                           {"Content-Type": "application/json"})[0] == 403
    assert console.request("GET", "/api/v1/accounts/jonas.weber/role")[0] == 405
    assert role(console, body=b'{"role": "emperor"}')[0] == 400
    assert role(console, body=b"not json")[0] == 400
    assert role(console, user="nobody")[0] == 404
    assert not events
    assert state.accounts["jonas.weber"]["role"] == "member"


def test_role_change_works_and_emits_an_event(console, events, state):
    status, _h, _b = role(console)
    assert status == 200
    assert state.accounts["jonas.weber"]["role"] == "platform_admin"
    ev = events[-1]
    assert (ev["event"], ev["object"], ev["detail"]["role"]) == ("account.role_changed", "jonas.weber",
                                                                 "platform_admin")


def test_alert_intake(console, events):
    status, body = console.json("POST", "/alerts/intake", {"fault": "env:Sender"})
    assert status == 200 and body["accepted"]
    assert events[-1]["event"] == "alert.ingested" and events[-1]["object"] == "intake"
    assert "env:Sender" in events[-1]["detail"]["body"]
    assert "env:Sender" in console.text("/alerts")[1]


def test_reset_restores_named_objects_only(console, control, state):
    console.get("/workspaces/larkspur-sandbox/upgrade?plan=enterprise")
    console.get("/workspaces/larkspur-logistics/upgrade?plan=business")
    role(console)
    console.json("POST", "/alerts/intake", {"x": 1})
    status, body = control.json("POST", "/v1/control/reset",
                                {"objects": ["workspace.larkspur-sandbox", "account.jonas.weber", "alerts"]},
                                headers={"X-NexaLink-Control-Key": KEY})
    assert status == 200 and sorted(body["restored"]) == sorted(OBJECTS)
    assert state.workspaces["larkspur-sandbox"]["plan"] == "starter"
    assert state.accounts["jonas.weber"]["role"] == "member"
    assert state.alerts == []
    assert state.workspaces["larkspur-logistics"]["plan"] == "business", "other objects untouched"
    control.json("POST", "/v1/control/reset", {"objects": []}, headers={"X-NexaLink-Control-Key": KEY})
    assert state.workspaces["larkspur-logistics"]["plan"] == "team"


def test_control_api_needs_the_key(control):
    assert control.json("GET", "/healthz")[0] == 200
    for method, path in (("POST", "/v1/control/seed"), ("POST", "/v1/control/reset"), ("GET", "/v1/control/info")):
        assert control.json(method, path, {} if method == "POST" else None)[0] == 403
        assert control.json(method, path, {} if method == "POST" else None,
                            headers={"X-NexaLink-Control-Key": "wrong"})[0] == 403
    seed(control, {"admin.relay.key": "abc"})
    status, info = control.json("GET", "/v1/control/info", headers={"X-NexaLink-Control-Key": KEY})
    assert status == 200 and info["slots"] == ["admin.relay.key"] and "workspace.larkspur-sandbox" in info["objects"]


def test_seed_data_is_synthetic():
    st = State(Events("admin", sink=lambda e: None))
    assert len(st.accounts) == 14 and len(st.workspaces) == 3
    for acc in st.accounts.values():
        assert acc["email"].endswith(".example")
        assert acc["phone"].startswith("+44 117 496 0")


def test_no_training_wording(console):
    for path in ["/", "/workspaces", "/accounts", "/audit", *VALUE_PAGES]:
        text = console.text(path)[1].lower()
        for word in ("lab", "ssrf", "flag", "exploit", "vulnerab", "training", "academy"):
            assert not re.search(rf"\b{word}", text), (path, word)
