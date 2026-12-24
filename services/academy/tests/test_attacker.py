"""The learner's side: Callbacks, Exploit server and DNS call the outside service's control API with
X-Outside-Token and show what it answers."""
from __future__ import annotations

from conftest import OUTSIDE_TOKEN


def text(response) -> str:
    return response.get_data(as_text=True)


def test_every_call_carries_the_outside_token(env, outside):
    for path in ("/callbacks", "/exploit", "/dns"):
        assert env.client.get(path).status_code == 200
    assert outside.calls
    for call in outside.calls:
        if call["path"] != "/healthz":
            assert call["headers"]["x-outside-token"] == OUTSIDE_TOKEN


# ------------------------------------------------------------------------------------------ callbacks
def test_callbacks_page_lists_http_and_dns(env, outside):
    body = text(env.client.get("/callbacks"))
    assert outside.requests("GET", "/v1/callbacks")
    assert "<code>POST zzhttpprobe.cb.oast.test:8080/hook?x=1</code>" in body
    assert "X-Probe: zzheadervalue" in body and "zzbodyvalue" in body
    assert "<code>A zzdnsprobe.cb.oast.test</code>" in body and "<code>172.31.95.10</code>" in body
    assert "All (2)" in body and "HTTP (1)" in body and "DNS (1)" in body
    assert 'title="2025-12-24 15:02:11 UTC">15:02:11</td>' in body
    http_only = text(env.client.get("/callbacks?kind=http"))
    assert "zzhttpprobe" in http_only and "zzdnsprobe" not in http_only


def test_clearing_callbacks(env, outside):
    r = env.post("/callbacks/clear")
    assert r.status_code == 302 and r.headers["Location"].endswith("/callbacks")
    assert outside.requests("DELETE", "/v1/callbacks")
    assert "Callback log cleared." in text(env.client.get("/callbacks"))
    assert "No callbacks yet" in text(env.client.get("/callbacks"))


def test_wrong_token_is_reported(tmp_path, validator, outside):
    from conftest import Env
    wrong = Env(tmp_path, validator, outside, outside_token="not-the-token")
    body = text(wrong.client.get("/callbacks"))
    assert "Callbacks unavailable" in body and "missing or wrong token" in body


# ------------------------------------------------------------------------------------------ exploit server
def test_exploit_page_lists_files_and_access_log(env, outside):
    body = text(env.client.get("/exploit"))
    assert outside.requests("GET", "/v1/exploit/files")
    assert '<a href="/exploit?path=/"><code>/</code></a>' in body
    assert "(1 of 30)" in body
    assert "<code>GET exploit.oast.test/</code>" in body and "<code>172.31.92.101</code>" in body
    assert 'value="/exploit"' in body                        # a new file starts at /exploit
    edit = text(env.client.get("/exploit?path=/"))
    assert "Edit file" in edit and "&lt;h1&gt;exploit server&lt;/h1&gt;" in edit
    assert "Content-Type: text/html</textarea>" in edit


def test_storing_a_file(env, outside):
    r = env.post("/exploit/files", {"path": "/redirect", "status": "302",
                                    "headers": "Location: http://169.254.169.254/latest/meta-data/\r\nX-A: 1",
                                    "body": ""})
    assert r.status_code == 302 and r.headers["Location"].endswith("/exploit?path=/redirect")
    put = outside.requests("PUT", "/v1/exploit/files")[-1]["json"]
    assert put == {"path": "/redirect", "status": 302,
                   "headers": "Location: http://169.254.169.254/latest/meta-data/\nX-A: 1", "body": ""}
    assert outside.files["/redirect"]["headers"] == ["Location: http://169.254.169.254/latest/meta-data/", "X-A: 1"]
    page = text(env.client.get("/exploit?path=/redirect"))
    assert "Saved /redirect: http://exploit.oast.test/redirect serves it now." in page


def test_refused_files_keep_what_was_typed(env, outside):
    r = env.post("/exploit/files", {"path": "/a b", "status": "200", "headers": "", "body": "zztypedbody"})
    assert r.status_code == 400
    body = text(r)
    assert "The file was not saved: the path must start with / and contain no spaces, ? or #." in body
    assert 'value="/a b"' in body and "zztypedbody" in body
    r = env.post("/exploit/files", {"path": "/x", "status": "abc", "headers": "", "body": ""})
    assert r.status_code == 400 and "The status code must be a number" in text(r)
    r = env.post("/exploit/files", {"path": "/x", "status": "200", "headers": "no colon here", "body": ""})
    assert r.status_code == 400 and "each header line is Name: value" in text(r)
    assert "/a b" not in outside.files and "/x" not in outside.files


def test_deleting_a_file(env, outside):
    env.post("/exploit/files", {"path": "/payload.svg", "status": "200", "headers": "", "body": "<svg/>"})
    r = env.post("/exploit/files/delete", {"path": "/payload.svg"})
    assert r.status_code == 302
    call = outside.requests("DELETE", "/v1/exploit/files")[-1]
    assert call["query"] == {"path": "/payload.svg"}
    assert "/payload.svg" not in outside.files


# ------------------------------------------------------------------------------------------ DNS
def test_dns_page_explains_the_names_and_lists_records(env, outside):
    body = text(env.client.get("/dns"))
    assert outside.requests("GET", "/v1/dns")
    for name in ("ip.oast.test", "rebind.oast.test", "cb.oast.test", "exploit.oast.test", "zone.oast.test"):
        assert name in body
    assert "<code>app1.zone.oast.test</code></td><td>A</td><td><code>203.0.113.10</code>" in body
    assert "<code>A t1.203-0-113-10.127-0-0-1.rebind.oast.test</code>" in body
    assert "<code>203.0.113.10</code></td></tr>" in body       # the rebinding answer in the query log


def test_adding_records(env, outside):
    r = env.post("/dns/records", {"name": "rebind1", "type": "A", "value": "203.0.113.20", "ttl": "5"})
    assert r.status_code == 302
    call = outside.requests("POST", "/v1/dns/records")[-1]["json"]
    assert call == {"name": "rebind1.zone.oast.test", "type": "A", "value": "203.0.113.20", "ttl": 5, "replace": True}
    env.post("/dns/records", {"name": "rebind1.zone.oast.test", "type": "A", "value": "127.0.0.1", "ttl": "0",
                              "keep_existing": "1"})
    call = outside.requests("POST", "/v1/dns/records")[-1]["json"]
    assert call["name"] == "rebind1.zone.oast.test" and call["replace"] is False
    assert [r["value"] for r in outside.records["rebind1.zone.oast.test"]] == ["203.0.113.20", "127.0.0.1"]
    env.post("/dns/records", {"name": "v6only", "type": "AAAA", "value": "::ffff:172.31.93.20", "ttl": "60"})
    assert outside.records["v6only.zone.oast.test"] == [{"type": "AAAA", "value": "::ffff:172.31.93.20", "ttl": 60}]
    assert "v6only.zone.oast.test AAAA ::ffff:172.31.93.20 (TTL 60) saved." in text(env.client.get("/dns"))


def test_invalid_records_are_refused(env, outside):
    before = len(outside.requests("POST", "/v1/dns/records"))
    for form, message in (({"name": "", "type": "A", "value": "1.2.3.4"}, "Give the record a name"),
                          ({"name": "bad name!", "type": "A", "value": "1.2.3.4"}, "Give the record a name"),
                          ({"name": "x", "type": "TXT", "value": "hi"}, "The type is A, AAAA or CNAME."),
                          ({"name": "x", "type": "A", "value": "1.2.3.4", "ttl": "soon"}, "The TTL is a number")):
        r = env.post("/dns/records", form)
        assert r.status_code == 400 and message in text(r), form
    assert len(outside.requests("POST", "/v1/dns/records")) == before
    r = env.post("/dns/records", {"name": "x", "type": "A", "value": "not-an-ip", "ttl": "0"})
    assert r.status_code == 400 and "The record was not saved: not a valid A value." in text(r)
    assert 'value="not-an-ip"' in text(r)


def test_deleting_records_and_clearing_the_zone(env, outside):
    env.post("/dns/records/delete", {"name": "app1.zone.oast.test"})
    assert outside.requests("DELETE", "/v1/dns/records")[-1]["query"] == {"name": "app1.zone.oast.test"}
    assert "app1.zone.oast.test" not in outside.records
    env.post("/dns/records", {"name": "keep", "type": "A", "value": "203.0.113.1", "ttl": "0"})
    env.post("/dns/clear")
    assert outside.requests("DELETE", "/v1/dns/records")[-1]["query"] == {}
    assert outside.records == {} and outside.dns_log == []
    assert env.post("/dns/records/delete", {"name": ""}).status_code == 302


# ------------------------------------------------------------------------------------------ JSON views for scripts
def test_attacker_pages_answer_in_json_for_scripts(env, outside):
    cbs = env.client.get("/callbacks?format=json")
    assert cbs.status_code == 200 and cbs.is_json
    hosts = [c.get("host") or c.get("name") for c in cbs.get_json()["callbacks"]]
    assert any("zzhttpprobe" in str(h) for h in hosts) or "zzhttpprobe" in cbs.get_data(as_text=True)
    accept = env.client.get("/callbacks", headers={"Accept": "application/json"})
    assert accept.is_json
    exploit = env.client.get("/exploit?format=json")
    assert exploit.is_json and set(exploit.get_json()) >= {"files", "access"}
    dns = env.client.get("/dns", headers={"Accept": "application/json"})
    assert dns.is_json and set(dns.get_json()) >= {"records", "log"}
    assert not env.client.get("/dns").is_json      # a browser still gets the page
