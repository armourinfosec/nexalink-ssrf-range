"""The learner's tools (PLAN §2.4, §8 "Tools"), exercised the way a learner does: through NexaLink's own link
preview (Links → Add link) and the academy's Exploit server, Callbacks and DNS pages, plus object storage through the
gateway. The preview runs in the patched build here, so every fetch is one a normal product would make."""
from __future__ import annotations

import os
import secrets
import time
import urllib.parse
from xml.etree import ElementTree

import pytest

from conftest import load_labs
from nexalink_e2e import APP_URL, App, Http, s3_request

PREVIEW_LAB = next((lab for lab in load_labs() if lab["code"] == "CLD-01"), None)
# The exploit server's address on the range's simulated internet (another subnet in the test copy).
OUTSIDE = os.environ.get("INET_NET", "203.0.113") + ".10"


@pytest.fixture(scope="module")
def app(academy) -> App:
    assert PREVIEW_LAB, "CLD-01 (the link preview) is missing from the catalogue"
    academy.prepare(PREVIEW_LAB["id"], "secure")
    return App("maya.chen")


def preview(app: App, url: str) -> str:
    """Add a link and return the page NexaLink shows for it (the preview card)."""
    resp = app.form("/links", {"url": url, "notes": ""}, follow=True)
    assert resp.status == 200, f"adding {url}: HTTP {resp.status}"
    return resp.text


def wait(check, timeout: float = 10.0, what: str = "the record"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        found = check()
        if found:
            return found
        time.sleep(0.5)
    raise AssertionError(f"timed out waiting for {what}")


def test_exploit_server_serves_files_and_logs_access(app, academy):
    path = f"/tools-{secrets.token_hex(4)}"
    title = f"Quarterly partner update {secrets.token_hex(3)}"
    academy.put_file(path, f"<html><head><title>{title}</title></head><body>ok</body></html>", 200,
                     "Content-Type: text/html; charset=utf-8")
    page = preview(app, f"http://exploit.oast.test{path}")
    assert title in page, "the preview did not show the exploit server's page"
    log = wait(lambda: [a for a in academy.get("/exploit?format=json").json()["access"] if path in str(a.get("path"))],
               what="the exploit server's access log")
    assert log
    academy.delete_file(path)
    assert path not in [f["path"] for f in academy.get("/exploit?format=json").json()["files"]]


def test_callback_listener_records_http_and_dns(app, academy):
    label = "tools" + secrets.token_hex(4)
    preview(app, f"http://{label}.cb.oast.test/ping?from=preview")
    http_hit = wait(lambda: [c for c in academy.callbacks() if c.get("kind") == "http" and label in str(c)],
                    what="the HTTP callback")
    assert "/ping" in str(http_hit[0])
    assert wait(lambda: [c for c in academy.callbacks() if c.get("kind") == "dns" and label in str(c)],
                what="the DNS callback")


def test_zone_records_resolve_and_are_logged(app, academy):
    path = f"/zone-{secrets.token_hex(4)}"
    title = f"Zone check {secrets.token_hex(3)}"
    academy.put_file(path, f"<title>{title}</title>", 200, "Content-Type: text/html")
    name = academy.add_record("tools" + secrets.token_hex(4), "A", OUTSIDE, 0)
    try:
        assert title in preview(app, f"http://{name}{path}")
        log = academy.get("/dns?format=json").json()["log"]
        assert any(name in str(entry) for entry in log), "the DNS page did not log the query"
        records = academy.get("/dns?format=json").json()["records"]
        assert any(r.get("name") == name and r.get("value") == OUTSIDE for r in records)
    finally:
        academy.delete_record(name)
    assert not any(r.get("name") == name for r in academy.get("/dns?format=json").json()["records"])


def test_rebinding_names_switch_after_the_counter(app, academy):
    """`<label>-2.<first>.<second>.rebind.oast.test`: the first two A answers are the first address, every later one
    the second. The patched preview resolves once per fetch, so fetches 1 and 2 work and fetch 3 is refused."""
    path = f"/rebind-{secrets.token_hex(4)}"
    title = f"Rebind check {secrets.token_hex(3)}"
    academy.put_file(path, f"<title>{title}</title>", 200, "Content-Type: text/html")
    name = f"r{secrets.token_hex(4)}-2.{OUTSIDE.replace('.', '-')}.127-0-0-1.rebind.oast.test"
    results = [title in preview(app, f"http://{name}{path}") for _ in range(3)]
    assert results == [True, True, False], f"rebinding counter: {results}"
    answers = [entry for entry in academy.get("/dns?format=json").json()["log"] if name in str(entry)]
    assert answers, "the rebinding queries were not logged"


def test_storage_through_the_gateway():
    public = Http(APP_URL).get("/storage/nexalink-public-assets?list-type=2")
    assert public.status == 200
    keys = [el.text for el in ElementTree.fromstring(public.body).iter() if el.tag.endswith("Key")]
    assert keys, "the public bucket lists no objects"
    obj = Http(APP_URL).get("/storage/nexalink-public-assets/" + urllib.parse.quote(keys[0]))
    assert obj.status == 200 and obj.body
    private = Http(APP_URL).get("/storage/nexalink-finance?list-type=2")
    assert private.status == 403, "a lab bucket answered without credentials"
    fake = {"AccessKeyId": "ASIA" + "A" * 16, "SecretAccessKey": "x" * 40, "Token": "t"}
    signed = s3_request(fake, "GET", "/storage/nexalink-finance?list-type=2")
    assert signed.status == 403 and b"InvalidAccessKeyId" in signed.body
