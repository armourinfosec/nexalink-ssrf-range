"""The export worker's Very Hard and Insane labs (REST-VH-04, REST-INS-04, SOAP-INS-01, GQL-VH-02, GQL-INS-03): what
the range's own addresses need from the browser, and benign use being the same in both builds. In the export image
with no network at all, on the local sites of test_export_labs.py (127.0.0.1 "internal", 127.0.0.2 and .3 "the
internet")."""
from __future__ import annotations

import base64
import json

import pytest

from worker.ops import _engine, browser, documents

from test_export_labs import (COLLECTION, HITS, SECRET, internal, refused, run, sites,  # noqa: F401 (fixtures)
                              test_policy)

# In the range the exploit server and partner pages are public addresses and the wiki and metadata service private
# ones; on loopback Chromium sees one address space, so the test tells it that 127.0.0.2 and .3 are public.
PUBLIC_SITES = "--ip-address-space-overrides=127.0.0.2:80=public,127.0.0.3:80=public"


@pytest.fixture
def public_pages(monkeypatch):
    monkeypatch.setattr(_engine, "CHROMIUM_ARGS", _engine.CHROMIUM_ARGS + [PUBLIC_SITES])


def test_chromium_lets_a_public_page_frame_a_private_address(public_pages):
    # Chromium's local-network check would show "The connection is blocked ..." in the frame; the vulnerable
    # captures (GQL-VH-02, DOC-02) and templates (GQL-INS-03) rely on the frame loading, the patched ones on the proxy
    result, _ = run(browser.gqlvh02_vulnerable, {"url": "http://127.0.0.2/frames"})
    assert SECRET in result["text"] and "blocked" not in result["text"]
    HITS.clear()
    assert refused(browser.gqlvh02_secure, {"url": "http://127.0.0.2/frames"}).kind == "refused"
    assert internal() == []


def test_gqlins03_redirect_to_a_framing_page_with_public_addresses(public_pages, monkeypatch):
    monkeypatch.setattr(browser, "HEADER_TEMPLATE_HOSTS", ("127.0.0.2",))
    params = dict(COLLECTION, report_title="Larkspur Logistics", theme={"header_template_url": "http://127.0.0.2/to-frames"})
    result, _ = run(browser.gqlins03_vulnerable, params)
    assert SECRET in result["text"]
    HITS.clear()
    assert refused(browser.gqlins03_secure, params).kind == "refused" and internal() == []


def test_gqlins03_template_off_the_brand_cdn_is_refused_in_both_builds():
    params = dict(COLLECTION, report_title="Larkspur Logistics", theme={"header_template_url": "http://127.0.0.3/frames"})
    for fn, mode in ((browser.gqlins03_vulnerable, "vulnerable"), (browser.gqlins03_secure, "secure")):
        with pytest.raises(Exception) as exc:
            run(fn, params, mode)
        assert getattr(exc.value, "kind", "") == "invalid"
    assert internal() == []


def test_gqlvh02_benign_capture_is_the_same_in_both_builds(public_pages):
    a, _ = run(browser.gqlvh02_vulnerable, {"url": "http://127.0.0.2/plain"})
    b, _ = run(browser.gqlvh02_secure, {"url": "http://127.0.0.2/plain"}, "secure")
    assert (a["title"], a["text"], a["width"]) == (b["title"], b["text"], b["width"]) == (
        "Harbor Weekly", "Harbor Weekly\n\nIssue 322.", 1280)
    assert base64.b64decode(a["png_b64"]).startswith(b"\x89PNG") and internal() == []


def test_restins04_benign_script_report_is_the_same_in_both_builds():
    html = ("<h1>Weekly link clicks</h1><table id='t'></table><script>var t = document.getElementById('t');"
            "[['Mon', 412], ['Tue', 388]].forEach(function (r) { var tr = t.insertRow();"
            " tr.insertCell().textContent = r[0]; tr.insertCell().textContent = r[1]; });</script>")
    a, _ = run(browser.restins04_vulnerable, {"title": "Clicks", "html": html})
    b, _ = run(browser.restins04_secure, {"title": "Clicks", "html": html}, "secure")
    assert (a["pages"], a["text"]) == (b["pages"], b["text"]) and "Mon\t412" in a["text"]
    assert HITS == []


def test_restvh04_plain_footer_gives_no_attachment_in_either_build():
    params = json.loads(json.dumps(COLLECTION))
    params["branding"]["footer_html"] = "<p>Larkspur Logistics · <b>Confidential</b></p>"
    a, _ = run(documents.restvh04_vulnerable, params)
    b, _ = run(documents.restvh04_secure, params, "secure")
    assert a["attachments"] == b["attachments"] == [] and a["pages"] == b["pages"] == 1
    assert a["text"] == b["text"] and "Confidential" in a["text"] and HITS == []


def test_soapins01_absolute_and_based_includes_are_refused_when_patched():
    for template in ('<doc xmlns="urn:nexalink:document" xmlns:xop="http://www.w3.org/2004/08/xop/include">'
                     '<xop:Include href="http://127.0.0.1/secret"/></doc>',
                     '<doc xmlns="urn:nexalink:document" xmlns:xop="http://www.w3.org/2004/08/xop/include">'
                     '<div xml:base="http://127.0.0.1/"><xop:Include href="secret"/></div></doc>'):
        params = {"title": "Note", "template": template, "origin": "http://127.0.0.2", "fields": {}, "parts": {}}
        assert refused(documents.soapins01_secure, params).kind == "refused"
    assert internal() == []
