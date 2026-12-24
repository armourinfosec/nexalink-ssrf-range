"""The export worker's lab operations, vulnerable and patched, in the export image with no network at all:
    docker run --rm --network none --sysctl net.ipv4.ip_unprivileged_port_start=0 ... nexalink-ssrf-range/export:1.0 \
        python -m pytest -q /opt/nexalink/tests/test_export_labs.py
Three local sites stand in for the range: 127.0.0.1 is "internal" (the policy refuses it), 127.0.0.2 and 127.0.0.3
are "the internet". Each test checks the quirk the lab relies on and that the patched build refuses the same input
without a single connection to the internal site.
"""
from __future__ import annotations

import base64
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from nexalink_fetch import policy as policy_mod
from nexalink_fetch.policy import Policy
from nexalink_worker import OpError
from nexalink_worker.runtime import Context

from worker.ops import browser, documents

SECRET = "internalvalue7q2wx5zk"
HITS: list[tuple[str, str, str]] = []


def _policy() -> Policy:
    path = next(c for c in policy_mod._CANDIDATES if c and os.path.isfile(c))
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    data.update({"allow_networks": ["127.0.0.0/8"], "deny_addresses": ["127.0.0.1"], "total_timeout_s": 5})
    return Policy.from_dict(data)


POL = _policy()


@pytest.fixture(autouse=True)
def test_policy(monkeypatch):
    monkeypatch.setattr(policy_mod, "load", lambda *a, **k: POL)
    HITS.clear()


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, ctype, body, headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        HITS.append((self.server.server_address[0], "POST " + self.path, body.decode("utf-8", "replace")))
        self._send(200, "application/json", '{"received": true}')

    def do_GET(self):
        addr = self.server.server_address[0]
        HITS.append((addr, "GET " + self.path, ""))
        if self.path.startswith("/secret"):
            return self._send(200, "text/html", f"<html><body><p>Key <code>{SECRET}</code></p></body></html>")
        if self.path == "/frames":
            return self._send(200, "text/html", "<html><head><title>Partner page</title></head><body><h1>Partner</h1>"
                              "<iframe src='http://127.0.0.1/secret' width=600 height=200></iframe></body></html>")
        if self.path == "/plain":
            return self._send(200, "text/html", "<html><head><title>Harbor Weekly</title></head><body>"
                              "<h1>Harbor Weekly</h1><p>Issue 322.</p></body></html>")
        if self.path == "/to-frames":
            return self._send(302, "text/plain", "", {"Location": "http://127.0.0.3/frames"})
        if self.path == "/to-internal":
            return self._send(302, "text/plain", "", {"Location": "http://127.0.0.1/secret"})
        if self.path == "/terms.html":
            return self._send(200, "text/html", "<html><body><p>Partner terms 2026.</p></body></html>")
        return self._send(200, "text/plain", "ok")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


@pytest.fixture(scope="module", autouse=True)
def sites():
    made = [Server((addr, 80), Site) for addr in ("127.0.0.1", "127.0.0.2", "127.0.0.3")]
    for s in made:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield
    for s in made:
        s.shutdown()


class FakeWorker:
    slots: dict = {}


def run(fn, params, mode="vulnerable"):
    ctx = Context(FakeWorker(), "job0000000000000", "op", "lab", mode, params, {}, "interactive")
    with ctx.recorder.active():
        return fn(ctx, params, {}), ctx


def refused(fn, params):
    with pytest.raises(OpError) as exc:
        run(fn, params, "secure")
    return exc.value


def internal():
    return [h for h in HITS if h[0] == "127.0.0.1"]


COLLECTION = {"collection": {"id": 1, "name": "Freight market", "description": "Carriers and rates"},
              "links": [{"id": 1, "title": "Port congestion report", "url": "http://cdn.brightpixel.example/p",
                         "description": "Weekly view", "site_name": "BrightPixel", "created_at": "2026-12-01",
                         "notes": "", "description_html": "<p>Weekly <em>view</em></p>"}],
              "branding": {"report_title": "Larkspur Logistics", "accent": "#1f8f3a", "header_html": "",
                           "footer_html": "<p>Larkspur Logistics Ltd</p>"}}


def with_footer(footer):
    params = json.loads(json.dumps(COLLECTION))
    params["branding"]["footer_html"] = footer
    return params


# -- WeasyPrint documents -------------------------------------------------------------------------------------------
def test_doc01_footer_attachment_is_embedded_and_refused_when_patched():
    params = with_footer('<p>Larkspur</p><link rel="attachment" href="http://127.0.0.1/secret" title="list.html">')
    result, _ = run(documents.doc01_vulnerable, params)
    assert SECRET in result["text"] and result["attachments"] and result["pages"] >= 1
    assert base64.b64decode(result["pdf_b64"]).startswith(b"%PDF")
    assert list(result)[-1] == "pdf_b64"                 # text first, the binary last
    HITS.clear()
    err = refused(documents.doc01_secure, params)
    assert err.kind == "refused" and str(err) == "We couldn't fetch that URL."
    assert internal() == []


def test_doc01_benign_export_is_the_same_in_both_builds():
    a, _ = run(documents.doc01_vulnerable, COLLECTION)
    b, _ = run(documents.doc01_secure, COLLECTION, "secure")
    assert a["pages"] == b["pages"] and a["attachments"] == b["attachments"] == [] and a["text"] == b["text"]


def test_restvh04_anchor_attachment_survives_a_sanitised_footer():
    params = with_footer('<p>Larkspur</p><a rel="attachment" href="http://127.0.0.1/secret">signing key</a>')
    result, _ = run(documents.restvh04_vulnerable, params)
    assert SECRET in result["text"]
    HITS.clear()
    assert refused(documents.restvh04_secure, params).kind == "refused" and internal() == []


def test_rest09_raw_html_field_reaches_the_renderer_only_in_the_vulnerable_build():
    params = json.loads(json.dumps(COLLECTION))
    params["links"][0]["description_html"] = '<p>x</p><a rel="attachment" href="http://127.0.0.1/secret">notes</a>'
    params["fields"] = ["links.title", "links.description_html"]
    result, _ = run(documents.rest09_vulnerable, params)
    assert SECRET in result["text"]
    HITS.clear()
    err = refused(documents.rest09_secure, params)
    assert err.kind == "invalid_field" and "description_html" in str(err) and internal() == []
    params["fields"] = ["links.title", "links.url", "links.description"]
    a, _ = run(documents.rest09_vulnerable, params)
    b, _ = run(documents.rest09_secure, params, "secure")
    assert a["text"] == b["text"] and SECRET not in a["text"]
    params["fields"] = ["links.nope"]
    with pytest.raises(OpError):
        run(documents.rest09_vulnerable, params)


def test_rest03_callback_header_any_destination_versus_registered_endpoints():
    params = dict(COLLECTION, export_id=7, download_url="http://app/exports/7/download",
                  callback_url="http://127.0.0.1/callback", registered=["http://127.0.0.2/hooks/exports"])
    result, _ = run(documents.rest03_vulnerable, params)
    assert result["callback"]["delivered"] is True
    assert any(h[1] == "POST /callback" and '"export.completed"' in h[2] for h in internal())
    HITS.clear()
    assert refused(documents.rest03_secure, params).kind == "refused" and HITS == []
    params["callback_url"] = "http://127.0.0.2/hooks/exports"
    a, _ = run(documents.rest03_vulnerable, params)
    b, _ = run(documents.rest03_secure, params, "secure")
    assert a["callback"] == b["callback"] == {"requested": True, "delivered": True, "status": 200}


def _html_b64(markup: str) -> str:
    return base64.b64encode(markup.encode()).decode()


def test_soap05_xop_include_href_is_fetched_only_in_the_vulnerable_build():
    params = {"title": "Legal hold", "content": {"href": "http://127.0.0.1/secret"}, "parts": {}}
    result, _ = run(documents.soap05_vulnerable, params)
    assert SECRET in result["text"]
    HITS.clear()
    assert refused(documents.soap05_secure, params).kind == "refused" and internal() == []
    benign = {"title": "Delivery note", "content": {"href": "cid:body@larkspur"},
              "parts": {"body@larkspur": {"content_type": "text/html", "b64": _html_b64("<p>Pallets: 12</p>")}}}
    a, _ = run(documents.soap05_vulnerable, benign)
    b, _ = run(documents.soap05_secure, benign, "secure")
    assert a["text"] == b["text"] and "Pallets: 12" in a["text"]


TEMPLATE = ('<document xmlns="urn:nexalink:document" xmlns:xop="http://www.w3.org/2004/08/xop/include">'
            '<p>Delivery note for {{customer}}</p>'
            '<section xml:base="http://127.0.0.1/"><xop:Include href="secret"/></section></document>')


def test_soapins01_include_resolves_against_xml_base_only_in_the_vulnerable_build():
    params = {"title": "Note", "template": TEMPLATE, "origin": "http://127.0.0.2", "fields": {"customer": "Acme"},
              "parts": {}}
    result, _ = run(documents.soapins01_vulnerable, params)
    assert SECRET in result["text"] and "Delivery note for Acme" in result["text"]
    assert ("127.0.0.1", "GET /secret", "") in HITS
    HITS.clear()
    assert refused(documents.soapins01_secure, params).kind == "refused" and internal() == []
    plain = dict(params, template='<document xmlns="urn:nexalink:document"><p>Hello {{customer}}</p></document>')
    a, _ = run(documents.soapins01_vulnerable, plain)
    b, _ = run(documents.soapins01_secure, plain, "secure")
    assert a["text"] == b["text"] and "Hello Acme" in a["text"]


# -- Chromium -------------------------------------------------------------------------------------------------------
def test_doc02_frames_follow_the_page_only_in_the_vulnerable_build():
    result, ctx = run(browser.doc02_vulnerable, {"page_url": "http://127.0.0.2/frames", "width": 1280})
    assert SECRET in result["text"] and base64.b64decode(result["png_b64"]).startswith(b"\x89PNG")
    assert any(f.get("client") == "chromium" and f.get("connected") == "127.0.0.1" for f in ctx.recorder.fetches)
    HITS.clear()
    assert refused(browser.doc02_secure, {"page_url": "http://127.0.0.2/frames"}).kind == "refused"
    assert internal() == []
    with pytest.raises(OpError):                          # the top-level page itself is checked in both builds
        run(browser.doc02_vulnerable, {"page_url": "http://127.0.0.1/secret"})
    a, _ = run(browser.doc02_vulnerable, {"page_url": "http://127.0.0.2/plain", "width": 390})
    b, _ = run(browser.doc02_secure, {"page_url": "http://127.0.0.2/plain", "width": 390}, "secure")
    assert (a["title"], a["width"], a["text"]) == (b["title"], b["width"], b["text"]) == ("Harbor Weekly", 390,
                                                                                        a["text"])


SVG_FRAME = ('<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">'
             '<rect width="512" height="512" fill="#1f8f3a"/><foreignObject width="512" height="512">'
             '<iframe xmlns="http://www.w3.org/1999/xhtml" src="http://127.0.0.1/secret" width="500" height="300">'
             '</iframe></foreignObject></svg>')
SVG_PLAIN = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="30" '
             'fill="#1f8f3a"/></svg>')


def test_doc03_svg_document_loads_frames_only_in_the_vulnerable_build():
    result, _ = run(browser.doc03_vulnerable, {"svg": SVG_FRAME})
    assert SECRET in result["text"] and sorted(result["sizes"], key=int) == ["64", "128", "512"]
    HITS.clear()
    assert refused(browser.doc03_secure, {"svg": SVG_FRAME}).kind == "refused" and internal() == []
    a, _ = run(browser.doc03_vulnerable, {"svg": SVG_PLAIN})
    b, _ = run(browser.doc03_secure, {"svg": SVG_PLAIN}, "secure")
    assert sorted(a["sizes"]) == sorted(b["sizes"]) and all(base64.b64decode(v).startswith(b"\x89PNG")
                                                            for v in b["sizes"].values())


def test_gqlvh02_route_check_covers_the_top_frame_only():
    with pytest.raises(OpError) as exc:
        run(browser.gqlvh02_vulnerable, {"url": "http://127.0.0.1/secret"})
    assert exc.value.kind == "refused"
    with pytest.raises(OpError):                          # a top-level redirect is checked where it lands
        run(browser.gqlvh02_vulnerable, {"url": "http://127.0.0.2/to-internal"})
    result, _ = run(browser.gqlvh02_vulnerable, {"url": "http://127.0.0.2/frames"})
    assert SECRET in result["text"]                       # ... but a frame is never checked
    HITS.clear()
    assert refused(browser.gqlvh02_secure, {"url": "http://127.0.0.2/frames"}).kind == "refused"
    assert internal() == []


def test_restins04_script_built_frame_passes_the_static_sanitiser():
    clean = browser.sanitise_report('<iframe src="http://127.0.0.1/secret"></iframe><a href="http://x.internal/">a</a>')
    assert "127.0.0.1" not in clean and "x.internal" not in clean
    html = ("<h1>Q4</h1><script>var f=document.createElement('iframe');f.width=700;f.height=200;"
            "f.src='http://127.0.'+'0.1/secret';document.body.appendChild(f);</script>")
    result, _ = run(browser.restins04_vulnerable, {"title": "Q4", "html": html})
    assert SECRET in result["text"] and base64.b64decode(result["pdf_b64"]).startswith(b"%PDF")
    HITS.clear()
    assert refused(browser.restins04_secure, {"title": "Q4", "html": html}).kind == "refused" and internal() == []
    a, _ = run(browser.restins04_vulnerable, {"title": "Q4", "html": "<h1>Quarterly link review</h1>"})
    b, _ = run(browser.restins04_secure, {"title": "Q4", "html": "<h1>Quarterly link review</h1>"}, "secure")
    assert (a["pages"], a["text"]) == (b["pages"], b["text"])


def test_gqlins03_only_the_first_template_address_is_checked(monkeypatch):
    monkeypatch.setattr(browser, "HEADER_TEMPLATE_HOSTS", ("127.0.0.2",))
    base = dict(COLLECTION, report_title="Larkspur Logistics")
    with pytest.raises(OpError):
        run(browser.gqlins03_vulnerable, dict(base, theme={"header_template_url": "http://127.0.0.3/frames"}))
    params = dict(base, theme={"header_template_url": "http://127.0.0.2/to-frames"})
    result, _ = run(browser.gqlins03_vulnerable, params)
    assert SECRET in result["text"]
    HITS.clear()
    assert refused(browser.gqlins03_secure, params).kind == "refused" and internal() == []
    a, _ = run(browser.gqlins03_vulnerable, base)
    b, _ = run(browser.gqlins03_secure, base, "secure")
    assert (a["pages"], a["text"]) == (b["pages"], b["text"])
