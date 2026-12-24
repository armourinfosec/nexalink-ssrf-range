"""The renderer side of nexalink_fetch, in the export image (WeasyPrint 70 and Chromium): policy_url_fetcher and the
policy proxy keep every renderer request under the destination policy. No network at all, unprivileged low ports:

    docker run --rm --network none --sysctl net.ipv4.ip_unprivileged_port_start=0 \
        -v services/_shared/policy.json:/opt/nexalink/policy.json:ro ... \
        python -m pytest -q /opt/nexalink/lib/nexalink_fetch/tests/test_safe_export.py

As in test_safe.py, the policy allows 127.0.0.0/8 except 127.0.0.1 ("internal").
"""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from nexalink_fetch import policy as policy_mod
from nexalink_fetch.policy import Policy
from nexalink_fetch.proxy import PolicyProxy
from nexalink_fetch.safe import FetchRefused, policy_url_fetcher
from nexalink_worker.recorder import Recorder

HITS: list[tuple[str, str]] = []
SECRET = "INTERNAL-CHECKLIST-7Q2W"


def _policy() -> Policy:
    path = next(c for c in policy_mod._CANDIDATES if c and os.path.isfile(c))
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    data.update({"allow_networks": ["127.0.0.0/8"], "deny_addresses": ["127.0.0.1"], "total_timeout_s": 5})
    return Policy.from_dict(data)


POL = _policy()


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        addr = self.server.server_address[0]
        HITS.append((addr, self.path))
        pages = {
            "/secret": ("text/plain", SECRET),
            "/style.css": ("text/css", "body { color: #123456 }"),
            "/frames": ("text/html", '<html><body><iframe src="http://127.0.0.1/secret"></iframe>'
                                     '<iframe src="http://127.0.0.3/allowed"></iframe>'
                                     '<img src="http://127.0.0.1/pixel.png"></body></html>'),
            "/to-internal": None,
            "/allowed": ("text/plain", "ALLOWED-FRAME"),
        }
        if self.path == "/to-internal":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1/secret")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        ctype, body = pages.get(self.path) or ("text/plain", "ok")
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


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


@pytest.fixture(autouse=True)
def clean():
    HITS.clear()


def internal_hits():
    return [h for h in HITS if h[0] == "127.0.0.1"]


def test_url_fetcher_serves_data_and_allowed_http_and_refuses_the_rest():
    fetcher = policy_url_fetcher(POL)
    from weasyprint.urls import URLFetcher
    assert isinstance(fetcher, URLFetcher)
    data = fetcher.fetch("data:text/plain,hello")
    assert data.read() == b"hello"
    ok = fetcher.fetch("http://127.0.0.2/style.css")
    assert ok.url == "http://127.0.0.2/style.css" and ok.status == 200
    assert ok.content_type == "text/css" and ok.read() == b"body { color: #123456 }"
    for url in ("http://127.0.0.1/secret", "file:///etc/passwd", "ftp://127.0.0.2/x", "http://2130706433/secret",
                "http://127.0.0.2/to-internal"):
        with pytest.raises(FetchRefused):
            fetcher.fetch(url)
    assert internal_hits() == []


def test_weasyprint_with_the_policy_fetcher_never_reaches_internal_addresses():
    from weasyprint import HTML
    html = ('<html><head><link rel="stylesheet" href="http://127.0.0.2/style.css">'
            '<link rel="attachment" href="http://127.0.0.1/secret">'
            '<link rel="attachment" href="file:///etc/passwd">'
            '<link rel="attachment" href="http://127.0.0.2/to-internal"></head><body>'
            '<img src="http://127.0.0.1/pixel.png"><img src="file:///etc/hostname">'
            '<a rel="attachment" href="http://127.0.0.3/allowed">x</a></body></html>')
    rec = Recorder()
    with rec.active():
        pdf = HTML(string=html, url_fetcher=policy_url_fetcher(POL)).write_pdf()
    assert pdf.startswith(b"%PDF")
    assert ("127.0.0.2", "/style.css") in HITS and ("127.0.0.3", "/allowed") in HITS
    assert internal_hits() == []
    assert b"/EmbeddedFile" in pdf                        # the allowed attachment is still embedded
    assert {f["refused"] for f in rec.fetches if f.get("client") == "safe_fetch"} >= {"address", "scheme"}


def _chromium(p, proxy: PolicyProxy):
    return p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH", "/usr/bin/chromium"),
                             args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu", proxy.server_arg,
                                   "--proxy-bypass-list=<-loopback>"])


def test_chromium_through_the_policy_proxy_frames_only_allowed_addresses():
    from playwright.sync_api import sync_playwright
    rec = Recorder()
    with rec.active():
        proxy = PolicyProxy(policy=POL).start()
    try:
        with sync_playwright() as p:
            browser = _chromium(p, proxy)
            page = browser.new_page()
            page.goto("http://127.0.0.2/frames", wait_until="networkidle", timeout=20000)
            texts = [f.inner_text("body") if f.url.startswith("http") else "" for f in page.frames
                     if f != page.main_frame]
            blocked = page.goto("http://127.0.0.1/secret", timeout=20000)
            redirected = page.goto("http://127.0.0.2/to-internal", timeout=20000)
            redirected_text = page.inner_text("body")
            browser.close()
    finally:
        proxy.stop()
    assert any("ALLOWED-FRAME" in t for t in texts)
    assert not any(SECRET in t for t in texts)
    assert blocked.status == 403 and redirected.status == 403 and SECRET not in redirected_text
    assert internal_hits() == []
    assert {f["connected"] for f in rec.fetches if f.get("client") == "urllib3"} <= {"127.0.0.2", "127.0.0.3"}
    assert "address" in {f["refused"] for f in rec.fetches if f.get("client") == "safe_fetch"}
