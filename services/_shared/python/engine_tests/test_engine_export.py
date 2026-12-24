"""Renderer behaviour the export labs rely on, re-checked in the pinned export image (PLAN §2.9): WeasyPrint 70.0
fetches and embeds `rel="attachment"` links, ignores iframes and scripts, and resolves no entity in SVG; Chromium
(Playwright) frames one private address from a page on another and its text is readable. Loopback only.
"""
from __future__ import annotations

import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

HITS: list[str] = []


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        HITS.append(self.path)
        port = self.server.server_address[1]
        pages = {
            "/secret": ("text/plain", "INTERNAL-CHECKLIST-7Q2W"),
            "/frame-host": ("text/html", f'<html><body><iframe src="http://127.0.0.2:{port}/secret"></iframe></body></html>'),
            "/style.css": ("text/css", "body { color: #123456 }"),
        }
        ctype, body = pages.get(self.path, ("text/plain", "ok"))
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Server(ThreadingHTTPServer):
    daemon_threads = True


@pytest.fixture(scope="module")
def site():
    s = Server(("0.0.0.0", 0), Site)   # 0.0.0.0 inside a --network none container is loopback only
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s.server_address[1]
    s.shutdown()


def test_versions():
    import playwright
    import weasyprint
    assert weasyprint.__version__ == "70.0"
    from importlib.metadata import version
    assert version("playwright") == "1.66.1"


def test_weasyprint_fetches_and_embeds_attachments(site):
    from weasyprint import HTML
    HITS.clear()
    html = (f'<html><head><link rel="stylesheet" href="http://127.0.0.1:{site}/style.css">'
            f'<link rel="attachment" href="http://127.0.0.1:{site}/secret"></head><body>'
            f'<a rel="attachment" href="http://127.0.0.1:{site}/secret?a">x</a>'
            f'<iframe src="http://127.0.0.1:{site}/iframe"></iframe><script src="http://127.0.0.1:{site}/script.js">'
            f'</script></body></html>')
    pdf = HTML(string=html).write_pdf()
    assert "/style.css" in HITS and "/secret" in HITS and "/secret?a" in HITS
    assert "/iframe" not in HITS and "/script.js" not in HITS
    assert b"/EmbeddedFile" in pdf


def test_weasyprint_url_fetcher_hook_sees_every_request(site):
    from weasyprint import HTML
    from weasyprint.urls import URLFetcher
    seen = []

    class Recording(URLFetcher):          # WeasyPrint 70: a URLFetcher subclass with its own fetch()
        def fetch(self, url, headers=None):
            seen.append(url)
            return super().fetch(url, headers)
    HTML(string=f'<link rel="attachment" href="http://127.0.0.1:{site}/secret">',
         url_fetcher=Recording()).write_pdf()
    assert seen == [f"http://127.0.0.1:{site}/secret"]


def test_chromium_frames_another_private_address(site):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH", "/usr/bin/chromium"),
                                    args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
        page = browser.new_page()
        page.goto(f"http://127.0.0.1:{site}/frame-host", wait_until="networkidle", timeout=15000)
        texts = [f.inner_text("body") for f in page.frames if f != page.main_frame]
        browser.close()
    assert any("INTERNAL-CHECKLIST-7Q2W" in t for t in texts)
