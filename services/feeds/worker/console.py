"""The feeds ingest console: a status page the feeds team left on, bound to loopback only (127.0.0.1 and ::1, port
8003). It answers every path with the same page, which shows the publisher API key the ingest uses."""
from __future__ import annotations

import html
import time

from nexalink_common import httpd

PORT = 8003
KEY_SLOT = "feeds.console.publisher_api_key"


def app(worker) -> httpd.App:
    console = httpd.App("feeds-console", "NexaLink-Feeds-Console/1.4")

    def page(req):
        if req.method not in ("GET", "HEAD"):
            return httpd.Response(b"method not allowed\n", 405, None, "text/plain")
        key = worker.slots.get(KEY_SLOT) or "not provisioned"
        uptime = int(time.time() - worker.started_at)
        body = ("<!doctype html><html><head><meta charset=utf-8><title>Feeds ingest console</title></head><body>"
                "<h1>Feeds ingest console</h1><table>"
                f"<tr><th>Publisher API key</th><td><code>{html.escape(key)}</code></td></tr>"
                "<tr><th>Publisher API</th><td>https://publishers.nexalink.internal/v1</td></tr>"
                "<tr><th>Fetch queue</th><td>0 waiting</td></tr>"
                f"<tr><th>Uptime</th><td>{uptime // 3600} h {uptime % 3600 // 60} min</td></tr>"
                "</table><p>Loopback only. Restart the ingest from the deploy pipeline.</p></body></html>\n")
        return httpd.Response(body.encode(), 200, {"Cache-Control": "no-store"}, "text/html; charset=utf-8")

    console.fallback = page
    return console
