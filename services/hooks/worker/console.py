"""The dispatcher's operator console on 127.0.0.1:8001 and [::1]:8001 (loopback only, no sign-in).

Developers use it to check the delivery queue and the signing secret partners verify `X-NexaLink-Signature` with.
"""
from __future__ import annotations

import html
import time

from nexalink_common import httpd
from nexalink_common.httpd import Response

PORT = 8001


def build(worker) -> httpd.App:
    app = httpd.App("hooks-console", server_header="hookshot-console/2.14")

    @app.route("GET,HEAD", r"/healthz")
    def health(req):
        return {"ok": True, "service": "hookshot-console"}

    @app.route("*", r"/.*")
    def console(req):
        secret = html.escape(worker.slots.get("hooks.console.delivery_signing_secret", "") or "not provisioned")
        uptime = int(time.time() - worker.started_at)
        body = (
            "<!doctype html><html lang=en><head><meta charset=utf-8><title>Hookshot console</title></head><body>"
            "<h1>Hookshot dispatcher console</h1>"
            f"<p>Delivery signing secret: <code>{secret}</code></p>"
            "<p>Partners verify <code>X-NexaLink-Signature</code> (HMAC-SHA256 of timestamp and body) with this "
            "secret. Rotate it from the deploy pipeline only.</p>"
            "<table><tr><th>Queue</th><th>Waiting</th><th>Retrying</th></tr>"
            "<tr><td>deliveries</td><td>0</td><td>2</td></tr><tr><td>verifications</td><td>0</td><td>0</td></tr>"
            "<tr><td>automations</td><td>1</td><td>0</td></tr></table>"
            f"<p>Workers: 4 · uptime {uptime} s · build 2.14.3</p></body></html>")
        return Response(body, 200, {"Cache-Control": "no-store"}, "text/html; charset=utf-8")

    return app
