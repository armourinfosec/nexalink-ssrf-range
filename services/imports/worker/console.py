"""The imports service console on 127.0.0.1:8004 (and [::1]:8004): the page an operator opens on the box.

It is bound to loopback only and has no login, because "only reachable from the machine itself" was taken for
access control.
"""
from __future__ import annotations

import html
import time

from nexalink_common import httpd

PORT = 8004


def app(worker) -> httpd.App:
    console = httpd.App("imports-console", "NexaLink-Imports-Console/3.2")

    def page(title: str, body: str) -> httpd.Response:
        doc = (f"<!doctype html><html lang=en><head><meta charset=utf-8><title>{html.escape(title)}</title>"
               "<style>body{font:14px system-ui,sans-serif;margin:2rem;color:#1d2a22}code{background:#eef3ef;"
               "padding:.1rem .3rem}table{border-collapse:collapse}td,th{border:1px solid #cfd8d2;padding:.3rem .6rem;"
               "text-align:left}</style></head><body>" + body + "</body></html>")
        return httpd.Response(doc.encode(), 200, None, "text/html; charset=utf-8")

    @console.route("GET,HEAD", r"/")
    def index(req):
        uptime = int(time.time() - worker.started_at)
        vault = html.escape(worker.slots.get("imports.console.sftp_vault_password", ""))
        rows = "".join(f"<tr><td><code>{html.escape(name)}</code></td></tr>" for name in sorted(worker.ops))
        body = (
            "<h1>Imports service console</h1>"
            f"<p>Up {uptime // 3600} h {uptime % 3600 // 60} min · queue: idle · workers: 1</p>"
            "<h2>Partner SFTP pick-up</h2>"
            "<table><tr><th>Host</th><td>sftp.partnerdrive.example:22</td></tr>"
            "<tr><th>User</th><td>nexalink-import</td></tr>"
            f"<tr><th>Vault password</th><td><code id=sftp-vault-password>{vault}</code></td></tr>"
            "<tr><th>Schedule</th><td>every 15 minutes</td></tr></table>"
            "<h2>Operations</h2><table>" + rows + "</table>"
            "<p><a href=/status>status.json</a></p>")
        return page("Imports console", body)

    @console.route("GET,HEAD", r"/status")
    def status(req):
        return {"service": "imports", "queue": "idle", "uptime_s": int(time.time() - worker.started_at),
                "operations": len(worker.ops)}

    return console
