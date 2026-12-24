"""The unfurl service's local console on port 8002 (loopback only): status for the on-call engineer, including the
service token the unfurl workers present to the link registry (slot `previews.console.unfurl_token`)."""
from __future__ import annotations

from nexalink_common import httpd

PORT = 8002
TOKEN_SLOT = "previews.console.unfurl_token"


def app(worker) -> httpd.App:
    console = httpd.App("previews-console", "")

    @console.route("GET,HEAD", r"/")
    def status(req):
        return {"service": "unfurl", "service_token": worker.slots.get(TOKEN_SLOT, ""), "version": "3.8.1",
                "engine": f"{worker.engine} {worker.versions.get('requests', '')}".strip(),
                "queue": {"pending": 0, "retrying": 0}, "registry": "https://links.nexalink.internal/v1/unfurl"}

    @console.route("GET", r"/healthz")
    def health(req):
        return {"ok": True}

    return console
