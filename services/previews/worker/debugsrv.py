"""The previews debug page: a small status page on a loopback port that moves at every reset (slot
`previews.debug.port`); its page title carries the build's debug token (slot `previews.debug.token`)."""
from __future__ import annotations

import html
import threading

from nexalink_common import httpd
from nexalink_common.httpd import Response

PORT_SLOT = "previews.debug.port"
TOKEN_SLOT = "previews.debug.token"


class DebugServer:
    def __init__(self, worker):
        self.worker = worker
        self.port: int | None = None
        self.server = None
        self.lock = threading.Lock()
        self.app = self._app()

    def _app(self) -> httpd.App:
        app = httpd.App("previews-debug", "")
        worker = self.worker

        @app.route("GET,HEAD", r"/")
        def index(req):
            token = html.escape(worker.slots.get(TOKEN_SLOT, ""))
            page = (f"<!doctype html><html><head><meta charset=utf-8><title>previews debug · {token}</title></head>"
                    "<body><h1>previews debug</h1><ul><li>queue: 0 jobs</li><li>workers: 1</li>"
                    "<li>profile: off</li></ul></body></html>")
            return Response(page, 200, content_type="text/html; charset=utf-8")

        @app.route("GET", r"/vars")
        def variables(req):
            return {"uptime_s": worker.info().get("uptime_s"), "jobs": "serial"}

        return app

    def on_seed(self, _slots: dict) -> None:
        """Open the listener on the seeded port, or move it when a reset drew a new one."""
        raw = self.worker.slots.get(PORT_SLOT, "")
        try:
            port = int(raw)
        except ValueError:
            return
        if not 1024 <= port <= 65535:
            return
        with self.lock:
            if port == self.port and self.server is not None:
                return
            old = self.server
            self.server, self.port = None, None
            if old is not None:
                old.shutdown()
                old.server_close()
            try:
                self.server = httpd.serve(self.app, "127.0.0.1", port)
                self.port = port
            except OSError as exc:
                print(f"previews: debug page not opened on {port} ({exc})", flush=True)
