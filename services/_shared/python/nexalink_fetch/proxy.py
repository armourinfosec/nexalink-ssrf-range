"""The per-job policy proxy for the server-side Chromium (PLAN §5.0, "Renderers and parsers").

Chromium is launched with `--proxy-server=http://127.0.0.1:<port>` and `--proxy-bypass-list=<-loopback>`, so every
request it makes (navigations, frames, subresources, fetch/XHR, redirects) arrives here in absolute form and goes
through safe_fetch. Redirects are passed back to the browser, which asks the proxy again for the next hop, so every
hop is checked. CONNECT (TLS tunnels) and WebSocket upgrades are refused. The proxy lives for one job.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import safe

BLOCKED_PAGE = (b"<!doctype html><html><head><title>Page unavailable</title></head>"
                b"<body><p>This page couldn't be loaded.</p></body></html>")
_DROP_RESPONSE = {"connection", "keep-alive", "transfer-encoding", "content-encoding", "content-length",
                  "proxy-authenticate", "upgrade", "trailer"}


def _current_recorder():
    try:
        from nexalink_worker import recorder
    except ImportError:
        return None
    return recorder.current()


class PolicyProxy:
    """with PolicyProxy() as proxy: launch Chromium with proxy.server_arg."""

    def __init__(self, policy=None, purpose: str = "document"):
        self.policy = policy
        self.purpose = purpose
        self.recorder = _current_recorder()      # the job that started the proxy owns what it fetches
        self.fetched: list[dict] = []
        self.refused: list[dict] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _note_refused(self, url: str, reason: str) -> None:
        """A request refused by the proxy itself (before safe_fetch, which records its own refusals)."""
        self.refused.append({"url": url, "reason": reason})
        if self.recorder is not None:
            self.recorder.record(client="policy_proxy", url=str(url)[:512], connected=None,
                                 error=f"refused:{reason}", refused=reason)

    @property
    def port(self) -> int:
        return self._server.server_address[1] if self._server else 0

    @property
    def server_arg(self) -> str:
        return f"--proxy-server=http://127.0.0.1:{self.port}"

    def start(self) -> "PolicyProxy":
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "nginx"
            sys_version = ""

            def log_message(self, *args):
                pass

            def _refuse(self, status: int = 403):
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(BLOCKED_PAGE)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(BLOCKED_PAGE)
                self.close_connection = True

            def do_CONNECT(self):
                proxy._note_refused(self.path, "scheme")     # no TLS tunnels: nothing the policy cannot see
                self._refuse(405)

            def _forward(self):
                url = self.path
                if not url.lower().startswith(("http://", "https://")) or self.headers.get("Upgrade"):
                    proxy._note_refused(url, "scheme")       # WebSocket and other upgrades, relative targets
                    return self._refuse()
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = 0
                body = self.rfile.read(min(length, 4 * 1024 * 1024)) if length > 0 else None
                # Accept-Encoding is left to requests, which decodes what it asks for (the answer goes back
                # uncompressed, without Content-Encoding)
                headers = {k: v for k, v in self.headers.items()
                           if k.lower() not in safe.HOP_BY_HOP and k.lower() != "accept-encoding"
                           and not k.lower().startswith("proxy-")}
                rec = proxy.recorder
                try:
                    if rec is not None:
                        with rec.active():
                            result = safe.safe_fetch(url, self.command, headers, body, proxy.purpose, proxy.policy,
                                                     follow_redirects=False)
                    else:
                        result = safe.safe_fetch(url, self.command, headers, body, proxy.purpose, proxy.policy,
                                                 follow_redirects=False)
                except safe.FetchRefused as exc:
                    proxy.refused.append({"url": url, "reason": exc.reason})   # safe_fetch recorded it
                    return self._refuse()
                proxy.fetched.append({"url": url, "status": result.status, "connected": result.connected,
                                      "bytes": len(result.body)})
                self.send_response(result.status)
                for k, v in result.headers.items():
                    if k.lower() not in _DROP_RESPONSE:
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(result.body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(result.body)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _forward

        class Server(ThreadingHTTPServer):
            daemon_threads = True

        self._server = Server(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, name="policy-proxy", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def __enter__(self) -> "PolicyProxy":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
