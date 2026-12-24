"""Shared pieces of NexaLink's internal targets: events, slots, the control API, movable listeners and a page
layout. The same file sits in every target's package (admin, corpsim, ledger, storage); tests check they are equal.

Contract: docs/contracts.md §3 (slots), §4 (control API), §5 (events).
"""
from __future__ import annotations

import html
import json
import os
import sys
import threading
import time
import urllib.request

from nexalink_common import httpd, secretsfd

NOT_PROVISIONED = "not provisioned"


def secrets() -> dict:
    """The install secrets (TARGET_TOKEN, TARGET_CONTROL_KEY), read once by the service's main()."""
    return secretsfd.load(("TARGET_TOKEN", "TARGET_CONTROL_KEY"))


class Events:
    """Target events for the validator (§5). Posted from a thread: a request never waits for the validator."""

    def __init__(self, target: str, url: str | None = None, token: str = "", sink=None):
        self.target = target
        base = url or os.environ.get("VALIDATOR_CONTROL_URL", "http://validator:7100")
        self.url = base.rstrip("/") + "/v1/events"
        self.token = token
        self.sink = sink
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def emit(self, event: str, obj: str, req=None, detail: dict | None = None, source_ip: str | None = None) -> None:
        payload = {"target": self.target, "event": event, "object": obj,
                   "source_ip": source_ip if source_ip is not None else (req.client_ip if req is not None else ""),
                   "request_line": req.request_line if req is not None else "", "at": time.time(),
                   "detail": detail or {}}
        if self.sink is not None:
            self.sink(payload)
            return
        threading.Thread(target=self._post, args=(payload,), daemon=True).start()

    def _post(self, payload: dict) -> None:
        req = urllib.request.Request(self.url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "X-Target-Token": self.token})
        try:
            with self._opener.open(req, timeout=3) as resp:
                resp.read()
        except OSError as exc:
            sys.stderr.write(f"{self.target}: event {payload['event']} not delivered ({exc})\n")


class Slots:
    """Per-reset values seeded by the validator (§3)."""

    def __init__(self):
        self._values: dict[str, str] = {}
        self.lock = threading.Lock()

    def get(self, name: str, default: str = NOT_PROVISIONED) -> str:
        with self.lock:
            value = self._values.get(name)
        return value if value else default

    def raw(self, name: str) -> str:
        """The value, or an empty string before seeding (for comparisons: an empty value never matches)."""
        with self.lock:
            return self._values.get(name, "")

    def update(self, mapping: dict) -> dict:
        changed = {}
        with self.lock:
            for key, value in (mapping or {}).items():
                key, value = str(key), str(value)
                if self._values.get(key) != value:
                    changed[key] = value
                self._values[key] = value
        return changed

    def names(self) -> list[str]:
        with self.lock:
            return sorted(self._values)


def control_app(name: str, slots: Slots, key: str, on_seed=None, on_reset=None, info=None) -> httpd.App:
    """The control API (§4) on the control address, port 7200."""
    app = httpd.App(f"{name}-control")

    def check(req):
        httpd.require_token(req, "X-NexaLink-Control-Key", key)

    @app.route("GET", r"/healthz")
    def health(req):
        return {"ok": True, "service": name}

    @app.route("POST", r"/v1/control/seed")
    def seed(req):
        check(req)
        values = req.json().get("slots") or {}
        if not isinstance(values, dict):
            raise httpd.HTTPError(400, "slots must be an object")
        changed = slots.update(values)
        if on_seed is not None:
            on_seed(changed)
        return {"ok": True, "slots": len(slots.names())}

    @app.route("POST", r"/v1/control/reset")
    def reset(req):
        check(req)
        objects = req.json().get("objects") or []
        if not isinstance(objects, list):
            raise httpd.HTTPError(400, "objects must be a list")
        restored = on_reset([str(o) for o in objects]) if on_reset is not None else []
        return {"ok": True, "restored": restored or []}

    @app.route("GET", r"/v1/control/info")
    def control_info(req):
        check(req)
        extra = info() if info is not None else {}
        return {"service": name, "slots": slots.names(), "objects": extra.get("objects", []),
                "listeners": extra.get("listeners", []), **{k: v for k, v in extra.items()
                                                            if k not in ("objects", "listeners")}}

    return app


class Listeners:
    """Listeners that open, move or close when a port slot changes (ledger apps, the metrics agent)."""

    def __init__(self):
        self._servers: dict[str, tuple[int, object]] = {}
        self.lock = threading.Lock()

    def ensure(self, name: str, app: httpd.App, host: str, port: int | None) -> int | None:
        with self.lock:
            current = self._servers.get(name)
            if current and current[0] == port:
                return port
            if current:
                server = current[1]
                server.shutdown()
                server.server_close()
                del self._servers[name]
            if not port:
                return None
            server = httpd.serve(app, host, port)
            bound = server.server_address[1]
            self._servers[name] = (bound, server)
            return bound

    def ports(self) -> dict[str, int]:
        with self.lock:
            return {name: entry[0] for name, entry in self._servers.items()}

    def close_all(self) -> None:
        with self.lock:
            for _port, server in self._servers.values():
                server.shutdown()
                server.server_close()
            self._servers.clear()


def port_slot(value: str, low: int, high: int) -> int | None:
    try:
        port = int(str(value).strip())
    except ValueError:
        return None
    return port if low <= port <= high else None


def esc(value) -> str:
    return html.escape(str(value), quote=True)


STYLE = """
body{margin:0;font:14px/1.5 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#1f2933;background:#f4f5f7}
header{background:#22303c;color:#fff;padding:10px 24px;display:flex;gap:24px;align-items:center}
header b{font-size:15px}header a{color:#cfd8e3;text-decoration:none;font-size:13px}
main{max-width:1040px;margin:24px auto;padding:0 24px}h1{font-size:20px;margin:0 0 12px}
.card{background:#fff;border:1px solid #dde2e8;border-radius:6px;padding:16px 20px;margin-bottom:16px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e6e9ee;
font-size:13px}th{color:#52606d;font-weight:600}code{font:12px/1.4 ui-monospace,Menlo,Consolas,monospace;
background:#eef1f4;padding:1px 4px;border-radius:3px}.muted{color:#7b8794}footer{color:#9aa5b1;font-size:12px;
text-align:center;margin:32px 0}
"""


def page(title: str, body: str, product: str, nav: list[tuple[str, str]] | None = None,
         footer: str = "") -> httpd.Response:
    # The stylesheet goes last, so the first kilobyte of a page is its content (excerpts and previews show it).
    links = "".join(f'<a href="{esc(href)}">{esc(text)}</a>' for href, text in (nav or []))
    doc = (f"<!doctype html><html lang=en><head><meta charset=utf-8><title>{esc(title)}</title>"
           f"<meta name=viewport content='width=device-width,initial-scale=1'></head>"
           f"<body><header><b>{esc(product)}</b>{links}</header><main>{body}</main>"
           f"<footer>{esc(footer or product)}</footer><style>{STYLE}</style></body></html>")
    return httpd.Response(doc.encode(), 200, {"Content-Type": "text/html; charset=utf-8"})


def table(headers: list[str], rows: list[list]) -> str:
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"
