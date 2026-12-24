"""Calls to the fetch workers (PLAN §2.3): POST http://${APP_NET}.<octet>:7000/v1/ops/<op> with the service key.

The only module of `web` (with cache.py) that opens network connections; its destinations are fixed worker
addresses, never a URL from a request.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
import uuid

from flask import current_app, has_request_context

from . import auth
from .config import WORKER_OCTET

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
BUSY = "The service is busy. Try again in a moment."


class RpcError(Exception):
    def __init__(self, message: str = BUSY, kind: str = "unavailable"):
        super().__init__(message)
        self.message = message
        self.kind = kind


def _call(kind: str, worker: str, operation: str, params: dict, trigger: str, actor: dict | None,
          timeout: float | None) -> dict:
    if worker not in WORKER_OCTET:
        raise RpcError("Unknown service.", "unknown_service")
    settings = current_app.config["SETTINGS"]
    if actor is None and has_request_context():
        actor = auth.actor()
    body = json.dumps({"params": params or {}, "actor": actor or {}, "trigger": trigger,
                       "request_ref": uuid.uuid4().hex[:12]}).encode()
    req = urllib.request.Request(f"{settings.worker_url(worker)}/v1/{kind}/{operation}", data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "X-NexaLink-Service-Key": settings.service_key})
    try:
        with _opener.open(req, timeout=timeout or settings.rpc_timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        if not raw:
            raise RpcError() from None
    except (urllib.error.URLError, OSError, TimeoutError):
        raise RpcError() from None
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        raise RpcError() from None
    if not isinstance(data, dict):
        raise RpcError()
    data.setdefault("ok", False)
    return data


def op(worker: str, operation: str, params: dict | None = None, trigger: str = "interactive",
       actor: dict | None = None, timeout: float | None = None) -> dict:
    """A business operation; the worker decides which implementation runs."""
    return _call("ops", worker, operation, params or {}, trigger, actor, timeout)


def baseline(worker: str, operation: str, params: dict | None = None, trigger: str = "background",
             actor: dict | None = None, timeout: float | None = None) -> dict:
    """The same features for NexaLink's own seeded data (always the standard implementation)."""
    return _call("baseline", worker, operation, params or {}, trigger, actor, timeout)
