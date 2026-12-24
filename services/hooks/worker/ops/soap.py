"""SOAP work: WS-Addressing replies and faults of NotificationService, and HookService's Probe."""
from __future__ import annotations

from urllib.parse import urlsplit

from nexalink_worker.runtime import OpError

from worker import hooklib
from worker.hooklib import plain_request, policy_request, refused

CONTENT_TYPES = {"1.1": "text/xml; charset=utf-8", "1.2": "application/soap+xml; charset=utf-8"}


def _message(params) -> tuple[str, bytes, dict]:
    address = str(params.get("address") or "").strip()
    if not address:
        raise OpError("The message has no destination.", kind="invalid")
    xml = str(params.get("xml") or "").encode()
    headers = {"Content-Type": CONTENT_TYPES.get(str(params.get("version")), CONTENT_TYPES["1.2"]),
               "User-Agent": hooklib.USER_AGENT}
    return address, xml, headers


def _registered(params, address: str) -> bool:
    """A registered, verified endpoint of the workspace (exact URL), as NexaLink sent it with the job."""
    return address in [str(u).strip() for u in params.get("registered") or []]


def _sent(ctx, kind: str, address: str, answer: hooklib.Answer) -> dict:
    ctx.output(f"{kind} sent to {address}: HTTP {answer.status}\n{answer.text[:2048]}")
    return {"delivered": True, "status": answer.status}


# @region soap-02-vulnerable
def subscribe_reply_vulnerable(ctx, params, actor):
    """Subscribe: the SubscribeResponse goes to wsa:ReplyTo/wsa:Address, whatever address the caller wrote there."""
    address, xml, headers = _message(params)
    answer = plain_request("POST", address, headers=headers, body=xml, follow=False)
    return _sent(ctx, "SubscribeResponse", address, answer)
# @endregion soap-02-vulnerable


# @region soap-02-secure
def subscribe_reply_secure(ctx, params, actor):
    """R9 for the reply address: wsa:Anonymous (answered in the HTTP response, never sent here) or one of the
    workspace's registered, verified endpoints, delivered under the destination policy."""
    address, xml, headers = _message(params)
    if not _registered(params, address):
        raise refused()
    answer = policy_request("POST", address, headers=headers, body=xml, follow=False)
    return _sent(ctx, "SubscribeResponse", address, answer)
# @endregion soap-02-secure


# @region soap-vh-01-vulnerable
def fault_vulnerable(ctx, params, actor):
    """Notify: wsa:ReplyTo must be a registered partner endpoint (checked by NexaLink before the job), but a SOAP 1.2
    env:Sender fault goes to wsa:FaultTo, and nothing checks that address."""
    address, xml, headers = _message(params)
    answer = plain_request("POST", address, headers=headers, body=xml, follow=False)
    return _sent(ctx, "Fault", address, answer)
# @endregion soap-vh-01-vulnerable


# @region soap-vh-01-secure
def fault_secure(ctx, params, actor):
    """R9 for every WS-Addressing destination: a fault goes to a registered, verified endpoint under the policy, or
    back in the HTTP response."""
    address, xml, headers = _message(params)
    if not _registered(params, address):
        raise refused()
    answer = policy_request("POST", address, headers=headers, body=xml, follow=False)
    return _sent(ctx, "Fault", address, answer)
# @endregion soap-vh-01-secure


def reply(ctx, params, actor):
    """A NotifyResponse to its (registered partner) wsa:ReplyTo, under the policy."""
    address, xml, headers = _message(params)
    answer = policy_request("POST", address, headers=headers, body=xml, follow=False)
    return {"delivered": True, "status": answer.status}


def _probe(params) -> tuple[str, str, dict]:
    url = str(params.get("url") or "").strip()
    method = str(params.get("method") or "GET").strip().upper()
    if method not in hooklib.METHODS:
        raise OpError("Method must be GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS.", kind="invalid")
    headers = hooklib.parse_header_lines(params.get("headers") or {})
    headers.setdefault("User-Agent", hooklib.USER_AGENT)
    return url, method, headers


def _probe_view(answer: hooklib.Answer) -> dict:
    if not answer.ok:
        raise OpError(f"The endpoint answered HTTP {answer.status}.", kind="status", detail={"status": answer.status})
    return {"status": answer.status, "content_type": answer.headers.get("Content-Type", ""),
            "body": answer.text[:2048], "elapsed_ms": answer.elapsed_ms}


# @region soap-ins-02-vulnerable
def probe_vulnerable(ctx, params, actor):
    """Probe: resolve the host and refuse internal addresses, then let requests send the probe, which resolves the
    name a second time. A name that answers differently the second time is never checked."""
    url, method, headers = _probe(params)
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise OpError("Probe http or https endpoints.", kind="invalid")
    hooklib.resolve_public(parts.hostname or "", parts.port or (443 if parts.scheme.lower() == "https" else 80))
    answer = plain_request(method, url, headers=headers, follow=False)
    return _probe_view(answer)
# @endregion soap-ins-02-vulnerable


# @region soap-ins-02-secure
def probe_secure(ctx, params, actor):
    """Probe under the policy: the name is resolved once, checked, and the connection is pinned to that address
    (R4), so a second lookup never happens."""
    url, method, headers = _probe(params)
    answer = policy_request(method, url, headers=headers, follow=False)
    return _probe_view(answer)
# @endregion soap-ins-02-secure


def register(worker) -> None:
    worker.lab_op("soap.notification.subscribe", "soap-02-replyto", subscribe_reply_vulnerable, subscribe_reply_secure)
    worker.lab_op("soap.notification.fault", "soap-vh-01-faultto", fault_vulnerable, fault_secure)
    worker.baseline_op("soap.notification.reply", reply)
    worker.lab_op("soap.hook.probe", "soap-ins-02-probe-imdsv2", probe_vulnerable, probe_secure)
