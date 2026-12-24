"""Webhooks: test deliveries, endpoint verification, event deliveries of webhooks created in the app, the save-time
endpoint check, and the metrics agent handshake (Admin → Integrations)."""
from __future__ import annotations

import dataclasses
import json
import secrets
import time

from nexalink_fetch import policy as policy_mod
from nexalink_fetch.safe import FetchRefused, check_url, safe_fetch
from nexalink_worker.runtime import OpError

from worker import hooklib
from worker.hooklib import plain_request, policy_request, refused

SAMPLE_LINK = {"link": {"id": 4821, "url": "https://www.northwind-news.example/2026/12/freight-outlook",
                        "title": "Freight outlook for the first quarter", "collection": "Carrier news"}}


def _url(params) -> str:
    url = str(params.get("url") or "").strip()
    if not url:
        raise OpError("Enter the endpoint URL.", kind="invalid")
    return url


def _test_body(params, actor) -> bytes:
    payload = hooklib.event_payload("link.created", actor.get("workspace"), SAMPLE_LINK)
    payload["test"] = True
    return json.dumps(payload).encode()


# @region bas-01-vulnerable
def test_vulnerable(ctx, params, actor):
    """Send test: POST a sample event to the URL the user typed and show the endpoint's answer."""
    url = _url(params)
    body = _test_body(params, actor)
    answer = plain_request("POST", url, headers=hooklib.signed_headers(ctx, "link.created", body), body=body)
    return answer.view(4096)
# @endregion bas-01-vulnerable


# @region bas-01-secure
def test_secure(ctx, params, actor):
    """Send test under the destination policy: loopback and internal addresses are refused before connecting."""
    url = _url(params)
    body = _test_body(params, actor)
    answer = policy_request("POST", url, headers=hooklib.signed_headers(ctx, "link.created", body), body=body,
                            follow=False)
    return answer.view(4096)
# @endregion bas-01-secure


# @region bld-02-vulnerable
def verify_vulnerable(ctx, params, actor):
    """Verify endpoint: send the challenge and wait for the endpoint to echo it. Only the verdict is shown, but it
    comes back when the round trip ends, so the time it takes says whether something was listening."""
    url = _url(params)
    challenge = secrets.token_hex(8)
    try:
        answer = plain_request("GET", url + ("&" if "?" in url else "?") + "nexalink_challenge=" + challenge,
                               headers={"User-Agent": hooklib.USER_AGENT}, follow=False)
        verified = answer.status == 200 and challenge in answer.text[:4096]
    except OpError:
        verified = False
    return {"verified": verified}
# @endregion bld-02-vulnerable


# @region bld-02-secure
VERIFY_SECONDS = 5.0


def verify_secure(ctx, params, actor):
    """Verify endpoint under the policy (R2-R4), queued: the verdict always comes after the same fixed time (R8),
    so nothing about the destination shows in how long it took."""
    url = _url(params)
    challenge = secrets.token_hex(8)
    started = time.monotonic()
    pol = dataclasses.replace(policy_mod.load(), connect_timeout_s=2.0, total_timeout_s=4.0)
    verified, was_refused = False, False
    try:
        res = safe_fetch(url + ("&" if "?" in url else "?") + "nexalink_challenge=" + challenge, method="GET",
                         headers={"User-Agent": hooklib.USER_AGENT}, policy=pol, follow_redirects=False)
        verified = res.status == 200 and challenge in res.text[:4096]
    except FetchRefused:
        was_refused = True
    time.sleep(max(0.0, VERIFY_SECONDS - (time.monotonic() - started)))
    if was_refused:
        raise refused()
    return {"verified": verified}
# @endregion bld-02-secure


def _delivery_body(params) -> tuple[str, bytes]:
    event = str(params.get("event") or "ping")
    data = params.get("data") if isinstance(params.get("data"), dict) else {}
    payload = hooklib.event_payload(event, params.get("workspace"), data)
    payload["webhook_id"] = params.get("webhook_id")
    return event, json.dumps(payload).encode()


def delivery_result(answer: hooklib.Answer, method: str, url: str, headers: dict, body: bytes) -> dict:
    """What the delivery log keeps: the request, the status, the time and the first 1 KB of the answer."""
    return {"status": answer.status, "duration_ms": answer.elapsed_ms,
            "request": hooklib.request_excerpt(method, url, headers, body),
            "response": answer.text[:1024]}


# @region so-01-vulnerable
def deliver_vulnerable(ctx, params, actor):
    """Event delivery for a webhook created in the app. The endpoint was checked when it was saved, so the
    dispatcher sends to the stored URL as it is: requests resolves the name again, now, for this delivery."""
    url = _url(params)
    event, body = _delivery_body(params)
    headers = hooklib.signed_headers(ctx, event, body)
    answer = plain_request("POST", url, headers=headers, body=body, follow=False)
    return delivery_result(answer, "POST", url, headers, body)
# @endregion so-01-vulnerable


# @region so-01-secure
def deliver_secure(ctx, params, actor):
    """Event delivery under the policy at every use (R9): the stored name is resolved, checked and pinned now."""
    url = _url(params)
    event, body = _delivery_body(params)
    headers = hooklib.signed_headers(ctx, event, body)
    answer = policy_request("POST", url, headers=headers, body=body, follow=False)
    return delivery_result(answer, "POST", url, headers, body)
# @endregion so-01-secure


def check_endpoint(ctx, params, actor):
    """The save-time check for a new webhook (resolved and classified, R1-R3)."""
    try:
        parts, address = check_url(_url(params))
    except FetchRefused:
        raise OpError("NexaLink can't send events to that address. Use a public http or https endpoint.",
                      kind="refused") from None
    return {"host": parts.host, "accepted": True}


def metrics_connect(ctx, params, actor):
    """Admin → Integrations → Metrics: the handshake with NexaLink's own metrics agent on the port the admin gives."""
    try:
        port = int(str(params.get("port", "")).strip())
    except ValueError:
        raise OpError("Enter the agent's port number.", kind="invalid") from None
    if not 1 <= port <= 65535:
        raise OpError("Enter the agent's port number.", kind="invalid")
    try:
        answer = plain_request("POST", f"http://metrics.nexalink.internal:{port}/api/v1/handshake",
                               json_body={"client": "nexalink-web", "workspace": actor.get("workspace")},
                               follow=False, timeout=(3, 6))
    except OpError:
        return {"connected": False}
    try:
        accepted = answer.status == 200 and json.loads(answer.text).get("accepted") is True
    except (ValueError, AttributeError):
        accepted = False
    return {"connected": accepted}


def register(worker) -> None:
    worker.lab_op("webhooks.test", "bas-01-webhook-loopback", test_vulnerable, test_secure)
    worker.lab_op("webhooks.verify", "bld-02-timing-port", verify_vulnerable, verify_secure)
    worker.lab_op("webhooks.deliver", "so-01-stored-webhook", deliver_vulnerable, deliver_secure)
    worker.baseline_op("webhooks.check_endpoint", check_endpoint)
    worker.baseline_op("metrics.connect", metrics_connect)
