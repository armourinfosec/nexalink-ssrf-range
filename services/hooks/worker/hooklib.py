"""Shared pieces of the hooks service's operations: event payloads, delivery signatures, the two ways a request is
sent (the plain `requests` client, and `safe_fetch` under the destination policy) and the views returned to NexaLink.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import socket
import time
import uuid
from datetime import datetime, timezone

import requests

from nexalink_fetch.safe import USER_MESSAGE, FetchRefused, safe_fetch
from nexalink_worker.runtime import OpError

log = logging.getLogger("hooks")

USER_AGENT = "NexaLink-Hookshot/2.14 (+https://nexalink.example/docs/webhooks)"
BODY_CAP = 262144                     # what the service keeps of any answer
SHOWN_HEADERS = ("Content-Type", "Content-Length", "Server", "Location", "Cache-Control", "X-Request-Id")
TIMEOUT = (4, 8)                      # connect, read (the job itself is limited to 15 s)
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def event_payload(event: str, workspace: str | None, data: dict | None = None) -> dict:
    return {"id": "evt_" + uuid.uuid4().hex[:16], "type": event, "created_at": now_iso(),
            "workspace": workspace or "", "data": data or {}}


def signing_secret(ctx) -> str:
    return ctx.slot("hooks.console.delivery_signing_secret", "") or "unset"


def signed_headers(ctx, event: str, body: bytes) -> dict:
    ts = str(int(time.time()))
    mac = hmac.new(signing_secret(ctx).encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return {"Content-Type": "application/json", "User-Agent": USER_AGENT, "X-NexaLink-Event": event,
            "X-NexaLink-Delivery": uuid.uuid4().hex[:20], "X-NexaLink-Signature": f"t={ts},v1={mac}"}


def request_excerpt(method: str, url: str, headers: dict, body: bytes, limit: int = 1024) -> str:
    lines = [f"{method} {url}"] + [f"{k}: {v}" for k, v in headers.items()]
    return ("\n".join(lines) + "\n\n" + body.decode("utf-8", "replace"))[:limit]


def parse_header_lines(text) -> dict:
    """Headers from a form ("Name: value" per line) or a JSON object."""
    if isinstance(text, dict):
        return {str(k).strip(): str(v).strip() for k, v in text.items() if str(k).strip()}
    out: dict = {}
    for line in str(text or "").splitlines():
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        if name.strip():
            out[name.strip()] = value.strip()
    return out


# -- address classification used by the service's own checks -------------------------------------------------------
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"))


def internal_address(address: str) -> bool:
    """True for loopback, private (RFC 1918), link-local, shared, benchmark, multicast, reserved and unspecified
    addresses, after unwrapping an IPv4-mapped IPv6 address."""
    try:
        ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return True
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in INTERNAL_NETWORKS)


def resolve_public(host: str, port: int) -> list[str]:
    """Every address the name resolves to, or OpError when one of them is internal (a check made before sending)."""
    if not host:
        raise OpError("The URL has no host name.", kind="invalid")
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise OpError("That host name could not be resolved.", kind="resolve") from None
    addresses = sorted({info[4][0] for info in infos})
    if not addresses or any(internal_address(a) for a in addresses):
        raise OpError("That endpoint is on an internal address.", kind="refused")
    return addresses


# -- sending ----------------------------------------------------------------------------------------------------------
class Answer:
    """One HTTP answer, whichever client fetched it."""

    def __init__(self, status: int, headers: dict, body: bytes, url: str, elapsed_ms: int, redirects: int = 0):
        self.status, self.headers, self.body, self.url = status, headers, body, url
        self.elapsed_ms, self.redirects = elapsed_ms, redirects

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def view(self, limit: int) -> dict:
        shown = {k: v for k, v in self.headers.items() if k.lower() in {h.lower() for h in SHOWN_HEADERS}}
        return {"status": self.status, "headers": shown, "body": self.text[:limit],
                "truncated": len(self.body) > limit, "elapsed_ms": self.elapsed_ms}


def _reason(exc: Exception) -> str:
    if isinstance(exc, requests.exceptions.Timeout):
        return "the endpoint did not answer in time"
    if isinstance(exc, (requests.exceptions.MissingSchema, requests.exceptions.InvalidSchema,
                        requests.exceptions.InvalidURL, ValueError)):
        return "the URL is not valid"
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return "too many redirects"
    return "the connection failed"


def plain_request(method: str, url: str, headers: dict | None = None, body=None, json_body=None,
                  follow: bool = True, timeout=TIMEOUT) -> Answer:
    """The service's ordinary HTTP client: requests with its defaults (it resolves the name itself)."""
    session = requests.Session()
    session.trust_env = False
    started = time.monotonic()
    try:
        resp = session.request(method, url, headers=headers, data=body, json=json_body, timeout=timeout,
                               allow_redirects=follow, stream=True)
        chunks, size = [], 0
        for chunk in resp.iter_content(65536):
            chunks.append(chunk)
            size += len(chunk)
            if size >= BODY_CAP:
                break
        data = b"".join(chunks)[:BODY_CAP]
        resp.close()
    except (requests.exceptions.RequestException, ValueError, UnicodeError) as exc:
        raise OpError(f"We couldn't reach that endpoint: {_reason(exc)}.", kind="network") from None
    finally:
        session.close()
    return Answer(resp.status_code, dict(resp.headers), data, resp.url, int((time.monotonic() - started) * 1000),
                  len(resp.history))


def policy_request(method: str, url: str, headers: dict | None = None, body=None, follow: bool = True,
                   policy=None) -> Answer:
    """The same request through safe_fetch (R1-R8); every refusal is one answer, error kind `refused`."""
    started = time.monotonic()
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    try:
        res = safe_fetch(url, method=method, headers=headers, body=body, purpose="generic", policy=policy,
                         follow_redirects=follow)
    except FetchRefused:
        raise OpError(USER_MESSAGE, kind="refused") from None
    return Answer(res.status, dict(res.headers), res.body[:BODY_CAP], res.url,
                  int((time.monotonic() - started) * 1000), len(res.redirects))


def refused() -> OpError:
    return OpError(USER_MESSAGE, kind="refused")
