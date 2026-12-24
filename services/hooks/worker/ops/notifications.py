"""Settings → Notifications → chat channel → Send test: post a test message to the incoming-webhook URL."""
from __future__ import annotations

import json
import re
import socket
from urllib.parse import urlsplit

from nexalink_worker.runtime import OpError

from worker import hooklib
from worker.hooklib import plain_request, policy_request

TEST_MESSAGE = {"text": "NexaLink test message: monitor alerts and failed deliveries will appear in this channel.",
                "username": "NexaLink", "icon": "https://nexalink.example/static/chat-icon.png"}


def _url(params) -> str:
    url = str(params.get("webhook_url") or params.get("url") or "").strip()
    if not re.match(r"^https?://", url, re.I):
        raise OpError("Enter the channel's incoming webhook URL (http or https).", kind="invalid")
    return url


def _body() -> bytes:
    return json.dumps(TEST_MESSAGE).encode()


# @region flt-03-vulnerable
def channel_test_vulnerable(ctx, params, actor):
    """Send test: look the host up with gethostbyname (IPv4 only) and refuse private addresses. When the lookup
    itself fails, the error is logged and the message is sent anyway, so an IPv6 literal (even one that maps an
    IPv4 address, [::ffff:ac1f:5d14]) is never checked, and requests connects to it."""
    url = _url(params)
    host = urlsplit(url).netloc.rsplit("@", 1)[-1].split(":")[0]      # drop credentials and the port
    try:
        address = socket.gethostbyname(host)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        hooklib.log.warning("chat channel check: could not resolve %r (%s); sending anyway", host, exc)
    else:
        if hooklib.internal_address(address):
            raise OpError("Chat webhooks must use a public address.", kind="refused")
    answer = plain_request("POST", url, headers={"Content-Type": "application/json",
                                                "User-Agent": hooklib.USER_AGENT}, body=_body(), follow=False)
    return answer.view(2048)
# @endregion flt-03-vulnerable


# @region flt-03-secure
def channel_test_secure(ctx, params, actor):
    """Send test under the destination policy: getaddrinfo for both families (R2), IPv4-mapped and other embedded
    forms unwrapped before classification (R3), and any lookup error refuses."""
    url = _url(params)
    answer = policy_request("POST", url, headers={"Content-Type": "application/json",
                                                 "User-Agent": hooklib.USER_AGENT}, body=_body(), follow=False)
    return answer.view(2048)
# @endregion flt-03-secure


def register(worker) -> None:
    worker.lab_op("notifications.channel_test", "flt-03-ipv6-mapped", channel_test_vulnerable, channel_test_secure)
