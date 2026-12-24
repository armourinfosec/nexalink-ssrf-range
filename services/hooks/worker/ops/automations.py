"""Automations → custom HTTP action → Run test: the method, URL, headers and body of the action, as configured."""
from __future__ import annotations

import re

from nexalink_worker.runtime import OpError

from worker import hooklib
from worker.hooklib import plain_request, policy_request


def _action(params) -> tuple[str, str, dict, bytes | None]:
    method = str(params.get("method") or "POST").strip().upper()
    if method not in hooklib.METHODS:
        raise OpError("Choose GET, POST, PUT, PATCH or DELETE.", kind="invalid")
    url = str(params.get("url") or "").strip()
    headers = hooklib.parse_header_lines(params.get("headers") or "")
    headers.setdefault("User-Agent", hooklib.USER_AGENT)
    body = str(params.get("body") or "")
    return method, url, headers, (body.encode() if body else None)


# @region cld-03-vulnerable
def action_test_vulnerable(ctx, params, actor):
    """Run test: send the action exactly as configured. The only check is that the URL looks like http(s), so the
    user chooses the method and the headers too (PUT and X-aws-ec2-metadata-token-* included)."""
    method, url, headers, body = _action(params)
    if not re.match(r"^https?://", url, re.I):
        raise OpError("The URL must start with http:// or https://.", kind="invalid")
    answer = plain_request(method, url, headers=headers, body=body, follow=False)
    return answer.view(4096)
# @endregion cld-03-vulnerable


# @region cld-03-secure
def action_test_secure(ctx, params, actor):
    """Run test under the destination policy: the address is refused whatever the method or headers."""
    method, url, headers, body = _action(params)
    answer = policy_request(method, url, headers=headers, body=body, follow=False)
    return answer.view(4096)
# @endregion cld-03-secure


def register(worker) -> None:
    worker.lab_op("automations.action_test", "cld-03-imdsv2-token", action_test_vulnerable, action_test_secure)
