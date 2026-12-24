"""REST API work: the endpoint check of `PATCH /api/v2/webhooks/{id}`, deliveries of webhooks managed through the
API, and the integration proxy behind `POST /api/v2/integrations/{id}/proxy` (the mobile share sheet's "Open in")."""
from __future__ import annotations

from urllib.parse import urlsplit

from nexalink_fetch.safe import FetchRefused, check_url
from nexalink_worker.runtime import OpError

from worker import hooklib
from worker.hooklib import plain_request, policy_request, refused
from worker.ops.webhooks import _delivery_body, _url, delivery_result


# @region rest-06-vulnerable
def update_check_vulnerable(ctx, params, actor):
    """PATCH /api/v2/webhooks/{id}: the new endpoint is resolved and classified when it is saved. (The legacy
    update that X-HTTP-Method-Override: PATCH reaches on POST never calls this check.)"""
    url = _url(params)
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise OpError("Webhook endpoints use http or https.", kind="invalid")
    hooklib.resolve_public(parts.hostname or "", parts.port or (443 if parts.scheme.lower() == "https" else 80))
    return {"accepted": True}


def api_deliver_vulnerable(ctx, params, actor):
    """Deliveries of API-managed webhooks: the stored URL was checked when it was saved, so it is trusted as is."""
    url = _url(params)
    event, body = _delivery_body(params)
    headers = hooklib.signed_headers(ctx, event, body)
    answer = plain_request("POST", url, headers=headers, body=body, follow=False)
    return delivery_result(answer, "POST", url, headers, body)
# @endregion rest-06-vulnerable


# @region rest-06-secure
def update_check_secure(ctx, params, actor):
    """The save-time check under the policy (R1-R3); every update path goes through it."""
    try:
        check_url(_url(params))
    except FetchRefused:
        raise refused() from None
    return {"accepted": True}


def api_deliver_secure(ctx, params, actor):
    """Deliveries under the policy at every use (R9), whatever path stored the URL."""
    url = _url(params)
    event, body = _delivery_body(params)
    headers = hooklib.signed_headers(ctx, event, body)
    answer = policy_request("POST", url, headers=headers, body=body, follow=False)
    return delivery_result(answer, "POST", url, headers, body)
# @endregion rest-06-secure


def _proxy_request(params) -> tuple[str, str, dict, bytes | None]:
    base = str(params.get("base_url") or "").rstrip("/")
    if not base:
        raise OpError("This integration has no base URL.", kind="invalid")
    path = str(params.get("path") or "/")
    method = str(params.get("method") or "GET").strip().upper()
    if method not in hooklib.METHODS:
        raise OpError("Unsupported method.", kind="invalid")
    headers = hooklib.parse_header_lines(params.get("headers") or {})
    headers.setdefault("User-Agent", hooklib.USER_AGENT)
    body = params.get("body") or ""
    return method, base + "/" + path.lstrip("/"), headers, (str(body).encode() if body else None)


def _proxy_view(answer: hooklib.Answer) -> dict:
    view = answer.view(8192)
    view["url"] = answer.url
    return view


# @region rest-ins-01-vulnerable
def proxy_vulnerable(ctx, params, actor):
    """The integration proxy: the request goes to the integration's partner base URL, and requests follows the
    partner's redirects wherever they lead. A 307 keeps the method, the body and the custom headers."""
    method, url, headers, body = _proxy_request(params)
    answer = plain_request(method, url, headers=headers, body=body, follow=True)
    return _proxy_view(answer)
# @endregion rest-ins-01-vulnerable


# @region rest-ins-01-secure
def proxy_secure(ctx, params, actor):
    """The proxy under the policy: redirects are followed by hand and every Location goes through R1-R5 again
    (R6), so a partner's redirect to an internal or metadata address is refused."""
    method, url, headers, body = _proxy_request(params)
    answer = policy_request(method, url, headers=headers, body=body, follow=True)
    return _proxy_view(answer)
# @endregion rest-ins-01-secure


def register(worker) -> None:
    worker.lab_op("api.webhooks.update", "rest-06-method-override", update_check_vulnerable, update_check_secure)
    worker.lab_op("api.webhooks.deliver", "rest-06-method-override", api_deliver_vulnerable, api_deliver_secure)
    worker.lab_op("api.integrations.proxy", "rest-ins-01-proxy-imdsv2", proxy_vulnerable, proxy_secure)
