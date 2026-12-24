"""Deliveries of webhooks imported with an integration bundle (`importIntegrations(bundle: JSON!)` on /graphql)."""
from __future__ import annotations

from urllib.parse import urlsplit

from nexalink_worker.runtime import OpError

from worker import hooklib
from worker.hooklib import plain_request, policy_request
from worker.ops.webhooks import _delivery_body, _url, delivery_result


# @region gql-vh-04-vulnerable
def bundle_deliver_vulnerable(ctx, params, actor):
    """Imported URLs were stored as the bundle had them, so the dispatcher checks the host before each delivery.
    The check reads the host with urllib.parse.urlsplit (everything after the last "@" of the authority); requests
    and urllib3 end the authority at a backslash, so http://internal\\@partner/... is checked as `partner` and sent
    to `internal`."""
    url = _url(params)
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise OpError("Webhook endpoints use http or https.", kind="invalid")
    hooklib.resolve_public(parts.hostname or "", 443 if parts.scheme.lower() == "https" else 80)
    event, body = _delivery_body(params)
    headers = hooklib.signed_headers(ctx, event, body)
    answer = plain_request("POST", url, headers=headers, body=body, follow=False)
    return delivery_result(answer, "POST", url, headers, body)
# @endregion gql-vh-04-vulnerable


# @region gql-vh-04-secure
def bundle_deliver_secure(ctx, params, actor):
    """Deliveries under the policy (R9 at every use) with its one strict parser (R1), which refuses backslashes and
    userinfo instead of guessing what a client would make of them."""
    url = _url(params)
    event, body = _delivery_body(params)
    headers = hooklib.signed_headers(ctx, event, body)
    answer = policy_request("POST", url, headers=headers, body=body, follow=False)
    return delivery_result(answer, "POST", url, headers, body)
# @endregion gql-vh-04-secure


def register(worker) -> None:
    worker.lab_op("gql.bundle_deliver", "gql-vh-04-integration-bundle", bundle_deliver_vulnerable,
                  bundle_deliver_secure)
