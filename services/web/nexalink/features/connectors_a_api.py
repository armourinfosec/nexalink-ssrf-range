"""REST: POST /api/v2/monitors/check (the plain check) and POST /api/v2/batch.

The monitor list's `?verbose=1` check and POST /api/v2/integrations/ci/approvals are answered by connectors_b_rest,
which shares this check's endpoint.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from flask import current_app, g, request
from werkzeug.exceptions import HTTPException

from nexalink import modes, ratelimit
from nexalink.api.rest import ApiError, rest_route
from nexalink.rpc import BUSY, RpcError, op

CHECK_LIMIT = 10          # monitor checks per account per minute
BATCH_LIMIT = 10          # batch calls per account per minute
MAX_BATCH = 50
BATCH_METHODS = ("GET", "POST", "PATCH", "DELETE")


def _call(fn, operation: str, params: dict) -> dict:
    try:
        return fn("connectors", operation, params, trigger="api")
    except RpcError as exc:
        return {"ok": False, "error": exc.message, "error_kind": exc.kind}


def _json_body() -> dict:
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ApiError(400, "Send a JSON object.", "invalid_request")
    return body


def _fail(res: dict):
    kind = res.get("error_kind")
    if kind in ("unavailable", "unknown_service", "timeout", "internal", "unknown_op"):
        raise ApiError(503, BUSY, "unavailable")
    raise ApiError(422, res.get("error") or "The request could not be completed.", "invalid_request")


CHECK_DOC = {
    "summary": "Check an address now",
    "description": "Fetches the address once and reports whether it is up. With a keyword, the address is up only "
                   "when its answer contains the keyword. Limited to 10 checks a minute per account; to send many "
                   "requests at once, use POST /api/v2/batch.",
    "requestBody": {"required": True, "content": {"application/json": {"schema": {
        "type": "object", "required": ["url"],
        "properties": {"url": {"type": "string", "format": "uri"}, "keyword": {"type": "string"}}}}}},
    "responses": {"200": {"description": "status (up or down) and response_ms"},
                  "429": {"description": "Too many checks in the last minute"}},
}


@rest_route("/api/v2/monitors/check", methods=["POST"], openapi=CHECK_DOC)
def monitors_check():
    """Check an address now"""
    body = _json_body()
    url, keyword = body.get("url"), body.get("keyword") or ""
    if not isinstance(url, str) or not url.strip():
        raise ApiError(422, "url is required.", "invalid_url")
    if not isinstance(keyword, str):
        raise ApiError(422, "keyword must be a string.", "invalid_keyword")
    if not g.get("nexalink_batch_unmetered") and not ratelimit.allow("cmon.api_check", CHECK_LIMIT, 60):
        raise ApiError(429, f"Rate limit exceeded: {CHECK_LIMIT} checks a minute.", "rate_limited")
    res = _call(op, "api.monitors.keyword", {"url": url.strip(), "keyword": keyword})
    if res.get("ok"):
        r = res.get("result") or {}
        return {"status": "up" if r.get("status") == "up" else "down", "response_ms": r.get("response_ms")}
    if res.get("error_kind") in ("invalid",) or res.get("error_kind") in ("unavailable", "unknown_service"):
        _fail(res)
    return {"status": "down", "response_ms": (res.get("meta") or {}).get("elapsed_ms")}


BATCH_DOC = {
    "summary": "Send up to 50 API requests in one call",
    "description": "Each item is {method, path, body}; the answers come back in the same order as {status, body}. "
                   "Paths are API v2 paths such as /api/v2/monitors/check.",
    "requestBody": {"required": True, "content": {"application/json": {"schema": {
        "type": "object", "required": ["requests"], "properties": {"requests": {
            "type": "array", "maxItems": MAX_BATCH, "items": {
                "type": "object", "required": ["method", "path"],
                "properties": {"method": {"type": "string"}, "path": {"type": "string"}, "body": {"type": "object"}}}}}}}}},
    "responses": {"200": {"description": "responses: one {status, body} per request"}},
}


def _dispatch(item, unmetered: bool) -> dict:
    if not isinstance(item, dict):
        return {"status": 400, "body": {"error": {"code": "invalid_request", "message": "Each request is an object."}}}
    method = str(item.get("method") or "GET").upper()
    path = str(item.get("path") or "")
    payload = item.get("body")
    parts = urlsplit(path)
    if method not in BATCH_METHODS or not parts.path.startswith("/api/v2/") or parts.path.rstrip("/") == "/api/v2/batch" \
            or parts.scheme or parts.netloc:
        return {"status": 400, "body": {"error": {"code": "invalid_request",
                                                  "message": "Each request needs a method and an /api/v2/ path."}}}
    if payload is not None and not isinstance(payload, (dict, list)):
        return {"status": 400, "body": {"error": {"code": "invalid_request", "message": "body must be JSON."}}}
    adapter = current_app.url_map.bind_to_environ(request.environ)
    try:
        endpoint, args = adapter.match(parts.path, method=method)
    except HTTPException as exc:
        code = exc.code or 404
        return {"status": code, "body": {"error": {"code": "not_found" if code == 404 else "method_not_allowed",
                                                   "message": "No such endpoint." if code == 404 else
                                                   "That method is not allowed on this endpoint."}}}
    if not endpoint.startswith("rest_"):
        return {"status": 404, "body": {"error": {"code": "not_found", "message": "No such endpoint."}}}
    headers = {"Accept": "application/json"}
    for name in ("Authorization", "X-NexaLink-Key", "X-CSRF-Token"):
        if request.headers.get(name):
            headers[name] = request.headers[name]
    kwargs = {"json": payload} if payload is not None else {}
    with current_app.test_request_context(path, method=method, headers=headers, **kwargs):
        previous = g.get("nexalink_batch_unmetered")
        g.nexalink_batch_unmetered = unmetered
        try:
            resp = current_app.make_response(current_app.view_functions[endpoint](**args))
        except HTTPException as exc:
            resp = exc.get_response()
        finally:
            g.nexalink_batch_unmetered = previous
        data = resp.get_json(silent=True)
        return {"status": resp.status_code, "body": data if data is not None else resp.get_data(as_text=True)[:2000]}


@rest_route("/api/v2/batch", methods=["POST"], openapi=BATCH_DOC)
def batch():
    """Send up to 50 API requests in one call"""
    items = _json_body().get("requests")
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_BATCH:
        raise ApiError(422, f"requests is a list of 1 to {MAX_BATCH} requests.", "invalid_request")
    if not ratelimit.allow("cmon.batch", BATCH_LIMIT, 60):
        raise ApiError(429, f"Rate limit exceeded: {BATCH_LIMIT} batches a minute.", "rate_limited")
    if modes.mode("rest.batch") == "vulnerable":
        # @region rest-07-batch-oracle-batch-vulnerable
        # A batch is one HTTP request: it passes the per-request limits once and its sub-requests are not metered,
        # so fifty monitor checks cost the same as one.
        unmetered = True
        # @endregion rest-07-batch-oracle-batch-vulnerable
    else:
        # @region rest-07-batch-oracle-batch-secure
        # Every sub-request counts against the limit of the endpoint it calls, as if it had been sent on its own.
        unmetered = False
        # @endregion rest-07-batch-oracle-batch-secure
    return {"responses": [_dispatch(item, unmetered) for item in items]}
