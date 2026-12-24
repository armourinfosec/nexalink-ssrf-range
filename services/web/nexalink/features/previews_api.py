"""REST endpoints of the previews service: link preview cards, the share sheet's raw view and the unfurl service."""
from __future__ import annotations

from flask import request

from .. import rpc
from ..api.rest import ApiError, rest_route

CARD_SCHEMA = {"type": "object", "properties": {
    "url": {"type": "string"}, "title": {"type": "string"}, "description": {"type": "string"},
    "site_name": {"type": "string"}, "image_url": {"type": "string"}, "content_type": {"type": "string"}}}


def _body_url() -> str:
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("url"), str) or not body["url"].strip():
        raise ApiError(400, "Send a JSON body with a url.", "invalid_request")
    return body["url"].strip()[:2000]


def _call(operation: str, params: dict, baseline: bool = False) -> dict:
    try:
        out = (rpc.baseline if baseline else rpc.op)("previews", operation, params, trigger="interactive")
    except rpc.RpcError as exc:
        raise ApiError(503, exc.message, "unavailable") from None
    if not out.get("ok"):
        kind = out.get("error_kind") or "error"
        status = 400 if kind == "invalid" else 422
        raise ApiError(status, out.get("error") or "We couldn't fetch that URL.", "fetch_failed")
    return out.get("result") or {}


def _card(result: dict) -> dict:
    return {k: result.get(k, "") for k in ("url", "title", "description", "site_name", "image_url", "content_type")}


@rest_route("/api/v2/previews", methods=["POST"], openapi={
    "summary": "Build a link preview card",
    "requestBody": {"required": True, "content": {"application/json": {"schema": {
        "type": "object", "required": ["url"], "properties": {"url": {"type": "string", "format": "uri"}}}}}},
    "responses": {"200": {"description": "The preview card", "content": {"application/json": {
        "schema": CARD_SCHEMA}}}, "422": {"description": "The page could not be fetched"}}})
def previews():
    return _card(_call("api.previews", {"url": _body_url()}, baseline=True))


@rest_route("/api/v2/previews/raw", methods=["POST"], openapi=None)
def previews_raw():
    result = _call("api.previews_raw", {"url": _body_url()})
    return {"url": result.get("url", ""), "status": result.get("status"), "content_type": result.get("content_type", ""),
            "body": result.get("body", "")}


@rest_route("/api/v2/unfurl", methods=["POST"], openapi={
    "summary": "Unfurl a link for an integration",
    "description": "Returns the card NexaLink shows for a link. Links must be shorter than 64 characters.",
    "requestBody": {"required": True, "content": {"application/json": {"schema": {
        "type": "object", "required": ["url"], "properties": {"url": {"type": "string", "maxLength": 63}}}}}},
    "responses": {"200": {"description": "The unfurl card", "content": {"application/json": {
        "schema": CARD_SCHEMA}}}, "422": {"description": "The link was refused or could not be fetched"}}})
def unfurl():
    raw = request.get_data(cache=True, as_text=True)[:8192]
    return _card(_call("api.unfurl", {"url": _body_url(), "raw_body": raw}))
