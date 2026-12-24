"""The REST API: /api/v2 (documented by /api/v2/openapi.json) and /api/v1 (deprecated, still live, no document).

Feature modules add endpoints with `@rest_route(path, methods=[...], openapi={...} | None)`; `openapi=None` keeps an
endpoint out of the document. Authentication (API key or session plus X-CSRF-Token) is applied here.
"""
from __future__ import annotations

import functools
import json
import re
from dataclasses import dataclass, field

from flask import g, jsonify, request

from .. import db
from ..auth import has_role

DOCUMENTED = object()      # default: documented with the handler's docstring as summary


@dataclass
class RestRoute:
    path: str
    methods: list[str]
    fn: object
    openapi: object
    auth: bool
    roles: tuple = ()
    endpoint: str = ""


REST_ROUTES: list[RestRoute] = []
WORKSPACE_FIELDS: dict[str, object] = {}


class ApiError(Exception):
    def __init__(self, status: int, message: str, code: str = "error", detail: dict | None = None):
        super().__init__(message)
        self.status, self.message, self.code, self.detail = status, message, code, detail or {}


def api_error(status: int, message: str, code: str = "error", detail: dict | None = None):
    body = {"error": {"code": code, "message": message}}
    if detail:
        body["error"]["detail"] = detail
    resp = jsonify(body)
    resp.status_code = status
    return resp


def _endpoint_name(path: str, methods: list[str]) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", path.lower()).strip("_")
    return f"rest_{slug}_{'_'.join(m.lower() for m in methods)}"


def rest_route(path: str, methods=("GET",), openapi=DOCUMENTED, auth: bool = True, roles: tuple = ()):
    """Register a REST endpoint. `auth=False` lets anonymous callers in (and exempts them from CSRF)."""
    methods = [m.upper() for m in methods]

    def deco(fn):
        @functools.wraps(fn)
        def inner(*args, **kwargs):
            if auth and g.user is None:
                return api_error(401, "Authentication required. Send an API key as a Bearer token.", "unauthorized")
            if auth and g.workspace is None:
                return api_error(403, "You are not a member of a workspace.", "forbidden")
            if roles and not has_role(*roles):
                return api_error(403, "Your role does not allow this.", "forbidden")
            try:
                result = fn(*args, **kwargs)
            except ApiError as exc:
                return api_error(exc.status, exc.message, exc.code, exc.detail)
            if isinstance(result, (dict, list)):
                return jsonify(result)
            return result
        if not auth:
            inner._csrf_exempt_anonymous = True
        REST_ROUTES.append(RestRoute(path, methods, inner, openapi, auth, tuple(roles), _endpoint_name(path, methods)))
        return inner
    return deco


def workspace_field(name: str):
    """A nested key PATCH /api/v2/workspace accepts (e.g. "archive", "branding.pdf.footer_html").

    The handler is called as fn(value, workspace) and returns a dict merged into the response, or raises ApiError.
    """
    def deco(fn):
        WORKSPACE_FIELDS[name] = fn
        return fn
    return deco


def install(app) -> None:
    seen = set()
    for route in REST_ROUTES:
        if route.endpoint in seen:
            continue
        seen.add(route.endpoint)
        app.add_url_rule(route.path, route.endpoint, route.fn, methods=route.methods)


# -- OpenAPI ----------------------------------------------------------------------------------------------------------
_CONVERTER = re.compile(r"<(?:(\w+):)?(\w+)>")


def openapi_document(base_url: str) -> dict:
    paths: dict[str, dict] = {}
    for route in REST_ROUTES:
        if route.openapi is None or not route.path.startswith("/api/v2/"):
            continue
        oa_path = _CONVERTER.sub(lambda m: "{" + m.group(2) + "}", route.path)
        params = [{"name": m.group(2), "in": "path", "required": True,
                   "schema": {"type": "integer" if m.group(1) == "int" else "string"}}
                  for m in _CONVERTER.finditer(route.path)]
        spec = {} if route.openapi is DOCUMENTED else dict(route.openapi)
        for method in route.methods:
            entry = dict(spec.get(method.lower(), spec if not any(k in spec for k in ("get", "post", "put", "patch",
                                                                                       "delete")) else {}))
            doc = (route.fn.__doc__ or "").strip().splitlines()
            entry.setdefault("summary", doc[0] if doc else route.path)
            entry.setdefault("responses", {"200": {"description": "OK"}})
            if params:
                entry["parameters"] = params + list(entry.get("parameters", []))
            if route.auth:
                entry.setdefault("security", [{"bearerAuth": []}])
            paths.setdefault(oa_path, {})[method.lower()] = entry
    return {
        "openapi": "3.0.3",
        "info": {"title": "NexaLink API", "version": "2.14.0",
                 "description": "Links, collections, integrations, data imports, feeds, monitors and exports. "
                                "Authenticate with an API key from Settings → API keys."},
        "servers": [{"url": base_url.rstrip("/")}],
        "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": dict(sorted(paths.items())),
    }


# -- core endpoints ---------------------------------------------------------------------------------------------------
def _workspace_view(ws: dict) -> dict:
    return {"id": ws["id"], "slug": ws["slug"], "name": ws["name"], "plan": ws["plan"], "region": ws["region"],
            "features": db.loads(ws.get("features"), []), "settings": db.loads(ws.get("settings"), {})}


@rest_route("/api/v2/openapi.json", methods=["GET"], openapi=None, auth=False)
def openapi_json():
    return openapi_document(request.host_url)


@rest_route("/api/v2/me", methods=["GET"])
def me():
    """The signed-in account"""
    u = g.user
    return {"id": u["id"], "username": u["username"], "name": u["name"], "email": u["email"], "role": g.role,
            "workspace": g.workspace["slug"]}


@rest_route("/api/v2/workspace", methods=["GET"])
def workspace_get():
    """The current workspace"""
    return _workspace_view(g.workspace)


@rest_route("/api/v2/workspace", methods=["PATCH"], roles=("owner", "admin"),
            openapi={"summary": "Update the current workspace",
                     "requestBody": {"content": {"application/json": {"schema": {
                         "type": "object", "properties": {"name": {"type": "string"},
                                                          "timezone": {"type": "string"}}}}}}})
def workspace_patch():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ApiError(400, "Send a JSON object.", "invalid_request")
    ws = g.workspace
    out: dict = {}
    settings = db.loads(ws.get("settings"), {})
    if "name" in body:
        name = str(body["name"]).strip()
        if not 2 <= len(name) <= 80:
            raise ApiError(422, "The name must be 2 to 80 characters.", "invalid_name")
        db.execute("UPDATE workspaces SET name = ? WHERE id = ?", (name, ws["id"]))
    if "timezone" in body:
        settings["timezone"] = str(body["timezone"])[:60]
        db.execute("UPDATE workspaces SET settings = ? WHERE id = ?", (json.dumps(settings), ws["id"]))

    def walk(prefix: str, value):
        if prefix in WORKSPACE_FIELDS:
            out.update(WORKSPACE_FIELDS[prefix](value, ws) or {})
            return True
        if isinstance(value, dict):
            handled = False
            for k, v in value.items():
                handled = walk(f"{prefix}.{k}", v) or handled
            return handled
        return False

    for key, value in body.items():
        if key in ("name", "timezone"):
            continue
        if not walk(key, value):
            raise ApiError(422, f"Unknown field: {key}.", "unknown_field")
    fresh = db.one("SELECT * FROM workspaces WHERE id = ?", (ws["id"],))
    return dict(_workspace_view(fresh), **out)


@rest_route("/api/v2/links", methods=["GET"])
def links_list():
    """Links in the workspace"""
    rows = db.query("SELECT id, url, title, description, site_name, collection_id, created_at FROM links "
                    "WHERE workspace_id = ? ORDER BY id DESC LIMIT 200", (g.workspace["id"],))
    return {"links": rows}


@rest_route("/api/v2/links/<int:link_id>", methods=["GET"])
def links_get(link_id):
    """One link"""
    row = db.one("SELECT id, url, title, description, site_name, collection_id, created_at FROM links "
                 "WHERE id = ? AND workspace_id = ?", (link_id, g.workspace["id"]))
    if row is None:
        raise ApiError(404, "Link not found.", "not_found")
    return row


@rest_route("/api/v2/collections", methods=["GET"])
def collections_list():
    """Collections in the workspace"""
    rows = db.query("SELECT c.id, c.name, c.slug, c.description, COUNT(l.id) AS link_count FROM collections c "
                    "LEFT JOIN links l ON l.collection_id = c.id WHERE c.workspace_id = ? GROUP BY c.id ORDER BY c.name",
                    (g.workspace["id"],))
    return {"collections": rows}


@rest_route("/api/v2/collections/<int:collection_id>", methods=["GET"])
def collections_get(collection_id):
    """One collection with its links"""
    row = db.one("SELECT id, name, slug, description FROM collections WHERE id = ? AND workspace_id = ?",
                 (collection_id, g.workspace["id"]))
    if row is None:
        raise ApiError(404, "Collection not found.", "not_found")
    row["links"] = db.query("SELECT id, url, title, description FROM links WHERE collection_id = ? ORDER BY id",
                            (collection_id,))
    return row


@rest_route("/api/v2/webhooks", methods=["GET"])
def webhooks_list():
    """Webhook subscriptions"""
    return {"webhooks": db.query("SELECT id, name, url, events, active, created_at FROM webhooks WHERE workspace_id = ? "
                                 "ORDER BY id", (g.workspace["id"],))}


@rest_route("/api/v2/feeds", methods=["GET"])
def feeds_list():
    """Feeds the workspace follows"""
    return {"feeds": db.query("SELECT id, title, feed_url, site_url, publisher, status FROM feeds WHERE workspace_id = ? "
                              "ORDER BY id", (g.workspace["id"],))}


@rest_route("/api/v2/monitors", methods=["GET"])
def monitors_list():
    """Uptime and keyword monitors"""
    return {"monitors": db.query("SELECT id, name, url, kind, status, response_ms, last_checked_at FROM monitors "
                                 "WHERE workspace_id = ? ORDER BY id", (g.workspace["id"],))}


@rest_route("/api/v2/imports", methods=["GET"])
def imports_list():
    """Data imports"""
    return {"imports": db.query("SELECT id, kind, name, source_url, status, row_count, created_at FROM imports "
                                "WHERE workspace_id = ? ORDER BY id DESC", (g.workspace["id"],))}


@rest_route("/api/v1/me", methods=["GET"])
def v1_me():
    u = g.user
    return {"user": {"id": u["id"], "login": u["username"], "name": u["name"]}, "workspace": g.workspace["slug"]}
