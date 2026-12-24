"""GraphQL at /graphql (introspection on) and /graphql/beta (Bluefin's beta schema: introspection off, field
suggestions kept). GET and POST, and batched arrays whose operations share `info.context.request_cache`.

    schema_part(sdl, resolvers={"Query.linkDiagnostics": fn}, scalars={"URL": GraphQLScalarType(...)},
                endpoint="main" | "beta", hooks=[fn])

SDL parts use `extend type Query` / `extend type Mutation` (and may extend any core type). A hook is
`fn(document, context, operation_name, variables)` returning None or an error message that refuses the request.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field

from flask import g, jsonify, request
from graphql import (GraphQLError, GraphQLScalarType, build_schema, execute, parse, specified_rules, validate)
from graphql.language import OperationDefinitionNode, OperationType
from graphql.validation import NoSchemaIntrospectionCustomRule

from .. import db, events
from ..auth import workspace_has
from ..rpc import RpcError

MAX_BATCH = 20

BASE_TYPES = '''
"A NexaLink account."
type User { id: ID! username: String! name: String! email: String role: String }
"A workspace: a team with its own links, integrations and data."
type Workspace { id: ID! slug: String! name: String! plan: String! region: String }
"A saved link with its preview."
type Link { id: ID! url: String! title: String description: String siteName: String createdAt: String
  notes: String collection: Collection }
"A named group of links."
type Collection { id: ID! name: String! description: String links: [Link!]! }
"A feed the workspace follows."
type Feed { id: ID! title: String! url: String! publisher: String status: String }
"An uptime or keyword monitor."
type Monitor { id: ID! name: String! url: String! kind: String status: String responseMs: Int }
'''

BASE_SDL = {
    "main": BASE_TYPES + '''
type Query {
  viewer: User
  workspace: Workspace
  links(first: Int = 20): [Link!]!
  link(id: ID!): Link
  collections: [Collection!]!
  collection(id: ID!): Collection
  feeds: [Feed!]!
  monitors: [Monitor!]!
}
type Mutation {
  renameCollection(id: ID!, name: String!): Collection
  updateLinkNotes(id: ID!, notes: String!): Link
}
''',
    "beta": BASE_TYPES + '''
type Query {
  viewer: User
  workspace: Workspace
  betaFeatures: [String!]!
}
type Mutation {
  setBetaPreference(name: String!, enabled: Boolean!): [String!]!
}
''',
}


@dataclass
class Part:
    sdl: str
    resolvers: dict
    scalars: dict
    endpoint: str
    hooks: list


PARTS: list[Part] = []
_cache: dict[str, object] = {}
_lock = threading.Lock()


def schema_part(sdl: str, resolvers: dict | None = None, scalars: dict | None = None, endpoint: str = "main",
                hooks: list | None = None) -> None:
    if endpoint not in BASE_SDL:
        raise ValueError("endpoint is main or beta")
    PARTS.append(Part(sdl, dict(resolvers or {}), dict(scalars or {}), endpoint, list(hooks or [])))
    with _lock:
        _cache.pop(endpoint, None)


@dataclass
class Context:
    user: dict | None
    workspace: dict | None
    role: str | None
    endpoint: str
    request: object
    request_cache: dict = field(default_factory=dict)


# -- core resolvers ---------------------------------------------------------------------------------------------------
def _ws_id(info) -> int:
    return info.context.workspace["id"]


def _link(row):
    if row is None:
        return None
    return {"id": row["id"], "url": row["url"], "title": row["title"], "description": row["description"],
            "siteName": row["site_name"], "createdAt": row["created_at"], "notes": row["notes"],
            "_collection_id": row["collection_id"]}


def _collection(row):
    if row is None:
        return None
    return {"id": row["id"], "name": row["name"], "description": row["description"]}


def _viewer(_obj, info):
    u = info.context.user
    return {"id": u["id"], "username": u["username"], "name": u["name"], "email": u["email"],
            "role": info.context.role}


def _workspace(_obj, info):
    w = info.context.workspace
    return {"id": w["id"], "slug": w["slug"], "name": w["name"], "plan": w["plan"], "region": w["region"]}


CORE_RESOLVERS = {
    "Query.viewer": _viewer,
    "Query.workspace": _workspace,
    "Query.links": lambda _o, info, first=20: [_link(r) for r in db.query(
        "SELECT * FROM links WHERE workspace_id = ? ORDER BY id DESC LIMIT ?", (_ws_id(info), max(1, min(first, 100))))],
    "Query.link": lambda _o, info, id: _link(db.one("SELECT * FROM links WHERE id = ? AND workspace_id = ?",
                                                    (_int(id), _ws_id(info)))),
    "Query.collections": lambda _o, info: [_collection(r) for r in db.query(
        "SELECT * FROM collections WHERE workspace_id = ? ORDER BY name", (_ws_id(info),))],
    "Query.collection": lambda _o, info, id: _collection(db.one(
        "SELECT * FROM collections WHERE id = ? AND workspace_id = ?", (_int(id), _ws_id(info)))),
    "Query.feeds": lambda _o, info: [{"id": r["id"], "title": r["title"], "url": r["feed_url"],
                                      "publisher": r["publisher"], "status": r["status"]}
                                     for r in db.query("SELECT * FROM feeds WHERE workspace_id = ? ORDER BY id",
                                                       (_ws_id(info),))],
    "Query.monitors": lambda _o, info: [{"id": r["id"], "name": r["name"], "url": r["url"], "kind": r["kind"],
                                         "status": r["status"], "responseMs": r["response_ms"]}
                                        for r in db.query("SELECT * FROM monitors WHERE workspace_id = ? ORDER BY id",
                                                          (_ws_id(info),))],
    "Query.betaFeatures": lambda _o, info: sorted(db.loads(info.context.workspace.get("features"), [])),
    "Link.collection": lambda obj, _info: _collection(db.one("SELECT * FROM collections WHERE id = ?",
                                                             (obj.get("_collection_id"),))),
    "Collection.links": lambda obj, _info: [_link(r) for r in db.query(
        "SELECT * FROM links WHERE collection_id = ? ORDER BY id", (obj["id"],))],
    "Mutation.renameCollection": lambda _o, info, id, name: _rename_collection(info, id, name),
    "Mutation.updateLinkNotes": lambda _o, info, id, notes: _update_notes(info, id, notes),
    "Mutation.setBetaPreference": lambda _o, info, name, enabled: sorted(db.loads(
        info.context.workspace.get("features"), [])),
}


def _int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        raise GraphQLError("Not found.") from None


def _rename_collection(info, id, name):
    name = name.strip()
    if not 1 <= len(name) <= 80:
        raise GraphQLError("A collection name is 1 to 80 characters.")
    row = db.one("SELECT * FROM collections WHERE id = ? AND workspace_id = ?", (_int(id), _ws_id(info)))
    if row is None:
        raise GraphQLError("Collection not found.")
    if info.context.role == "viewer":
        raise GraphQLError("Your role does not allow this.")
    db.execute("UPDATE collections SET name = ? WHERE id = ?", (name, row["id"]))
    return _collection(db.one("SELECT * FROM collections WHERE id = ?", (row["id"],)))


def _update_notes(info, id, notes):
    row = db.one("SELECT * FROM links WHERE id = ? AND workspace_id = ?", (_int(id), _ws_id(info)))
    if row is None:
        raise GraphQLError("Link not found.")
    if info.context.role == "viewer":
        raise GraphQLError("Your role does not allow this.")
    db.execute("UPDATE links SET notes = ? WHERE id = ?", (notes[:4000], row["id"]))
    events.emit("link.updated", {"workspace_id": row["workspace_id"], "link_id": row["id"]})
    return _link(db.one("SELECT * FROM links WHERE id = ?", (row["id"],)))


# -- schema -----------------------------------------------------------------------------------------------------------
def schema_for(endpoint: str):
    with _lock:
        cached = _cache.get(endpoint)
        if cached is not None:
            return cached
        parts = [p for p in PARTS if p.endpoint == endpoint]
        schema = build_schema(BASE_SDL[endpoint] + "\n".join(p.sdl for p in parts))
        resolvers = dict(CORE_RESOLVERS)
        scalars: dict = {}
        hooks: list = []
        for p in parts:
            resolvers.update(p.resolvers)
            scalars.update(p.scalars)
            hooks.extend(p.hooks)
        for path, fn in resolvers.items():
            type_name, _, field_name = path.partition(".")
            t = schema.type_map.get(type_name)
            if t is not None and field_name in getattr(t, "fields", {}):
                t.fields[field_name].resolve = fn
        for name, impl in scalars.items():
            t = schema.type_map.get(name)
            if isinstance(t, GraphQLScalarType):
                # graphql-core 3.3 runs coerce_* (falling back to serialize/parse_*): copy whichever the part set.
                for attr in ("serialize", "parse_value", "parse_literal", "coerce_output_value", "coerce_input_value",
                             "coerce_input_literal", "value_to_literal"):
                    if getattr(impl, attr, None) is not None:
                        setattr(t, attr, getattr(impl, attr))
        built = (schema, hooks)
        _cache[endpoint] = built
        return built


def _format_error(err: GraphQLError) -> dict:
    original = err.original_error
    if original is not None and not isinstance(original, GraphQLError):
        message = original.message if isinstance(original, RpcError) else "Something went wrong. Try again later."
        err = GraphQLError(message, err.nodes, err.source, err.positions, err.path)
    return err.formatted


def run_one(endpoint: str, payload: dict, context: Context, http_get: bool) -> tuple[dict, bool]:
    """(result, client_error)"""
    if not isinstance(payload, dict):
        return {"errors": [{"message": "Each operation must be an object with a query."}]}, True
    query = payload.get("query")
    variables = payload.get("variables") or {}
    if isinstance(variables, str):
        try:
            variables = json.loads(variables or "{}")
        except ValueError:
            return {"errors": [{"message": "Variables must be a JSON object."}]}, True
    operation_name = payload.get("operationName") or None
    if not isinstance(query, str) or not query.strip():
        return {"errors": [{"message": "Must provide a query string."}]}, True
    schema, hooks = schema_for(endpoint)
    try:
        document = parse(query)
    except GraphQLError as err:
        return {"errors": [err.formatted]}, True
    rules = list(specified_rules)
    if endpoint == "beta":
        rules.append(NoSchemaIntrospectionCustomRule)
    errors = validate(schema, document, rules)
    if errors:
        return {"errors": [e.formatted for e in errors]}, True
    if http_get:
        for d in document.definitions:
            if isinstance(d, OperationDefinitionNode) and d.operation != OperationType.QUERY:
                return {"errors": [{"message": "Can only perform a mutation operation from a POST request."}]}, True
    for hook in hooks:
        refusal = hook(document, context, operation_name, variables)
        if refusal:
            return {"errors": [{"message": str(refusal)}]}, True
    result = execute(schema, document, context_value=context, variable_values=variables,
                     operation_name=operation_name)
    out: dict = {"data": result.data}
    if result.errors:
        out["errors"] = [_format_error(e) for e in result.errors]
    return out, False


def _error(status: int, message: str):
    resp = jsonify({"errors": [{"message": message}]})
    resp.status_code = status
    return resp


def endpoint_view(endpoint: str):
    if g.get("user") is None or g.get("workspace") is None:
        return _error(401, "Authentication required. Send an API key as a Bearer token.")
    if endpoint == "beta" and not workspace_has("beta_api"):
        return _error(403, "The beta API is not enabled for this workspace.")
    context = Context(g.user, g.workspace, g.role, endpoint, request)
    if request.method == "GET":
        payload = {"query": request.args.get("query"), "variables": request.args.get("variables"),
                   "operationName": request.args.get("operationName")}
        result, bad = run_one(endpoint, payload, context, http_get=True)
        resp = jsonify(result)
        resp.status_code = 400 if bad else 200
        return resp
    body = request.get_json(silent=True)
    if body is None:
        return _error(400, "Send a JSON body with a query.")
    if isinstance(body, list):
        if not body or len(body) > MAX_BATCH:
            return _error(400, f"A batch holds 1 to {MAX_BATCH} operations.")
        return jsonify([run_one(endpoint, item, context, http_get=False)[0] for item in body])
    result, bad = run_one(endpoint, body, context, http_get=False)
    resp = jsonify(result)
    resp.status_code = 400 if bad else 200
    return resp


def install(app) -> None:
    app.add_url_rule("/graphql", "graphql_main", lambda: endpoint_view("main"), methods=["GET", "POST"])
    app.add_url_rule("/graphql/beta", "graphql_beta", lambda: endpoint_view("beta"), methods=["GET", "POST"])
