"""GraphQL beta (/graphql/beta, Bluefin): importSource, previewSyncSource and connectCi. The beta schema has
introspection off; only importSource is described on the Developers page."""
from __future__ import annotations

from graphql import GraphQLError

from ..api.graphql import schema_part
from ..auth import workspace_has
from . import imports_shared as shared

SDL = '''
"How the importer reaches the source."
enum ImportTransport { HTTP CURL }

"A CSV or JSON file on the web to import."
input ImportSourceInput {
  location: String!
  transport: ImportTransport = HTTP
  name: String
}

"The outcome of an import."
type ImportSourceResult {
  ok: Boolean!
  importId: ID
  format: String
  rowCount: Int!
  columns: [String!]!
  "The start of the file as it was read."
  preview: String
}

"Whether a sync source answered."
type SyncSourceCheck { ok: Boolean! }

"The build server connection."
type BetaCiConnection {
  connected: Boolean!
  integration: String
  server: String
  releaseVaultPassphrase: String
}

extend type Query {
  previewSyncSource(url: String!): SyncSourceCheck!
}

extend type Mutation {
  importSource(input: ImportSourceInput!): ImportSourceResult!
  connectCi(token: String!): BetaCiConnection!
}
'''


def _writer(info) -> None:
    if info.context.role not in ("owner", "admin", "member"):
        raise GraphQLError("Your role does not allow this.")


def _error(resp: dict) -> GraphQLError:
    message = resp.get("error") or "The request failed."
    excerpt = shared.excerpt_of(resp)
    if excerpt:
        message = f"{message}\n{excerpt}"
    return GraphQLError(message)


def _import_source(_obj, info, input):
    _writer(info)
    location = str(input.get("location") or "").strip()
    transport = str(input.get("transport") or "HTTP")
    resp = shared.run("gql.import_source", {"location": location, "transport": transport})
    if not resp.get("ok"):
        raise _error(resp)
    doc = resp.get("result") or {}
    kind = doc.get("kind") or "csv"
    name = str(input.get("name") or "").strip() or shared.name_from_url(location, "Beta import")
    import_id = shared.save_import(kind, name, location, doc) if doc.get("row_count") else None
    return {"ok": True, "importId": import_id, "format": kind, "rowCount": int(doc.get("row_count") or 0),
            "columns": [str(c) for c in doc.get("columns") or []], "preview": doc.get("preview")}


def _preview_sync_source(_obj, info, url):
    _writer(info)
    resp = shared.run("gql.preview_sync_source", {"url": str(url).strip()})
    if not resp.get("ok"):
        raise _error(resp)
    return {"ok": bool((resp.get("result") or {}).get("ok"))}


def _connect_ci(_obj, info, token):
    if info.context.role not in ("owner", "admin"):
        raise GraphQLError("Only owners and admins can connect the build server.")
    resp = shared.run("gql.ci.connect", {"token": str(token).strip()})
    if not resp.get("ok"):
        raise _error(resp)
    r = resp.get("result") or {}
    return {"connected": bool(r.get("connected")), "integration": r.get("integration"), "server": r.get("server"),
            "releaseVaultPassphrase": r.get("release_vault_passphrase")}


schema_part(SDL, resolvers={"Mutation.importSource": _import_source, "Query.previewSyncSource": _preview_sync_source,
                            "Mutation.connectCi": _connect_ci}, endpoint="beta")


def _beta_only(**_page):
    return {} if workspace_has("beta_api") else False


PANELS = [("developers.graphql", "features/imports/beta_panel.html", _beta_only)]
