"""Workspace branding from the media service: Settings → Workspace → Logo from CDN, and the GraphQL workspace icon
(importWorkspaceSettings stores settings from a JSON document; Workspace.iconPng draws the icon)."""
from __future__ import annotations

import json
import re

from flask import Blueprint, flash, g, redirect, request, url_for
from graphql import GraphQLError, GraphQLScalarType
from graphql.utilities import value_from_ast_untyped

from .. import db, rpc
from ..api import graphql as gql
from ..auth import role_required
from ..views._util import audit, now_iso, ws_id

bp = Blueprint("media_workspace", __name__)

CDN_HOST = "cdn.brightpixel.example"


@bp.post("/settings/workspace/logo-url")
@role_required("owner", "admin")
def logo_from_cdn():
    url = request.form.get("logo_url", "").strip()
    if not url:
        flash("Enter the logo's CDN address.", "error")
        return redirect(url_for("settings.workspace"))
    try:
        reply = rpc.op("media", "workspace.logo_from_cdn", {"url": url})
    except rpc.RpcError as exc:
        flash(exc.message, "error")
        return redirect(url_for("settings.workspace"))
    if not reply.get("ok"):
        flash(reply.get("error") or "We couldn't fetch that URL.", "error")
        return redirect(url_for("settings.workspace"))
    result = reply.get("result") or {}
    db.execute("INSERT INTO logos (workspace_id, source_url, png_data_uri, updated_at) VALUES (?, ?, ?, ?) "
               "ON CONFLICT(workspace_id) DO UPDATE SET source_url = excluded.source_url, png_data_uri = "
               "excluded.png_data_uri, updated_at = excluded.updated_at",
               (ws_id(), url[:2048], result.get("data_uri", ""), now_iso()))
    db.execute("UPDATE workspaces SET logo_url = ? WHERE id = ?", (url[:2048], ws_id()))
    audit("workspace.logo_updated", "Logo from the CDN")
    flash("Logo updated.")
    return redirect(url_for("settings.workspace"))


# -- GraphQL ----------------------------------------------------------------------------------------------------------
# Settings importWorkspaceSettings accepts, with the column each one lives in (None: the settings document).
SETTING_KEYS = {"name": "name", "iconUrl": "icon_url", "accentColor": None, "timezone": None, "weekStartsOn": None,
                "defaultCollection": None, "linkRetentionDays": None, "digestDay": None}
ACCENT = re.compile(r"^#[0-9a-fA-F]{6}$")


def _json_literal(node, variables=None):
    return value_from_ast_untyped(node, variables)


JSON_SCALAR = GraphQLScalarType("JSON", description="Any JSON value.", serialize=lambda v: v,
                                parse_value=lambda v: v, parse_literal=_json_literal)


def _role_can_edit(info) -> None:
    if info.context.role not in ("owner", "admin"):
        raise GraphQLError("Your role does not allow this.")


def _workspace_row(workspace_id) -> dict:
    return db.one("SELECT * FROM workspaces WHERE id = ?", (workspace_id,)) or {}


def _settings_view(info, imported: list[str]) -> dict:
    w = _workspace_row(info.context.workspace["id"])
    return {"imported": imported, "workspace": {"id": w["id"], "slug": w["slug"], "name": w["name"], "plan": w["plan"],
                                                 "region": w["region"]}}


def _apply(info, values: dict) -> list[str]:
    wid = info.context.workspace["id"]
    row = _workspace_row(wid)
    settings = db.loads(row.get("settings"), {}) or {}
    imported = []
    for key, value in values.items():
        column = SETTING_KEYS[key]
        if column == "name":
            db.execute("UPDATE workspaces SET name = ? WHERE id = ?", (str(value)[:80], wid))
        elif column == "icon_url":
            db.execute("UPDATE workspaces SET icon_url = ? WHERE id = ?", (str(value)[:2048], wid))
        settings[key] = value
        imported.append(key)
    db.execute("UPDATE workspaces SET settings = ? WHERE id = ?", (json.dumps(settings)[:20000], wid))
    return sorted(imported)


def _import_settings(_obj, info, settings):
    """importWorkspaceSettings(settings: JSON!): a settings export from another workspace, applied as it is."""
    _role_can_edit(info)
    if not isinstance(settings, dict):
        raise GraphQLError("settings must be a JSON object.")
    unknown = sorted(set(settings) - set(SETTING_KEYS))
    if unknown:
        raise GraphQLError(f"Unknown setting: {unknown[0]}.")
    if "name" in settings and not (isinstance(settings["name"], str) and 2 <= len(settings["name"].strip()) <= 80):
        raise GraphQLError("name is 2 to 80 characters.")
    return _settings_view(info, _apply(info, settings))


def _update_settings(_obj, info, input):
    """updateWorkspaceSettings(input: …): the typed form of the settings page, each field validated."""
    _role_can_edit(info)
    values = {k: v for k, v in input.items() if v is not None}
    icon = values.get("iconUrl")
    if icon is not None and not re.match(rf"^https?://{re.escape(CDN_HOST)}/[A-Za-z0-9._~/-]*$", icon):
        raise GraphQLError(f"iconUrl must be an image on the Brightpixel CDN (http://{CDN_HOST}/…).")
    accent = values.get("accentColor")
    if accent is not None and not ACCENT.match(accent):
        raise GraphQLError("accentColor is #rrggbb.")
    if "name" in values and not 2 <= len(values["name"].strip()) <= 80:
        raise GraphQLError("name is 2 to 80 characters.")
    return _settings_view(info, _apply(info, values))


def _icon_png(obj, info):
    row = _workspace_row(obj["id"])
    url = (row.get("icon_url") or "").strip()
    if not url:
        return None
    cache = info.context.request_cache.setdefault("media_icon", {})
    if url not in cache:
        try:
            reply = rpc.op("media", "gql.workspace_icon", {"url": url})
        except rpc.RpcError as exc:
            raise GraphQLError(exc.message) from None
        if not reply.get("ok"):
            raise GraphQLError(reply.get("error") or "The workspace icon could not be loaded.")
        cache[url] = (reply.get("result") or {}).get("data_uri")
    return cache[url]


def _icon_url(obj, _info):
    return (_workspace_row(obj["id"]).get("icon_url") or "") or None


_JSON_DEFINED = any(re.search(r"\bscalar\s+JSON\b", p.sdl) for p in gql.PARTS if p.endpoint == "main")

gql.schema_part(("" if _JSON_DEFINED else '"Any JSON value."\nscalar JSON\n') + '''
"The result of a workspace settings change."
type MediaWorkspaceSettingsResult { imported: [String!]! workspace: Workspace }
"Workspace settings, as the settings page edits them."
input MediaWorkspaceSettingsInput { name: String iconUrl: String accentColor: String timezone: String }
extend type Workspace {
  "The workspace icon's address."
  iconUrl: String
  "The workspace icon as a data: URI, drawn by the media service."
  iconPng: String
}
extend type Mutation {
  "Apply a settings export (a JSON object) to this workspace."
  importWorkspaceSettings(settings: JSON!): MediaWorkspaceSettingsResult
  "Change workspace settings."
  updateWorkspaceSettings(input: MediaWorkspaceSettingsInput!): MediaWorkspaceSettingsResult
}
''', resolvers={"Mutation.importWorkspaceSettings": _import_settings,
                "Mutation.updateWorkspaceSettings": _update_settings,
                "Workspace.iconPng": _icon_png, "Workspace.iconUrl": _icon_url},
    scalars={} if _JSON_DEFINED else {"JSON": JSON_SCALAR})
