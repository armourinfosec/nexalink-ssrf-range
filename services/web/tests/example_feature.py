"""A tiny feature module that exists only in the tests: one of each registry from docs/contracts.md §12."""
from __future__ import annotations

from flask import Blueprint, flash, g, redirect, request, url_for
from graphql import GraphQLScalarType

from nexalink import db, events, modes, ratelimit
from nexalink.api.graphql import schema_part
from nexalink.api.rest import ApiError, rest_route, workspace_field
from nexalink.api.soap import Fault, SoapReply, soap_service
from nexalink.auth import login_required, role_required

bp = Blueprint("example", __name__, template_folder="example_templates")
CALLS: list = []

SCHEMA = """
CREATE TABLE IF NOT EXISTS example_notes (id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS example_link_tags (link_id INTEGER NOT NULL, tag TEXT NOT NULL);
"""
DATASETS = {"example": ["example_notes"], "links": ["example_link_tags"]}


def seed(conn, dataset):
    if dataset == "example":
        conn.executemany("INSERT INTO example_notes (workspace_id, body) VALUES (?, ?)",
                         [(1, "Check the carrier contract"), (1, "Call the port office"), (2, "Survey sample")])
    if dataset == "links":
        conn.execute("INSERT INTO example_link_tags (link_id, tag) VALUES (1, 'freight')")


def _home_context(**page):
    return {"note_count": db.scalar("SELECT COUNT(*) FROM example_notes WHERE workspace_id = ?",
                                    (g.workspace["id"],))}


def _link_context(link=None, **page):
    if g.workspace["slug"] == "fernhill":
        return False
    return {"tag_count": db.scalar("SELECT COUNT(*) FROM example_link_tags WHERE link_id = ?", (link["id"],))}


PANELS = [("home.side", "example/home_panel.html", _home_context),
          ("links.detail", "example/link_panel.html", _link_context)]


@events.on("link.created")
def _record(payload):
    CALLS.append(("event", payload["event"], payload.get("link_id")))


@events.on("link.created")
def _broken(payload):
    raise RuntimeError("a subscriber that fails")


@bp.post("/links")
@login_required
@role_required("owner", "admin", "member")
def create_link():
    url = request.form.get("url", "")
    link_id = db.execute("INSERT INTO links (workspace_id, url, title, status, added_by, created_at) "
                         "VALUES (?, ?, ?, 'ok', ?, '2026-12-24T09:00:00Z')",
                         (g.workspace["id"], url, url, g.user["id"]))
    events.emit("link.created", {"workspace_id": g.workspace["id"], "link_id": link_id})
    flash("Link saved.")
    return redirect(url_for("links.detail", link_id=link_id))


@rest_route("/api/v2/example/notes", methods=["GET"])
def notes():
    """List the workspace's notes"""
    return {"notes": db.query("SELECT id, body FROM example_notes WHERE workspace_id = ? ORDER BY id",
                              (g.workspace["id"],)), "mode": modes.mode("example.notes")}


@rest_route("/api/v2/example/notes/<int:note_id>", methods=["DELETE"], roles=("owner", "admin"))
def delete_note(note_id):
    """Delete a note"""
    if not db.one("SELECT id FROM example_notes WHERE id = ? AND workspace_id = ?", (note_id, g.workspace["id"])):
        raise ApiError(404, "No such note.", "not_found")
    db.execute("DELETE FROM example_notes WHERE id = ?", (note_id,))
    return {"deleted": note_id}


@rest_route("/api/v2/example/hidden", methods=["POST"], openapi=None)
def hidden():
    return {"hidden": True}


@rest_route("/api/v2/example/public", methods=["POST"], auth=False, openapi=None)
def public():
    return {"anonymous": g.user is None}


@rest_route("/api/v2/example/limited", methods=["POST"])
def limited():
    if not ratelimit.allow("example.limited", 2, 60):
        raise ApiError(429, "Too many requests.", "rate_limited")
    return {"ok": True}


@rest_route("/api/v1/example/legacy", methods=["GET"])
def legacy():
    """Old endpoint"""
    return {"legacy": True}


@workspace_field("example.colour")
def _colour(value, workspace):
    if not isinstance(value, str) or not value.startswith("#"):
        raise ApiError(422, "A colour is #rrggbb.", "invalid_colour")
    CALLS.append(("colour", value, workspace["slug"]))
    return {"example": {"colour": value}}


svc = soap_service("ExampleService", "urn:nexalink:example", documentation="Example operations.",
                   types_xsd='<xsd:simpleType name="Word"><xsd:restriction base="xsd:string"/></xsd:simpleType>')


@svc.operation("Echo", input_xsd='<xsd:element name="Text" type="xsd:string"/>',
               output_xsd='<xsd:element name="Text" type="xsd:string"/><xsd:element name="User" type="xsd:string"/>',
               documentation="Echo the text back.")
def echo(call):
    return {"Text": call.value("Text"), "User": call.user["username"], "Workspace": call.workspace["slug"],
            "Version": call.version, "ReplyTo": call.wsa.get("ReplyTo", ""), "Tags": {"Tag": call.values("Tag")}}


@svc.operation("Status", auth=False, bindings=("1.1",))
def status(call):
    return {"Status": "ok"}


@svc.operation("Refuse")
def refuse(call):
    raise Fault("Client.Validation", "The text is not allowed.", detail={"Field": "Text"})


@svc.operation("Accepted")
def accepted(call):
    return SoapReply({"Queued": "true"}, status=202)


legacy_svc = soap_service("ExampleLegacy", "urn:nexalink:example-legacy", listed=False)


@legacy_svc.operation("Ping", auth=False)
def ping(call):
    return {"Pong": "1"}


def _parse_colour(value):
    if not isinstance(value, str) or not value.startswith("#"):
        raise ValueError("bad colour")
    return value.lower()


COLOUR = GraphQLScalarType("Colour", serialize=lambda v: str(v).upper(), parse_value=_parse_colour,
                           parse_literal=lambda node, _vars=None: _parse_colour(getattr(node, "value", None)))


def _example_notes(_obj, info):
    cache = info.context.request_cache
    cache["notes_calls"] = cache.get("notes_calls", 0) + 1
    return [r["body"] for r in db.query("SELECT body FROM example_notes WHERE workspace_id = ?",
                                        (info.context.workspace["id"],))]


def _hook(document, context, operation_name, variables):
    if operation_name == "Blocked":
        return "That operation is not allowed."
    return None


schema_part("""
scalar Colour
extend type Query {
  exampleNotes: [String!]!
  exampleCalls: Int!
  exampleColour(value: Colour!): Colour!
}
""", resolvers={"Query.exampleNotes": _example_notes,
                "Query.exampleCalls": lambda _o, info: info.context.request_cache.get("notes_calls", 0),
                "Query.exampleColour": lambda _o, info, value: value},
    scalars={"Colour": COLOUR}, hooks=[_hook])

schema_part("""
extend type Query { exampleBetaSecret: String! }
""", resolvers={"Query.exampleBetaSecret": lambda _o, info: "beta-" + info.context.workspace["slug"]},
    endpoint="beta")
