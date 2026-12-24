"""GraphQL: the main and beta endpoints, schema parts, scalars, hooks, batching with a shared request cache, GET,
introspection (on for main, off for beta, with field suggestions kept) and the Bluefin-only beta."""
from __future__ import annotations

import json

from conftest import new_key, session_csrf
from nexalink import db


def q(client, key, query, endpoint="/graphql", variables=None, operation=None, method="POST"):
    h = {"Authorization": f"Bearer {key}"}
    payload = {"query": query}
    if variables is not None:
        payload["variables"] = variables
    if operation:
        payload["operationName"] = operation
    if method == "GET":
        args = dict(payload)
        if "variables" in args:
            args["variables"] = json.dumps(args["variables"])
        return client.get(endpoint, query_string=args, headers=h)
    return client.post(endpoint, json=payload, headers=h)


def test_core_queries_and_mutations(app):
    key = new_key(app, "maya.chen")
    c = app.test_client()
    data = q(c, key, "{ viewer { username } workspace { slug name } links(first: 3) { id title url } "
                     "collections { id name } feeds { id } monitors { id status } }").get_json()
    assert "errors" not in data, data
    d = data["data"]
    assert d["viewer"]["username"] == "maya.chen" and d["workspace"]["slug"] == "larkspur"
    assert len(d["links"]) == 3 and d["collections"] and d["feeds"] and d["monitors"]
    with app.app_context():
        coll = db.scalar("SELECT MIN(id) FROM collections WHERE workspace_id = 1")
        link = db.scalar("SELECT MIN(id) FROM links WHERE workspace_id = 1")
    r = q(c, key, "mutation($id: ID!) { renameCollection(id: $id, name: \"Freight desk\") { id name } }",
          variables={"id": str(coll)}).get_json()
    assert r["data"]["renameCollection"]["name"] == "Freight desk"
    r = q(c, key, "mutation { updateLinkNotes(id: \"%d\", notes: \"ring them\") { id } }" % link).get_json()
    assert "errors" not in r
    with app.app_context():
        assert db.scalar("SELECT notes FROM links WHERE id = ?", (link,)) == "ring them"


def test_other_workspace_records_resolve_to_null(app):
    key = new_key(app, "sam.okafor")
    with app.app_context():
        link = db.scalar("SELECT MIN(id) FROM links WHERE workspace_id = 1")
    r = q(app.test_client(), key, "{ link(id: \"%d\") { id title } }" % link).get_json()
    assert r["data"]["link"] is None


def test_viewer_cannot_mutate(app):
    key = new_key(app, "sam.okafor")
    with app.app_context():
        coll = db.scalar("SELECT MIN(id) FROM collections WHERE workspace_id = 2")
    r = q(app.test_client(), key, "mutation { renameCollection(id: \"%d\", name: \"New name\") { id } }" % coll)
    body = r.get_json()
    assert body.get("errors") and body["data"]["renameCollection"] is None


def test_schema_parts_scalars_and_hooks(app):
    key = new_key(app, "maya.chen")
    c = app.test_client()
    r = q(c, key, "{ exampleNotes exampleColour(value: \"#1F8F3A\") }").get_json()
    assert r["data"] == {"exampleNotes": ["Check the carrier contract", "Call the port office"],
                         "exampleColour": "#1F8F3A"}
    bad = q(c, key, "{ exampleColour(value: \"green\") }")
    assert bad.status_code == 400
    blocked = q(c, key, "query Blocked { viewer { username } }", operation="Blocked")
    assert blocked.status_code == 400 and blocked.get_json()["errors"][0]["message"] == "That operation is not allowed."


def test_batches_share_one_request_cache(app):
    key = new_key(app, "maya.chen")
    c = app.test_client()
    body = [{"query": "{ exampleNotes }"}, {"query": "{ exampleNotes }"}, {"query": "{ exampleCalls }"}]
    r = c.post("/graphql", json=body, headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 200
    out = r.get_json()
    assert isinstance(out, list) and len(out) == 3
    assert out[2]["data"]["exampleCalls"] == 2
    single = q(c, key, "{ exampleCalls }").get_json()
    assert single["data"]["exampleCalls"] == 0
    too_many = c.post("/graphql", json=[{"query": "{ viewer { id } }"}] * 21, headers={"Authorization": f"Bearer {key}"})
    assert too_many.status_code == 400
    assert c.post("/graphql", json=[], headers={"Authorization": f"Bearer {key}"}).status_code == 400


def test_get_queries_work_and_get_mutations_are_refused(app):
    key = new_key(app, "maya.chen")
    c = app.test_client()
    r = q(c, key, "query($n: Int) { links(first: $n) { id } }", variables={"n": 2}, method="GET")
    assert r.status_code == 200 and len(r.get_json()["data"]["links"]) == 2
    m = q(c, key, "mutation { updateLinkNotes(id: \"1\", notes: \"x\") { id } }", method="GET")
    assert m.status_code == 400 and "POST" in m.get_json()["errors"][0]["message"]


def test_introspection_on_main_off_on_beta_with_suggestions(app):
    priya = new_key(app, "priya.nair")
    c = app.test_client()
    main = q(c, priya, "{ __schema { queryType { fields { name } } } }").get_json()
    names = {f["name"] for f in main["data"]["__schema"]["queryType"]["fields"]}
    assert {"links", "exampleNotes"} <= names
    beta = q(c, priya, "{ __schema { queryType { name } } }", endpoint="/graphql/beta")
    assert beta.status_code == 400 and "introspection" in beta.get_json()["errors"][0]["message"].lower()
    typename = q(c, priya, "{ __type(name: \"Query\") { name } }", endpoint="/graphql/beta")
    assert typename.status_code == 400
    suggest = q(c, priya, "{ exampleBetaSecre }", endpoint="/graphql/beta")
    assert "Did you mean 'exampleBetaSecret'?" in suggest.get_json()["errors"][0]["message"]
    ok = q(c, priya, "{ exampleBetaSecret betaFeatures viewer { username } }", endpoint="/graphql/beta").get_json()
    assert ok["data"]["exampleBetaSecret"] == "beta-bluefin" and ok["data"]["viewer"]["username"] == "priya.nair"


def test_beta_is_for_bluefin_only(app):
    for user in ("maya.chen", "hana.kowalski"):
        r = q(app.test_client(), new_key(app, user), "{ betaFeatures }", endpoint="/graphql/beta")
        assert r.status_code == 403
    assert q(app.test_client(), new_key(app, "sam.okafor"), "{ betaFeatures }", endpoint="/graphql/beta").status_code \
        == 200


def test_authentication_and_session_csrf(as_user, client):
    assert client.post("/graphql", json={"query": "{ viewer { id } }"}).status_code == 401
    s = as_user("maya.chen")
    assert s.post("/graphql", json={"query": "{ viewer { id } }"}).status_code == 400          # no CSRF token
    ok = s.post("/graphql", json={"query": "{ viewer { username } }"}, headers={"X-CSRF-Token": session_csrf(s)})
    assert ok.get_json()["data"]["viewer"]["username"] == "maya.chen"
    assert s.get("/graphql", query_string={"query": "{ viewer { username } }"}).status_code == 200


def test_errors(app):
    key = new_key(app, "maya.chen")
    c = app.test_client()
    assert q(c, key, "{ nosuchfield }").status_code == 400
    assert q(c, key, "{ viewer { ").status_code == 400
    assert c.post("/graphql", data="x", headers={"Authorization": f"Bearer {key}"},
                  content_type="application/json").status_code == 400
