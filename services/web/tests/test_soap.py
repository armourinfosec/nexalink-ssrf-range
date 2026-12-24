"""The SOAP registry: generated WSDL, SOAP 1.1 and 1.2, UsernameToken (text and digest), faults, WS-Addressing."""
from __future__ import annotations

import base64
import hashlib
import os
from datetime import datetime, timedelta, timezone

from lxml import etree

from conftest import new_key
from nexalink.api.soap import SOAP11, SOAP12

WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
PW = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0"
TNS = "urn:nexalink:example"


def now(offset_s=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%SZ")


def text_token(user, key):
    return (f'<wsse:Security xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>{user}</wsse:Username>'
            f'<wsse:Password Type="{PW}#PasswordText">{key}</wsse:Password></wsse:UsernameToken></wsse:Security>')


def digest_token(user, key, created=None, nonce=None):
    nonce = nonce or base64.b64encode(os.urandom(16)).decode()
    created = created or now()
    digest = base64.b64encode(hashlib.sha1(base64.b64decode(nonce) + created.encode() + key.encode()).digest())
    return (f'<wsse:Security xmlns:wsse="{WSSE}" xmlns:wsu="{WSU}"><wsse:UsernameToken><wsse:Username>{user}'
            f'</wsse:Username><wsse:Password Type="{PW}#PasswordDigest">{digest.decode()}</wsse:Password>'
            f'<wsse:Nonce EncodingType="{PW}#Base64Binary">{nonce}</wsse:Nonce><wsu:Created>{created}</wsu:Created>'
            '</wsse:UsernameToken></wsse:Security>')


def envelope(body, header="", version="1.1"):
    ns = SOAP11 if version == "1.1" else SOAP12
    return (f'<?xml version="1.0"?><s:Envelope xmlns:s="{ns}" xmlns:t="{TNS}"><s:Header>{header}</s:Header>'
            f"<s:Body>{body}</s:Body></s:Envelope>")


def post(client, xml, version="1.1", action=None, service="ExampleService", headers=None):
    h = dict(headers or {})
    if version == "1.1":
        ctype = "text/xml; charset=utf-8"
        if action is not None:
            h["SOAPAction"] = f'"{action}"'
    else:
        ctype = "application/soap+xml; charset=utf-8" + (f'; action="{action}"' if action else "")
    resp = client.post(f"/soap/{service}", data=xml.encode(), content_type=ctype, headers=h)
    return resp, etree.fromstring(resp.data)


def find(tree, name):
    return [e for e in tree.iter() if isinstance(e.tag, str) and etree.QName(e).localname == name]


def test_wsdl_is_generated_from_the_registry(client):
    resp = client.get("/soap/ExampleService?wsdl")
    assert resp.status_code == 200 and resp.mimetype == "text/xml"
    w = etree.fromstring(resp.data)
    assert w.get("targetNamespace") == TNS
    ops = {e.get("name") for e in find(w, "operation") if etree.QName(e).namespace.endswith("/wsdl/")}
    assert {"Echo", "Status", "Refuse", "Accepted"} <= ops
    bindings = {e.get("name") for e in find(w, "binding") if etree.QName(e).namespace.endswith("/wsdl/")}
    assert bindings == {"ExampleServiceSoap11", "ExampleServiceSoap12"}
    soap12_ops = [e.get("name") for b in find(w, "binding") if b.get("name") == "ExampleServiceSoap12"
                  for e in b if etree.QName(e).localname == "operation"]
    assert "Status" not in soap12_ops and "Echo" in soap12_ops   # Status is SOAP 1.1 only
    actions = {e.get("soapAction") for e in find(w, "operation") if e.get("soapAction")}
    assert f"{TNS}#Echo" in actions
    assert any(e.get("name") == "Word" for e in find(w, "simpleType"))
    loc = find(w, "address")[0].get("location")
    assert loc.endswith("/soap/ExampleService")
    assert client.get("/soap/NoSuchService?wsdl").status_code == 404


def test_soap11_text_token(app):
    key = new_key(app, "maya.chen")
    c = app.test_client()
    resp, tree = post(c, envelope("<t:Echo><t:Text>hello</t:Text><t:Tag>a</t:Tag><t:Tag>b</t:Tag></t:Echo>",
                                  text_token("maya.chen", key)), action=f"{TNS}#Echo")
    assert resp.status_code == 200 and resp.mimetype == "text/xml"
    assert etree.QName(tree).namespace == SOAP11
    out = find(tree, "EchoResponse")[0]
    assert find(out, "Text")[0].text == "hello"
    assert find(out, "User")[0].text == "maya.chen" and find(out, "Workspace")[0].text == "larkspur"
    assert find(out, "Version")[0].text == "1.1"
    assert [e.text for e in find(out, "Tag")] == ["a", "b"]


def test_soap12_digest_token_and_action_from_content_type(app):
    key = new_key(app, "priya.nair")
    c = app.test_client()
    resp, tree = post(c, envelope("<t:Echo><t:Text>hi</t:Text></t:Echo>", digest_token("priya.nair", key),
                                  version="1.2"), version="1.2", action=f"{TNS}#Echo")
    assert resp.status_code == 200 and resp.mimetype == "application/soap+xml"
    assert etree.QName(tree).namespace == SOAP12
    assert find(tree, "Workspace")[0].text == "bluefin" and find(tree, "Version")[0].text == "1.2"


def test_operation_from_body_element_when_no_action(app):
    key = new_key(app, "maya.chen")
    resp, tree = post(app.test_client(), envelope("<t:EchoRequest><t:Text>x</t:Text></t:EchoRequest>",
                                                  text_token("maya.chen", key)))
    assert resp.status_code == 200 and find(tree, "EchoResponse")


def test_digest_replay_stale_and_wrong_are_refused(app):
    key = new_key(app, "maya.chen")
    c = app.test_client()
    nonce = base64.b64encode(os.urandom(16)).decode()
    created = now()
    first, _ = post(c, envelope("<t:Echo/>", digest_token("maya.chen", key, created, nonce)))
    assert first.status_code == 200
    replay, tree = post(c, envelope("<t:Echo/>", digest_token("maya.chen", key, created, nonce)))
    assert replay.status_code == 500 and "authenticated" in find(tree, "faultstring")[0].text
    # the same nonce bytes in another base64 spelling (the unused low bits of the last character) are a replay too
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    last = nonce.rstrip("=")[-1]
    respelled = nonce.rstrip("=")[:-1] + alphabet[alphabet.index(last) ^ 1] + "=" * (len(nonce) - len(nonce.rstrip("=")))
    assert respelled != nonce and base64.b64decode(respelled) == base64.b64decode(nonce)
    respelled_replay, _ = post(c, envelope("<t:Echo/>", digest_token("maya.chen", key, created, respelled)))
    assert respelled_replay.status_code == 500
    stale, _ = post(c, envelope("<t:Echo/>", digest_token("maya.chen", key, now(-3600))))
    assert stale.status_code == 500
    wrong, _ = post(c, envelope("<t:Echo/>", digest_token("maya.chen", "nxk_wrong")))
    assert wrong.status_code == 500
    other, _ = post(c, envelope("<t:Echo/>", text_token("leo.martins", key)))   # key of another user
    assert other.status_code == 500


def test_auth_required_and_anonymous_operations(app):
    c = app.test_client()
    resp, tree = post(c, envelope("<t:Echo/>"), action=f"{TNS}#Echo")
    assert resp.status_code == 500
    code = find(tree, "faultcode")[0].text
    assert code == "soap:Client.Authentication" or code.endswith(":Client.Authentication")
    ok, tree = post(c, envelope("<t:Status/>"), action=f"{TNS}#Status")
    assert ok.status_code == 200 and find(tree, "Status")[0].text == "ok"
    key = new_key(app, "maya.chen")
    bearer, _ = post(c, envelope("<t:Echo/>"), action=f"{TNS}#Echo", headers={"Authorization": f"Bearer {key}"})
    assert bearer.status_code == 200


def test_faults_in_both_versions(app):
    key = new_key(app, "maya.chen")
    c = app.test_client()
    r11, t11 = post(c, envelope("<t:Refuse/>", text_token("maya.chen", key)), action=f"{TNS}#Refuse")
    assert r11.status_code == 500
    fault = find(t11, "Fault")[0]
    code = find(fault, "faultcode")[0].text
    prefix, _, local = code.partition(":")
    assert local == "Client.Validation" and fault.nsmap.get(prefix) == SOAP11
    assert find(fault, "faultstring")[0].text == "The text is not allowed."
    assert find(find(fault, "detail")[0], "Field")[0].text == "Text"
    r12, t12 = post(c, envelope("<t:Refuse/>", text_token("maya.chen", key), version="1.2"), version="1.2",
                    action=f"{TNS}#Refuse")
    assert r12.status_code == 400
    fault = find(t12, "Fault")[0]
    assert find(find(fault, "Code")[0], "Value")[0].text.endswith(":Sender")
    assert find(find(fault, "Subcode")[0], "Value")[0].text.endswith("Client.Validation") or \
        find(find(fault, "Subcode")[0], "Value")[0].text.endswith("Validation")
    assert find(find(fault, "Reason")[0], "Text")[0].text == "The text is not allowed."


def test_binding_version_and_envelope_checks(app):
    c = app.test_client()
    r, t = post(c, envelope("<t:Status/>", version="1.2"), version="1.2", action=f"{TNS}#Status")
    assert r.status_code == 400 and "1.2" in find(t, "Text")[0].text
    r, t = post(c, envelope("<t:Status/>", version="1.2"), version="1.1")          # 1.2 envelope as text/xml
    assert find(t, "faultcode")[0].text.endswith("VersionMismatch")
    r, t = post(c, envelope("<t:Nope/>"))
    assert "not defined" in find(t, "faultstring")[0].text
    r, t = post(c, "<not-xml")
    assert "well-formed" in find(t, "faultstring")[0].text
    resp = c.post("/soap/ExampleService", data=b"<x/>", content_type="application/json")
    assert resp.status_code == 415


def test_custom_status_reply(app):
    key = new_key(app, "maya.chen")
    r, t = post(app.test_client(), envelope("<t:Accepted/>", text_token("maya.chen", key)), action=f"{TNS}#Accepted")
    assert r.status_code == 202 and find(t, "Queued")[0].text == "true"


def test_ws_addressing_headers(app):
    key = new_key(app, "maya.chen")
    for ns in ("http://www.w3.org/2005/08/addressing", "http://schemas.xmlsoap.org/ws/2004/08/addressing"):
        wsa = (f'<wsa:MessageID xmlns:wsa="{ns}">urn:uuid:1234</wsa:MessageID>'
               f'<wsa:ReplyTo xmlns:wsa="{ns}"><wsa:Address>http://hooks.acmecrm.example/soap/replies</wsa:Address>'
               f'</wsa:ReplyTo><wsa:To xmlns:wsa="{ns}">http://nexalink.example/soap/ExampleService</wsa:To>')
        r, t = post(app.test_client(), envelope("<t:Echo/>", text_token("maya.chen", key) + wsa),
                    action=f"{TNS}#Echo")
        assert r.status_code == 200
        assert find(t, "ReplyTo")[0].text == "http://hooks.acmecrm.example/soap/replies"
        header = find(t, "Header")[0]
        assert find(header, "RelatesTo")[0].text == "urn:uuid:1234"
        assert find(header, "Action")[0].text == f"{TNS}#EchoResponse"


def test_entities_and_dtds_are_never_resolved(app, tmp_path):
    secret = tmp_path / "local.txt"
    secret.write_text("LOCAL-FILE-CONTENT")
    key = new_key(app, "maya.chen")
    xml = (f'<?xml version="1.0"?><!DOCTYPE s:Envelope [<!ENTITY x SYSTEM "file://{secret}">]>'
           + envelope("<t:Echo><t:Text>&x;</t:Text></t:Echo>", text_token("maya.chen", key))[21:])
    r = app.test_client().post("/soap/ExampleService", data=xml.encode(), content_type="text/xml",
                               headers={"SOAPAction": f'"{TNS}#Echo"'})
    assert b"LOCAL-FILE-CONTENT" not in r.data


def test_get_without_wsdl_and_legacy_service(client):
    assert b"?wsdl" in client.get("/soap/ExampleService").data
    r, t = post(client, envelope("<p:Ping xmlns:p='urn:nexalink:example-legacy'/>"), service="ExampleLegacy")
    assert r.status_code == 200 and find(t, "Pong")[0].text == "1"
