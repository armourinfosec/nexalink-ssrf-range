"""SOAP services at /soap/<Service> (1.1 and 1.2), with generated WSDLs at /soap/<Service>?wsdl.

    svc = soap_service("ImportService", namespace="urn:nexalink:import", documentation="…")

    @svc.operation("ImportBatch", action="urn:nexalink:import#ImportBatch", input_xsd="…", output_xsd="…")
    def import_batch(call): ...

Requests are parsed with entities, DTDs and network access off in every mode. WS-Security UsernameToken
(PasswordText with an API key, or PasswordDigest with Nonce and Created) authenticates the caller; an API key as a
Bearer token works too.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import escape

from flask import Response, g, request
from lxml import etree

from .. import auth, db

SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP12 = "http://www.w3.org/2003/05/soap-envelope"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
WSA_NS = ("http://www.w3.org/2005/08/addressing", "http://schemas.xmlsoap.org/ws/2004/08/addressing")
WSA = WSA_NS[0]
CONTENT_TYPE = {"1.1": "text/xml; charset=utf-8", "1.2": "application/soap+xml; charset=utf-8"}
ENV_NS = {"1.1": SOAP11, "1.2": SOAP12}
MAX_SKEW_S = 300

SERVICES: dict[str, "SoapService"] = {}
_nonces: dict[str, float] = {}
_nonce_lock = threading.Lock()


def parser() -> etree.XMLParser:
    return etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False,
                           remove_comments=False)


def local(el) -> str:
    return etree.QName(el).localname if isinstance(el.tag, str) else ""


class Fault(Exception):
    """A SOAP fault. `code` is Client/Server (1.1) or Sender/Receiver (1.2), optionally with a dotted subcode
    such as "Client.Unreachable"; both forms are mapped to the binding in use."""

    def __init__(self, code: str, string: str, detail=None, http_status: int | None = None):
        super().__init__(string)
        self.code, self.string, self.detail, self.http_status = code, string, detail, http_status


@dataclass
class SoapReply:
    body: object = None
    status: int = 200
    headers: list = field(default_factory=list)     # extra lxml elements for the SOAP Header


@dataclass
class Operation:
    name: str
    action: str
    input_xsd: str
    output_xsd: str
    bindings: tuple
    auth: bool
    handler: object
    documentation: str = ""


@dataclass
class SoapCall:
    service: "SoapService"
    operation: Operation
    version: str
    action: str
    envelope: object
    header: object
    body: object
    raw: bytes
    wsa: dict
    security: dict
    user: dict | None = None
    workspace: dict | None = None
    parts: dict = field(default_factory=dict)       # MTOM: {content-id: {"content_type", "data"}} besides the root

    # namespace-agnostic helpers for handlers
    def find(self, name: str, root=None):
        root = self.body if root is None else root
        for el in root.iter():
            if local(el) == name:
                return el
        return None

    def findall(self, name: str, root=None) -> list:
        root = self.body if root is None else root
        return [el for el in root.iter() if local(el) == name]

    def value(self, name: str, default: str = "", root=None) -> str:
        el = self.find(name, root)
        if el is None:
            return default
        return "".join(el.itertext()).strip()

    def values(self, name: str, root=None) -> list[str]:
        return ["".join(el.itertext()).strip() for el in self.findall(name, root)]


class SoapService:
    def __init__(self, name: str, namespace: str, documentation: str = "", listed: bool = True,
                 types_xsd: str = ""):
        self.name, self.namespace, self.documentation = name, namespace, documentation
        self.listed, self.types_xsd = listed, types_xsd
        self.operations: dict[str, Operation] = {}

    def operation(self, name: str, action: str | None = None, input_xsd: str = "", output_xsd: str = "",
                  bindings=("1.1", "1.2"), auth: bool = True, documentation: str = ""):
        def deco(fn):
            self.operations[name] = Operation(name, action or f"{self.namespace}#{name}", input_xsd, output_xsd,
                                              tuple(bindings), auth, fn, documentation)
            return fn
        return deco

    # -- WSDL ------------------------------------------------------------------------------------------------------
    def wsdl(self, location: str) -> str:
        tns, n = self.namespace, self.name
        elements, messages, port_ops, b11, b12 = [], [], [], [], []
        for op in self.operations.values():
            for el_name, xsd in ((op.name, op.input_xsd), (op.name + "Response", op.output_xsd)):
                inner = xsd.strip()
                if not inner.startswith("<xsd:complexType"):
                    inner = f"<xsd:complexType><xsd:sequence>{inner}</xsd:sequence></xsd:complexType>"
                elements.append(f'<xsd:element name="{el_name}">{inner}</xsd:element>')
            messages.append(f'<wsdl:message name="{op.name}Request"><wsdl:part name="parameters" '
                            f'element="tns:{op.name}"/></wsdl:message>'
                            f'<wsdl:message name="{op.name}Response"><wsdl:part name="parameters" '
                            f'element="tns:{op.name}Response"/></wsdl:message>')
            doc = f"<wsdl:documentation>{escape(op.documentation)}</wsdl:documentation>" if op.documentation else ""
            port_ops.append(f'<wsdl:operation name="{op.name}">{doc}<wsdl:input message="tns:{op.name}Request"/>'
                            f'<wsdl:output message="tns:{op.name}Response"/></wsdl:operation>')
            for version, target, prefix in (("1.1", b11, "soap"), ("1.2", b12, "soap12")):
                if version in op.bindings:
                    target.append(f'<wsdl:operation name="{op.name}"><{prefix}:operation soapAction="'
                                  f'{escape(op.action)}" style="document"/><wsdl:input><{prefix}:body use="literal"/>'
                                  f'</wsdl:input><wsdl:output><{prefix}:body use="literal"/></wsdl:output>'
                                  f'</wsdl:operation>')
        bindings, ports = [], []
        for version, ops, prefix, suffix in (("1.1", b11, "soap", "Soap11"), ("1.2", b12, "soap12", "Soap12")):
            if not ops:
                continue
            bindings.append(f'<wsdl:binding name="{n}{suffix}" type="tns:{n}PortType"><{prefix}:binding '
                            f'style="document" transport="http://schemas.xmlsoap.org/soap/http"/>{"".join(ops)}'
                            f'</wsdl:binding>')
            ports.append(f'<wsdl:port name="{n}{suffix}Port" binding="tns:{n}{suffix}"><{prefix}:address '
                         f'location="{escape(location)}"/></wsdl:port>')
        doc = f"<wsdl:documentation>{escape(self.documentation)}</wsdl:documentation>" if self.documentation else ""
        return ('<?xml version="1.0" encoding="utf-8"?>\n'
                f'<wsdl:definitions name="{n}" targetNamespace="{escape(tns)}" xmlns:tns="{escape(tns)}" '
                'xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" '
                'xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
                f'xmlns:wsa="{WSA}">{doc}'
                f'<wsdl:types><xsd:schema targetNamespace="{escape(tns)}" elementFormDefault="qualified">'
                f'{self.types_xsd}{"".join(elements)}</xsd:schema></wsdl:types>{"".join(messages)}'
                f'<wsdl:portType name="{n}PortType">{"".join(port_ops)}</wsdl:portType>{"".join(bindings)}'
                f'<wsdl:service name="{n}">{"".join(ports)}</wsdl:service></wsdl:definitions>\n')


def soap_service(name: str, namespace: str, documentation: str = "", listed: bool = True,
                 types_xsd: str = "") -> SoapService:
    """Create (or return) a service. `listed=False` keeps it off the Developers page (legacy services)."""
    if name not in SERVICES:
        SERVICES[name] = SoapService(name, namespace, documentation, listed, types_xsd)
    return SERVICES[name]


# -- envelopes --------------------------------------------------------------------------------------------------------
def _envelope(version: str):
    ns = ENV_NS[version]
    prefix = "soap" if version == "1.1" else "env"
    env = etree.Element(f"{{{ns}}}Envelope", nsmap={prefix: ns})
    return env, etree.SubElement(env, f"{{{ns}}}Header"), etree.SubElement(env, f"{{{ns}}}Body")


def _to_xml(parent, ns: str, key: str, value) -> None:
    if isinstance(value, list):
        for item in value:
            _to_xml(parent, ns, key, item)
        return
    el = etree.SubElement(parent, f"{{{ns}}}{key}")
    if isinstance(value, dict):
        for k, v in value.items():
            _to_xml(el, ns, k, v)
    elif isinstance(value, bool):
        el.text = "true" if value else "false"
    elif value is not None:
        el.text = str(value)


def fault_element(version: str, code: str, string: str, detail=None):
    ns = ENV_NS[version]
    base, _, sub = code.partition(".")
    fault = etree.Element(f"{{{ns}}}Fault", nsmap={"soap" if version == "1.1" else "env": ns})
    if version == "1.1":
        base = {"Sender": "Client", "Receiver": "Server"}.get(base, base)
        etree.SubElement(fault, "faultcode").text = f"soap:{base}{'.' + sub if sub else ''}"
        etree.SubElement(fault, "faultstring").text = string
        if detail is not None:
            d = etree.SubElement(fault, "detail")
            _detail(d, detail)
    else:
        base = {"Client": "Sender", "Server": "Receiver"}.get(base, base)
        c = etree.SubElement(fault, f"{{{ns}}}Code")
        etree.SubElement(c, f"{{{ns}}}Value").text = f"env:{base}"
        if sub:
            s = etree.SubElement(c, f"{{{ns}}}Subcode")
            etree.SubElement(s, f"{{{ns}}}Value").text = sub
        r = etree.SubElement(fault, f"{{{ns}}}Reason")
        t = etree.SubElement(r, f"{{{ns}}}Text")
        t.set("{http://www.w3.org/XML/1998/namespace}lang", "en")
        t.text = string
        if detail is not None:
            d = etree.SubElement(fault, f"{{{ns}}}Detail")
            _detail(d, detail)
    return fault


def _detail(parent, detail) -> None:
    if isinstance(detail, dict):
        for k, v in detail.items():
            _to_xml(parent, "urn:nexalink:faults", k, v)
    elif isinstance(detail, etree._Element):
        parent.append(detail)
    else:
        parent.text = str(detail)


def _respond(version: str, body_child=None, status: int = 200, header_children=()):
    env, header, body = _envelope(version)
    for h in header_children:
        header.append(h)
    if len(header) == 0:
        env.remove(header)
    if body_child is not None:
        body.append(body_child)
    xml = etree.tostring(env, xml_declaration=True, encoding="utf-8")
    return Response(xml, status=status, content_type=CONTENT_TYPE[version])


def fault_response(version: str, code: str, string: str, detail=None, http_status: int | None = None,
                   header_children=()):
    if http_status is None:
        sender = code.split(".")[0] in ("Client", "Sender", "VersionMismatch", "MustUnderstand")
        http_status = 400 if version == "1.2" and sender else 500
    return _respond(version, fault_element(version, code, string, detail), http_status, header_children)


# -- security ---------------------------------------------------------------------------------------------------------
def _parse_created(value: str) -> float | None:
    value = value.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z"):
        try:
            dt = datetime.strptime(value, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return None


def password_digest(nonce_b64: str, created: str, password: str) -> str:
    nonce = base64.b64decode(nonce_b64)
    return base64.b64encode(hashlib.sha1(nonce + created.encode() + password.encode()).digest()).decode()


def parse_security(header) -> dict:
    out: dict = {}
    if header is None:
        return out
    token = None
    for el in header.iter():
        if local(el) == "UsernameToken":
            token = el
            break
    if token is None:
        return out
    for el in token:
        name = local(el)
        if name == "Username":
            out["username"] = (el.text or "").strip()
        elif name == "Password":
            out["password"] = el.text or ""
            out["type"] = "digest" if (el.get("Type") or "").endswith("#PasswordDigest") else "text"
        elif name == "Nonce":
            out["nonce"] = (el.text or "").strip()
        elif name == "Created":
            out["created"] = (el.text or "").strip()
    return out


def authenticate(sec: dict) -> tuple[dict, int] | None:
    """(user, workspace_id) for a valid UsernameToken, else None."""
    user = db.one("SELECT * FROM users WHERE username = ?", (sec.get("username", "").lower(),))
    if user is None or "password" not in sec:
        return None
    keys = auth.user_keys(user["id"])
    if sec.get("type") == "digest":
        created_ts = _parse_created(sec.get("created", ""))
        nonce = sec.get("nonce", "")
        if created_ts is None or not nonce or abs(time.time() - created_ts) > MAX_SKEW_S:
            return None
        try:
            nonce_key = base64.b64decode(nonce, validate=True).hex()   # the bytes, so another encoding is no new nonce
        except ValueError:
            return None
        if not nonce_key:
            return None
        for row in keys:
            want = password_digest(nonce, sec["created"], auth.unseal(row["secret_enc"]))
            if hmac.compare_digest(want, sec["password"].strip()):
                with _nonce_lock:                       # check and record in one step: a nonce is used once
                    now = time.time()
                    for k in [k for k, exp in _nonces.items() if exp < now]:
                        del _nonces[k]
                    if nonce_key in _nonces:
                        return None
                    _nonces[nonce_key] = now + 2 * MAX_SKEW_S
                return user, row["workspace_id"]
        return None
    digest = hashlib.sha256(sec["password"].strip().encode()).hexdigest()
    for row in keys:
        if hmac.compare_digest(digest, row["key_hash"]):
            return user, row["workspace_id"]
    return None


def parse_wsa(header) -> dict:
    out = {"ReplyTo": "", "FaultTo": "", "MessageID": "", "To": "", "Action": "", "From": ""}
    if header is None:
        return out
    for el in header:
        if not isinstance(el.tag, str) or etree.QName(el).namespace not in WSA_NS:
            continue
        name = local(el)
        if name in ("ReplyTo", "FaultTo", "From"):
            addr = next((c for c in el.iter() if local(c) == "Address"), None)
            out[name] = "".join(addr.itertext()).strip() if addr is not None else ""
        elif name in out:
            out[name] = "".join(el.itertext()).strip()
    return out


# -- dispatch ---------------------------------------------------------------------------------------------------------
def handle(service_name: str):
    svc = SERVICES.get(service_name)
    if svc is None:
        return Response("Not Found\n", status=404, content_type="text/plain; charset=utf-8")
    if request.method == "GET":
        if "wsdl" in {k.lower() for k in request.args}:
            location = request.host_url.rstrip("/") + f"/soap/{svc.name}"
            return Response(svc.wsdl(location), content_type="text/xml; charset=utf-8")
        return Response(f"{svc.name}: send a SOAP request with POST, or fetch the description at ?wsdl.\n",
                        content_type="text/plain; charset=utf-8")
    mimetype = (request.mimetype or "").lower()
    parts: dict = {}
    if mimetype == "multipart/related":
        try:
            version, action, raw, parts = _mtom()
        except ValueError as exc:
            return fault_response("1.1", "Client", str(exc))
    elif mimetype == "application/soap+xml":
        version = "1.2"
        action = (request.mimetype_params.get("action") or "").strip().strip('"')
    elif mimetype == "text/xml":
        version = "1.1"
        action = request.headers.get("SOAPAction", "").strip().strip('"')
    else:
        return fault_response("1.1", "Client", "Unsupported content type. Use text/xml (SOAP 1.1), "
                                               "application/soap+xml (SOAP 1.2) or multipart/related (MTOM).",
                              http_status=415)
    if mimetype != "multipart/related":
        raw = request.get_data(cache=True)
    try:
        envelope = etree.fromstring(raw, parser())
    except etree.XMLSyntaxError:
        return fault_response(version, "Client", "The message is not well-formed XML.")
    if local(envelope) != "Envelope" or etree.QName(envelope).namespace not in (SOAP11, SOAP12):
        return fault_response(version, "Client", "The message is not a SOAP envelope.")
    if etree.QName(envelope).namespace != ENV_NS[version]:
        return fault_response(version, "VersionMismatch", "The envelope namespace does not match the content type.")
    header = next((c for c in envelope if local(c) == "Header"), None)
    body = next((c for c in envelope if local(c) == "Body"), None)
    if body is None:
        return fault_response(version, "Client", "The envelope has no Body.")
    first = next((c for c in body if isinstance(c.tag, str)), None)
    op = None
    if action:
        op = next((o for o in svc.operations.values() if o.action == action), None)
    if op is None and first is not None:
        name = local(first)
        op = svc.operations.get(name) or svc.operations.get(name[:-7] if name.endswith("Request") else "")
    wsa = parse_wsa(header)
    reply_headers = _wsa_reply(wsa, op)
    if op is None:
        return fault_response(version, "Client", "The operation is not defined by this service.",
                              header_children=reply_headers)
    if version not in op.bindings:
        return fault_response(version, "Client", f"{op.name} is not available on the SOAP {version} binding.",
                              header_children=reply_headers)
    security = parse_security(header)
    if security:
        found = authenticate(security)
        if found is None:
            return fault_response(version, "Client.Authentication",
                                  "The security token could not be authenticated or authorized.",
                                  header_children=reply_headers)
        auth._set_identity(found[0], found[1], "key")
    if op.auth and (g.get("user") is None or g.get("workspace") is None):
        return fault_response(version, "Client.Authentication",
                              "A WS-Security UsernameToken is required for this operation.",
                              header_children=reply_headers)
    call = SoapCall(svc, op, version, action or op.action, envelope, header,
                    first if first is not None else body, raw, wsa, security, g.get("user"), g.get("workspace"),
                    parts)
    try:
        result = op.handler(call)
    except Fault as f:
        return fault_response(version, f.code, f.string, f.detail, f.http_status, header_children=reply_headers)
    status, extra = 200, []
    if isinstance(result, SoapReply):
        status, extra, result = result.status, list(result.headers), result.body
    if result is None or isinstance(result, dict):
        el = etree.Element(f"{{{svc.namespace}}}{op.name}Response", nsmap={"tns": svc.namespace})
        for k, v in (result or {}).items():
            _to_xml(el, svc.namespace, k, v)
        result = el
    return _respond(version, result, status, reply_headers + extra)


MTOM_MAX_PARTS = 16


def _mtom() -> tuple[str, str, bytes, dict]:
    """An MTOM/XOP message (multipart/related, root part application/xop+xml): (version, action, root, other parts).
    The root is the part named by `start` (else the first); its `type` or the message's `start-info` gives the
    binding. Other parts are kept by Content-ID for the operation, which decides what a cid: reference means."""
    from email import message_from_bytes, policy as email_policy

    head = f"Content-Type: {request.headers.get('Content-Type', '')}\r\nMIME-Version: 1.0\r\n\r\n".encode()
    msg = message_from_bytes(head + request.get_data(cache=True), policy=email_policy.HTTP)
    if not msg.is_multipart():
        raise ValueError("The MTOM message has no parts.")
    items = list(msg.iter_parts())
    if not items or len(items) > MTOM_MAX_PARTS + 1:
        raise ValueError(f"An MTOM message has 1 to {MTOM_MAX_PARTS + 1} parts.")
    start = (msg.get_param("start") or "").strip().strip("<>")
    root = next((p for p in items if (p.get("Content-ID") or "").strip().strip("<>") == start), None) if start \
        else None
    root = root or items[0]
    rtype = root.get_content_type()
    info = f"{msg.get_param('start-info') or ''} {root.get_param('type') or ''} {rtype}".lower()
    version = "1.2" if "soap+xml" in info else "1.1"
    action = (msg.get_param("action") or root.get_param("action") or request.headers.get("SOAPAction", ""))
    action = str(action).strip().strip('"')
    if rtype not in ("application/xop+xml", "text/xml", "application/soap+xml"):
        raise ValueError("The root part of an MTOM message is application/xop+xml.")
    others: dict = {}
    for part in items:
        if part is root:
            continue
        cid = (part.get("Content-ID") or "").strip().strip("<>")
        if cid:
            others[cid] = {"content_type": part.get_content_type(), "data": part.get_payload(decode=True) or b""}
    return version, action, root.get_payload(decode=True) or b"", others


def _wsa_reply(wsa: dict, op) -> list:
    if not wsa.get("MessageID"):
        return []
    rel = etree.Element(f"{{{WSA}}}RelatesTo", nsmap={"wsa": WSA})
    rel.text = wsa["MessageID"]
    act = etree.Element(f"{{{WSA}}}Action", nsmap={"wsa": WSA})
    act.text = (op.action if op else wsa.get("Action", "")) + "Response"
    return [act, rel]


def install(app) -> None:
    app.add_url_rule("/soap/<service_name>", "soap_endpoint", handle, methods=["GET", "POST"])
