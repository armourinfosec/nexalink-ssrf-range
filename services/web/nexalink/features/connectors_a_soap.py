"""SOAP: DiagnosticsService (CheckEndpoint) and MonitorService (CheckTarget), run by the connectors service."""
from __future__ import annotations

import re

from lxml import etree

from nexalink.api.soap import Fault, soap_service
from nexalink.rpc import BUSY, RpcError, baseline, op

DIAG_NS = "urn:nexalink:diagnostics"
MON_NS = "urn:nexalink:monitor"
LEGACY_PROBE = f"{DIAG_NS}#ProbeEndpoint"
_XML_UNSAFE = re.compile("[^\u0009\u000a\u000d\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _xml_text(value) -> str:
    return _XML_UNSAFE.sub("\ufffd", "" if value is None else str(value))


def _call(fn, operation: str, params: dict) -> dict:
    try:
        return fn("connectors", operation, params, trigger="api")
    except RpcError as exc:
        return {"ok": False, "error": exc.message, "error_kind": exc.kind}


def _raise(res: dict):
    kind = res.get("error_kind")
    if kind in ("unavailable", "unknown_service", "timeout", "internal", "unknown_op"):
        raise Fault("Server", BUSY)
    raise Fault("Client", res.get("error") or "The request could not be completed.")


# -- DiagnosticsService ---------------------------------------------------------------------------------------------
diag = soap_service(
    "DiagnosticsService", DIAG_NS,
    documentation="Endpoint diagnostics for partner integrations: check that an endpoint answers before you register "
                  "it. CheckEndpoint replaces ProbeEndpoint; agents that still send the SOAPAction "
                  "urn:nexalink:diagnostics#ProbeEndpoint get the full probe report (status, content type and the "
                  "start of the answer) until they are upgraded.")


@diag.operation(
    "CheckEndpoint", action=f"{DIAG_NS}#CheckEndpoint",
    input_xsd='<xsd:element name="Endpoint" type="xsd:anyURI"/>',
    output_xsd='<xsd:element name="Endpoint" type="xsd:anyURI"/><xsd:element name="Reachable" type="xsd:boolean"/>'
               '<xsd:element name="HttpStatus" type="xsd:int" minOccurs="0"/>'
               '<xsd:element name="ResponseTimeMs" type="xsd:int" minOccurs="0"/>',
    documentation="Check that an endpoint answers. Reachable is true for an HTTP 2xx or 3xx answer.")
def check_endpoint(call):
    endpoint = call.value("Endpoint")
    if not endpoint:
        raise Fault("Client", "Endpoint is required.")
    if call.action == LEGACY_PROBE:            # older agents: dispatched by the action header, not the body
        return _probe(endpoint)
    res = _call(baseline, "soap.diagnostics.check", {"endpoint": endpoint})
    if not res.get("ok"):
        _raise(res)
    r = res.get("result") or {}
    return {"Endpoint": endpoint, "Reachable": bool(r.get("reachable")), "HttpStatus": r.get("http_status"),
            "ResponseTimeMs": r.get("response_ms")}


def _probe(endpoint: str):
    res = _call(op, "soap.diagnostics.probe", {"endpoint": endpoint})
    if not res.get("ok"):
        _raise(res)
    r = res.get("result") or {}
    el = etree.Element(f"{{{DIAG_NS}}}ProbeEndpointResponse", nsmap={"tns": DIAG_NS})
    for name, value in (("Endpoint", endpoint), ("Reachable", "true" if r.get("reachable") else "false"),
                        ("HttpStatus", r.get("http_status")), ("ContentType", r.get("content_type")),
                        ("ResponseTimeMs", r.get("response_ms")), ("Error", r.get("error_class")),
                        ("Content", r.get("body"))):
        if value is None or value == "":
            continue
        etree.SubElement(el, f"{{{DIAG_NS}}}{name}").text = _xml_text(value)
    return el


# -- MonitorService -------------------------------------------------------------------------------------------------
mon = soap_service(
    "MonitorService", MON_NS,
    documentation="Uptime checks for partner systems: check a target now and get its status, its response time and "
                  "the start of its answer. Available on the SOAP 1.1 and SOAP 1.2 bindings.")


@mon.operation(
    "CheckTarget", action=f"{MON_NS}#CheckTarget",
    input_xsd='<xsd:element name="Target" type="xsd:anyURI"/>'
              '<xsd:element name="Keyword" type="xsd:string" minOccurs="0"/>',
    output_xsd='<xsd:element name="Target" type="xsd:anyURI"/><xsd:element name="Status" type="xsd:string"/>'
               '<xsd:element name="HttpStatus" type="xsd:int" minOccurs="0"/>'
               '<xsd:element name="ResponseTimeMs" type="xsd:int" minOccurs="0"/>'
               '<xsd:element name="KeywordFound" type="xsd:boolean" minOccurs="0"/>'
               '<xsd:element name="Snippet" type="xsd:string" minOccurs="0"/>',
    documentation="Check a target now. Status is up for an HTTP 2xx or 3xx answer that contains the keyword (when "
                  "one is given); Snippet is the first 2 KB of the answer.")
def check_target(call):
    target = call.value("Target")
    if not target:
        raise Fault("Client", "Target is required.")
    params = {"target": target, "keyword": call.value("Keyword")}
    if call.version == "1.2":
        res = _call(op, "soap.monitor.check12", params)
    else:
        res = _call(baseline, "soap.monitor.check", params)
    if not res.get("ok"):
        _raise(res)
    r = res.get("result") or {}
    out = {"Target": target, "Status": r.get("status") or "down", "HttpStatus": r.get("http_status"),
           "ResponseTimeMs": r.get("response_ms")}
    if r.get("keyword_found") is not None:
        out["KeywordFound"] = bool(r.get("keyword_found"))
    out["Snippet"] = _xml_text(r.get("snippet") or "")
    return out
