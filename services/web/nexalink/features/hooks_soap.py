"""SOAP: NotificationService (partner systems subscribe to events and post notifications, with WS-Addressing replies
and faults) and HookService (the legacy partner endpoint probe, listed under Admin → Integrations health)."""
from __future__ import annotations

import uuid

from flask import g
from lxml import etree

from .. import db
from ..api.soap import ENV_NS, WSA, Fault, SoapReply, _to_xml, fault_element, soap_service
from ..auth import has_role
from ..views._util import now_iso
from .hooks_common import call, error_of, event_list, host_of, trusted_host, verified_endpoints

ANONYMOUS = ("http://www.w3.org/2005/08/addressing/anonymous",
             "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous")
NONE = "http://www.w3.org/2005/08/addressing/none"
FAULT_ACTION = "http://www.w3.org/2005/08/addressing/fault"
SEVERITIES = ("info", "warning", "critical")

notifications = soap_service(
    "NotificationService", "urn:nexalink:notifications",
    documentation="Partner systems subscribe endpoints to workspace events and post notifications to the workspace's "
                  "chat channels. WS-Addressing is supported: wsa:ReplyTo receives the response and wsa:FaultTo "
                  "receives faults; without them both come back in the HTTP response.")


def _anonymous(address: str) -> bool:
    return not address or address in ANONYMOUS


def _envelope(soap_call, to: str, action: str, child) -> str:
    """A complete message for a WS-Addressing destination: wsa:To, wsa:Action, wsa:MessageID, wsa:RelatesTo."""
    ns = ENV_NS[soap_call.version]
    prefix = "soap" if soap_call.version == "1.1" else "env"
    env = etree.Element(f"{{{ns}}}Envelope", nsmap={prefix: ns, "wsa": WSA})
    header = etree.SubElement(env, f"{{{ns}}}Header")
    for name, text in (("To", to), ("Action", action), ("MessageID", f"urn:uuid:{uuid.uuid4()}"),
                       ("RelatesTo", soap_call.wsa.get("MessageID") or "")):
        if text:
            etree.SubElement(header, f"{{{WSA}}}{name}").text = text
    etree.SubElement(env, f"{{{ns}}}Body").append(child)
    return etree.tostring(env, xml_declaration=True, encoding="utf-8").decode()


def _response_element(soap_call, values: dict):
    tns = notifications.namespace
    el = etree.Element(f"{{{tns}}}{soap_call.operation.name}Response", nsmap={"tns": tns})
    for k, v in values.items():
        _to_xml(el, tns, k, v)
    return el


def _send_fault(soap_call, fault: Fault):
    """SOAP 1.2 sender faults go to wsa:FaultTo when the message names one; everything else is answered here."""
    fault_to = soap_call.wsa.get("FaultTo", "")
    sender = fault.code.split(".")[0] in ("Client", "Sender")
    if soap_call.version != "1.2" or not sender or _anonymous(fault_to) or fault_to == NONE:
        raise fault
    xml = _envelope(soap_call, fault_to, FAULT_ACTION,
                    fault_element(soap_call.version, fault.code, fault.string, fault.detail))
    res = call("op", "soap.notification.fault", {"address": fault_to, "xml": xml, "version": soap_call.version,
                                                 "registered": verified_endpoints(g.workspace["id"])}, trigger="api")
    if not res.get("ok"):
        raise fault
    return SoapReply(None, status=202)


@notifications.operation(
    "Subscribe", action="urn:nexalink:notifications#Subscribe",
    input_xsd='<xsd:element name="Endpoint" type="xsd:anyURI"/>'
              '<xsd:element name="Event" type="xsd:string" minOccurs="0" maxOccurs="6"/>',
    output_xsd='<xsd:element name="SubscriptionId" type="xsd:string"/><xsd:element name="Status" type="xsd:string"/>'
               '<xsd:element name="Event" type="xsd:string" maxOccurs="6"/>',
    documentation="Subscribe a partner endpoint to workspace events. With wsa:ReplyTo the SubscribeResponse is "
                  "delivered to that address and the HTTP response is 202 Accepted.")
def subscribe(soap_call):
    endpoint = soap_call.value("Endpoint")
    if not endpoint.lower().startswith(("http://", "https://")) or len(endpoint) > 2048:
        raise Fault("Sender.InvalidEndpoint", "Endpoint must be an http or https URL.")
    chosen = event_list(soap_call.values("Event")) or ["link.created"]
    sub_id = db.execute("INSERT INTO partner_subscriptions (workspace_id, endpoint, events, created_by, created_at) "
                        "VALUES (?, ?, ?, ?, ?)", (g.workspace["id"], endpoint, ",".join(chosen), g.user["id"],
                                                   now_iso()))
    values = {"SubscriptionId": f"sub_{sub_id:06d}", "Status": "active", "Event": chosen}
    reply_to = soap_call.wsa.get("ReplyTo", "")
    if _anonymous(reply_to):
        return values
    if reply_to == NONE:
        return SoapReply(None, status=202)
    xml = _envelope(soap_call, reply_to, soap_call.operation.action + "Response", _response_element(soap_call, values))
    res = call("op", "soap.notification.subscribe", {"address": reply_to, "xml": xml, "version": soap_call.version,
                                                     "registered": verified_endpoints(g.workspace["id"])},
               trigger="api")
    if not res.get("ok"):
        raise Fault("Receiver.ReplyFailed", "The response could not be delivered to wsa:ReplyTo.")
    return SoapReply(None, status=202)


@notifications.operation(
    "Notify", action="urn:nexalink:notifications#Notify",
    input_xsd='<xsd:element name="Channel" type="xsd:string"/><xsd:element name="Severity" type="xsd:string"/>'
              '<xsd:element name="Message" type="xsd:string"/>',
    output_xsd='<xsd:element name="NotificationId" type="xsd:string"/><xsd:element name="Status" type="xsd:string"/>',
    documentation="Post a notification to one of the workspace's chat channels. Severity is info, warning or "
                  "critical. wsa:ReplyTo must be an endpoint on one of the workspace's partner domains.")
def notify(soap_call):
    try:
        reply_to = soap_call.wsa.get("ReplyTo", "")
        if not _anonymous(reply_to) and reply_to != NONE and not trusted_host(g.workspace["id"], host_of(reply_to)):
            raise Fault("Sender.InvalidReplyTo", "wsa:ReplyTo must be an endpoint on one of the workspace's partner "
                                                 "domains.")
        channel = soap_call.value("Channel")
        names = [r["name"] for r in db.query("SELECT name FROM notification_channels WHERE workspace_id = ?",
                                             (g.workspace["id"],))]
        if channel not in names:
            raise Fault("Sender.UnknownChannel", "Unknown channel.", detail={"Channels": ", ".join(names)})
        severity = soap_call.value("Severity").lower()
        if severity not in SEVERITIES:
            raise Fault("Sender.InvalidSeverity", "Severity must be info, warning or critical.")
        message = soap_call.value("Message")
        if not 1 <= len(message) <= 2000:
            raise Fault("Sender.InvalidMessage", "Message must be 1 to 2000 characters.")
    except Fault as fault:
        return _send_fault(soap_call, fault)
    values = {"NotificationId": "ntf_" + uuid.uuid4().hex[:12], "Status": "queued"}
    if _anonymous(reply_to):
        return values
    if reply_to == NONE:
        return SoapReply(None, status=202)
    xml = _envelope(soap_call, reply_to, soap_call.operation.action + "Response", _response_element(soap_call, values))
    res = call("baseline", "soap.notification.reply", {"address": reply_to, "xml": xml, "version": soap_call.version},
               trigger="api")
    if not res.get("ok"):
        raise Fault("Receiver.ReplyFailed", "The response could not be delivered to wsa:ReplyTo.")
    return SoapReply(None, status=202)


# -- HookService (legacy) ---------------------------------------------------------------------------------------------
hooks_legacy = soap_service(
    "HookService", "urn:nexalink:hooks:diagnostics", listed=False,
    documentation="Partner endpoint diagnostics, kept for integrations built before the Webhooks API.")


@hooks_legacy.operation(
    "Probe", action="urn:nexalink:hooks:diagnostics#Probe", bindings=("1.2",),
    input_xsd='<xsd:element name="Url" type="xsd:anyURI"/>'
              '<xsd:element name="Method" type="xsd:string" minOccurs="0"/>'
              '<xsd:element name="Header" minOccurs="0" maxOccurs="20"><xsd:complexType><xsd:sequence>'
              '<xsd:element name="Name" type="xsd:string"/><xsd:element name="Value" type="xsd:string"/>'
              '</xsd:sequence></xsd:complexType></xsd:element>',
    output_xsd='<xsd:element name="StatusCode" type="xsd:int"/><xsd:element name="ContentType" type="xsd:string"/>'
               '<xsd:element name="Body" type="xsd:string"/><xsd:element name="ElapsedMs" type="xsd:int"/>',
    documentation="Send one request to a partner endpoint (method and headers as given) and report its answer. "
                  "Endpoints on internal addresses are not probed.")
def probe(soap_call):
    if not has_role("owner", "admin"):
        raise Fault("Sender.NotAuthorized", "Only workspace owners and admins can probe endpoints.")
    url = soap_call.value("Url")
    if not url:
        raise Fault("Sender.InvalidUrl", "Url is required.")
    headers = {}
    for el in soap_call.findall("Header"):
        name = soap_call.value("Name", root=el)
        if name:
            headers[name] = soap_call.value("Value", root=el)
    res = call("op", "soap.hook.probe", {"url": url, "method": soap_call.value("Method", "GET") or "GET",
                                         "headers": headers}, trigger="api")
    if not res.get("ok"):
        if res.get("error_kind") == "status":
            raise Fault("Receiver.EndpointStatus", error_of(res),
                        detail={"StatusCode": (res.get("detail") or {}).get("status", "")})
        raise Fault("Sender.ProbeFailed", error_of(res))
    r = res["result"]
    return {"StatusCode": r.get("status"), "ContentType": r.get("content_type", ""), "Body": r.get("body", ""),
            "ElapsedMs": r.get("elapsed_ms", 0)}
