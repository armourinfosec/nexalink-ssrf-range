"""LegacyDirectoryService (SOAP, kept for older partner integrations; linked from Admin → Integration health):
the office-network endpoint directory. ListEntries lists it; LookupEndpoint checks that endpoints answer (the
connectors service makes the connections).
"""
from __future__ import annotations

import os

from ..api.soap import Fault, soap_service
from ..rpc import BUSY, RpcError, op

WORKER = "connectors"
NS = "urn:nexalink:directory"
CORP = os.environ.get("CORP_NET", "172.31.93")
MAX_ENDPOINTS = 32

DOCUMENTATION = (
    f"NexaLink office network directory, v1 (legacy). Lists the integration endpoints on the office network "
    f"({CORP}.0/24) and checks that an endpoint answers. Pending: the finance backoffice host (board pack exports on "
    f"its 11000-range port, GET /exports/run?board=<quarter>, for example 2026-q4) is not yet in the directory; "
    f"finance IT will add it after the Q4 board pack.")

ENTRIES = [
    ("admin.nexalink.internal", f"{CORP}.20", 80, "Ops Console"),
    ("config.nexalink.internal", f"{CORP}.30", 80, "Configuration service"),
    ("wiki.nexalink.internal", f"{CORP}.30", 80, "Engineering wiki"),
    ("ci.nexalink.internal", f"{CORP}.30", 8080, "Build server"),
    ("metrics.nexalink.internal", f"{CORP}.30", 0, "Metrics agent (port per workspace)"),
    ("metadata", f"{CORP}.40", 80, "Instance metadata relay"),
    ("storage.nexalink.internal", f"{CORP}.50", 9000, "Object storage"),
    ("cache.nexalink.internal", f"{CORP}.60", 6379, "Cache"),
    ("previews", f"{CORP}.101", 0, "Link preview workers"),
    ("hooks", f"{CORP}.102", 0, "Webhook delivery workers"),
    ("imports", f"{CORP}.103", 0, "Data import workers"),
    ("feeds", f"{CORP}.104", 0, "Feed workers"),
    ("connectors", f"{CORP}.105", 0, "Connector workers"),
    ("media", f"{CORP}.106", 0, "Media workers"),
    ("exports", f"{CORP}.107", 0, "Export renderers"),
]

FAULTS = {
    "Client.Unreachable": "The endpoint could not be reached.",
    "Client.ConnectionRefused": "The endpoint refused the connection.",
    "Client.InvalidEndpoint": "The endpoint is not a valid http:// address.",
    "Server.Timeout": "The endpoint did not answer in time.",
    "Server.InvalidResponse": "The endpoint did not answer with HTTP.",
}

svc = soap_service("LegacyDirectoryService", NS, documentation=DOCUMENTATION, listed=False)


@svc.operation("ListEntries", action=f"{NS}#ListEntries", input_xsd="",
               output_xsd='<xsd:element name="Entry" minOccurs="0" maxOccurs="unbounded"><xsd:complexType>'
                          '<xsd:sequence><xsd:element name="Name" type="xsd:string"/>'
                          '<xsd:element name="Address" type="xsd:string"/><xsd:element name="Port" type="xsd:int"/>'
                          '<xsd:element name="Service" type="xsd:string"/></xsd:sequence></xsd:complexType>'
                          '</xsd:element>',
               documentation="Lists the directory's entries.")
def list_entries(_call):
    return {"Entry": [{"Name": n, "Address": a, "Port": p, "Service": s} for n, a, p, s in ENTRIES]}


@svc.operation("LookupEndpoint", action=f"{NS}#LookupEndpoint",
               input_xsd=f'<xsd:element name="Endpoint" type="xsd:anyURI" maxOccurs="{MAX_ENDPOINTS}"/>',
               output_xsd='<xsd:element name="Status" type="xsd:string" minOccurs="0"/>'
                          '<xsd:element name="Result" minOccurs="0" maxOccurs="unbounded"><xsd:complexType>'
                          '<xsd:sequence><xsd:element name="Endpoint" type="xsd:anyURI"/>'
                          '<xsd:element name="Status" type="xsd:string"/></xsd:sequence></xsd:complexType>'
                          '</xsd:element>',
               documentation="Checks that an endpoint answers: Status OK, or a fault naming the failure "
                             "(Client.Unreachable, Client.ConnectionRefused, Server.Timeout, Server.InvalidResponse). "
                             f"Repeat Endpoint (up to {MAX_ENDPOINTS}) to check several; each Result then carries its "
                             "own status.")
def lookup_endpoint(call):
    endpoints = [e for e in call.values("Endpoint") if e]
    if not endpoints:
        raise Fault("Client", "Give an Endpoint to look up.")
    if len(endpoints) > MAX_ENDPOINTS:
        raise Fault("Client", f"At most {MAX_ENDPOINTS} endpoints per call.")
    try:
        res = op(WORKER, "soap.directory.lookup", {"endpoints": endpoints})
    except RpcError as exc:
        raise Fault("Server", exc.message) from None
    if not res.get("ok"):
        if res.get("error_kind") == "invalid":
            raise Fault("Client", res.get("error") or "The request is not valid.")
        raise Fault("Server", res.get("error") or BUSY)
    results = (res.get("result") or {}).get("results") or []
    if len(endpoints) == 1 and results:
        status = results[0].get("status")
        if status == "OK":
            return {"Status": "OK"}
        raise Fault(status if status in FAULTS else "Server", FAULTS.get(status, "The endpoint check failed."))
    return {"Result": [{"Endpoint": r.get("endpoint"), "Status": r.get("status")} for r in results]}
