"""MTOM/XOP messages (multipart/related) on the SOAP dispatcher: the root part is the envelope, its binding comes from
`start-info` (or the root's `type`), and the other parts reach the operation by Content-ID in `call.parts`."""
from __future__ import annotations

from lxml import etree

from nexalink.api.soap import SOAP11, SOAP12, local, soap_service

probe = soap_service("MtomProbeService", "urn:nexalink:mtom-probe", listed=False)


@probe.operation("Inspect", auth=False)
def inspect(call):
    include = next((el for el in call.body.iter() if local(el) == "Include"), None)
    href = include.get("href") if include is not None else ""
    part = call.parts.get(href[4:]) if href.startswith("cid:") else None
    return {"Version": call.version, "Action": call.action, "Parts": len(call.parts),
            "Data": (part or {}).get("data", b"").decode() if part else "",
            "Type": (part or {}).get("content_type", "")}


BOUNDARY = "MIMEBoundary_7f3a"


def mtom(version="1.1", parts=(("body@test", "text/html", "<p>Pallets: 12</p>"),), start="root@test"):
    ns = SOAP11 if version == "1.1" else SOAP12
    root = (f'<?xml version="1.0"?><s:Envelope xmlns:s="{ns}" xmlns:t="urn:nexalink:mtom-probe"><s:Body><t:Inspect>'
            '<t:Content><xop:Include xmlns:xop="http://www.w3.org/2004/08/xop/include" href="cid:body@test"/>'
            '</t:Content></t:Inspect></s:Body></s:Envelope>')
    info = "text/xml" if version == "1.1" else "application/soap+xml"
    out = (f"--{BOUNDARY}\r\nContent-Type: application/xop+xml; charset=UTF-8; type=\"{info}\"\r\n"
           f"Content-Transfer-Encoding: 8bit\r\nContent-ID: <{start}>\r\n\r\n{root}\r\n")
    for cid, ctype, data in parts:
        out += (f"--{BOUNDARY}\r\nContent-Type: {ctype}\r\nContent-Transfer-Encoding: binary\r\n"
                f"Content-ID: <{cid}>\r\n\r\n{data}\r\n")
    out += f"--{BOUNDARY}--\r\n"
    ctype = (f'multipart/related; type="application/xop+xml"; start="<{start}>"; start-info="{info}"; '
             f'boundary="{BOUNDARY}"')
    return out.encode(), ctype


def values(resp) -> dict:
    tree = etree.fromstring(resp.data)
    return {local(e): (e.text or "") for e in tree.iter() if isinstance(e.tag, str)}


def test_mtom_soap11_root_and_parts_reach_the_operation(client):
    body, ctype = mtom("1.1")
    resp = client.post("/soap/MtomProbeService", data=body, content_type=ctype,
                       headers={"SOAPAction": '"urn:nexalink:mtom-probe#Inspect"'})
    assert resp.status_code == 200, resp.data[:300]
    v = values(resp)
    assert (v["Version"], v["Parts"], v["Data"], v["Type"]) == ("1.1", "1", "<p>Pallets: 12</p>", "text/html")
    assert v["Action"] == "urn:nexalink:mtom-probe#Inspect"
    assert resp.content_type.startswith("text/xml")


def test_mtom_soap12_binding_from_start_info(client):
    body, ctype = mtom("1.2")
    resp = client.post("/soap/MtomProbeService", data=body, content_type=ctype)
    assert resp.status_code == 200, resp.data[:300]
    assert values(resp)["Version"] == "1.2" and resp.content_type.startswith("application/soap+xml")


def test_mtom_without_a_soap_root_is_a_client_fault(client):
    body = f"--{BOUNDARY}\r\nContent-Type: image/png\r\nContent-ID: <x@test>\r\n\r\nPNG\r\n--{BOUNDARY}--\r\n".encode()
    resp = client.post("/soap/MtomProbeService", data=body,
                       content_type=f'multipart/related; type="application/xop+xml"; boundary="{BOUNDARY}"')
    assert resp.status_code in (400, 500)
    assert "faultstring" in resp.get_data(as_text=True) or "Fault" in resp.get_data(as_text=True)


def test_plain_envelopes_have_no_parts(client):
    xml = (f'<?xml version="1.0"?><s:Envelope xmlns:s="{SOAP11}" xmlns:t="urn:nexalink:mtom-probe"><s:Body>'
           '<t:Inspect/></s:Body></s:Envelope>')
    resp = client.post("/soap/MtomProbeService", data=xml.encode(), content_type="text/xml; charset=utf-8")
    assert resp.status_code == 200 and values(resp)["Parts"] == "0"
