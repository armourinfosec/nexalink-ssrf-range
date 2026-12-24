"""The SOAP MediaService (/soap/MediaService): ImportImage, FetchRemote, the asynchronous ImportFromUrl (its result
goes to the caller's WS-Addressing ReplyTo) and GetImportStatus. The media service does the fetching."""
from __future__ import annotations

import re
import secrets
import threading

from flask import current_app

from .. import auth, db, modes, rpc
from ..api.soap import Fault, SoapReply, soap_service
from ..views._util import now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS media_soap_imports (
    id TEXT PRIMARY KEY, workspace_id INTEGER NOT NULL, user_id INTEGER NOT NULL, source_url TEXT NOT NULL,
    reply_to TEXT DEFAULT '', message_id TEXT DEFAULT '', status TEXT NOT NULL, content_type TEXT DEFAULT '',
    size INTEGER DEFAULT 0, reason TEXT DEFAULT '', delivered INTEGER DEFAULT 0, created_at TEXT NOT NULL,
    finished_at TEXT);
"""
DATASETS = {"media_soap": ["media_soap_imports"]}

NS = "urn:nexalink:media"
RAW_FILTER_MODE = "soap.media.rawfilter"
# ImportImage: words the request may not contain (an old guard against internal addresses).
IMPORT_DENY = ("169.254", "localhost", "internal")
# FetchRemote: the stricter rule set of the partner gateway, applied to the body as it arrived.
REMOTE_DENY = ("&#", "<![cdata[", "localhost", "169.254", "internal", "0x", "[", "@", "\\", "%")
_BODY = re.compile(rb"<(?:[\w.-]+:)?Body\b.*?</(?:[\w.-]+:)?Body\s*>", re.S | re.I)
FAULT_CODES = {"invalid": "Client.Validation", "unsupported": "Client.UnsupportedMedia", "refused": "Client.Fetch",
               "network": "Server.Fetch", "upstream": "Server.Fetch"}


def seed(conn, dataset):
    """No imports in the seed data."""


svc = soap_service("MediaService", NS, documentation="Images and remote files for the media library: import an "
                   "image, fetch a remote file, or import asynchronously with the result sent to your WS-Addressing "
                   "ReplyTo endpoint.")


def _raw_body(call) -> str:
    m = _BODY.search(call.raw or b"")
    return (m.group(0) if m else (call.raw or b"")).decode("utf-8", "replace").lower()


def _source(call) -> str:
    url = call.value("SourceUrl")
    if not url:
        raise Fault("Client.Validation", "SourceUrl is required.")
    if len(url) > 2048:
        raise Fault("Client.Validation", "SourceUrl is too long.")
    return url


def _run(operation: str, params: dict) -> dict:
    try:
        reply = rpc.op("media", operation, params)
    except rpc.RpcError as exc:
        raise Fault("Server", exc.message) from None
    if not reply.get("ok"):
        kind = reply.get("error_kind") or "error"
        raise Fault(FAULT_CODES.get(kind, "Server"), reply.get("error") or "We couldn't fetch that URL.")
    return reply.get("result") or {}


@svc.operation("ImportImage", input_xsd='<xsd:element name="SourceUrl" type="xsd:anyURI"/>',
               output_xsd='<xsd:element name="ImageId" type="xsd:string"/><xsd:element name="ContentType" '
                          'type="xsd:string"/><xsd:element name="Size" type="xsd:int"/>',
               documentation="Import an image from a URL into the media library.")
def import_image(call):
    url = _source(call)
    if modes.mode(RAW_FILTER_MODE) == "vulnerable":
        raw = _raw_body(call)
        if any(word in raw for word in IMPORT_DENY):
            raise Fault("Client.Validation", "SourceUrl points to an address that is not allowed.")
    result = _run("soap.media.import_image", {"url": url})
    return {"ImageId": "img-" + (result.get("sha256") or "")[:12], "ContentType": result.get("content_type", ""),
            "Size": str(result.get("bytes", 0))}


@svc.operation("FetchRemote", input_xsd='<xsd:element name="SourceUrl" type="xsd:anyURI"/>',
               output_xsd='<xsd:element name="ContentType" type="xsd:string"/><xsd:element name="Size" '
                          'type="xsd:int"/><xsd:element name="Content" type="xsd:base64Binary"/>',
               documentation="Fetch a remote file (fonts, overlays, documents) for the media library.")
def fetch_remote(call):
    url = _source(call)
    raw = _raw_body(call)
    if any(rule in raw for rule in REMOTE_DENY):
        raise Fault("Client.Validation", "The request contains characters or addresses that are not allowed.")
    result = _run("soap.media.fetch_remote", {"url": url})
    return {"ContentType": result.get("content_type", ""), "Size": str(result.get("bytes", 0)),
            "Content": result.get("content_b64", "")}


def _registered_endpoints(workspace_id: int) -> list[str]:
    return [r["url"] for r in db.query("SELECT url FROM webhooks WHERE workspace_id = ? AND active = 1 AND "
                                       "verified_at IS NOT NULL ORDER BY id", (workspace_id,))]


def _finish(app, import_id: str, params: dict, actor: dict) -> None:
    with app.app_context():
        try:
            reply = rpc.op("media", "soap.media.import_async", params, trigger="background", actor=actor,
                           timeout=30)
        except rpc.RpcError as exc:
            reply = {"ok": False, "error": exc.message}
        if reply.get("ok"):
            r = reply.get("result") or {}
            row = (r.get("status") or "completed", r.get("content_type") or "", int(r.get("bytes") or 0),
                   r.get("reason") or "", 1 if r.get("delivered") else 0)
        else:
            row = ("failed", "", 0, reply.get("error") or "The import failed.", 0)
        db.execute("UPDATE media_soap_imports SET status = ?, content_type = ?, size = ?, reason = ?, delivered = ?, "
                   "finished_at = ? WHERE id = ?", (*row, now_iso(), import_id))


@svc.operation("ImportFromUrl", input_xsd='<xsd:element name="SourceUrl" type="xsd:anyURI"/>',
               output_xsd='<xsd:element name="ImportId" type="xsd:string"/><xsd:element name="Status" '
                          'type="xsd:string"/>',
               documentation="Import asynchronously. The call is acknowledged at once; the result "
                             "(ImportFromUrlResult) is sent to the wsa:ReplyTo address, or kept for GetImportStatus "
                             "when there is none.")
def import_from_url(call):
    url = _source(call)
    import_id = "imp-" + secrets.token_hex(6)
    reply_to = (call.wsa.get("ReplyTo") or "").strip()[:2048]
    message_id = (call.wsa.get("MessageID") or "").strip()[:200]
    db.execute("INSERT INTO media_soap_imports (id, workspace_id, user_id, source_url, reply_to, message_id, status, "
               "created_at) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?)",
               (import_id, call.workspace["id"], call.user["id"], url, reply_to, message_id, now_iso()))
    params = {"url": url, "reply_to": reply_to, "message_id": message_id, "import_id": import_id,
              "registered_endpoints": _registered_endpoints(call.workspace["id"])}
    threading.Thread(target=_finish, args=(current_app._get_current_object(), import_id, params, auth.actor()),
                     name=f"media-import-{import_id}", daemon=True).start()
    return SoapReply({"ImportId": import_id, "Status": "queued"}, status=202)


@svc.operation("GetImportStatus", input_xsd='<xsd:element name="ImportId" type="xsd:string"/>',
               output_xsd='<xsd:element name="ImportId" type="xsd:string"/><xsd:element name="Status" '
                          'type="xsd:string"/><xsd:element name="ContentType" type="xsd:string"/><xsd:element '
                          'name="Size" type="xsd:int"/><xsd:element name="Reason" type="xsd:string"/>',
               documentation="The state of an ImportFromUrl call.")
def import_status(call):
    import_id = call.value("ImportId")
    row = db.one("SELECT * FROM media_soap_imports WHERE id = ? AND workspace_id = ?", (import_id, call.workspace["id"]))
    if row is None:
        raise Fault("Client.NotFound", "No import with that ImportId.")
    return {"ImportId": row["id"], "Status": row["status"], "ContentType": row["content_type"] or "",
            "Size": str(row["size"] or 0), "Reason": row["reason"] or "",
            "Delivered": "true" if row["delivered"] else "false"}
