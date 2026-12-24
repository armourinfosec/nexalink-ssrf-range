"""NexaLink object storage: a small S3-compatible service.

* :9000 (front and corpnet): path-style ListBuckets, ListObjects(V2), GetObject, HeadObject, HeadBucket; PutObject
  only on nexalink-scratch (1 MB per object, 50 objects). SigV4 in the Authorization header or a presigned query,
  region eu-west-2, service s3, `x-amz-security-token` for session credentials. A leading `/storage` (the gateway's
  prefix) is dropped for routing only; the signature covers the path as received.
* Credentials come from the validator (`/v1/cloud/lookup`, cached briefly) and read exactly one bucket;
  nexalink-public-assets is anonymous. An authenticated GetObject or HeadObject is an `object.read` event.
* :9001 (corpnet only): `/_internal/status` and `/_internal/presign`, which signs a 15-minute URL on
  storage.nexalink.internal:9000 with storage's own internal key.
"""
from __future__ import annotations

import base64
import calendar
import email.utils
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from xml.sax.saxutils import escape

from nexalink_common import httpd
from nexalink_common.httpd import Response

from . import catalog, sigv4
from .catalog import Obj
from .kit import Events, Slots, control_app

NS = "http://s3.amazonaws.com/doc/2006-03-01/"
MAX_PUT = 1024 * 1024
MAX_SCRATCH = 50
PRESIGN_SECONDS = 900
INTERNAL_HOST = "storage.nexalink.internal:9000"
REPLICATION_SLOT = "storage.status.replication_key"


class LookupUnavailable(Exception):
    pass


def validator_lookup(url: str, token: str):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def lookup(akid: str) -> dict | None:
        req = urllib.request.Request(url.rstrip("/") + "/v1/cloud/lookup", method="POST",
                                     data=json.dumps({"access_key_id": akid}).encode(),
                                     headers={"Content-Type": "application/json", "X-Target-Token": token})
        try:
            with opener.open(req, timeout=3) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise LookupUnavailable(str(exc))
        except (OSError, ValueError) as exc:
            raise LookupUnavailable(str(exc))
    return lookup


def expiry_of(value) -> float | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S+00:00"):
        try:
            return float(calendar.timegm(time.strptime(text, fmt)))
        except ValueError:
            continue
    return 0.0          # unreadable: treated as expired


class Principal:
    def __init__(self, akid: str, bucket: str):
        self.akid, self.bucket = akid, bucket


class S3Error(Exception):
    def __init__(self, status: int, code: str, message: str, resource: str = ""):
        super().__init__(message)
        self.status, self.code, self.message, self.resource = status, code, message, resource


class State:
    def __init__(self, events: Events, slots: Slots | None = None, *, lookup=None, now=time.time,
                 cache_ttl: float = 10.0):
        self.events = events
        self.slots = slots or Slots()
        self.lookup = lookup or (lambda akid: None)
        self.now = now
        self.cache_ttl = cache_ttl
        self.lock = threading.Lock()
        self.buckets = catalog.build()
        self.cache: dict[str, tuple[float, dict | None]] = {}
        self.internal_akid = "NXIN" + secrets.token_hex(8).upper()
        self.internal_secret = secrets.token_urlsafe(30)
        self.started = time.time()

    def credentials(self, akid: str) -> dict | None:
        if akid == self.internal_akid:
            return {"secret_access_key": self.internal_secret, "session_token": "", "bucket": "*", "expires": None}
        with self.lock:
            hit = self.cache.get(akid)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        creds = self.lookup(akid)
        with self.lock:
            self.cache[akid] = (time.monotonic() + (self.cache_ttl if creds else min(self.cache_ttl, 3.0)), creds)
            if len(self.cache) > 512:
                self.cache.pop(next(iter(self.cache)))
        return creds

    def restore(self, objects: list[str]) -> list[str]:
        restored = []
        if not objects or "scratch" in objects:
            with self.lock:
                self.buckets[catalog.SCRATCH].objects.clear()
            restored.append("scratch")
        if not objects or "credentials" in objects:
            with self.lock:
                self.cache.clear()
            restored.append("credentials")
        return restored

    def body_of(self, obj: Obj) -> bytes:
        if obj.dynamic == "board-report":
            return catalog.board_report(self.slots.get(catalog.BOARD_REPORT_SLOT))
        return obj.body


# -- S3 responses -------------------------------------------------------------------------------------------------------
def request_headers() -> dict:
    rid = uuid.uuid4().hex[:16].upper()
    return {"x-amz-request-id": rid, "x-amz-id-2": base64.b64encode(uuid.uuid4().bytes * 2).decode()}


def xml_response(body: str, status: int = 200, headers: dict | None = None) -> Response:
    hdrs = request_headers()
    hdrs.update(headers or {})
    return Response(('<?xml version="1.0" encoding="UTF-8"?>\n' + body).encode(), status, hdrs, "application/xml")


def error_response(err: S3Error | sigv4.SigError, resource: str) -> Response:
    hdrs = request_headers()
    body = (f"<Error><Code>{escape(err.code)}</Code><Message>{escape(err.message)}</Message>"
            f"<Resource>{escape(getattr(err, 'resource', '') or resource)}</Resource>"
            f"<RequestId>{hdrs['x-amz-request-id']}</RequestId></Error>")
    return xml_response(body, err.status, hdrs)


def http_date(iso: str) -> str:
    return email.utils.formatdate(calendar.timegm(time.strptime(iso[:19], "%Y-%m-%dT%H:%M:%S")), usegmt=True)


def iso_now(now: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(now))


def authenticate(state: State, req) -> Principal | None:
    p = sigv4.parse(req.method, req.headers, req.query)
    if p is None:
        return None
    try:
        creds = state.credentials(p.akid)
    except LookupUnavailable:
        raise S3Error(503, "ServiceUnavailable", "Please reduce your request rate.")
    if not creds or not creds.get("secret_access_key"):
        raise S3Error(403, "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records.")
    expires = expiry_of(creds.get("expires"))
    if expires is not None and expires <= state.now():
        raise S3Error(400, "ExpiredToken", "The provided token has expired.")
    session = creds.get("session_token") or ""
    if session and not secrets.compare_digest(p.security_token.encode(), session.encode()):
        raise S3Error(400, "InvalidToken", "The provided token is malformed or otherwise invalid.")
    sigv4.verify(p, creds["secret_access_key"], req.method, req.raw_path, req.query_string, req.headers, req.body,
                 state.now())
    return Principal(p.akid, str(creds.get("bucket") or ""))


def can_read(who: Principal | None, bucket: catalog.Bucket) -> bool:
    if bucket.public:
        return True
    if who is None:
        return False
    return who.bucket in ("*", bucket.name) or bucket.writable


def split_path(path: str) -> tuple[str, str]:
    if path == "/storage" or path.startswith("/storage/"):
        path = path[len("/storage"):] or "/"
    bucket, _, key = path.lstrip("/").partition("/")
    return urllib.parse.unquote(bucket), urllib.parse.unquote(key)


def handle_s3(state: State, req) -> Response:
    bucket_name, key = split_path(req.path)
    resource = "/" + bucket_name + ("/" + key if key else "")
    try:
        who = authenticate(state, req)
        if not bucket_name:
            if req.method not in ("GET", "HEAD"):
                raise S3Error(405, "MethodNotAllowed", "The specified method is not allowed against this resource.")
            return list_buckets(state, who)
        bucket = state.buckets.get(bucket_name)
        if bucket is None:
            raise S3Error(404, "NoSuchBucket", "The specified bucket does not exist", resource)
        if req.method == "PUT" and key:
            return put_object(state, req, who, bucket, key)
        if req.method not in ("GET", "HEAD"):
            raise S3Error(403, "AccessDenied", "Access Denied", resource)
        if not can_read(who, bucket):
            raise S3Error(403, "AccessDenied", "Access Denied", resource)
        if not key:
            if req.method == "HEAD":
                return Response(b"", 200, dict(request_headers(), **{"x-amz-bucket-region": sigv4.REGION}))
            return list_objects(state, req, bucket)
        return get_object(state, req, who, bucket, key)
    except (S3Error, sigv4.SigError) as err:
        return error_response(err, resource)


def list_buckets(state: State, who: Principal | None) -> Response:
    if who is None:
        raise S3Error(403, "AccessDenied", "Access Denied", "/")
    names = sorted(state.buckets) if who.bucket == "*" else [b for b in (who.bucket,) if b in state.buckets]
    items = "".join(f"<Bucket><Name>{escape(n)}</Name><CreationDate>{state.buckets[n].created}</CreationDate></Bucket>"
                    for n in names)
    return xml_response(f'<ListAllMyBucketsResult xmlns="{NS}"><Owner><ID>6e1d0f4c2b9a8e7d</ID>'
                        f"<DisplayName>nexalink-platform</DisplayName></Owner><Buckets>{items}</Buckets>"
                        "</ListAllMyBucketsResult>")


def list_objects(state: State, req, bucket: catalog.Bucket) -> Response:
    q = req.query
    v2 = q.get("list-type") == "2"
    prefix, delimiter = q.get("prefix", ""), q.get("delimiter", "")
    try:
        max_keys = max(0, min(1000, int(q.get("max-keys", "1000"))))
    except ValueError:
        raise S3Error(400, "InvalidArgument", "max-keys must be a number")
    encode = q.get("encoding-type") == "url"
    if v2:
        token = q.get("continuation-token", "")
        try:
            after = base64.urlsafe_b64decode(token.encode()).decode() if token else q.get("start-after", "")
        except (ValueError, UnicodeDecodeError):
            raise S3Error(400, "InvalidArgument", "The continuation token provided is incorrect")
    else:
        after = q.get("marker", "")
    with state.lock:
        objects = sorted(bucket.objects.values(), key=lambda o: o.key)
    contents, prefixes, truncated, last = [], [], False, ""
    seen_prefixes = set()
    for obj in objects:
        if not obj.key.startswith(prefix) or (after and obj.key <= after):
            continue
        if after and delimiter and after.endswith(delimiter) and obj.key.startswith(after):
            continue            # the rest of a common prefix the previous page already returned
        entry_prefix = None
        if delimiter:
            rest = obj.key[len(prefix):]
            if delimiter in rest:
                entry_prefix = prefix + rest.split(delimiter, 1)[0] + delimiter
                if entry_prefix in seen_prefixes:
                    continue
        if len(contents) + len(prefixes) >= max_keys:
            truncated = True
            break
        if entry_prefix:
            seen_prefixes.add(entry_prefix)
            prefixes.append(entry_prefix)
        else:
            contents.append(obj)
        last = obj.key if not entry_prefix else entry_prefix
    enc = (lambda k: urllib.parse.quote(k, safe="/")) if encode else (lambda k: k)
    parts = [f'<ListBucketResult xmlns="{NS}"><Name>{escape(bucket.name)}</Name><Prefix>{escape(enc(prefix))}</Prefix>']
    if v2:
        parts.append(f"<KeyCount>{len(contents) + len(prefixes)}</KeyCount>")
        if q.get("continuation-token"):
            parts.append(f"<ContinuationToken>{escape(q['continuation-token'])}</ContinuationToken>")
        if q.get("start-after"):
            parts.append(f"<StartAfter>{escape(enc(q['start-after']))}</StartAfter>")
    else:
        parts.append(f"<Marker>{escape(enc(after))}</Marker>")
    parts.append(f"<MaxKeys>{max_keys}</MaxKeys>")
    if delimiter:
        parts.append(f"<Delimiter>{escape(enc(delimiter))}</Delimiter>")
    if encode:
        parts.append("<EncodingType>url</EncodingType>")
    parts.append(f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>")
    if truncated and v2:
        parts.append("<NextContinuationToken>" + base64.urlsafe_b64encode(last.encode()).decode()
                     + "</NextContinuationToken>")
    elif truncated and delimiter:
        parts.append(f"<NextMarker>{escape(enc(last))}</NextMarker>")
    for obj in contents:
        body = state.body_of(obj)
        etag = Obj(obj.key, obj.modified, body).etag
        parts.append(f"<Contents><Key>{escape(enc(obj.key))}</Key><LastModified>{obj.modified}</LastModified>"
                     f"<ETag>{escape(etag)}</ETag><Size>{len(body)}</Size><StorageClass>STANDARD</StorageClass>"
                     "</Contents>")
    parts += [f"<CommonPrefixes><Prefix>{escape(enc(p))}</Prefix></CommonPrefixes>" for p in prefixes]
    parts.append("</ListBucketResult>")
    return xml_response("".join(parts))


def get_object(state: State, req, who: Principal | None, bucket: catalog.Bucket, key: str) -> Response:
    with state.lock:
        obj = bucket.objects.get(key)
    if obj is None:
        raise S3Error(404, "NoSuchKey", "The specified key does not exist.", f"/{bucket.name}/{key}")
    body = state.body_of(obj)
    if who is not None:
        state.events.emit("object.read", f"{bucket.name}/{key}", req,
                          {"access_key_id": who.akid, "bucket": bucket.name, "key": key, "method": req.method})
    headers = dict(request_headers(), **{"ETag": Obj(key, obj.modified, body).etag,
                                         "Last-Modified": http_date(obj.modified), "Accept-Ranges": "bytes"})
    return Response(body, 200, headers, obj.content_type)


def put_object(state: State, req, who: Principal | None, bucket: catalog.Bucket, key: str) -> Response:
    resource = f"/{bucket.name}/{key}"
    if who is None or not bucket.writable:
        raise S3Error(403, "AccessDenied", "Access Denied", resource)
    if len(key.encode()) > 1024:
        raise S3Error(400, "KeyTooLongError", "Your key is too long", resource)
    if len(req.body) > MAX_PUT:
        raise S3Error(400, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size (1 MB)", resource)
    with state.lock:
        if key not in bucket.objects and len(bucket.objects) >= MAX_SCRATCH:
            raise S3Error(403, "AccessDenied", f"The bucket already holds {MAX_SCRATCH} objects", resource)
        obj = Obj(key, iso_now(state.now()), bytes(req.body),
                  req.header("Content-Type") or "application/octet-stream")
        bucket.objects[key] = obj
    return Response(b"", 200, dict(request_headers(), ETag=obj.etag))


def build_s3(state: State) -> httpd.App:
    app = httpd.App("storage-s3", "AmazonS3")
    app.fallback = lambda req: handle_s3(state, req)
    return app


# -- :9001 internal endpoint --------------------------------------------------------------------------------------------
def build_internal(state: State) -> httpd.App:
    app = httpd.App("storage-internal", "nexalink-storage/2.6.0")

    @app.route("GET,HEAD", r"/_internal/healthz")
    def health(req):
        return {"ok": True}

    @app.route("GET,HEAD", r"/_internal/status")
    def status(req):
        with state.lock:
            count = sum(len(b.objects) for b in state.buckets.values())
        return {"service": "nexalink-storage", "version": "2.6.0", "region": sigv4.REGION,
                "replication": {"target": "eu-west-1", "state": "in_sync", "lag_seconds": 2,
                                "replication_key": state.slots.get(REPLICATION_SLOT)},
                "buckets": len(state.buckets), "objects": count, "uptime_seconds": int(time.time() - state.started),
                "endpoints": {"s3": INTERNAL_HOST, "internal": "storage.nexalink.internal:9001"}}

    @app.route("GET,HEAD", r"/_internal/presign")
    def presign(req):
        bucket, key = req.query.get("bucket", ""), req.query.get("key", "")
        if not bucket or not key:
            return httpd.json_response({"error": "bucket and key are required"}, 400)
        if bucket not in state.buckets:
            return httpd.json_response({"error": "NoSuchBucket"}, 404)
        path = "/" + sigv4.uri_encode(bucket) + "/" + sigv4.uri_encode(key, keep_slash=True)
        url = sigv4.presign(state.internal_akid, state.internal_secret, INTERNAL_HOST, path, PRESIGN_SECONDS,
                            state.now())
        return {"url": url, "expires_in": PRESIGN_SECONDS}

    return app


def build_control(state: State, key: str) -> httpd.App:
    def info():
        with state.lock:
            scratch = len(state.buckets[catalog.SCRATCH].objects)
        return {"objects": ["scratch", "credentials"],
                "listeners": ["front:9000", "corpnet:9000", "corpnet:9001", "control:7200"],
                "buckets": sorted(state.buckets), "scratch_objects": scratch}
    return control_app("storage", state.slots, key, on_reset=state.restore, info=info)
