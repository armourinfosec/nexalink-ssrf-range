"""AWS Signature Version 4 for S3 (stdlib only): verification of the Authorization header and of presigned query
strings, and presigning. The canonical request uses the path and Host exactly as received."""
from __future__ import annotations

import calendar
import hashlib
import hmac
import re
import time
import urllib.parse

ALGORITHM = "AWS4-HMAC-SHA256"
REGION = "eu-west-2"
SERVICE = "s3"
UNSIGNED = "UNSIGNED-PAYLOAD"
SKEW = 15 * 60
MAX_PRESIGN = 7 * 24 * 3600
_AUTH_RE = re.compile(r"^AWS4-HMAC-SHA256\s+(.*)$", re.S)


class SigError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def uri_encode(value: str, keep_slash: bool = False) -> str:
    return urllib.parse.quote(value, safe="-_.~" + ("/" if keep_slash else ""))


def amz_time(value: str) -> int:
    try:
        return calendar.timegm(time.strptime(value, "%Y%m%dT%H%M%SZ"))
    except (ValueError, TypeError):
        raise SigError(403, "AccessDenied", "X-Amz-Date must be in the ISO 8601 basic format")


def signing_key(secret: str, date: str, region: str = REGION, service: str = SERVICE) -> bytes:
    key = hmac.new(("AWS4" + secret).encode(), date.encode(), hashlib.sha256).digest()
    for part in (region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return key


def canonical_query(raw_query: str, drop: str | None = None) -> str:
    pairs = []
    for part in raw_query.split("&") if raw_query else []:
        if not part:
            continue
        name, _, value = part.partition("=")
        name, value = urllib.parse.unquote(name), urllib.parse.unquote(value)
        if drop and name == drop:
            continue
        pairs.append((uri_encode(name), uri_encode(value)))
    return "&".join(f"{k}={v}" for k, v in sorted(pairs))


def header_value(headers, name: str) -> str:
    values = headers.get_all(name) if hasattr(headers, "get_all") else [headers.get(name)]
    values = [v for v in (values or []) if v is not None]
    return ",".join(re.sub(r"\s+", " ", v.strip()) for v in values)


def canonical_paths(raw_path: str) -> list[str]:
    """The path as received, and the S3-style encoding of it (clients differ in how they encode keys)."""
    path = raw_path.split("?", 1)[0] or "/"
    encoded = uri_encode(urllib.parse.unquote(path), keep_slash=True)
    return [path] if encoded == path else [path, encoded]


def string_to_sign(method: str, path: str, query: str, headers, signed: list[str], payload: str, amzdate: str,
                   scope: str) -> str:
    canon_headers = "".join(f"{h}:{header_value(headers, h)}\n" for h in signed)
    creq = "\n".join([method, path, query, canon_headers, ";".join(signed), payload])
    return "\n".join([ALGORITHM, amzdate, scope, hashlib.sha256(creq.encode()).hexdigest()])


def parse_credential(credential: str) -> tuple[str, str, str, str]:
    parts = credential.split("/")
    if len(parts) != 5 or parts[4] != "aws4_request":
        raise SigError(400, "AuthorizationHeaderMalformed", "the Credential is malformed")
    akid, date, region, service, _ = parts
    if region != REGION:
        raise SigError(400, "AuthorizationHeaderMalformed",
                       f"the region '{region}' is wrong; expecting '{REGION}'")
    if service != SERVICE:
        raise SigError(400, "AuthorizationHeaderMalformed", "the service must be s3")
    return akid, date, region, service


class Parsed:
    """What a request claims: access key, date, scope, signed headers, signature and whether it is presigned."""

    def __init__(self, akid, date, amzdate, signed, signature, presigned, expires=0, security_token=""):
        self.akid, self.date, self.amzdate = akid, date, amzdate
        self.signed, self.signature, self.presigned = signed, signature, presigned
        self.expires, self.security_token = expires, security_token

    @property
    def scope(self) -> str:
        return f"{self.date}/{REGION}/{SERVICE}/aws4_request"


def parse(method: str, headers, query: dict) -> Parsed | None:
    """None for an anonymous request; SigError for a malformed one."""
    auth = headers.get("Authorization")
    if auth:
        m = _AUTH_RE.match(auth.strip())
        if not m:
            raise SigError(400, "InvalidArgument", "only AWS4-HMAC-SHA256 authorization is supported")
        fields = {}
        for item in m.group(1).split(","):
            k, _, v = item.strip().partition("=")
            fields[k.strip()] = v.strip()
        if not {"Credential", "SignedHeaders", "Signature"} <= fields.keys():
            raise SigError(400, "AuthorizationHeaderMalformed", "Credential, SignedHeaders and Signature are required")
        akid, date, _r, _s = parse_credential(fields["Credential"])
        amzdate = headers.get("x-amz-date") or ""
        if not amzdate:
            raise SigError(403, "AccessDenied", "x-amz-date is required")
        signed = fields["SignedHeaders"].lower().split(";")
        return Parsed(akid, date, amzdate, signed, fields["Signature"].lower(), False,
                      security_token=headers.get("x-amz-security-token") or "")
    if "X-Amz-Signature" in query or "X-Amz-Credential" in query:
        missing = [k for k in ("X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-SignedHeaders",
                               "X-Amz-Signature", "X-Amz-Expires") if k not in query]
        if missing:
            raise SigError(400, "AuthorizationQueryParametersError", "missing " + ", ".join(missing))
        if query["X-Amz-Algorithm"] != ALGORITHM:
            raise SigError(400, "AuthorizationQueryParametersError", "X-Amz-Algorithm must be AWS4-HMAC-SHA256")
        akid, date, _r, _s = parse_credential(query["X-Amz-Credential"])
        try:
            expires = int(query["X-Amz-Expires"])
        except ValueError:
            raise SigError(400, "AuthorizationQueryParametersError", "X-Amz-Expires must be a number")
        if not 1 <= expires <= MAX_PRESIGN:
            raise SigError(400, "AuthorizationQueryParametersError", "X-Amz-Expires must be 1 to 604800 seconds")
        return Parsed(akid, date, query["X-Amz-Date"], query["X-Amz-SignedHeaders"].lower().split(";"),
                      query["X-Amz-Signature"].lower(), True, expires,
                      query.get("X-Amz-Security-Token", "") or headers.get("x-amz-security-token") or "")
    return None


def verify(p: Parsed, secret: str, method: str, raw_path: str, raw_query: str, headers, body: bytes,
           now: float) -> None:
    """Raise SigError unless the signature, the date and the payload hash are right."""
    signed_at = amz_time(p.amzdate)
    if p.amzdate[:8] != p.date:
        raise SigError(403, "SignatureDoesNotMatch", "the credential date does not match X-Amz-Date")
    if p.presigned:
        if now > signed_at + p.expires:
            raise SigError(403, "AccessDenied", "Request has expired")
        if signed_at > now + SKEW:
            raise SigError(403, "AccessDenied", "Request is not valid yet")
        payload = headers.get("x-amz-content-sha256") or UNSIGNED
        query = canonical_query(raw_query, drop="X-Amz-Signature")
    else:
        if abs(now - signed_at) > SKEW:
            raise SigError(403, "RequestTimeTooSkewed",
                           "The difference between the request time and the current time is too large.")
        payload = headers.get("x-amz-content-sha256") or hashlib.sha256(body).hexdigest()
        query = canonical_query(raw_query)
    if "host" not in p.signed:
        raise SigError(403, "SignatureDoesNotMatch", "the host header must be signed")
    if payload.startswith("STREAMING-"):
        raise SigError(501, "NotImplemented", "streaming uploads are not supported; send the payload in one piece")
    if payload != UNSIGNED and re.fullmatch(r"[0-9a-f]{64}", payload):
        if hashlib.sha256(body).hexdigest() != payload:
            raise SigError(400, "XAmzContentSHA256Mismatch",
                           "The provided 'x-amz-content-sha256' header does not match what was computed.")
    elif payload != UNSIGNED:
        raise SigError(400, "InvalidArgument", "x-amz-content-sha256 must be a SHA-256 hash or UNSIGNED-PAYLOAD")
    key = signing_key(secret, p.date)
    for path in canonical_paths(raw_path):
        sts = string_to_sign(method, path, query, headers, p.signed, payload, p.amzdate, p.scope)
        expected = hmac.new(key, sts.encode(), hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected, p.signature):
            return
    raise SigError(403, "SignatureDoesNotMatch",
                   "The request signature we calculated does not match the signature you provided.")


def presign(akid: str, secret: str, host: str, path: str, expires: int = 900, now: float | None = None,
            security_token: str = "") -> str:
    """A presigned GET URL for `http://<host><path>` (path already S3-encoded)."""
    t = time.gmtime(now if now is not None else time.time())
    amzdate, date = time.strftime("%Y%m%dT%H%M%SZ", t), time.strftime("%Y%m%d", t)
    params = {"X-Amz-Algorithm": ALGORITHM, "X-Amz-Credential": f"{akid}/{date}/{REGION}/{SERVICE}/aws4_request",
              "X-Amz-Date": amzdate, "X-Amz-Expires": str(expires), "X-Amz-SignedHeaders": "host"}
    if security_token:
        params["X-Amz-Security-Token"] = security_token
    query = "&".join(f"{uri_encode(k)}={uri_encode(v)}" for k, v in sorted(params.items()))

    class _H(dict):
        def get_all(self, name):
            return [self[name]] if name in self else []
    sts = string_to_sign("GET", path, query, _H(host=host), ["host"], UNSIGNED, amzdate,
                         f"{date}/{REGION}/{SERVICE}/aws4_request")
    sig = hmac.new(signing_key(secret, date), sts.encode(), hashlib.sha256).hexdigest()
    return f"http://{host}{path}?{query}&X-Amz-Signature={sig}"
