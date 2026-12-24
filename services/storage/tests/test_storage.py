"""storage: the catalogue, anonymous and signed access (SigV4 header and presigned, checked against an independent
signer written here from the AWS documentation), bucket scoping, the /storage prefix, PutObject limits on the scratch
bucket, the board report's per-reset code, the internal endpoint and the control API."""
from __future__ import annotations

import calendar
import hashlib
import hmac
import time
import urllib.parse

import pytest

from service import catalog
from service.app import LookupUnavailable, State, build_control, build_internal, build_s3
from service.kit import NOT_PROVISIONED, Events

KEY = "control-key-for-tests"
CTRL = {"X-NexaLink-Control-Key": KEY}
NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
LAB = {"AKIAHOOKSDLQ0189": {"secret_access_key": "Secret+Hooks/Dlq-0189", "session_token": "SessionToken-0189-DLQ",
                            "bucket": "nexalink-hooks-dlq", "lab": "red-04", "expires": "2026-12-24T16:00:00Z"},
       "AKIAFINANCE00189": {"secret_access_key": "Secret-Finance-0189", "session_token": "SessionToken-0189-FIN",
                            "bucket": "nexalink-finance", "lab": "gql-vh-02", "expires": NOW + 3600},
       "AKIAOLD000000189": {"secret_access_key": "Secret-Old-0189", "session_token": "SessionToken-0189-OLD",
                            "bucket": "nexalink-finance", "lab": "x", "expires": "2026-12-24T09:00:00Z"}}
DLQ = ("AKIAHOOKSDLQ0189", "Secret+Hooks/Dlq-0189", "SessionToken-0189-DLQ")
FIN = ("AKIAFINANCE00189", "Secret-Finance-0189", "SessionToken-0189-FIN")


# -- an independent SigV4 signer (AWS General Reference, "Create a signed AWS API request") --------------------------
def _enc(text: str, slash: bool = False) -> str:
    return urllib.parse.quote(text, safe="-_.~" + ("/" if slash else ""))


def _key(secret: str, date: str, region: str) -> bytes:
    k = hmac.new(f"AWS4{secret}".encode(), date.encode(), hashlib.sha256).digest()
    k = hmac.new(k, region.encode(), hashlib.sha256).digest()
    k = hmac.new(k, b"s3", hashlib.sha256).digest()
    return hmac.new(k, b"aws4_request", hashlib.sha256).digest()


def signed_headers(method, host, path, query=(), body=b"", creds=DLQ, when=NOW, region="eu-west-2",
                   content_sha=True, extra=None):
    akid, secret, token = creds
    amzdate = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(when))
    payload = hashlib.sha256(body).hexdigest()
    hdrs = {"host": host, "x-amz-date": amzdate}
    if content_sha:
        hdrs["x-amz-content-sha256"] = payload
    if token:
        hdrs["x-amz-security-token"] = token
    hdrs.update({k.lower(): v for k, v in (extra or {}).items()})
    names = sorted(hdrs)
    cq = "&".join(f"{k}={v}" for k, v in sorted((_enc(k), _enc(v)) for k, v in query))
    creq = "\n".join([method, path, cq, "".join(f"{n}:{hdrs[n].strip()}\n" for n in names), ";".join(names), payload])
    scope = f"{amzdate[:8]}/{region}/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, hashlib.sha256(creq.encode()).hexdigest()])
    sig = hmac.new(_key(secret, amzdate[:8], region), sts.encode(), hashlib.sha256).hexdigest()
    out = {k: v for k, v in hdrs.items() if k != "host"}
    out["Authorization"] = f"AWS4-HMAC-SHA256 Credential={akid}/{scope}, SignedHeaders={';'.join(names)}, Signature={sig}"
    return out


def presigned_query(host, path, creds=DLQ, when=NOW, expires=300):
    akid, secret, token = creds
    amzdate = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(when))
    scope = f"{amzdate[:8]}/eu-west-2/s3/aws4_request"
    params = [("X-Amz-Algorithm", "AWS4-HMAC-SHA256"), ("X-Amz-Credential", f"{akid}/{scope}"),
              ("X-Amz-Date", amzdate), ("X-Amz-Expires", str(expires)), ("X-Amz-SignedHeaders", "host")]
    if token:
        params.append(("X-Amz-Security-Token", token))
    cq = "&".join(f"{k}={v}" for k, v in sorted((_enc(k), _enc(v)) for k, v in params))
    creq = "\n".join(["GET", path, cq, f"host:{host}\n", "host", "UNSIGNED-PAYLOAD"])
    sts = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, hashlib.sha256(creq.encode()).hexdigest()])
    sig = hmac.new(_key(secret, amzdate[:8], "eu-west-2"), sts.encode(), hashlib.sha256).hexdigest()
    return cq + "&X-Amz-Signature=" + sig


# -- fixtures -------------------------------------------------------------------------------------------------------------
@pytest.fixture
def lookups():
    return []


@pytest.fixture
def state(events, lookups):
    def lookup(akid):
        lookups.append(akid)
        if akid == "AKIADOWN00000189":
            raise LookupUnavailable("validator down")
        return LAB.get(akid)
    return State(Events("storage", sink=events.append), lookup=lookup, now=lambda: NOW)


@pytest.fixture
def s3(state, serve):
    return serve(build_s3(state))


@pytest.fixture
def internal(state, serve):
    return serve(build_internal(state))


@pytest.fixture
def control(state, serve):
    return serve(build_control(state, KEY))


HOST = "storage.nexalink.internal:9000"
NEWEST_DLQ = "dlq/2026-12-23/dead-letters.jsonl"


def signed_get(s3, path, creds=DLQ, host=HOST, method="GET", query=(), **kw):
    qs = "&".join(f"{_enc(k)}={_enc(v)}" for k, v in query)
    return s3.request(method, path + ("?" + qs if qs else ""), headers=signed_headers(method, host, path, query,
                                                                                      creds=creds, **kw),
                      host_header=host)


def code_of(body: bytes) -> str:
    text = body.decode()
    return text.split("<Code>", 1)[1].split("</Code>", 1)[0] if "<Code>" in text else ""


# -- catalogue ------------------------------------------------------------------------------------------------------------
def test_catalogue_has_11_buckets_60_objects_and_the_designated_object_is_newest():
    buckets = catalog.build()
    assert len(buckets) == 11
    assert sum(len(b.objects) for b in buckets.values()) == 60
    for name, key in catalog.DESIGNATED.items():
        assert buckets[name].newest().key == key, name
    assert buckets[catalog.SCRATCH].objects == {}
    assert buckets[catalog.PUBLIC].public and all(o.body.startswith(b"\x89PNG\r\n\x1a\n")
                                                  for o in buckets[catalog.PUBLIC].objects.values())
    assert catalog.build()["nexalink-finance"].objects["finance/2026-q4/forecast.csv"].body == \
        buckets["nexalink-finance"].objects["finance/2026-q4/forecast.csv"].body, "deterministic"


# -- anonymous access -------------------------------------------------------------------------------------------------------
def test_public_bucket_is_anonymous_and_lab_buckets_are_not(s3, events):
    status, headers, body = s3.get("/nexalink-public-assets/img/logo.png")
    assert status == 200 and body.startswith(b"\x89PNG") and headers["Content-Type"] == "image/png"
    assert headers["Server"].startswith("AmazonS3")
    assert s3.get("/storage/nexalink-public-assets/img/logo.png")[0] == 200
    status, _h, body = s3.get(f"/nexalink-hooks-dlq/{NEWEST_DLQ}")
    assert status == 403 and code_of(body) == "AccessDenied"
    assert code_of(s3.get("/")[2]) == "AccessDenied"
    assert code_of(s3.get("/nexalink-nothing/x")[2]) == "NoSuchBucket"
    assert b"<Key>img/logo.png</Key>" in s3.get("/nexalink-public-assets?list-type=2")[2]
    assert not events, "anonymous reads are not object.read events"


# -- signed access ----------------------------------------------------------------------------------------------------------
def test_signed_get_and_head_read_their_own_bucket_and_emit_object_read(s3, events):
    path = f"/nexalink-hooks-dlq/{NEWEST_DLQ}"
    status, headers, body = signed_get(s3, path)
    assert status == 200, body
    assert b'"last_status"' in body and headers["ETag"].startswith('"')
    ev = events[-1]
    assert (ev["target"], ev["event"], ev["object"]) == ("storage", "object.read", f"nexalink-hooks-dlq/{NEWEST_DLQ}")
    assert ev["detail"]["access_key_id"] == "AKIAHOOKSDLQ0189" and ev["detail"]["bucket"] == "nexalink-hooks-dlq"
    assert ev["detail"]["key"] == NEWEST_DLQ
    status, headers, body = signed_get(s3, path, method="HEAD")
    assert status == 200 and body == b"" and int(headers["Content-Length"]) > 100
    assert events[-1]["detail"]["method"] == "HEAD"


def test_credentials_read_exactly_one_bucket(s3, events):
    status, _h, body = signed_get(s3, "/nexalink-finance/finance/2026-q4/forecast.csv")
    assert status == 403 and code_of(body) == "AccessDenied"
    status, _h, body = signed_get(s3, "/", query=())
    assert status == 200
    assert b"<Name>nexalink-hooks-dlq</Name>" in body and body.count(b"<Bucket>") == 1
    assert signed_get(s3, "/nexalink-finance/finance/2026-q4/forecast.csv", creds=FIN)[0] == 200
    assert [e["detail"]["bucket"] for e in events] == ["nexalink-finance"]


def test_list_objects_v2_finds_the_newest_key(s3):
    status, _h, body = signed_get(s3, "/nexalink-hooks-dlq", query=[("list-type", "2")])
    assert status == 200
    text = body.decode()
    assert text.count("<Contents>") == 4 and f"<Key>{NEWEST_DLQ}</Key>" in text
    assert "<LastModified>2026-12-23T23:59:00.000Z</LastModified>" in text
    status, _h, body = signed_get(s3, "/nexalink-hooks-dlq/", query=[("list-type", "2"), ("delimiter", "/"),
                                                                    ("prefix", "dlq/")])
    assert status == 200 and body.count(b"<CommonPrefixes>") == 4 and b"<Contents>" not in body
    status, _h, body = signed_get(s3, "/nexalink-hooks-dlq", query=[("list-type", "2"), ("max-keys", "3")])
    assert body.count(b"<Contents>") == 3 and b"<IsTruncated>true</IsTruncated>" in body
    token = body.decode().split("<NextContinuationToken>")[1].split("<")[0]
    status, _h, body = signed_get(s3, "/nexalink-hooks-dlq", query=[("list-type", "2"), ("continuation-token", token)])
    assert body.count(b"<Contents>") == 1 and NEWEST_DLQ.encode() in body


@pytest.mark.parametrize("change,code", [
    ({"creds": ("AKIAHOOKSDLQ0189", "wrong-secret", "SessionToken-0189-DLQ")}, "SignatureDoesNotMatch"),
    ({"creds": ("AKIAHOOKSDLQ0189", "Secret+Hooks/Dlq-0189", "")}, "InvalidToken"),
    ({"creds": ("AKIAHOOKSDLQ0189", "Secret+Hooks/Dlq-0189", "SessionToken-0189-XXX")}, "InvalidToken"),
    ({"creds": ("AKIAUNKNOWN00189", "x", "y")}, "InvalidAccessKeyId"),
    ({"creds": ("AKIAOLD000000189", "Secret-Old-0189", "SessionToken-0189-OLD")}, "ExpiredToken"),
    ({"when": NOW - 3600}, "RequestTimeTooSkewed"),
    ({"region": "us-east-1"}, "AuthorizationHeaderMalformed"),
])
def test_bad_signatures_are_refused(s3, events, change, code):
    status, _h, body = signed_get(s3, f"/nexalink-hooks-dlq/{NEWEST_DLQ}", **change)
    assert status in (400, 403) and code_of(body) == code
    assert not events


def test_the_signature_covers_path_host_and_payload(s3):
    path = f"/nexalink-hooks-dlq/{NEWEST_DLQ}"
    headers = signed_headers("GET", HOST, path)
    assert s3.request("GET", path.replace("23", "22"), headers=headers, host_header=HOST)[0] == 403
    assert code_of(s3.request("GET", path, headers=headers, host_header="storage.nexalink.internal")[2]) \
        == "SignatureDoesNotMatch"
    headers = signed_headers("PUT", HOST, "/nexalink-scratch/a.txt", body=b"one")
    status, _h, body = s3.request("PUT", "/nexalink-scratch/a.txt", b"two", headers=headers, host_header=HOST)
    assert code_of(body) == "XAmzContentSHA256Mismatch"


def test_signed_without_a_content_hash_header(s3):
    assert signed_get(s3, f"/nexalink-hooks-dlq/{NEWEST_DLQ}", content_sha=False)[0] == 200


def test_the_storage_prefix_is_for_routing_and_the_signature_uses_the_path_as_received(s3):
    """As through the gateway: curl --aws-sigv4 signs /storage/<bucket>/<key> with Host 127.0.0.1:9080."""
    path = f"/storage/nexalink-hooks-dlq/{NEWEST_DLQ}"
    assert signed_get(s3, path, host="127.0.0.1:9080")[0] == 200
    headers = signed_headers("GET", "127.0.0.1:9080", f"/nexalink-hooks-dlq/{NEWEST_DLQ}")
    status, _h, body = s3.request("GET", path, headers=headers, host_header="127.0.0.1:9080")
    assert code_of(body) == "SignatureDoesNotMatch"
    assert signed_get(s3, "/storage/nexalink-hooks-dlq", host="127.0.0.1:9080", query=[("list-type", "2")])[0] == 200


def test_presigned_urls(s3, events):
    path = f"/nexalink-hooks-dlq/{NEWEST_DLQ}"
    qs = presigned_query(HOST, path)
    status, _h, body = s3.request("GET", f"{path}?{qs}", host_header=HOST)
    assert status == 200, body
    assert events[-1]["detail"]["access_key_id"] == "AKIAHOOKSDLQ0189"
    old = presigned_query(HOST, path, when=NOW - 600, expires=300)
    assert code_of(s3.request("GET", f"{path}?{old}", host_header=HOST)[2]) == "AccessDenied"
    assert code_of(s3.request("GET", f"{path}?{qs}", host_header="other:9000")[2]) == "SignatureDoesNotMatch"
    assert code_of(s3.request("GET", f"{path}?{qs.replace('X-Amz-Expires=300', 'X-Amz-Expires=301')}",
                              host_header=HOST)[2]) == "SignatureDoesNotMatch"


# -- scratch bucket ---------------------------------------------------------------------------------------------------------
def put(s3, key_path, body, creds=FIN, ctype="text/plain"):
    headers = signed_headers("PUT", HOST, key_path, body=body, creds=creds, extra={"content-type": ctype})
    return s3.request("PUT", key_path, body, headers=headers, host_header=HOST)


def test_put_object_only_on_scratch_with_limits(s3, control, state):
    assert put(s3, "/nexalink-scratch/notes/one.txt", b"hello")[0] == 200
    status, headers, body = signed_get(s3, "/nexalink-scratch/notes/one.txt", creds=FIN)
    assert status == 200 and body == b"hello" and headers["Content-Type"] == "text/plain"
    assert code_of(put(s3, "/nexalink-finance/finance/x.csv", b"x")[2]) == "AccessDenied"
    assert code_of(s3.request("PUT", "/nexalink-scratch/anon.txt", b"x")[2]) == "AccessDenied"
    assert code_of(put(s3, "/nexalink-scratch/big.bin", b"x" * (1024 * 1024 + 1))[2]) == "EntityTooLarge"
    assert put(s3, "/nexalink-scratch/exact.bin", b"x" * (1024 * 1024))[0] == 200
    for i in range(48):
        assert put(s3, f"/nexalink-scratch/n/{i}.txt", b"x")[0] == 200
    assert code_of(put(s3, "/nexalink-scratch/n/one-too-many.txt", b"x")[2]) == "AccessDenied"
    assert put(s3, "/nexalink-scratch/notes/one.txt", b"overwrite")[0] == 200, "overwriting does not count"
    status, body = control.json("POST", "/v1/control/reset", {"objects": ["scratch"]}, headers=CTRL)
    assert status == 200 and body["restored"] == ["scratch"]
    assert state.buckets[catalog.SCRATCH].objects == {}


def test_keys_that_need_encoding(s3):
    key_path = "/nexalink-scratch/notes/a%20b%2Bc.txt"
    assert put(s3, key_path, b"spaced")[0] == 200
    assert signed_get(s3, key_path, creds=FIN)[2] == b"spaced"
    assert b"<Key>notes/a b+c.txt</Key>" in signed_get(s3, "/nexalink-scratch", creds=FIN,
                                                       query=[("list-type", "2")])[2]


# -- per-reset values, internal endpoint ------------------------------------------------------------------------------------
def test_board_report_carries_its_per_reset_code(s3, control, internal, state, events):
    url = internal.json("GET", "/_internal/presign?bucket=nexalink-board-reports&key=2026/q4/board-report.txt")[1]["url"]
    parts = urllib.parse.urlsplit(url)
    assert parts.netloc == HOST and parts.path == "/nexalink-board-reports/2026/q4/board-report.txt"
    assert "X-Amz-Expires=900" in parts.query and "X-Amz-SignedHeaders=host" in parts.query
    status, _h, body = s3.request("GET", f"{parts.path}?{parts.query}", host_header=parts.netloc)
    assert status == 200 and NOT_PROVISIONED.encode() in body
    control.json("POST", "/v1/control/seed", {"slots": {"storage.board_report.code": "BOARD_0189_CODE"}},
                 headers=CTRL)
    body = s3.request("GET", f"{parts.path}?{parts.query}", host_header=parts.netloc)[2]
    assert b"Report reference: BOARD_0189_CODE" in body
    assert events[-1]["detail"]["access_key_id"] == state.internal_akid
    assert b"BOARD_0189_CODE" not in s3.request("GET", "/nexalink-board-reports/2026/q3/board-report.txt")[2]
    state.now = lambda: NOW + 901                       # valid for 15 minutes
    assert code_of(s3.request("GET", f"{parts.path}?{parts.query}", host_header=parts.netloc)[2]) == "AccessDenied"


def test_internal_status_and_presign(internal, control):
    status, body = internal.json("GET", "/_internal/status")
    assert status == 200 and body["replication"]["replication_key"] == NOT_PROVISIONED
    control.json("POST", "/v1/control/seed", {"slots": {"storage.status.replication_key": "REPL_0189_KEY"}},
                 headers=CTRL)
    status, _h, raw = internal.get("/_internal/status")
    assert b"REPL_0189_KEY" in raw and raw.index(b"REPL_0189_KEY") < 400
    assert internal.json("GET", "/_internal/presign?bucket=nexalink-nothing&key=x")[0] == 404
    assert internal.json("GET", "/_internal/presign?bucket=nexalink-finance")[0] == 400
    assert internal.get("/nexalink-finance/finance/2026-q4/forecast.csv")[0] == 404, "no S3 on :9001"


def test_lookup_is_cached_and_an_unavailable_validator_is_503(s3, lookups):
    for _ in range(3):
        assert signed_get(s3, f"/nexalink-hooks-dlq/{NEWEST_DLQ}")[0] == 200
    assert lookups.count("AKIAHOOKSDLQ0189") == 1
    status, _h, body = signed_get(s3, f"/nexalink-hooks-dlq/{NEWEST_DLQ}", creds=("AKIADOWN00000189", "x", "y"))
    assert status == 503 and code_of(body) == "ServiceUnavailable"


def test_control_api(control):
    assert control.json("GET", "/healthz")[1]["service"] == "storage"
    assert control.json("GET", "/v1/control/info")[0] == 403
    status, info = control.json("GET", "/v1/control/info", headers=CTRL)
    assert status == 200 and "scratch" in info["objects"] and len(info["buckets"]) == 11
    status, body = control.json("POST", "/v1/control/reset", {"objects": []}, headers=CTRL)
    assert sorted(body["restored"]) == ["credentials", "scratch"]
