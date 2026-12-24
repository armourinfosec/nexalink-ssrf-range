# Cloud metadata and storage

NexaLink runs on a simulated cloud. Each fetch worker is one **instance** with its own role, tags and user data, and
reaches the **instance metadata service** at the real address `169.254.169.254`, exactly where code on a cloud
instance finds it. The credentials it hands out are fake and work only on the range's **object storage**. Nothing in
the range can reach a real metadata service or a real cloud.

## The metadata service

An AWS-compatible subset (IMDS). The instance is identified by the caller's own address, so every worker sees only its
own data, as on a real host.

| Path | Answer |
|---|---|
| `GET /` | API versions, one per line (`latest` among them) |
| `GET /latest/` | `dynamic`, `meta-data`, `user-data` |
| `GET /latest/meta-data/` | `ami-id`, `hostname`, `iam/`, `instance-id`, `instance-type`, `local-hostname`, `local-ipv4`, `mac`, `placement/`, `services/`, `tags/` |
| `GET /latest/meta-data/placement/region` | `eu-west-2` (also `placement/availability-zone`) |
| `GET /latest/meta-data/iam/info` | The instance profile (JSON) |
| `GET /latest/meta-data/iam/security-credentials/` | The role name, for example `nexalink-previews-svc` |
| `GET /latest/meta-data/iam/security-credentials/<role>` | Temporary credentials (JSON, below) |
| `GET /latest/meta-data/tags/instance/` and `…/tags/instance/<key>` | The instance's tags |
| `GET /latest/user-data` | The instance's bootstrap script (cloud-init) |
| `GET /latest/dynamic/instance-identity/document` | Account, region, instance id and type, private address (JSON) |

**Session tokens (IMDSv2).**

```http
PUT /latest/api/token HTTP/1.1
Host: 169.254.169.254
X-aws-ec2-metadata-token-ttl-seconds: 21600
```

returns a token valid for the TTL you asked for (1 to 21,600 seconds). Send it as `X-aws-ec2-metadata-token: <token>`
on every later request. As on AWS:

* a token `PUT` that carries `X-Forwarded-For` is refused with `403` (proxied token requests are not allowed);
* `GET /latest/api/token` answers `405`; a TTL outside 1–21,600 answers `400`;
* a wrong or expired token answers `401`;
* the **`hooks`** instance requires tokens (`401` without one); every other instance accepts requests with or without
  a token.

So a feature that can only send `GET` requests without custom headers reaches every instance except `hooks`; for
`hooks` you need a feature that lets you choose the method and headers.

**Credentials document.**

```json
{
  "Code": "Success",
  "LastUpdated": "2026-12-24T10:00:00Z",
  "Type": "AWS-HMAC",
  "AccessKeyId": "<AccessKeyId>",
  "SecretAccessKey": "<SecretAccessKey>",
  "Token": "<Token>",
  "Expiration": "2026-12-24T11:00:00Z"
}
```

Credentials are minted when you ask for them and expire after **1 hour**. Each set is tied to the lab whose job
fetched it and may read exactly one bucket: the one that lab is about (a session policy, as AWS STS attaches one).
Credentials fetched from the patched build, or by NexaLink's own background jobs, can read nothing.

## The object storage

A small S3-compatible service, reachable from your machine through the gateway at **`http://127.0.0.1:9080/storage/`**
(and from inside at `storage.nexalink.internal:9000`).

* Path-style URLs only: `/storage/<bucket>/<key>`.
* `ListBuckets`, `ListObjectsV2` (`?list-type=2`, with `prefix` and `delimiter`), `GetObject`, `HeadObject`,
  `HeadBucket`, and `PutObject` on `nexalink-scratch` only (1 MB per object, 50 objects).
* `nexalink-public-assets` serves NexaLink's own images without credentials.
* AWS Signature Version 4 in the `Authorization` header or in a presigned query string, region **`eu-west-2`**,
  service **`s3`**, with `x-amz-security-token` for session credentials. The signature covers the path and `Host`
  exactly as your client sent them, so the `/storage` prefix is simply part of the signed path.
* Streaming (`aws-chunked`) uploads are not supported (`501`).

### With curl

```bash
curl --aws-sigv4 "aws:amz:eu-west-2:s3" \
     --user "<AccessKeyId>:<SecretAccessKey>" \
     -H "x-amz-security-token: <Token>" \
     "http://127.0.0.1:9080/storage/<bucket>?list-type=2"

curl --aws-sigv4 "aws:amz:eu-west-2:s3" --user "<AccessKeyId>:<SecretAccessKey>" \
     -H "x-amz-security-token: <Token>" "http://127.0.0.1:9080/storage/<bucket>/<key>"
```

### With the Python standard library

Save as `s3get.py`, put the three values in the environment, and run `python3 s3get.py <bucket>` to list a bucket or
`python3 s3get.py <bucket> <key>` to download an object.

```python
import datetime, hashlib, hmac, os, sys, urllib.parse, urllib.request

ENDPOINT, REGION = "http://127.0.0.1:9080/storage", "eu-west-2"
KEY_ID, SECRET, TOKEN = os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"], os.environ["AWS_SESSION_TOKEN"]

def sign(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()

def s3_get(path, query=""):
    url = urllib.parse.urlsplit(f"{ENDPOINT}{path}")
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    empty = hashlib.sha256(b"").hexdigest()
    headers = {"host": url.netloc, "x-amz-content-sha256": empty, "x-amz-date": amz_date, "x-amz-security-token": TOKEN}
    names = ";".join(sorted(headers))
    canonical = "\n".join(["GET", url.path, query, "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)), names, empty])
    scope = f"{day}/{REGION}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = sign(sign(sign(sign(("AWS4" + SECRET).encode(), day), REGION), "s3"), "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = f"AWS4-HMAC-SHA256 Credential={KEY_ID}/{scope}, SignedHeaders={names}, Signature={signature}"
    del headers["host"]
    request = urllib.request.Request(url.geturl() + (f"?{query}" if query else ""), headers=headers)
    with urllib.request.urlopen(request) as response:
        return response.read().decode("utf-8", "replace")

bucket, key = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else None)
print(s3_get(f"/{bucket}/{urllib.parse.quote(key)}") if key else s3_get(f"/{bucket}", "list-type=2"))
```

The query string must already be in canonical form (parameters sorted by name, values URL-encoded), as
`list-type=2` is.

### With boto3 or botocore

boto3 and botocore work against the same endpoint with path-style addressing (checked on 2026-12-24 with botocore
1.40):

```python
import boto3
from botocore.config import Config

s3 = boto3.client("s3", endpoint_url="http://127.0.0.1:9080/storage", region_name="eu-west-2",
                  aws_access_key_id="<AccessKeyId>", aws_secret_access_key="<SecretAccessKey>",
                  aws_session_token="<Token>", config=Config(s3={"addressing_style": "path"}))
print(s3.list_objects_v2(Bucket="<bucket>"))
```

The AWS CLI should behave the same with `--endpoint-url http://127.0.0.1:9080/storage` and path-style addressing in
its configuration, but the version Debian ships (CLI v1 on Python 3.13) crashes at start-up on its own, so curl stays
the documented way.

## What to look for on a real engagement

* **User data** often carries bootstrap secrets, registration tokens and internal addresses.
* **Role credentials** turn a read-only SSRF into access to the cloud account, limited by the role's policies.
* **IMDSv2** blocks SSRF that can send only plain `GET` requests; it does not help when the vulnerable feature lets you
  choose the method and headers, or when the attacker can run code on the instance.
* **Defences** on the cloud side: require IMDSv2 with a hop limit of 1, give each workload a narrowly scoped role,
  and block `169.254.169.254` for workloads that do not need it. In the application: the destination policy in
  [remediation.md](remediation.md), which refuses link-local addresses in every spelling.
