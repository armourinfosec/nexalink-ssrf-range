"""Simulated cloud instance metadata (an AWS-IMDS-compatible subset), reached by every worker at 169.254.169.254.

The instance is the caller's corpnet address (after each worker's DNAT rule). hooks requires session tokens (v2
only); every other instance accepts both. Role credentials are minted per request by the validator and work only on
the in-range storage service.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import threading
import time
import urllib.request

from nexalink_common import httpd, secretsfd
from nexalink_common.httpd import Response

CORP = os.environ.get("CORP_NET", "172.31.93")
CONTROL = os.environ.get("CONTROL_NET", "172.31.94")
INSTANCES = {  # worker -> last octet of its corpnet address (PLAN §6.2)
    "previews": 101, "hooks": 102, "imports": 103, "feeds": 104, "connectors": 105, "media": 106, "export": 107,
}
TYPES = {"previews": "t3.small", "hooks": "t3.small", "imports": "t3.medium", "feeds": "t3.small",
         "connectors": "t3.small", "media": "t3.small", "export": "c6i.large"}
TOKEN_REQUIRED = {"hooks"}

SECRETS = secretsfd.load(("TARGET_TOKEN", "TARGET_CONTROL_KEY"))
SLOTS: dict[str, str] = {}
TOKENS: dict[str, tuple[str, float]] = {}  # token -> (instance, expires)
LOCK = threading.Lock()
VALIDATOR = os.environ.get("VALIDATOR_CONTROL_URL", "http://validator:7100")
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def instance_for(ip: str) -> str | None:
    for name, octet in INSTANCES.items():
        if ip == f"{CORP}.{octet}":
            return name
    return None


def ident(name: str) -> dict:
    digest = hashlib.sha256(f"nexalink-{name}".encode()).hexdigest()
    return {
        "instance-id": "i-0" + digest[:16], "ami-id": "ami-0" + digest[16:32], "instance-type": TYPES[name],
        "local-ipv4": f"{CORP}.{INSTANCES[name]}", "local-hostname": f"ip-{CORP.replace('.', '-')}-{INSTANCES[name]}.eu-west-2.compute.internal",
        "hostname": f"ip-{CORP.replace('.', '-')}-{INSTANCES[name]}.eu-west-2.compute.internal",
        "mac": "0a:" + ":".join(digest[i:i + 2] for i in range(32, 42, 2)), "region": "eu-west-2",
        "availability-zone": "eu-west-2" + "abc"[INSTANCES[name] % 3], "account": "4" + str(int(digest[:10], 16))[:11],
        "role": f"nexalink-{name}-svc",
    }


def user_data(name: str) -> str:
    token = SLOTS.get(f"imds.{name}.bootstrap_token", "")
    lines = ["#cloud-config", f"# nexalink {name} node bootstrap", "write_files:",
             "  - path: /etc/nexalink/node.conf", "    permissions: '0640'", "    content: |",
             f"      service = {name}", "      environment = production", "      region = eu-west-2",
             "      fleet_registry = https://fleet.nexalink.internal/v2/register"]
    if token:
        lines.append(f"      registration_token = {token}")
    lines += ["runcmd:", f"  - [ systemctl, enable, --now, nexalink-{name} ]"]
    return "\n".join(lines) + "\n"


def tags(name: str) -> dict:
    out = {"Name": f"nexalink-{name}-prod-1", "Environment": "production", "Service": name, "Team": "platform",
           "CostCentre": "CC-4410"}
    prefix = f"imds.{name}.tag."
    for key, value in SLOTS.items():
        if key.startswith(prefix):
            out[key[len(prefix):]] = value
    return out


def mint(ip: str, path: str) -> dict:
    body = json.dumps({"source_ip": ip, "path": path}).encode()
    req = urllib.request.Request(VALIDATOR + "/v1/cloud/mint", data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "X-Target-Token": SECRETS.get("TARGET_TOKEN", "")})
    with _opener.open(req, timeout=5) as resp:
        return json.loads(resp.read())


def text(body: str, status: int = 200, ctype: str = "text/plain") -> Response:
    return Response(body.encode(), status, {"Server": "EC2ws", "Content-Type": ctype})


app = httpd.App("imds", "EC2ws")


def authorise(req, name: str):
    token = req.header("X-aws-ec2-metadata-token")
    if token:
        with LOCK:
            entry = TOKENS.get(token)
        if not entry or entry[0] != name or entry[1] < time.time():
            return text("", 401)
        return None
    if name in TOKEN_REQUIRED:
        return text("", 401)
    return None


@app.route("PUT", r"/latest/api/token")
def put_token(req):
    name = instance_for(req.client_ip)
    if name is None:
        return text("", 403)
    if req.header("X-Forwarded-For"):
        return text("", 403)
    try:
        ttl = int(req.header("X-aws-ec2-metadata-token-ttl-seconds") or "0")
    except ValueError:
        ttl = 0
    if not 1 <= ttl <= 21600:
        return text("", 400)
    token = secrets.token_urlsafe(42)
    with LOCK:
        TOKENS[token] = (name, time.time() + ttl)
        for t in [t for t, (_n, exp) in TOKENS.items() if exp < time.time()]:
            TOKENS.pop(t, None)
    return Response(token.encode(), 200, {"Server": "EC2ws", "Content-Type": "text/plain",
                                           "X-aws-ec2-metadata-token-ttl-seconds": str(ttl)})


@app.route("GET,HEAD", r"/latest/api/token")
def get_token(req):
    return text("", 405)


@app.route("GET,HEAD", r"/(?P<path>.*)")
def metadata(req, path):
    name = instance_for(req.client_ip)
    if name is None:
        return text("", 403)
    denied = authorise(req, name)
    if denied is not None:
        return denied
    info = ident(name)
    path = "/" + path
    if path in ("/", ""):
        return text("1.0\n2007-01-19\n2021-07-15\nlatest")
    if path in ("/latest", "/latest/"):
        return text("dynamic\nmeta-data\nuser-data")
    if path == "/latest/user-data":
        return text(user_data(name), ctype="application/octet-stream")
    if path in ("/latest/dynamic", "/latest/dynamic/"):
        return text("instance-identity/")
    if path in ("/latest/dynamic/instance-identity", "/latest/dynamic/instance-identity/"):
        return text("document\npkcs7\nsignature")
    if path == "/latest/dynamic/instance-identity/document":
        doc = {"accountId": info["account"], "architecture": "x86_64", "availabilityZone": info["availability-zone"],
               "imageId": info["ami-id"], "instanceId": info["instance-id"], "instanceType": info["instance-type"],
               "pendingTime": "2026-11-30T06:12:44Z", "privateIp": info["local-ipv4"], "region": "eu-west-2",
               "version": "2017-09-30"}
        return text(json.dumps(doc, indent=2), ctype="application/json")
    md = "/latest/meta-data"
    if path in (md, md + "/"):
        return text("ami-id\nhostname\niam/\ninstance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\nmac\n"
                    "placement/\nservices/\ntags/")
    simple = {"/ami-id": info["ami-id"], "/instance-id": info["instance-id"], "/instance-type": info["instance-type"],
              "/local-ipv4": info["local-ipv4"], "/local-hostname": info["local-hostname"], "/hostname": info["hostname"],
              "/mac": info["mac"], "/placement/region": "eu-west-2", "/placement/availability-zone": info["availability-zone"],
              "/services/domain": "amazonaws.com", "/services/partition": "aws"}
    sub = path[len(md):] if path.startswith(md) else None
    if sub is None:
        return text("", 404)
    if sub in simple:
        return text(simple[sub])
    if sub in ("/placement", "/placement/"):
        return text("availability-zone\nregion")
    if sub in ("/services", "/services/"):
        return text("domain\npartition")
    if sub in ("/iam", "/iam/"):
        return text("info\nsecurity-credentials/")
    if sub == "/iam/info":
        doc = {"Code": "Success", "LastUpdated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "InstanceProfileArn": f"arn:aws:iam::{info['account']}:instance-profile/{info['role']}",
               "InstanceProfileId": "AIPA" + hashlib.sha256(name.encode()).hexdigest()[:17].upper()}
        return text(json.dumps(doc, indent=2), ctype="application/json")
    if sub in ("/iam/security-credentials", "/iam/security-credentials/"):
        return text(info["role"])
    if sub.startswith("/iam/security-credentials/"):
        role = sub.rsplit("/", 1)[-1]
        if role != info["role"]:
            return text("", 404)
        try:
            creds = mint(req.client_ip, path)
        except OSError as exc:
            sys.stderr.write(f"imds: mint failed: {exc}\n")
            return text("", 500)
        doc = {"Code": "Success", "LastUpdated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "Type": "AWS-HMAC",
               "AccessKeyId": creds["AccessKeyId"], "SecretAccessKey": creds["SecretAccessKey"],
               "Token": creds["Token"], "Expiration": creds["Expiration"]}
        return text(json.dumps(doc, indent=2), ctype="application/json")
    if sub in ("/tags", "/tags/"):
        return text("instance/")
    if sub in ("/tags/instance", "/tags/instance/"):
        return text("\n".join(sorted(tags(name))))
    if sub.startswith("/tags/instance/"):
        key = sub.rsplit("/", 1)[-1]
        value = tags(name).get(key)
        return text(value) if value is not None else text("", 404)
    return text("", 404)


control = httpd.App("imds-control")


def check_control(req):
    httpd.require_token(req, "X-NexaLink-Control-Key", SECRETS.get("TARGET_CONTROL_KEY", ""))


@control.route("GET", r"/healthz")
def health(req):
    return {"ok": True, "service": "imds"}


@control.route("POST", r"/v1/control/seed")
def seed(req):
    check_control(req)
    SLOTS.update({str(k): str(v) for k, v in (req.json().get("slots") or {}).items()})
    return {"ok": True}


@control.route("POST", r"/v1/control/reset")
def reset(req):
    check_control(req)
    with LOCK:
        TOKENS.clear()
    return {"ok": True}


@control.route("GET", r"/v1/control/info")
def control_info(req):
    check_control(req)
    return {"service": "imds", "slots": sorted(SLOTS), "instances": {n: ident(n)["instance-id"] for n in INSTANCES}}


if __name__ == "__main__":
    corp = httpd.interface_address(CORP)
    control_addr = httpd.interface_address(CONTROL)
    httpd.serve(control, control_addr, 7200)
    print(f"imds: metadata on {corp}:80, control on {control_addr}:7200", flush=True)
    httpd.serve(app, corp, 80, background=False)
