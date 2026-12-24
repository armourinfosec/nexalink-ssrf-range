"""The learner's toolkit for the end-to-end tests (standard library only).

Everything here talks to the gateway only: NexaLink on APP_URL (port 8080 inside the range) and the academy on
ACADEMY_URL (port 8090), exactly as a learner's browser and scripts would.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import html
import http.cookiejar
import json as _json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from xml.etree import ElementTree

APP_URL = os.environ.get("APP_URL", "http://gateway:8080").rstrip("/")
ACADEMY_URL = os.environ.get("ACADEMY_URL", "http://gateway:8090").rstrip("/")
PASSWORD = os.environ.get("NEXALINK_LAB_PASSWORD", "NexaLink!2026")
CSRF_INPUT = re.compile(r'name="csrf_token"\s+value="([^"]+)"|value="([^"]+)"\s+name="csrf_token"')
CSRF_META = re.compile(r'<meta\s+name="csrf-token"\s+content="([^"]+)"')


_KEYS: dict[str, str] = {}   # one API key per user for the whole test process


class Blocked(Exception):
    """The exploit could not continue: what the patched build is expected to cause."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@dataclass
class Resp:
    status: int
    headers: dict
    body: bytes
    url: str

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):
        return _json.loads(self.body or b"null")

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default


class Http:
    """A cookie-keeping client with no proxy and no automatic redirects."""

    def __init__(self, base: str, timeout: float = 60.0):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                                  urllib.request.HTTPCookieProcessor(self.jar))
        self.bare_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def url(self, path: str) -> str:
        return path if path.startswith(("http://", "https://")) else self.base + path

    def request(self, method: str, path: str, data=None, json=None, headers=None, follow: bool = False,
                timeout: float | None = None, cookies: bool = True) -> Resp:
        """cookies=False sends and keeps no cookies (a client that authenticates in the message, as SOAP does)."""
        opener = self.opener if cookies else self.bare_opener
        hdrs = dict(headers or {})
        body = None
        if json is not None:
            body = _json.dumps(json).encode()
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(data, dict):
            body = urllib.parse.urlencode(data, doseq=True).encode()
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        elif isinstance(data, str):
            body = data.encode()
        elif data is not None:
            body = data
        url = self.url(path)
        for _hop in range(8):
            req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
            try:
                with opener.open(req, timeout=timeout or self.timeout) as r:
                    resp = Resp(r.status, dict(r.headers.items()), r.read(), url)
            except urllib.error.HTTPError as exc:
                resp = Resp(exc.code, dict(exc.headers.items()), exc.read(), url)
            if not follow or resp.status not in (301, 302, 303, 307, 308):
                return resp
            url = urllib.parse.urljoin(url, resp.header("Location"))
            if resp.status in (301, 302, 303):
                method, body = "GET", None
                hdrs.pop("Content-Type", None)
        return resp

    def get(self, path: str, **kw) -> Resp:
        return self.request("GET", path, **kw)

    def post(self, path: str, **kw) -> Resp:
        return self.request("POST", path, **kw)

    def cookie(self, name: str) -> str | None:
        return next((c.value for c in self.jar if c.name == name), None)

    def cookies(self) -> list[str]:
        return sorted({c.name for c in self.jar})


def csrf_from(text: str) -> str | None:
    m = CSRF_META.search(text) or CSRF_INPUT.search(text)
    if not m:
        return None
    return html.unescape(next(g for g in m.groups() if g))


class App(Http):
    """NexaLink as a signed-in user (session cookie and CSRF token), plus its three API fronts."""

    def __init__(self, user: str | None = "maya.chen", password: str = PASSWORD, base: str = APP_URL):
        super().__init__(base)
        self.user = user
        self.csrf: str | None = None
        self.api_key: str | None = None
        if user:
            self.login(user, password)

    def login(self, user: str, password: str = PASSWORD) -> None:
        page = self.get("/login")
        token = csrf_from(page.text)
        resp = self.post("/login", data={"username": user, "password": password, "csrf_token": token or ""})
        if resp.status not in (302, 303) or not self.cookie("nexalink_sid"):
            raise AssertionError(f"sign-in as {user} failed: HTTP {resp.status}")
        self.refresh_csrf()

    def refresh_csrf(self, path: str = "/") -> str:
        token = csrf_from(self.get(path).text)
        if not token:
            raise AssertionError(f"no CSRF token on {path}")
        self.csrf = token
        return token

    def form(self, path: str, fields: dict | None = None, files=None, **kw) -> Resp:
        """A form POST with the session's CSRF token (multipart when files are given: {name: (filename, bytes, type)})."""
        data = dict(fields or {})
        data["csrf_token"] = self.csrf or self.refresh_csrf()
        if files:
            body, ctype = multipart(data, files)
            return self.post(path, data=body, headers={"Content-Type": ctype}, **kw)
        return self.post(path, data=data, **kw)

    def ajax(self, method: str, path: str, json=None, headers=None, **kw) -> Resp:
        hdrs = {"X-CSRF-Token": self.csrf or self.refresh_csrf(), "Accept": "application/json"}
        hdrs.update(headers or {})
        return self.request(method, path, json=json, headers=hdrs, **kw)

    # -- API keys --------------------------------------------------------------------------------------------------
    def new_api_key(self, name: str = "e2e") -> str:
        """Create an API key on Settings → API keys (one per user per test process; at the 10-key limit the old
        ones are revoked first, as a learner would)."""
        if self.user in _KEYS:
            self.api_key = _KEYS[self.user]
            return self.api_key
        for _attempt in range(2):
            resp = self.form("/settings/api-keys", {"name": name}, follow=True)
            m = re.search(r'id="new-key">([^<]+)<', resp.text)
            if m:
                self.api_key = _KEYS[self.user] = html.unescape(m.group(1)).strip()
                return self.api_key
            for key_id in re.findall(r'action="/settings/api-keys/(\d+)/revoke"', self.get("/settings/api-keys").text):
                self.form(f"/settings/api-keys/{key_id}/revoke")
        raise AssertionError("no API key shown after creating one")

    def api(self, method: str, path: str, json=None, headers=None, key: str | None = None, data=None, **kw) -> Resp:
        hdrs = {"Authorization": f"Bearer {key or self.api_key or self.new_api_key()}", "Accept": "application/json"}
        hdrs.update(headers or {})
        resp = Http.request(self, method, path, json=json, data=data, headers=hdrs, **kw)
        if resp.status == 401 and key is None:          # the key was revoked (a full reset): make a new one once
            _KEYS.pop(self.user, None)
            self.api_key = None
            hdrs["Authorization"] = f"Bearer {self.new_api_key()}"
            resp = Http.request(self, method, path, json=json, data=data, headers=hdrs, **kw)
        return resp

    # -- SOAP ------------------------------------------------------------------------------------------------------
    def soap(self, service: str, body_xml: str, version: str = "1.1", action: str = "", header_xml: str = "",
             digest: bool = False, auth: bool = True, extra_headers: dict | None = None, raw: str | None = None) -> Resp:
        key = self.api_key or self.new_api_key()
        security = wsse(self.user or "", key, digest) if auth else ""
        envelope = raw or soap_envelope(body_xml, version, security + header_xml)
        if version == "1.2":
            ctype = "application/soap+xml; charset=utf-8" + (f'; action="{action}"' if action else "")
            hdrs = {"Content-Type": ctype}
        else:
            hdrs = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f'"{action}"'}
        hdrs.update(extra_headers or {})
        # WS-Security only: the browser session cookie would make NexaLink ask for a form token.
        return Http.request(self, "POST", f"/soap/{service}", data=envelope.encode(), headers=hdrs, cookies=False)

    # -- GraphQL ---------------------------------------------------------------------------------------------------
    def graphql(self, query: str | list, variables: dict | None = None, endpoint: str = "/graphql",
                use_key: bool = True) -> Resp:
        payload = query if isinstance(query, list) else {"query": query, "variables": variables or {}}
        if use_key:
            return self.api("POST", endpoint, json=payload)
        return self.ajax("POST", endpoint, json=payload)


SOAP_NS = {"1.1": "http://schemas.xmlsoap.org/soap/envelope/", "1.2": "http://www.w3.org/2003/05/soap-envelope"}
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
PW_TEXT = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText"
PW_DIGEST = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
B64 = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"


def wsse(user: str, key: str, digest: bool = False) -> str:
    if not digest:
        return (f'<wsse:Security xmlns:wsse="{WSSE}"><wsse:UsernameToken><wsse:Username>{html.escape(user)}'
                f'</wsse:Username><wsse:Password Type="{PW_TEXT}">{html.escape(key)}</wsse:Password>'
                f'</wsse:UsernameToken></wsse:Security>')
    nonce = secrets.token_bytes(16)
    created = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pw = base64.b64encode(hashlib.sha1(nonce + created.encode() + key.encode()).digest()).decode()
    return (f'<wsse:Security xmlns:wsse="{WSSE}" xmlns:wsu="{WSU}"><wsse:UsernameToken>'
            f'<wsse:Username>{html.escape(user)}</wsse:Username><wsse:Password Type="{PW_DIGEST}">{pw}</wsse:Password>'
            f'<wsse:Nonce EncodingType="{B64}">{base64.b64encode(nonce).decode()}</wsse:Nonce>'
            f'<wsu:Created>{created}</wsu:Created></wsse:UsernameToken></wsse:Security>')


def soap_envelope(body_xml: str, version: str = "1.1", header_xml: str = "") -> str:
    ns = SOAP_NS[version]
    return (f'<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{ns}">'
            f'<soap:Header>{header_xml}</soap:Header><soap:Body>{body_xml}</soap:Body></soap:Envelope>')


def xml_text(xml: str | bytes, local_name: str) -> str | None:
    """The text of the first element with this local name (namespaces ignored)."""
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError:
        return None
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] == local_name:
            return "".join(el.itertext())
    return None


def multipart(fields: dict, files: dict) -> tuple[bytes, str]:
    boundary = "----nexalink" + secrets.token_hex(8)
    out = []
    for k, v in fields.items():
        out.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    for k, (filename, content, ctype) in files.items():
        out.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"; filename="{filename}"\r\n'
                   f'Content-Type: {ctype}\r\n\r\n'.encode() + content + b"\r\n")
    out.append(f"--{boundary}--\r\n".encode())
    return b"".join(out), f"multipart/form-data; boundary={boundary}"


class Academy(Http):
    """The training dashboard: lab state and actions, and the attacker tools (exploit server, DNS, callbacks)."""

    def __init__(self, base: str = ACADEMY_URL):
        super().__init__(base, timeout=300)
        self._csrf: str | None = None

    def csrf(self) -> str:
        if not self._csrf:
            for page in ("/", "/callbacks"):        # the catalogue has no form; the Callbacks page always does
                self._csrf = csrf_from(self.get(page).text)
                if self._csrf:
                    break
            if not self._csrf:
                raise AssertionError("the academy shows no CSRF token")
        return self._csrf

    def action(self, path: str, fields: dict | None = None) -> Resp:
        data = dict(fields or {})
        data["csrf_token"] = self.csrf()
        resp = self.post(path, data=data)
        if resp.status not in (200, 302, 303):
            raise AssertionError(f"academy {path}: HTTP {resp.status} {resp.text[:200]}")
        return resp

    def status(self, lab_id: str) -> dict:
        resp = self.get(f"/labs/{lab_id}/status")
        if resp.status != 200:
            raise AssertionError(f"academy status {lab_id}: HTTP {resp.status}")
        return resp.json()

    def reset(self, lab_id: str) -> None:
        self.action(f"/labs/{lab_id}/reset")

    def mode(self, lab_id: str, mode: str) -> None:
        self.action(f"/labs/{lab_id}/mode", {"mode": mode})
        self.wait_for(lab_id, lambda s: s["mode"] == mode and s["seeded"], 60, f"{mode} build ready")

    def prepare(self, lab_id: str, mode: str) -> dict:
        """Reset the lab, switch it to a build, and wait until it is seeded: the start of every lab test."""
        self.reset(lab_id)
        self.mode(lab_id, mode)
        state = self.status(lab_id)
        assert not state["solved"], f"{lab_id} is solved straight after a reset"
        return state

    def wait_for(self, lab_id: str, check, timeout: float, what: str) -> dict:
        deadline = time.time() + timeout
        state = self.status(lab_id)
        while not check(state):
            if time.time() > deadline:
                raise AssertionError(f"{lab_id}: timed out waiting for {what}: {state}")
            time.sleep(0.5)
            state = self.status(lab_id)
        return state

    def wait_solved(self, lab_id: str, timeout: float = 10.0) -> dict:
        return self.wait_for(lab_id, lambda s: s["solved"], timeout, "the solve")

    # -- attacker tools --------------------------------------------------------------------------------------------
    def put_file(self, path: str, body: str = "", status: int = 200, headers: str = "") -> None:
        self.action("/exploit/files", {"path": path, "status": str(status), "headers": headers, "body": body})

    def delete_file(self, path: str) -> None:
        self.action("/exploit/files/delete", {"path": path})

    def clear_attacker_tools(self) -> None:
        """Empty the exploit server (it holds at most 30 files) and the DNS zone, as a learner can before a lab."""
        resp = self.get("/exploit", headers={"Accept": "application/json"})
        if resp.status != 200 or not resp.header("Content-Type").startswith("application/json"):
            raise AssertionError(f"the Exploit server page did not answer in JSON: HTTP {resp.status}")
        for item in resp.json().get("files") or []:
            self.delete_file(item["path"])
        self.action("/dns/clear")

    def add_record(self, name: str, rtype: str, value: str, ttl: int = 0, keep_existing: bool = False) -> str:
        fields = {"name": name, "type": rtype, "value": value, "ttl": str(ttl)}
        if keep_existing:
            fields["keep_existing"] = "1"
        self.action("/dns/records", fields)
        return name if name.endswith(".zone.oast.test") else name + ".zone.oast.test"

    def delete_record(self, name: str) -> None:
        self.action("/dns/records/delete", {"name": name})

    def callbacks(self) -> list[dict]:
        resp = self.get("/callbacks", headers={"Accept": "application/json"})
        if resp.header("Content-Type").startswith("application/json"):
            data = resp.json()
            return data.get("callbacks", data) if isinstance(data, dict) else data
        raise AssertionError("the Callbacks page did not answer in JSON")

    def wait_callback(self, check, timeout: float = 20.0) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            for cb in self.callbacks():
                if check(cb):
                    return cb
            time.sleep(0.5)
        raise Blocked("no matching callback arrived")


# -- AWS Signature Version 4 (storage through the gateway) ---------------------------------------------------------
def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sigv4_headers(method: str, url: str, creds: dict, region: str = "eu-west-2", service: str = "s3",
                  payload: bytes = b"") -> dict:
    parts = urllib.parse.urlsplit(url)
    now = _dt.datetime.now(_dt.timezone.utc)
    amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()
    headers = {"host": parts.netloc, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
    if creds.get("Token"):
        headers["x-amz-security-token"] = creds["Token"]
    query = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
                     for k, v in sorted(urllib.parse.parse_qsl(parts.query, keep_blank_values=True)))
    signed = ";".join(sorted(headers))
    canonical = "\n".join([method, parts.path or "/", query,
                           "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)), signed, payload_hash])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(("AWS4" + creds["SecretAccessKey"]).encode(), day), region), service), "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    out = {k: v for k, v in headers.items() if k != "host"}
    out["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={creds['AccessKeyId']}/{scope}, SignedHeaders={signed}, "
                            f"Signature={signature}")
    return out


def s3_request(creds: dict, method: str, path: str, base: str = APP_URL) -> Resp:
    url = base + path
    return Http(base).request(method, url, headers=sigv4_headers(method, url, creds))


def s3_newest_key(creds: dict, bucket: str, base: str = APP_URL) -> str:
    resp = s3_request(creds, "GET", f"/storage/{bucket}?list-type=2", base)
    if resp.status != 200:
        raise Blocked(f"listing {bucket} was refused (HTTP {resp.status})")
    root = ElementTree.fromstring(resp.body)
    items = []
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] == "Contents":
            vals = {c.tag.rsplit("}", 1)[-1]: (c.text or "") for c in el}
            items.append((vals.get("LastModified", ""), vals.get("Key", "")))
    if not items:
        raise Blocked(f"{bucket} lists no objects")
    return max(items)[1]


def s3_read_newest(creds: dict, bucket: str, base: str = APP_URL) -> str:
    key = s3_newest_key(creds, bucket, base)
    resp = s3_request(creds, "GET", f"/storage/{bucket}/{urllib.parse.quote(key)}", base)
    if resp.status != 200:
        raise Blocked(f"reading {bucket}/{key} was refused (HTTP {resp.status})")
    return resp.text


def parse_credentials(text: str) -> dict:
    """The role credentials document (JSON) from wherever the feature showed it."""
    m = re.search(r'\{[^{}]*"AccessKeyId"[^{}]*\}', html.unescape(text).replace('\\"', '"'))
    if not m:
        raise Blocked("no role credentials in the response")
    data = _json.loads(m.group(0))
    if not data.get("AccessKeyId") or not data.get("SecretAccessKey"):
        raise Blocked("incomplete role credentials")
    return data


@dataclass
class Ctx:
    """What an exploit gets: the lab's manifest, the build under test, and the learner's clients."""
    lab: dict
    mode: str
    academy: Academy
    app: App | None = None
    notes: dict = field(default_factory=dict)

    @property
    def lab_id(self) -> str:
        return self.lab["id"]

    def signed_in(self, user: str = "maya.chen") -> App:
        if self.app is None or self.app.user != user:
            self.app = App(user)
        return self.app

    def fresh(self) -> str:
        """A fresh label for rebinding names and callback hosts (unique per call)."""
        return "t" + secrets.token_hex(5)
