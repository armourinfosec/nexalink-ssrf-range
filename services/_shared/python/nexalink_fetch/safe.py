"""`safe_fetch`: the one way NexaLink's secure code sends a server-side request (PLAN §5.0, R1–R9).

R1  parse once, with one strict parser, and build the request from the parsed parts (never from the original string);
    refuse userinfo, backslashes, control characters and whitespace, empty or percent-encoded hosts, non-canonical
    IPv4 literals, trailing dots, schemes and ports outside the policy.
R2  resolve once (getaddrinfo, both families) and refuse when any address is denied.
R3  classify the address, not the name, after unwrapping IPv4-in-IPv6 forms (nexalink_fetch.policy).
R4  pin the connection to the checked address: the transport connects to it and sends the original Host header,
    so nothing resolves the name again.
R5  only http and https reach the wire (requests, on every hop).
R6  redirects by hand: each Location goes through R1–R5 again, at most `max_redirects`, 303 (and 301/302 after a
    POST) becomes GET, credentials and custom headers are dropped when the origin changes.
R7  connect and total timeouts, a body cap, content types per purpose.
R8  one answer for every failure: FetchRefused, whose message is USER_MESSAGE; the reason is for logs only.
R9  is the caller's: check a stored URL again at every use (call safe_fetch at use time, not only check_url at save).
"""
from __future__ import annotations

import ipaddress
import re
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError, ReadTimeoutError

from . import policy as policy_mod
from .policy import Policy

USER_MESSAGE = "We couldn't fetch that URL."
REASONS = ("scheme", "parse", "userinfo", "host", "resolve", "address", "port", "redirect", "limit", "type",
           "network", "status")
MAX_URL = 2048
USER_AGENT = "NexaLink/2.14 (+https://nexalink.example/bot)"
SAFE_HEADERS = {"accept", "accept-language", "user-agent", "content-type"}
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
              "transfer-encoding", "upgrade", "host", "content-length"}

_URL = re.compile(r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<authority>[^/?#]*)(?P<path>/[^?#]*)?"
                  r"(?:\?(?P<query>[^#]*))?(?:#.*)?$", re.S)
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERICISH = re.compile(r"^(?:0x[0-9a-f]*|[0-9]+)$")


class FetchRefused(Exception):
    """Every refusal and failure of a server-side request. str() is the one message users see (R8)."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(USER_MESSAGE)
        self.reason = reason if reason in REASONS else "network"
        self.detail = detail

    def __str__(self) -> str:
        return USER_MESSAGE


@dataclass
class URLParts:
    scheme: str
    host: str                 # lower case; an IPv6 literal without brackets
    port: int
    path: str
    query: str | None
    is_ip: bool

    @property
    def host_for_url(self) -> str:
        return f"[{self.host}]" if ":" in self.host else self.host

    @property
    def host_header(self) -> str:
        default = 443 if self.scheme == "https" else 80
        return self.host_for_url + ("" if self.port == default else f":{self.port}")

    @property
    def origin(self) -> tuple:
        return (self.scheme, self.host, self.port)

    def url(self) -> str:
        return f"{self.scheme}://{self.host_header}{self.path}" + (f"?{self.query}" if self.query is not None else "")


@dataclass
class FetchResult:
    status: int
    headers: dict
    body: bytes
    url: str
    redirects: list = field(default_factory=list)
    connected: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def content_type(self) -> str:
        return self.headers.get("Content-Type", "") or self.headers.get("content-type", "")

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def require_ok(self) -> "FetchResult":
        if not self.ok:
            raise FetchRefused("status", f"status {self.status}")
        return self


# -- R1: one strict parser ----------------------------------------------------------------------------------------
def parse_url(url: str, pol: Policy) -> URLParts:
    if not isinstance(url, str) or not url or len(url) > MAX_URL:
        raise FetchRefused("parse", "empty or too long")
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in url) or "\\" in url:
        raise FetchRefused("parse", "control character, whitespace or backslash")
    if any(ord(c) > 0x7E for c in url):
        raise FetchRefused("parse", "non-ASCII character")
    m = _URL.match(url)
    if not m:
        scheme = url.split(":", 1)[0].lower() if ":" in url else ""
        if scheme and scheme not in pol.schemes and re.match(r"^[a-z][a-z0-9+.-]*$", scheme):
            raise FetchRefused("scheme", scheme)
        raise FetchRefused("parse", "not an absolute URL")
    scheme = m["scheme"].lower()
    if scheme not in pol.schemes:
        raise FetchRefused("scheme", scheme)
    authority = m["authority"]
    if "@" in authority:
        raise FetchRefused("userinfo", "credentials in the URL")
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            raise FetchRefused("parse", "unterminated IPv6 literal")
        host, rest = authority[1:end], authority[end + 1:]
        if "%" in host:
            raise FetchRefused("host", "zone identifier")
        try:
            host = str(ipaddress.IPv6Address(host))
        except ValueError:
            raise FetchRefused("host", "invalid IPv6 literal") from None
        is_ip = True
    else:
        host, _, port_text = authority.partition(":")
        rest = (":" + port_text) if _ else ""
        host = host.lower()
        is_ip = False
        if not host:
            raise FetchRefused("host", "empty host")
        if "%" in host:
            raise FetchRefused("host", "percent-encoded host")
        if host.endswith("."):
            raise FetchRefused("host", "trailing dot")
        labels = host.split(".")
        if all(_NUMERICISH.match(label) for label in labels) or _NUMERICISH.match(labels[-1]):
            # an IPv4 literal must be the canonical dotted quad
            if len(labels) != 4 or not all(re.fullmatch(r"0|[1-9][0-9]{0,2}", label) for label in labels) \
                    or any(int(label) > 255 for label in labels):
                raise FetchRefused("host", "non-canonical IPv4 literal")
            is_ip = True
        elif not all(_LABEL.match(label) for label in labels) or len(host) > 253:
            raise FetchRefused("host", "invalid host name")
    if rest:
        if not re.fullmatch(r":[1-9][0-9]{0,4}", rest):       # canonical digits only (no sign, no leading 0)
            raise FetchRefused("port", "invalid port")
        port = int(rest[1:])
    else:
        port = pol.default_port(scheme)
    if port not in pol.ports or not 0 < port < 65536:
        raise FetchRefused("port", str(port))
    return URLParts(scheme, host, port, m["path"] or "/", m["query"], is_ip)


# -- R2, R3: resolve once, classify every address -------------------------------------------------------------------
def resolve(parts: URLParts, pol: Policy) -> str:
    if parts.is_ip:
        addresses = [parts.host]
    else:
        try:
            infos = socket.getaddrinfo(parts.host, parts.port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError):
            raise FetchRefused("resolve", parts.host) from None
        addresses = sorted({info[4][0] for info in infos})
        if not addresses:
            raise FetchRefused("resolve", parts.host)
    for address in addresses:
        if not pol.allows_address(address):
            raise FetchRefused("address", address)
    # connect to the IPv4 address the check approved (an IPv4-mapped answer connects as IPv4)
    return str(policy_mod.unwrap(addresses[0]))


def check_url(url: str, policy: Policy | None = None) -> tuple[URLParts, str]:
    """R1–R3 without fetching: (parts, the address a request would be pinned to). For save-time checks; a stored
    URL must still go through safe_fetch at every use (R9)."""
    pol = policy or policy_mod.load()
    parts = parse_url(url, pol)
    return parts, resolve(parts, pol)


# -- R4: a transport pinned to the checked address -----------------------------------------------------------------
def _connect_pinned(conn, ip: str, connect_timeout: float):
    """Connect to the checked address only (no name lookup here or anywhere after R2)."""
    try:
        return socket.create_connection((ip, conn.port), connect_timeout)
    except socket.timeout as exc:
        raise ConnectTimeoutError(conn, f"Connection to {ip} timed out") from exc
    except OSError as exc:
        raise NewConnectionError(conn, f"Failed to establish a new connection: {exc}") from exc


def _pinned_adapter(ip: str, connect_timeout: float) -> HTTPAdapter:
    class PinnedHTTPConnection(HTTPConnection):
        def _new_conn(self):
            return _connect_pinned(self, ip, connect_timeout)

    class PinnedHTTPSConnection(HTTPSConnection):
        def _new_conn(self):
            return _connect_pinned(self, ip, connect_timeout)

    class PinnedHTTPPool(HTTPConnectionPool):
        ConnectionCls = PinnedHTTPConnection

    class PinnedHTTPSPool(HTTPSConnectionPool):
        ConnectionCls = PinnedHTTPSConnection

    class PinnedAdapter(HTTPAdapter):
        def init_poolmanager(self, *args, **kwargs):
            super().init_poolmanager(*args, **kwargs)
            self.poolmanager.pool_classes_by_scheme = {"http": PinnedHTTPPool, "https": PinnedHTTPSPool}

    return PinnedAdapter(max_retries=0)


def _record_refusal(url: str, reason: str, detail: str) -> None:
    try:
        from nexalink_worker.recorder import record
    except ImportError:  # outside a worker (unit tests of other services)
        return
    record(client="safe_fetch", url=url[:512], connected=None, error=f"refused:{reason}", refused=reason,
           detail=detail[:200])


def _reason_for(exc: Exception) -> str:
    """A timeout is a limit (R7); every other transport failure is `network`."""
    if isinstance(exc, requests.exceptions.Timeout):
        return "limit"
    if any(isinstance(arg, (ReadTimeoutError, ConnectTimeoutError)) for arg in exc.args):
        return "limit"
    return "network"


def _one_hop(parts: URLParts, ip: str, method: str, headers: dict, body, pol: Policy, deadline: float):
    session = requests.Session()
    session.trust_env = False          # never an environment proxy
    session.mount("http://", _pinned_adapter(ip, pol.connect_timeout_s))
    session.mount("https://", _pinned_adapter(ip, pol.connect_timeout_s))
    send_headers = {k: v for k, v in headers.items() if k.lower() not in HOP_BY_HOP}
    send_headers["Host"] = parts.host_header
    send_headers.setdefault("User-Agent", USER_AGENT)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FetchRefused("limit", "total timeout")
    try:
        resp = session.request(method, parts.url(), headers=send_headers, data=body, allow_redirects=False,
                               stream=True, timeout=(min(pol.connect_timeout_s, remaining), remaining))
    except requests.exceptions.RequestException as exc:
        session.close()
        raise FetchRefused(_reason_for(exc), type(exc).__name__) from None
    return session, resp


def _read_body(resp, pol: Policy, deadline: float) -> bytes:
    chunks, size = [], 0
    try:
        for chunk in resp.iter_content(65536):
            size += len(chunk)
            if size > pol.max_bytes:
                raise FetchRefused("limit", "body too large")
            if time.monotonic() > deadline:
                raise FetchRefused("limit", "total timeout")
            chunks.append(chunk)
    except requests.exceptions.RequestException as exc:
        raise FetchRefused(_reason_for(exc), type(exc).__name__) from None
    return b"".join(chunks)


def safe_fetch(url: str, method: str = "GET", headers: dict | None = None, body=None, purpose: str = "generic",
               policy: Policy | None = None, follow_redirects: bool = True) -> FetchResult:
    """Fetch `url` under the destination policy. Raises FetchRefused for every refusal and failure."""
    pol = policy or policy_mod.load()
    method = (method or "GET").upper()
    if not re.fullmatch(r"[A-Z]{3,10}", method):
        raise FetchRefused("parse", "method")
    headers = {str(k): str(v) for k, v in (headers or {}).items()}
    if any(re.search(r"[\r\n]", k + v) for k, v in headers.items()):
        raise FetchRefused("parse", "CR/LF in a header")
    if isinstance(body, str):
        body = body.encode("utf-8")
    deadline = time.monotonic() + pol.total_timeout_s
    redirects: list[str] = []
    current = url
    origin = None
    try:
        while True:
            parts = parse_url(current, pol)                         # R1
            ip = resolve(parts, pol)                                # R2, R3
            if origin is not None and parts.origin != origin:      # R6: a new origin gets no credentials
                headers = {k: v for k, v in headers.items() if k.lower() in SAFE_HEADERS}
            origin = parts.origin
            session, resp = _one_hop(parts, ip, method, headers, body, pol, deadline)   # R4, R5
            try:
                location = resp.headers.get("Location")
                if follow_redirects and resp.status_code in (301, 302, 303, 307, 308) and location:
                    if len(redirects) >= pol.max_redirects:
                        raise FetchRefused("redirect", "too many redirects")
                    nxt = urljoin(parts.url(), location)
                    redirects.append(nxt)
                    if resp.status_code == 303 or (resp.status_code in (301, 302) and method == "POST"):
                        if method != "HEAD":
                            method, body = "GET", None
                            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
                    current = nxt
                    continue
                data = _read_body(resp, pol, deadline)              # R7
                result = FetchResult(resp.status_code, dict(resp.headers), data, parts.url(), redirects, ip)
            finally:
                resp.close()
                session.close()
            if result.ok and not pol.allows_content_type(purpose, result.content_type):
                raise FetchRefused("type", result.content_type)
            return result
    except FetchRefused as exc:
        _record_refusal(current, exc.reason, exc.detail)
        raise


# -- WeasyPrint ---------------------------------------------------------------------------------------------------
def policy_url_fetcher(policy: Policy | None = None):
    """A WeasyPrint 70 URL fetcher: data: URLs are served directly, http(s) go through safe_fetch, everything
    else (file:, ftp:, …) is refused, so stylesheets, images and attachments all obey the policy."""
    from weasyprint.urls import URLFetcher, URLFetcherResponse   # only the export image has WeasyPrint

    class PolicyURLFetcher(URLFetcher):
        def fetch(self, url, headers=None):
            scheme = url.split(":", 1)[0].lower() if ":" in url else ""
            if scheme == "data":
                return super().fetch(url, headers)
            if scheme not in ("http", "https"):
                _record_refusal(url, "scheme", scheme)
                raise FetchRefused("scheme", scheme)
            result = safe_fetch(url, headers=None, purpose="document", policy=policy)
            ctype = result.content_type or "application/octet-stream"
            return URLFetcherResponse(result.url, result.body, {"Content-Type": ctype}, result.status)

    return PolicyURLFetcher(timeout=(policy or policy_mod.load()).total_timeout_s, allow_redirects=False)
