"""The engines NexaLink's vulnerable code paths use, each recording what it connected to (for the validator).

requests is recorded automatically (nexalink_worker.recorder patches urllib3 and http.client); these helpers add
libcurl (pycurl) and `urllib.request`, whose non-HTTP schemes (file:, ftp:, gopher:, dict:) never reach those
patches. None of them applies the destination policy: secure code uses nexalink_fetch.safe.safe_fetch.
"""
from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from io import BytesIO
from urllib.parse import urlsplit

import pycurl

MAX_BYTES = 2 * 1024 * 1024
_PROTO_NAMES = ("http", "https", "ftp", "ftps", "file", "dict", "gopher", "gophers", "imap", "imaps", "ldap",
                "ldaps", "pop3", "pop3s", "smtp", "smtps", "telnet", "tftp", "scp", "sftp", "smb", "smbs", "rtsp",
                "rtmp", "mqtt", "ws", "wss")


def _record(**fields) -> None:
    try:
        from nexalink_worker.recorder import record
    except ImportError:
        return
    record(**fields)


def protocol_mask(names: str | None):
    """'http,https' → a pycurl PROTO_* bitmask; 'all' → PROTO_ALL; None → None (leave libcurl's default)."""
    if names is None:
        return None
    if names.strip().lower() == "all":
        return pycurl.PROTO_ALL
    mask = 0
    for name in names.split(","):
        name = name.strip().lower()
        if not name:
            continue
        if name not in _PROTO_NAMES or not hasattr(pycurl, "PROTO_" + name.upper()):
            raise ValueError(f"unknown protocol {name!r}")
        mask |= getattr(pycurl, "PROTO_" + name.upper())
    return mask


@dataclass
class CurlResult:
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    primary_ip: str = ""
    primary_port: int = 0
    effective_url: str = ""
    error: str = ""            # libcurl's message, empty on success
    error_code: int = 0        # CURLE_* number, 0 on success
    truncated: bool = False

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")


def curl_fetch(url: str, method: str = "GET", headers: dict | None = None, body=None, follow: bool = False,
               protocols: str | None = None, redir_protocols: str | None = None, timeout: float = 10,
               max_bytes: int = MAX_BYTES, connect_timeout: float = 5, max_redirects: int = 5) -> CurlResult:
    """One libcurl transfer. Errors are returned in the result (error, error_code), never raised, so a feature can
    show (or hide) libcurl's error class."""
    result = CurlResult()
    buf = BytesIO()
    raw_headers: list[str] = []

    def write(chunk: bytes):
        if buf.tell() + len(chunk) > max_bytes:
            buf.write(chunk[: max(0, max_bytes - buf.tell())])
            result.truncated = True
            return 0           # abort the transfer (CURLE_WRITE_ERROR), reported as a truncation
        buf.write(chunk)
        return None

    def header(line: bytes):
        text = line.decode("iso-8859-1").rstrip("\r\n")
        if text.upper().startswith("HTTP/"):
            raw_headers.clear()      # a new response (after a redirect)
        elif ":" in text:
            raw_headers.append(text)

    c = pycurl.Curl()
    try:
        c.setopt(pycurl.URL, url)
        c.setopt(pycurl.NOPROXY, "*")
        c.setopt(pycurl.NOSIGNAL, 1)
        c.setopt(pycurl.CONNECTTIMEOUT_MS, int(connect_timeout * 1000))
        c.setopt(pycurl.TIMEOUT_MS, int(timeout * 1000))
        c.setopt(pycurl.WRITEFUNCTION, write)
        c.setopt(pycurl.HEADERFUNCTION, header)
        c.setopt(pycurl.USERAGENT, "NexaLink-Importer/3.2 libcurl")
        if follow:
            c.setopt(pycurl.FOLLOWLOCATION, 1)
            c.setopt(pycurl.MAXREDIRS, max_redirects)
        mask = protocol_mask(protocols)
        if mask is not None:
            c.setopt(pycurl.PROTOCOLS, mask)
        rmask = protocol_mask(redir_protocols)
        if rmask is not None:
            c.setopt(pycurl.REDIR_PROTOCOLS, rmask)
        method = (method or "GET").upper()
        if body is not None:
            c.setopt(pycurl.POSTFIELDS, body.encode() if isinstance(body, str) else body)
        if method == "HEAD":
            c.setopt(pycurl.NOBODY, 1)
        elif method not in ("GET",) and not (method == "POST" and body is not None):
            c.setopt(pycurl.CUSTOMREQUEST, method)
        if headers:
            c.setopt(pycurl.HTTPHEADER, [f"{k}: {v}" for k, v in headers.items()])
        try:
            c.perform()
        except pycurl.error as exc:
            code, message = exc.args[0], exc.args[1] if len(exc.args) > 1 else ""
            if not (result.truncated and code == pycurl.E_WRITE_ERROR):
                result.error_code, result.error = int(code), str(message)
        result.status = int(c.getinfo(pycurl.RESPONSE_CODE) or 0)
        result.primary_ip = c.getinfo(pycurl.PRIMARY_IP) or ""
        result.primary_port = int(c.getinfo(pycurl.PRIMARY_PORT) or 0)
        result.effective_url = c.getinfo(pycurl.EFFECTIVE_URL) or url
    finally:
        c.close()
    result.body = buf.getvalue()
    result.headers = {}
    for line in raw_headers:
        k, _, v = line.partition(":")
        result.headers[k.strip().lower()] = v.strip()
    try:
        parts = urlsplit(result.effective_url)
        host, port = parts.hostname, parts.port
    except ValueError:
        host, port = None, None
    _record(client="pycurl", url=url[:512], effective_url=result.effective_url[:512], host=host, port=port,
            connected=result.primary_ip or None, connected_port=result.primary_port or None, status=result.status,
            error=result.error or None, error_code=result.error_code or None)
    return result


@dataclass
class UrllibResult:
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    url: str = ""
    error: str = ""            # the exception class name, empty on success
    error_reason: str = ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # default handlers: http, ftp, file, data


def urllib_fetch(url: str, method: str = "GET", headers: dict | None = None, body=None, timeout: float = 10,
                 max_bytes: int = MAX_BYTES) -> UrllibResult:
    """`urllib.request.urlopen` with its default handlers (http, https, ftp, file, data and redirects) and no proxy.
    Errors are returned in the result."""
    result = UrllibResult(url=url)
    data = body.encode() if isinstance(body, str) else body
    try:
        req = urllib.request.Request(url, data=data, method=(method or "GET").upper(), headers=dict(headers or {}))
        req.add_header("User-Agent", "NexaLink-Calendar/1.4 Python-urllib")
        with _OPENER.open(req, timeout=timeout) as resp:
            result.status = getattr(resp, "status", None) or 200
            result.headers = {k.lower(): v for k, v in resp.headers.items()}
            result.body = resp.read(max_bytes + 1)[:max_bytes]
            result.url = resp.geturl()
    except urllib.error.HTTPError as exc:
        result.status = exc.code
        result.headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
        try:
            result.body = exc.read(max_bytes)
        except OSError:
            result.body = b""
        result.error, result.error_reason = "HTTPError", str(exc.reason)
    except urllib.error.URLError as exc:
        result.error, result.error_reason = "URLError", str(exc.reason)
    except (OSError, ValueError) as exc:
        result.error, result.error_reason = type(exc).__name__, str(exc)
    try:
        parts = urlsplit(url)
        host, port, scheme = parts.hostname, parts.port, parts.scheme.lower()
    except ValueError:
        host, port, scheme = None, None, ""
    _record(client="urllib", url=url[:512], scheme=scheme, host=host, port=port, status=result.status or None,
            error=result.error or None, final_url=result.url[:512])
    return result
