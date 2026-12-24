"""Small helpers the imports operations share: reading parameters and turning a transfer into bytes or a business
error. The engines themselves are the shared `nexalink_fetch` clients (pycurl/libcurl, urllib.request) and
`safe_fetch` (requests under the destination policy)."""
from __future__ import annotations

from nexalink_fetch.safe import FetchRefused, safe_fetch
from nexalink_worker.runtime import OpError

from .documents import Unreadable

REFUSED = "We couldn't fetch that URL."


def url_param(params: dict, key: str = "url") -> str:
    url = str(params.get(key) or "").strip()
    if not url:
        raise OpError("Enter a URL.", kind="invalid", status=400)
    if len(url) > 2048:
        raise OpError("That URL is too long.", kind="invalid", status=400)
    return url


# A peer that closes or resets the connection after answering (Redis after QUIT, a server without keep-alive)
# still delivered its answer: libcurl reports a receive error (56) or a partial transfer (18) with a body.
_ANSWERED_THEN_CLOSED = (18, 56)


def curl_usable(res) -> bool:
    return (not res.error_code or (res.error_code in _ANSWERED_THEN_CLOSED and bool(res.body))) and res.status < 400


def curl_body(res) -> bytes:
    """The body of a libcurl transfer (CurlResult), or a business error."""
    if res.error_code and not (res.error_code in _ANSWERED_THEN_CLOSED and res.body):
        raise OpError(REFUSED, kind="fetch_failed")
    if res.status >= 400:
        raise OpError(f"The server answered with HTTP {res.status}.", kind="http_status")
    return res.body


def urllib_body(res) -> bytes:
    """The body of a urllib.request transfer (UrllibResult), or a business error."""
    if res.error == "HTTPError" or res.status >= 400:
        raise OpError(f"The server answered with HTTP {res.status}.", kind="http_status")
    if res.error:
        raise OpError(REFUSED, kind="fetch_failed")
    return res.body


def checked(url: str, purpose: str = "generic", method: str = "GET", headers: dict | None = None, body=None):
    """safe_fetch under the destination policy; every refusal and failure ends the job as `refused`."""
    try:
        return safe_fetch(url, method=method, headers=headers, body=body, purpose=purpose).require_ok()
    except FetchRefused:
        raise OpError(REFUSED, kind="refused") from None


def unreadable(exc: Unreadable, message: str | None = None) -> OpError:
    return OpError(message or exc.message, kind="unreadable", detail={"excerpt": exc.excerpt})
