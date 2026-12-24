"""What every previews operation shares: reading a response within limits and the errors a user sees."""
from __future__ import annotations

import requests

from nexalink_fetch.safe import USER_MESSAGE, FetchRefused, FetchResult, safe_fetch
from nexalink_worker.recorder import record
from nexalink_worker.runtime import OpError

TIMEOUT = (5, 10)                 # connect, read (seconds)
MAX_BYTES = 2 * 1024 * 1024
USER_AGENT = "NexaLinkPreviews/3.8 (+https://nexalink.example/bot)"
HEADERS = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}


def read_body(resp: requests.Response, limit: int = MAX_BYTES) -> bytes:
    chunks, size = [], 0
    for chunk in resp.iter_content(65536):
        size += len(chunk)
        if size > limit:
            break
        chunks.append(chunk)
    return b"".join(chunks)[:limit]


def could_not_fetch(kind: str = "network") -> OpError:
    return OpError(USER_MESSAGE, kind=kind)


def refused(exc: FetchRefused) -> OpError:
    return OpError(USER_MESSAGE, kind="refused", detail={"reason": exc.reason})


def refuse_without_fetching(url: str, reason: str, detail: str = "") -> OpError:
    """A secure operation that never fetches the URL it was given (R9) still leaves a line for the evidence."""
    record(client="safe_fetch", url=str(url)[:512], connected=None, error=f"refused:{reason}", refused=reason,
           detail=detail[:200])
    return OpError(USER_MESSAGE, kind="refused", detail={"reason": reason})


def secure_get(url: str, purpose: str = "generic", **kw) -> FetchResult:
    """safe_fetch at the point of connection; every refusal becomes the one user message."""
    try:
        return safe_fetch(url, purpose=purpose, **kw)
    except FetchRefused as exc:
        raise refused(exc) from None


def ctype_of(headers) -> str:
    return headers.get("Content-Type", "") or headers.get("content-type", "")
