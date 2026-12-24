"""Per-account rate limits, in memory (one gunicorn process)."""
from __future__ import annotations

import threading
import time
from collections import deque

from flask import g, has_request_context

_lock = threading.Lock()
_windows: dict[str, deque] = {}


def _account() -> str:
    if has_request_context() and g.get("user"):
        return str(g.user["id"])
    return "anonymous"


def allow(key: str, limit: int, per_seconds: float, cost: int = 1) -> bool:
    """True if `cost` more events fit in the account's window for `key` (and records them)."""
    full = f"{_account()}:{key}"
    now = time.monotonic()
    with _lock:
        window = _windows.setdefault(full, deque())
        while window and window[0] <= now - per_seconds:
            window.popleft()
        if len(window) + cost > limit:
            return False
        window.extend([now] * cost)
        return True


def remaining(key: str, limit: int, per_seconds: float) -> int:
    full = f"{_account()}:{key}"
    now = time.monotonic()
    with _lock:
        window = _windows.get(full, deque())
        return max(0, limit - sum(1 for t in window if t > now - per_seconds))


def reset(prefix: str = "") -> None:
    with _lock:
        for k in [k for k in _windows if prefix in k]:
            del _windows[k]
