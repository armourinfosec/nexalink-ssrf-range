"""Secrets handed over on file descriptor 3 by netinit.sh (or by the environment for services without it).

The fd is read once and closed, so nothing secret stays in the process environment, in a file or in /proc.
"""
from __future__ import annotations

import os

_cache: dict[str, str] | None = None


def load(names: tuple[str, ...] = ()) -> dict[str, str]:
    global _cache
    if _cache is not None:
        return _cache
    values: dict[str, str] = {}
    try:
        with os.fdopen(3, "r", encoding="utf-8") as fd:
            for line in fd.read().splitlines():
                if "=" in line:
                    key, _, value = line.partition("=")
                    values[key.strip()] = value.strip()
    except OSError:
        pass
    # Services that start without netinit (targets, the validator, the academy) take them from the environment
    # and remove them from it at once.
    for name in names:
        if name not in values and name in os.environ:
            values[name] = os.environ.pop(name)
    _cache = values
    return values
