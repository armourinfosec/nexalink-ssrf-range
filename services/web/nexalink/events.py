"""In-process business events, so one feature can react to another (for example webhook deliveries on
`link.created`). `on(event)(fn)` registers fn(payload); `emit(event, payload)` calls every handler, isolating
failures so the request that emitted the event never fails because of a subscriber."""
from __future__ import annotations

import logging

HANDLERS: dict[str, list] = {}
log = logging.getLogger("nexalink.events")


def on(event: str):
    def deco(fn):
        HANDLERS.setdefault(event, []).append(fn)
        return fn
    return deco


def emit(event: str, payload: dict) -> None:
    for fn in HANDLERS.get(event, []) + HANDLERS.get("*", []):
        try:
            fn(dict(payload, event=event))
        except Exception:  # noqa: BLE001
            log.exception("event handler failed for %s", event)
