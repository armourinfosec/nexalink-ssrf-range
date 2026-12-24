"""Observations to the validator's observer API (job windows, connections, outputs)."""
from __future__ import annotations

import json
import sys
import urllib.request


class Observer:
    def __init__(self, base_url: str, token: str, worker: str):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.worker = worker
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _post(self, kind: str, payload: dict) -> None:
        body = json.dumps({"kind": kind, "worker": self.worker, **payload}).encode()
        req = urllib.request.Request(self.base_url + "/v1/observe", data=body, method="POST",
                                     headers={"Content-Type": "application/json", "X-Observer-Token": self.token})
        try:
            with self._opener.open(req, timeout=3) as resp:
                resp.read()
        except OSError as exc:  # the validator restarting must never break a feature
            sys.stderr.write(f"observer: {kind} not delivered ({exc})\n")

    def job_start(self, ctx, started: float) -> None:
        self._post("job.start", {"job_id": ctx.job_id, "lab": ctx.lab, "op": ctx.op, "mode": ctx.mode,
                                 "trigger": ctx.trigger, "actor": ctx.actor, "started_at": started,
                                 "inputs": ctx.params})

    def fetch(self, ctx, fetch: dict) -> None:
        self._post("fetch", {"job_id": ctx.job_id, "lab": ctx.lab, **fetch})

    def output(self, ctx, text: str) -> None:
        self._post("output", {"job_id": ctx.job_id, "lab": ctx.lab, "text": text})

    def job_end(self, ctx, ended: float, ok: bool, error_kind) -> None:
        self._post("job.end", {"job_id": ctx.job_id, "lab": ctx.lab, "ended_at": ended, "ok": ok,
                               "error_kind": error_kind})
