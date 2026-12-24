"""The NexaLink worker runtime (Python workers: previews, hooks, imports, feeds, export).

Contract (PLAN §2.3):
  RPC on the appnet address, port 7000:
    GET  /healthz
    POST /v1/ops/<operation>        X-NexaLink-Service-Key   a business operation; the worker maps it to its lab
    POST /v1/baseline/<operation>   X-NexaLink-Service-Key   the same features for seeded data (always secure)
    GET  /v1/control/status | info, POST /v1/control/seed, POST /v1/control/labs/<lab>/reset | mode
                                    X-NexaLink-Control-Key   held by the validator only
  Jobs run one at a time per worker; each lab job reports job.start, fetch, output and job.end to the validator's
  observer API, so the validator can attribute what internal services saw to exactly one job.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
import traceback
import uuid
from dataclasses import dataclass, field
from typing import Callable

from nexalink_common import httpd, secretsfd, selfcheck
from nexalink_common.httpd import HTTPError, Response, json_response

from . import observe
from .recorder import Recorder

JOB_TIMEOUT_S = 15.0


class OpError(Exception):
    """A business error shown to the user (message) with a machine error kind."""

    def __init__(self, message: str, kind: str = "error", status: int = 422, detail: dict | None = None):
        super().__init__(message)
        self.message = message
        self.kind = kind
        self.status = status
        self.detail = detail or {}


@dataclass
class Op:
    name: str
    lab: str | None
    vulnerable: Callable | None = None
    secure: Callable | None = None
    baseline: Callable | None = None


@dataclass
class Context:
    worker: "Worker"
    job_id: str
    op: str
    lab: str | None
    mode: str
    params: dict
    actor: dict
    trigger: str
    recorder: Recorder = field(default_factory=Recorder)
    extra_output: list = field(default_factory=list)

    def slot(self, name: str, default: str = "") -> str:
        return self.worker.slots.get(name, default)

    def output(self, text: str) -> None:
        """Text the feature delivered somewhere other than its return value (a reply sent to an address)."""
        self.extra_output.append(text)

    @property
    def secure(self) -> bool:
        return self.mode == "secure"


class Worker:
    def __init__(self, name: str, engine: str, versions: dict, imds_policy: str = "optional"):
        self.name = name
        self.engine = engine
        self.versions = versions
        self.imds_policy = imds_policy
        self.ops: dict[str, Op] = {}
        self.modes: dict[str, str] = {}
        self.slots: dict[str, str] = {}
        self.generations: dict[str, int] = {}
        self.reset_hooks: list[Callable[[str | None], None]] = []
        self.seed_hooks: list[Callable[[dict], None]] = []
        self.lock = threading.Lock()
        self.secrets = secretsfd.load(("SERVICE_KEY_SHA256", "OBSERVER_TOKEN", "CONTROL_KEY"))
        self.default_mode = os.environ.get("NEXALINK_DEFAULT_MODE", "vulnerable")
        self.observer = observe.Observer(os.environ.get("VALIDATOR_OBSERVER_URL", "http://validator:7101"),
                                         self.secrets.get("OBSERVER_TOKEN", ""), name)
        self.started_at = time.time()

    # -- registration ---------------------------------------------------------------------------------------------
    def lab_op(self, name: str, lab: str, vulnerable: Callable, secure: Callable) -> None:
        self.ops[name] = Op(name, lab, vulnerable, secure)
        self.modes.setdefault(lab, self.default_mode)

    def baseline_op(self, name: str, fn: Callable) -> None:
        self.ops[name] = Op(name, None, baseline=fn)

    def labs(self) -> list[str]:
        return sorted({op.lab for op in self.ops.values() if op.lab})

    # -- jobs -----------------------------------------------------------------------------------------------------
    def run(self, op_name: str, params: dict, actor: dict | None = None, trigger: str = "interactive",
            baseline: bool = False) -> tuple[int, dict]:
        op = self.ops.get(op_name)
        if op is None:
            return 404, {"ok": False, "error": "unknown operation", "error_kind": "unknown_op"}
        if baseline or op.lab is None:
            fn = op.baseline or op.secure
            lab, mode = None, "secure"
        else:
            lab = op.lab
            mode = self.modes.get(lab, self.default_mode)
            fn = op.vulnerable if mode == "vulnerable" else op.secure
        if fn is None:
            return 404, {"ok": False, "error": "unknown operation", "error_kind": "unknown_op"}
        ctx = Context(self, uuid.uuid4().hex[:16], op_name, lab, mode, params or {}, actor or {}, trigger)
        acquired = self.lock.acquire(timeout=JOB_TIMEOUT_S * 2)
        if not acquired:
            return 503, {"ok": False, "error": "The service is busy. Try again in a moment.", "error_kind": "busy"}
        started = time.time()
        status, result, error_kind = 200, {}, None
        try:
            if lab:
                self.observer.job_start(ctx, started)
            with ctx.recorder.active():
                try:
                    data = fn(ctx, ctx.params, ctx.actor)
                    result = {"ok": True, "result": data if data is not None else {}}
                except OpError as exc:
                    error_kind = exc.kind
                    status = exc.status
                    result = {"ok": False, "error": exc.message, "error_kind": exc.kind, "detail": exc.detail}
                except Exception:  # noqa: BLE001
                    traceback.print_exc()
                    error_kind = "internal"
                    status = 500
                    result = {"ok": False, "error": "Something went wrong. Try again later.", "error_kind": "internal"}
        finally:
            ended = time.time()
            result["meta"] = {"op": op_name, "mode": mode, "job_id": ctx.job_id,
                              "elapsed_ms": int((ended - started) * 1000), "error_kind": error_kind}
            if lab:
                for fetch in ctx.recorder.fetches:
                    self.observer.fetch(ctx, fetch)
                text = json.dumps({k: v for k, v in result.items() if k != "meta"}, ensure_ascii=False)
                outputs = [text] + ctx.extra_output
                self.observer.output(ctx, "\n".join(outputs)[:262144])
                self.observer.job_end(ctx, ended, result.get("ok", False), error_kind)
            self.lock.release()
        return status, result

    def run_background(self, op_name: str, params: dict, actor: dict | None = None, trigger: str = "background",
                       delay: float = 0.0) -> None:
        def go():
            if delay:
                time.sleep(delay)
            try:
                self.run(op_name, params, actor, trigger)
            except Exception:  # noqa: BLE001
                traceback.print_exc()
        threading.Thread(target=go, daemon=True).start()

    # -- control --------------------------------------------------------------------------------------------------
    def reset(self, lab: str | None) -> None:
        for hook in self.reset_hooks:
            hook(lab)
        if lab:
            self.generations[lab] = self.generations.get(lab, 0) + 1

    def info(self) -> dict:
        return {
            "service": self.name, "engine": self.engine, "versions": self.versions, "imds_policy": self.imds_policy,
            "labs": {lab: {"mode": self.modes.get(lab, self.default_mode), "generation": self.generations.get(lab, 0)}
                     for lab in self.labs()},
            "operations": {name: op.lab for name, op in sorted(self.ops.items())},
            "slots": sorted(self.slots), "process": selfcheck.report(), "uptime_s": int(time.time() - self.started_at),
        }

    # -- HTTP -----------------------------------------------------------------------------------------------------
    def _check_service_key(self, req) -> None:
        given = req.header("X-NexaLink-Service-Key")
        want = self.secrets.get("SERVICE_KEY_SHA256", "")
        if not given or not want or not hmac.compare_digest(hashlib.sha256(given.encode()).hexdigest(), want):
            raise HTTPError(403, "forbidden")

    def _check_control_key(self, req) -> None:
        given = req.header("X-NexaLink-Control-Key")
        want = self.secrets.get("CONTROL_KEY", "")
        if not given or not want or not hmac.compare_digest(given, want):
            raise HTTPError(403, "forbidden")

    def app(self) -> httpd.App:
        app = httpd.App(self.name)
        worker = self

        @app.route("GET", r"/healthz")
        def health(req):
            return {"ok": True, "service": worker.name, "engine": worker.engine, "client_versions": worker.versions,
                    "imds_policy": worker.imds_policy}

        @app.route("POST", r"/v1/(?P<kind>ops|baseline)/(?P<op>[a-z0-9_.-]+)")
        def op(req, kind, op):
            worker._check_service_key(req)
            body = req.json()
            status, result = worker.run(op, body.get("params") or {}, body.get("actor") or {},
                                        body.get("trigger", "interactive"), baseline=(kind == "baseline"))
            return json_response(result, status)

        @app.route("GET", r"/v1/control/(status|info)")
        def control_info(req):
            worker._check_control_key(req)
            return worker.info()

        @app.route("POST", r"/v1/control/seed")
        def control_seed(req):
            worker._check_control_key(req)
            body = req.json()
            worker.slots.update({str(k): str(v) for k, v in (body.get("slots") or {}).items()})
            for hook in worker.seed_hooks:
                hook(body.get("slots") or {})
            return {"ok": True, "slots": len(worker.slots)}

        @app.route("POST", r"/v1/control/labs/(?P<lab>[a-z0-9-]+)/reset")
        def control_reset(req, lab):
            worker._check_control_key(req)
            body = req.json()
            worker.slots.update({str(k): str(v) for k, v in (body.get("slots") or {}).items()})
            for hook in worker.seed_hooks:
                hook(body.get("slots") or {})
            worker.reset(lab)
            if body.get("mode") in ("vulnerable", "secure"):
                worker.modes[lab] = body["mode"]
            return {"ok": True, "lab": lab, "mode": worker.modes.get(lab)}

        @app.route("POST", r"/v1/control/labs/(?P<lab>[a-z0-9-]+)/mode")
        def control_mode(req, lab):
            worker._check_control_key(req)
            mode = req.json().get("mode")
            if mode not in ("vulnerable", "secure"):
                raise HTTPError(400, "mode must be vulnerable or secure")
            if lab != "all" and lab not in worker.labs():
                raise HTTPError(404, "unknown lab")
            for name in (worker.labs() if lab == "all" else [lab]):
                worker.modes[name] = mode
            return {"ok": True, "lab": lab, "mode": mode}

        return app

    def serve(self, rpc_host: str, rpc_port: int = 7000) -> None:
        httpd.serve(self.app(), rpc_host, rpc_port, background=False)
