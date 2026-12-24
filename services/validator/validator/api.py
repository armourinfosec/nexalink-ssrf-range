"""The validator's two HTTP APIs (docs/contracts.md §5-§7, §9).

observer  appnet :7101   X-Observer-Token   workers post job.start / fetch / output / job.end
control   control :7100  X-Academy-Token    the academy's lab views and actions
                         X-Target-Token     target events and the cloud credential calls
"""
from __future__ import annotations

import logging

from nexalink_common import httpd
from nexalink_common.httpd import HTTPError

from .config import MODES
from .service import LabService

log = logging.getLogger("nexalink.validator.api")


def observer_app(service: LabService) -> httpd.App:
    app = httpd.App("validator-observer")
    token = service.settings.observer_token

    @app.route("GET", r"/healthz")
    def health(req):
        return {"ok": True, "service": "validator"}

    @app.route("POST", r"/v1/observe")
    def observe(req):
        httpd.require_token(req, "X-Observer-Token", token)
        body = req.json()
        if not isinstance(body, dict) or not body.get("kind"):
            raise HTTPError(400, "an observation needs a kind")
        # the worker named in an observation must be the worker that sent it
        if service.settings.worker_for_ip(req.client_ip) != body.get("worker"):
            raise HTTPError(403, "observation from another address")
        return {"ok": True, "accepted": service.observe(body)}

    return app


def control_app(service: LabService) -> httpd.App:
    app = httpd.App("validator-control")
    s = service.settings

    def academy(req):
        httpd.require_token(req, "X-Academy-Token", s.academy_token)

    def target(req):
        httpd.require_token(req, "X-Target-Token", s.target_token)

    def lab_or_404(lab_id: str):
        lab = service.lab(lab_id)
        if lab is None:
            raise HTTPError(404, "unknown lab")
        return lab

    @app.route("GET", r"/healthz")
    def health(req):
        return {"ok": True, "service": "validator", "labs": len(service.labs)}

    # -- academy -------------------------------------------------------------------------------------------------
    @app.route("GET", r"/v1/labs")
    def labs(req):
        academy(req)
        return service.all_views()

    @app.route("GET", r"/v1/labs/(?P<lab_id>[a-z0-9-]+)")
    def lab(req, lab_id):
        academy(req)
        return service.lab_view(lab_or_404(lab_id), detail=True)

    @app.route("POST", r"/v1/labs/(?P<lab_id>[a-z0-9-]+)/launch")
    def launch(req, lab_id):
        academy(req)
        return service.launch(lab_or_404(lab_id))

    @app.route("POST", r"/v1/labs/(?P<lab_id>[a-z0-9-]+)/mode")
    def mode(req, lab_id):
        academy(req)
        value = req.json().get("mode")
        if value not in MODES:
            raise HTTPError(400, "mode must be vulnerable or secure")
        return service.set_mode(lab_or_404(lab_id), value)

    @app.route("POST", r"/v1/labs/(?P<lab_id>[a-z0-9-]+)/reset")
    def reset(req, lab_id):
        academy(req)
        view, problems = service.reset(lab_or_404(lab_id))
        return dict(view, problems=problems)

    @app.route("POST", r"/v1/reset-all")
    def reset_all(req):
        academy(req)
        views, problems = service.reset_all()
        return {"labs": views, "problems": problems}

    @app.route("POST", r"/v1/mode-all")
    def mode_all(req):
        academy(req)
        value = req.json().get("mode")
        if value not in MODES:
            raise HTTPError(400, "mode must be vulnerable or secure")
        return {"labs": service.mode_all(value)}

    @app.route("GET", r"/v1/environment")
    def environment(req):
        academy(req)
        return service.environment()

    @app.route("GET", r"/v1/solves")
    def solves(req):
        academy(req)
        try:
            since = int(req.query.get("since") or 0)
        except ValueError:
            raise HTTPError(400, "since must be a number")
        return service.solves(since)

    @app.route("POST", r"/v1/reconcile")
    def reconcile(req):
        academy(req)
        service.reconcile_once()
        return {"ok": True}

    # -- targets -------------------------------------------------------------------------------------------------
    @app.route("POST", r"/v1/events")
    def events(req):
        target(req)
        body = req.json()
        if not isinstance(body, dict) or not body.get("target") or not body.get("event"):
            raise HTTPError(400, "an event needs target and event")
        return {"ok": True, "result": service.event(body)}

    @app.route("POST", r"/v1/cloud/mint")
    def mint(req):
        target(req)
        body = req.json()
        try:
            return service.mint(str(body.get("source_ip") or ""), str(body.get("path") or ""))
        except ValueError as exc:
            raise HTTPError(404, str(exc))

    @app.route("POST", r"/v1/cloud/lookup")
    def lookup(req):
        target(req)
        found = service.lookup(str(req.json().get("access_key_id") or ""))
        if found is None:
            raise HTTPError(404, "unknown access key")
        return found

    @app.route("POST", r"/v1/cloud/session")
    def session(req):
        target(req)
        return {"valid": service.session_valid(str(req.json().get("token") or ""))}

    return app
