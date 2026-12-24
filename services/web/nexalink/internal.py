"""Internal API on the control address, port 9000 (docs/contracts.md §8). Header X-Lab-Control-Token."""
from __future__ import annotations

import hmac

from flask import Blueprint, abort, current_app, jsonify, request

from . import auth, db, modes

bp = Blueprint("internal", __name__)


def _check():
    want = current_app.config["SETTINGS"].lab_control_token
    given = request.headers.get("X-Lab-Control-Token", "")
    if not want or not given or not hmac.compare_digest(given.encode(), want.encode()):
        abort(403)


def _body() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400)
    return data


@bp.get("/healthz")
def healthz():
    return {"ok": True, "service": "web"}


@bp.get("/internal/info")
def info():
    _check()
    seeds = current_app.config["SEEDS"]
    return {"modes": modes.all_modes(), "datasets": sorted(seeds.datasets),
            "default_mode": current_app.config["SETTINGS"].default_mode}


@bp.post("/internal/modes")
def set_modes():
    _check()
    values = _body().get("modes")
    if not isinstance(values, dict):
        abort(400)
    try:
        return {"ok": True, "modes": modes.set_modes(values)}
    except ValueError:
        abort(400)


@bp.post("/internal/datasets/restore")
def restore():
    _check()
    names = _body().get("datasets", [])
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        abort(400)
    try:
        done = current_app.config["SEEDS"].restore(db.get_db(), names)
    except KeyError as exc:
        resp = jsonify({"error": {"code": "unknown_dataset", "message": str(exc)}})
        resp.status_code = 400
        return resp
    return {"ok": True, "restored": done}


@bp.post("/internal/sessions/revoke")
def revoke():
    _check()
    body = _body()
    if body.get("all") is True:
        return {"ok": True, "revoked": auth.revoke_sessions(None)}
    users = body.get("users")
    if not isinstance(users, list):
        abort(400)
    return {"ok": True, "revoked": auth.revoke_sessions([str(u) for u in users])}
