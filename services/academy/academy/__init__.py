"""SSRF Range: the NexaLink Security Academy, the training dashboard of the NexaLink SSRF Range."""
from __future__ import annotations

import hmac
import secrets
import threading
from pathlib import Path

from flask import Flask, abort, request, session

from .catalog import Catalog
from .clients import OutsideClient, ValidatorClient
from .config import Settings, load_settings
from .solve import SolveStore, SolveTimer
from .store import ProgressStore

__all__ = ["create_app", "CSP", "SESSION_COOKIE"]

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
       "base-uri 'self'; form-action 'self'")
SESSION_COOKIE = "nexalink_academy_sid"


def create_app(settings: Settings | None = None, validator=None, outside=None) -> Flask:
    settings = settings or load_settings()
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=settings.secret_key,
        SESSION_COOKIE_NAME=SESSION_COOKIE,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=160 * 1024,     # an exploit-server file body is at most 64 KB
        TEMPLATES_AUTO_RELOAD=False,
    )
    app.extensions["settings"] = settings
    app.extensions["catalog"] = Catalog(settings.labs_dir)
    app.extensions["store"] = ProgressStore(settings.database_path)
    app.extensions["validator"] = validator or ValidatorClient(
        settings.validator_url, settings.academy_token, timeout=settings.validator_timeout,
        reset_timeout=settings.reset_timeout)
    app.extensions["outside"] = outside or OutsideClient(
        settings.outside_url, settings.outside_token, timeout=settings.outside_timeout)
    app.extensions["cache"] = {"lock": threading.Lock(), "entries": {}}
    app.extensions["solve_store"] = SolveStore(settings.database_path)

    @app.before_request
    def _csrf_protect():
        if request.path.startswith("/__solve/"):
            return  # the solve-notification contract: outside CSRF and session handling (JSON-only POST)
        if request.method == "POST":
            expected = session.get("csrf_token", "")
            supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
            if not expected or not hmac.compare_digest(expected, supplied):
                abort(400, description="Your session expired. Reload the page and try again.")

    @app.context_processor
    def _inject_globals():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {"csrf_token": session["csrf_token"], "settings": settings}

    @app.after_request
    def _security_headers(response):
        response.headers["Content-Security-Policy"] = CSP
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if response.mimetype in ("text/html", "application/json"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    from . import attacker  # noqa: F401  (registers the Callbacks, Exploit server and DNS pages on bp)
    from .solve import bp as solve_bp
    from .views import bp

    app.register_blueprint(bp)
    app.register_blueprint(solve_bp)
    if settings.solve_timer:
        # The server-side relay behind /__solve/events: one process runs it (file lock next to the database).
        timer = SolveTimer(app, Path(str(settings.database_path) + ".solve-timer.lock"))
        app.extensions["solve_timer"] = timer
        timer.start()
    return app
