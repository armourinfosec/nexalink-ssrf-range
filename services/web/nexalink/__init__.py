"""NexaLink: links, integrations, data imports, feeds, monitors and exports for teams."""
from __future__ import annotations

from flask import Flask, g, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from . import auth, db, panels
from .config import INTERNAL_PORT, PKG_DIR, PRODUCT_PORT, Settings
from .features import FeatureSet, discover
from .seed import SeedManager

CSP = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
ERROR_TEXT = {400: ("Bad request", "The request could not be understood."),
              401: ("Sign in required", "Sign in to continue."),
              403: ("Not allowed", "Your role in this workspace does not allow this."),
              404: ("Page not found", "The page you are looking for does not exist or was moved."),
              405: ("Not available", "That action is not available here."),
              413: ("Too large", "The upload is larger than NexaLink accepts."),
              429: ("Slow down", "Too many requests. Try again in a minute."),
              500: ("Something went wrong", "We could not complete the request. Try again later.")}


def local_port() -> int:
    env = request.environ
    if "nexalink.port" in env:
        return int(env["nexalink.port"])
    sock = env.get("gunicorn.socket")
    if sock is not None:
        try:
            return int(sock.getsockname()[1])
        except (OSError, IndexError, TypeError, ValueError):
            pass
    return PRODUCT_PORT


def create_app(settings: Settings | None = None, extra_features: list | None = None) -> Flask:
    settings = settings or Settings()
    app = Flask("nexalink", template_folder=str(PKG_DIR / "templates"), static_folder=str(PKG_DIR / "static"),
                static_url_path="/static")
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    features = FeatureSet(discover() + list(extra_features or []))
    seeds = SeedManager(settings, features)
    app.config.update(SETTINGS=settings, DB_PATH=settings.db_path, SECRET_KEY=settings.secret_key,
                      FEATURES=features, SEEDS=seeds, MAX_CONTENT_LENGTH=4 * 1024 * 1024,
                      SESSION_COOKIE_NAME="nexalink_flask", SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_HTTPONLY=True)
    app.json.sort_keys = False
    conn = db.connect(settings.db_path)
    try:
        seeds.initialise(conn)
    finally:
        conn.close()

    from .api import graphql, rest, soap
    from .internal import bp as internal_bp
    from .views import admin, auth_views, core, data, developers, exports, feeds, integrations, links, monitors, \
        settings as settings_views, spaces
    for module in (core, auth_views, links, spaces, integrations, data, feeds, monitors, exports, settings_views,
                   admin, developers):
        app.register_blueprint(module.bp)
    app.register_blueprint(internal_bp)
    for bp in features.blueprints():
        app.register_blueprint(bp)
    rest.install(app)
    soap.install(app)
    graphql.install(app)

    app.teardown_appcontext(db.close_db)

    @app.before_request
    def gate():
        internal = request.path.startswith("/internal/")
        port = local_port()
        if port == INTERNAL_PORT and not (internal or request.path == "/healthz"):
            return jsonify({"error": "not found"}), 404
        if internal and port != INTERNAL_PORT:
            return render_error(404)
        if internal:
            g.user = g.workspace = g.role = g.session = None
            g.auth, g.new_cookies = "internal", []
            return None
        auth.load_identity()
        if auth.needs_csrf():
            view = app.view_functions.get(request.endpoint)
            exempt = getattr(view, "_csrf_exempt_anonymous", False) and g.auth == "none"
            if not exempt and not auth.csrf_ok():
                return render_error(400, "The form expired. Reload the page and try again.")
        return None

    @app.after_request
    def headers(resp):
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        if request.path.startswith(("/settings", "/admin", "/login")):
            resp.headers.setdefault("Cache-Control", "no-store")
        for name, value, max_age in g.get("new_cookies", []):
            if max_age <= 0:
                resp.delete_cookie(name, path="/")
            else:
                resp.set_cookie(name, value, max_age=max_age, httponly=True, samesite="Lax", path="/")
        return resp

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return render_error(exc.code or 500)

    @app.errorhandler(Exception)
    def internal_error(exc):
        app.logger.exception("unhandled error")
        return render_error(500)

    @app.context_processor
    def globals_():
        return {"current_user": g.get("user"), "current_workspace": g.get("workspace"), "current_role": g.get("role"),
                "csrf_token": auth.csrf_token, "panels": panels.render_panels, "has_role": auth.has_role,
                "workspace_has": auth.workspace_has, "my_workspaces": _my_workspaces, "nav_active": _nav_active}

    return app


def _my_workspaces():
    if g.get("user") is None:
        return []
    return db.query("SELECT w.id, w.slug, w.name, w.plan, m.role FROM memberships m JOIN workspaces w "
                    "ON w.id = m.workspace_id WHERE m.user_id = ? ORDER BY w.name", (g.user["id"],))


def _nav_active(prefix: str) -> str:
    path = request.path
    if prefix == "/":
        return "active" if path == "/" else ""
    return "active" if path.startswith(prefix) else ""


def render_error(status: int, message: str | None = None):
    title, text = ERROR_TEXT.get(status, ERROR_TEXT[500])
    text = message or text
    if request.path.startswith(("/api/", "/internal/")):
        code = {400: "invalid_request", 401: "unauthorized", 403: "forbidden", 404: "not_found",
                405: "method_not_allowed", 413: "too_large", 429: "rate_limited"}.get(status, "server_error")
        resp = jsonify({"error": {"code": code, "message": text}})
        resp.status_code = status
        return resp
    if request.path.startswith("/graphql"):
        resp = jsonify({"errors": [{"message": text}]})
        resp.status_code = status
        return resp
    return render_template("errors.html", status=status, title=title, text=text), status
