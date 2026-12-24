"""Fixtures for the web app's own tests. They run in the web image with no network: every app gets its own data
directory under /tmp (a copy of one seeded template database), and the worker and cache addresses point at
127.0.0.x, where a test may run a fake worker or cache."""
from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
WEB = TESTS.parent
for p in (str(WEB), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import example_feature  # noqa: E402  (registers its REST, SOAP and GraphQL parts at import, like a real feature)
from nexalink import create_app, ratelimit  # noqa: E402
from nexalink.config import Settings  # noqa: E402

MEMBER_PASSWORD = "Fixture-Member-Pass-1"
PLATFORM_PASSWORD = "Fixture-Platform-Pass-1"
CONTROL_TOKEN = "fixture-control-token"
SERVICE_KEY = "fixture-service-key"
REDIS_PASSWORD = "fixture-redis-password"


def make_env(data_dir, **extra) -> dict:
    env = {"DATA_DIR": str(data_dir), "WEB_SECRET_KEY": "fixture-web-secret-key-0123456789",
           "SERVICE_KEY": SERVICE_KEY, "LAB_CONTROL_TOKEN": CONTROL_TOKEN, "REDIS_WEB_PASSWORD": REDIS_PASSWORD,
           "NEXALINK_LAB_PASSWORD": MEMBER_PASSWORD, "OPS_PLATFORM_PASSWORD": PLATFORM_PASSWORD,
           "NEXALINK_HASH_METHOD": "pbkdf2:sha256:1000", "NEXALINK_RPC_TIMEOUT": "5",
           "APP_NET": "127.0.0", "FRONT_NET": "127.0.1", "CONTROL_NET": "127.0.2"}
    env.update(extra)
    return env


def build_app(data_dir, **env):
    return create_app(Settings(make_env(data_dir, **env)), extra_features=[example_feature])


@pytest.fixture(scope="session")
def template_db(tmp_path_factory):
    d = tmp_path_factory.mktemp("template")
    build_app(d)
    return d / "web.db"


@pytest.fixture
def app(template_db, tmp_path):
    shutil.copy(template_db, tmp_path / "web.db")
    ratelimit.reset()
    example_feature.CALLS.clear()
    return build_app(tmp_path)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def internal(app):
    c = app.test_client()
    c.environ_base["nexalink.port"] = 9000
    return c


CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
META_RE = re.compile(r'<meta name="csrf-token" content="([^"]+)"')


def csrf_of(resp) -> str:
    html = resp.get_data(as_text=True)
    m = CSRF_RE.search(html) or META_RE.search(html)
    assert m, "page has no CSRF token"
    return m.group(1)


def login(client, username: str, password: str | None = None):
    if password is None:
        password = PLATFORM_PASSWORD if username == "ops.platform" else MEMBER_PASSWORD
    token = csrf_of(client.get("/login"))
    resp = client.post("/login", data={"username": username, "password": password, "csrf_token": token})
    assert resp.status_code == 302, resp.get_data(as_text=True)[:300]
    return client


def session_csrf(client) -> str:
    return csrf_of(client.get("/settings/profile"))


@pytest.fixture
def as_user(app):
    def make(username: str):
        return login(app.test_client(), username)
    return make


def new_key(app, username: str, workspace_slug: str | None = None) -> str:
    from nexalink import auth, db
    with app.app_context():
        user = db.one("SELECT * FROM users WHERE username = ?", (username,))
        if workspace_slug:
            ws = db.one("SELECT id FROM workspaces WHERE slug = ?", (workspace_slug,))["id"]
        else:
            ws = db.one("SELECT workspace_id FROM memberships WHERE user_id = ? ORDER BY CASE role WHEN 'owner' "
                        "THEN 0 WHEN 'admin' THEN 1 WHEN 'member' THEN 2 ELSE 3 END LIMIT 1",
                        (user["id"],))["workspace_id"]
        return auth.create_api_key(user["id"], ws, "fixture")
