"""Shared fixtures for the academy tests.

The validator and the outside service are replaced by small fake HTTP servers on 127.0.0.1 (random ports), so the
academy's real clients, headers and error handling are exercised. Nothing leaves the loopback interface: the tests
run in the academy image with `--network none`.

    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 10001:10001 \
      --tmpfs /tmp:size=128m,mode=1777 -e HOME=/tmp --entrypoint "" nexalink-ssrf-range/academy:1.0 \
      python -m pytest -q -p no:cacheprovider /opt/nexalink/academy-tests
"""
from __future__ import annotations

import json
import re
import socket
import sys
import threading
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
for candidate in (HERE.parent, Path("/opt/nexalink/academy")):   # the package: next to tests/ (repo) or in the image
    if (candidate / "academy" / "__init__.py").is_file():
        sys.path.insert(0, str(candidate))
        break

from academy import create_app  # noqa: E402
from academy.config import load_settings  # noqa: E402

FIXTURES = HERE / "fixtures"
PASSWORD = "Fixture-Pass!7"
ACADEMY_TOKEN = "academy-token-for-tests"
OUTSIDE_TOKEN = "outside-token-for-tests"
APP_URL = "http://127.0.0.1:9080"
LAB_IDS = ["bas-01-webhook-loopback", "rbd-01-preview-rebind", "rest-01-import-url-filter",
           "gql-ins-01-media-callback-chain"]
CODES = {"bas-01-webhook-loopback": "BAS-01", "rbd-01-preview-rebind": "RBD-01",
         "rest-01-import-url-filter": "REST-01", "gql-ins-01-media-callback-chain": "GQL-INS-01"}
SERVICES = {"bas-01-webhook-loopback": "hooks", "rbd-01-preview-rebind": "previews",
            "rest-01-import-url-filter": "connectors", "gql-ins-01-media-callback-chain": "media"}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def free_port() -> int:
    """A loopback port nothing listens on (bound, then released)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FakeServer:
    """A threaded JSON server on 127.0.0.1. `routes` maps (method, regex) to handler(req) -> (status, body)."""

    token_header = ""
    token = ""

    def __init__(self):
        self.calls: list[dict] = []
        self.lock = threading.Lock()
        self.fail_with: int | None = None      # answer every request with this status
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # quiet
                pass

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                parsed = urllib.parse.urlsplit(self.path)
                req = {"method": self.command, "path": parsed.path,
                       "query": dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)),
                       "headers": {k.lower(): v for k, v in self.headers.items()}, "raw": raw}
                try:
                    req["json"] = json.loads(raw) if raw else None
                except ValueError:
                    req["json"] = None
                with fake.lock:
                    fake.calls.append(req)
                status, body = fake.dispatch(req)
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
                                       daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def dispatch(self, req):
        if self.fail_with:
            return self.fail_with, {"error": "the fake is failing on purpose"}
        if req["path"] != "/healthz" and req["headers"].get(self.token_header.lower()) != self.token:
            return 401, {"error": "missing or wrong token"}
        with self.lock:
            for (method, pattern), handler in self.routes().items():
                match = re.fullmatch(pattern, req["path"])
                if method == req["method"] and match:
                    return handler(req, *match.groups())
        return 404, {"error": "not found"}

    def requests(self, method=None, path=None) -> list[dict]:
        with self.lock:
            return [c for c in self.calls if (method is None or c["method"] == method)
                    and (path is None or c["path"] == path)]

    def routes(self):
        return {}


class FakeValidator(FakeServer):
    """The validator's academy API (docs/contracts.md §9)."""

    token_header = "X-Academy-Token"
    token = ACADEMY_TOKEN

    def __init__(self):
        self.app_reachable = True
        self.labs = {lab: {"id": lab, "code": CODES[lab], "service": SERVICES[lab], "mode": "vulnerable",
                           "service_online": True, "seeded": True, "solved": False, "solved_at": None,
                           "evidence": None, "last_reset_at": None, "generation": 1, "observations": 0,
                           "blocked": 0} for lab in LAB_IDS}
        self.activity = {lab: [] for lab in LAB_IDS}
        self.solves: list[dict] = []
        self.seq = 0
        self.reset_problems: list[str] = []
        self.environment = {
            "services": {
                "hooks": {"online": True, "versions": {"python": "3.12.16", "requests": "2.34.2"}},
                "previews": {"online": True, "version": "requests 2.34.2"},
                "imports": {"online": False, "error": "connection refused"},
                "connectors": {"ok": True, "engine": "node 22.21.1"},
                "web": {"online": True, "version": "NexaLink 1.0"},
                "imds": {"online": True},
            },
            "modes": {lab: "vulnerable" for lab in LAB_IDS},
            "app": {"reachable": True},
        }
        super().__init__()

    # test helpers ---------------------------------------------------------------------------------------
    def solve(self, lab: str, at: str | None = None, evidence: str = "secret seen in webhooks.test output") -> dict:
        at = at or now_iso()
        with self.lock:
            self.seq += 1
            state = self.labs[lab]
            state.update(solved=True, solved_at=at, evidence=evidence, observations=(state["observations"] or 0) + 1)
            item = {"seq": self.seq, "lab": lab, "code": CODES[lab], "title": f"title from validator {lab}", "at": at}
            self.solves.append(item)
            self.activity[lab].insert(0, {"at": at, "op": "webhooks.test", "mode": state["mode"],
                                          "outcome": "solved", "summary": evidence})
        return item

    def reset_lab(self, lab: str, at: str | None = None) -> None:
        with self.lock:
            state = self.labs[lab]
            state.update(solved=False, solved_at=None, evidence=None, observations=0, blocked=0,
                         last_reset_at=at or now_iso(), generation=state["generation"] + 1)
            self.activity[lab] = []

    # routes -----------------------------------------------------------------------------------------------
    def routes(self):
        return {
            ("GET", r"/healthz"): lambda r: (200, {"ok": True}),
            ("GET", r"/v1/labs"): lambda r: (200, {"labs": [dict(v) for v in self.labs.values()],
                                                   "app": {"reachable": self.app_reachable},
                                                   "services": {"hooks": {"online": True}}}),
            ("GET", r"/v1/labs/([^/]+)"): self._lab,
            ("POST", r"/v1/labs/([^/]+)/launch"): self._launch,
            ("POST", r"/v1/labs/([^/]+)/mode"): self._mode,
            ("POST", r"/v1/labs/([^/]+)/reset"): self._reset,
            ("POST", r"/v1/reset-all"): lambda r: (200, {"ok": True, "problems": list(self.reset_problems)}),
            ("POST", r"/v1/mode-all"): self._mode_all,
            ("GET", r"/v1/environment"): lambda r: (200, self.environment),
            ("GET", r"/v1/solves"): self._solves,
        }

    def _lab(self, req, lab):
        if lab not in self.labs:
            return 404, {"error": "unknown lab"}
        return 200, {**self.labs[lab], "activity": list(self.activity[lab])}

    def _launch(self, req, lab):
        self.labs[lab]["mode"] = "vulnerable"
        return 200, {"ok": True}

    def _mode(self, req, lab):
        mode = (req["json"] or {}).get("mode")
        if mode not in ("vulnerable", "secure"):
            return 400, {"error": "mode must be vulnerable or secure"}
        self.labs[lab]["mode"] = mode
        return 200, {"ok": True}

    def _reset(self, req, lab):
        state = self.labs[lab]
        state.update(solved=False, observations=0, generation=state["generation"] + 1, last_reset_at=now_iso())
        return 200, {"ok": True, "problems": list(self.reset_problems)}

    def _mode_all(self, req):
        mode = (req["json"] or {}).get("mode")
        for state in self.labs.values():
            state["mode"] = mode
        return 200, {"ok": True}

    def _solves(self, req):
        since = int(req["query"].get("since", "0"))
        return 200, {"solves": [dict(s) for s in self.solves if s["seq"] > since], "seq": self.seq}


class FakeOutside(FakeServer):
    """The outside service's control API (services/outside/service/server.py)."""

    token_header = "X-Outside-Token"
    token = OUTSIDE_TOKEN

    def __init__(self):
        self.files = {"/": {"path": "/", "status": 200, "headers": ["Content-Type: text/html"],
                            "body": "<h1>exploit server</h1>"}}
        self.access = [{"id": 3, "at": 1766588531.5, "source": "172.31.92.101", "host": "exploit.oast.test",
                        "port": 80, "method": "GET", "path": "/"}]
        self.callbacks = [
            {"id": 2, "kind": "dns", "at": 1766588532.0, "source": "172.31.95.10", "name": "zzdnsprobe.cb.oast.test",
             "type": "A"},
            {"id": 1, "kind": "http", "at": 1766588531.0, "source": "172.31.92.102", "host": "zzhttpprobe.cb.oast.test",
             "port": 8080, "method": "POST", "path": "/hook?x=1",
             "headers": [["Host", "zzhttpprobe.cb.oast.test:8080"], ["X-Probe", "zzheadervalue"]],
             "body": "zzbodyvalue"},
        ]
        self.records = {"app1.zone.oast.test": [{"type": "A", "value": "203.0.113.10", "ttl": 0}]}
        self.dns_log = [{"id": 4, "at": 1766588533.0, "name": "t1.203-0-113-10.127-0-0-1.rebind.oast.test",
                         "type": "A", "source": "172.31.95.10", "answer": "203.0.113.10"}]
        super().__init__()

    def routes(self):
        return {
            ("GET", r"/healthz"): lambda r: (200, {"ok": True, "service": "outside"}),
            ("GET", r"/v1/exploit/files"): lambda r: (200, {"files": sorted(self.files.values(), key=lambda f: f["path"]),
                                                            "max": 30, "access": list(self.access)}),
            ("PUT", r"/v1/exploit/files"): self._put,
            ("DELETE", r"/v1/exploit/files"): self._delete_file,
            ("GET", r"/v1/callbacks"): lambda r: (200, {"callbacks": list(self.callbacks)}),
            ("DELETE", r"/v1/callbacks"): self._clear_callbacks,
            ("GET", r"/v1/dns"): lambda r: (200, {"records": [dict(x, name=n) for n, rs in sorted(self.records.items())
                                                              for x in rs], "log": list(self.dns_log)}),
            ("POST", r"/v1/dns/records"): self._add_record,
            ("DELETE", r"/v1/dns/records"): self._delete_record,
        }

    def _put(self, req):
        body = req["json"] or {}
        path = str(body.get("path") or "/")
        if not path.startswith("/") or any(c in path for c in "?# "):
            return 400, {"error": "the path must start with / and contain no spaces, ? or #"}
        status = int(body.get("status") or 200)
        if not 100 <= status <= 599:
            return 400, {"error": "status must be 100-599"}
        headers = [h for h in str(body.get("headers") or "").split("\n") if h.strip()]
        if any(":" not in h for h in headers):
            return 400, {"error": "each header line is Name: value"}
        self.files[path] = {"path": path, "status": status, "headers": headers, "body": str(body.get("body") or "")}
        return 200, {"ok": True}

    def _delete_file(self, req):
        self.files.pop(req["query"].get("path", ""), None)
        return 200, {"ok": True}

    def _clear_callbacks(self, req):
        self.callbacks.clear()
        return 200, {"ok": True}

    def _add_record(self, req):
        body = req["json"] or {}
        name = str(body.get("name") or "")
        if not name.endswith(".zone.oast.test"):
            return 400, {"error": "names end in .zone.oast.test (letters, digits, dots and hyphens)"}
        if body.get("type") == "A" and not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(body.get("value") or "")):
            return 400, {"error": "not a valid A value"}
        if body.get("replace", True):
            self.records[name] = [r for r in self.records.get(name, []) if r["type"] != body["type"]]
        self.records.setdefault(name, []).append({"type": body["type"], "value": body["value"], "ttl": body["ttl"]})
        return 200, {"ok": True}

    def _delete_record(self, req):
        if req["query"].get("name"):
            self.records.pop(req["query"]["name"], None)
        else:
            self.records.clear()
            self.dns_log.clear()
        return 200, {"ok": True}


class Env:
    """One academy app wired to the fakes, on its own database (or a shared one: pass `database_path`)."""

    def __init__(self, tmp_path: Path, validator: FakeValidator | None, outside: FakeOutside | None,
                 database_path: Path | None = None, **overrides):
        self.validator = validator
        self.outside = outside
        settings = dict(
            secret_key="academy-tests-secret", database_path=database_path or tmp_path / "data" / "academy.db",
            labs_dir=FIXTURES / "labs", docs_dir=FIXTURES / "docs", sources_dir=FIXTURES / "sources",
            validator_url=validator.url if validator else f"http://127.0.0.1:{free_port()}",
            academy_token=ACADEMY_TOKEN,
            outside_url=outside.url if outside else f"http://127.0.0.1:{free_port()}",
            outside_token=OUTSIDE_TOKEN, public_app_url=APP_URL, account_password=PASSWORD,
            validator_timeout=3.0, outside_timeout=3.0, public_dashboard_port="9090", solve_timer=False)
        settings.update(overrides)
        self.settings = load_settings(**settings)
        self.app = create_app(self.settings)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        self.store = self.app.extensions["store"]
        self.solve_store = self.app.extensions["solve_store"]

    def csrf(self) -> str:
        self.client.get("/progress")
        with self.client.session_transaction() as session:
            return session["csrf_token"]

    def post(self, path: str, data: dict | None = None, **kwargs):
        return self.client.post(path, data={**(data or {}), "csrf_token": self.csrf()}, **kwargs)


@pytest.fixture
def validator():
    fake = FakeValidator()
    yield fake
    fake.close()


@pytest.fixture
def outside():
    fake = FakeOutside()
    yield fake
    fake.close()


@pytest.fixture
def env(tmp_path, validator, outside):
    return Env(tmp_path, validator, outside)


@pytest.fixture
def offline(tmp_path):
    """The academy with the validator and the outside service both down (nothing listens on their ports)."""
    return Env(tmp_path, None, None)
