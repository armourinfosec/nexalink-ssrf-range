"""Academy pages: the shared layout and brand, every page in both lab modes, filters, the hidden parameter of Very
Hard and Insane labs, the source view, lab actions, docs, security headers, and no error page when the validator or
the outside service is down."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from academy import CSP, SESSION_COOKIE
from academy.codeview import extract_region, render_region
from conftest import APP_URL, FIXTURES, LAB_IDS, PASSWORD, Env

STATIC = Path(__import__("academy").__file__).resolve().parent / "static"
# SHA-256 of the shared files in templates/ (copied unchanged). academy.css is the template followed by the
# range's own rules after `/* lab-specific */`.
SHARED_SHA256 = {
    "theme.js": "443aeeadded273b1423354d313604a8397be626fe6b0ea96abd7758477872afb",
    "brand/armour-infosec-on-dark-320.png": "c858b67ae695a13f9ccddf118b14d200fba6288a5b31fa4851037fb72d65822a",
    "brand/armour-infosec-shield-32.png": "61afef09126604281f5f6c8ec6664509dc75204077d96e71b345a0bda9db1be2",
    "brand/armour-infosec-shield-192.png": "2f1b6e6a5abbd967dd295373f2f1be8f5cc429423329004df544d22946590fbb",
}
ACADEMY_CSS_TEMPLATE = (13960, "681b5f38473207a95249ae240fc3c22694dc10376f6e610da6b096732e843e71")
WARNING = ("<strong>Intentionally vulnerable training environment.</strong> NexaLink contains deliberate "
           "server-side request forgery flaws: keep it on 127.0.0.1, use only the synthetic accounts, and never "
           "expose it to a network.")
FOOTER = ("Completion is verified from what NexaLink's own services did (the requests they sent and the effects "
          "on internal systems), never from the text you typed.")
PAGES = ["/", "/progress", "/callbacks", "/exploit", "/dns", "/accounts", "/environment", "/docs",
         "/docs/architecture"] + [f"/labs/{lab}" for lab in LAB_IDS]
HIDDEN = "zzhiddenthumbparam"
INSANE = "gql-ins-01-media-callback-chain"
BAS = "bas-01-webhook-loopback"
HEX_COLOUR = re.compile(r"#[0-9a-fA-F]{3,8}\b")


def html(response) -> str:
    assert response.status_code == 200, response.status_code
    return response.get_data(as_text=True)


# ------------------------------------------------------------------------------------------ shell and brand
def test_shared_files_are_unchanged():
    for name, digest in SHARED_SHA256.items():
        assert hashlib.sha256((STATIC / name).read_bytes()).hexdigest() == digest, name
    css = (STATIC / "academy.css").read_bytes()
    size, digest = ACADEMY_CSS_TEMPLATE
    assert hashlib.sha256(css[:size]).hexdigest() == digest
    extra = css[size:].decode()
    assert extra.lstrip().startswith("/* lab-specific */")
    # lab-only rules use the stylesheet's tokens only: no raw colours, so both themes apply
    assert not HEX_COLOUR.search(extra)
    assert not re.search(r"\b(?:rgba?|hsla?)\(", extra)
    assert '.solve-switch .btn[aria-pressed="true"] { background: var(--accent); color: var(--on-accent); ' \
           'border-color: var(--accent); }' in extra


def test_every_page_has_the_shell(env):
    for path in PAGES:
        body = html(env.client.get(path))
        assert WARNING in body, path
        assert FOOTER in body, path
        assert '<img class="brand-logo" src="/static/brand/armour-infosec-on-dark-320.png" alt="Armour Infosec" ' \
               'width="157" height="24">' in body, path
        assert "<span>SSRF Range<small>NexaLink Security Academy</small></span>" in body
        assert 'href="/static/brand/armour-infosec-shield-32.png"' in body
        assert 'href="/static/brand/armour-infosec-shield-192.png"' in body
        # theme.js in <head> before the stylesheet, without defer; then the shared solve script
        head = body.split("</head>")[0]
        assert head.index('<script src="/static/theme.js"></script>') < head.index('href="/static/academy.css"')
        assert '<script src="/__solve/notify.js" data-surface="academy"' in head
        assert 'data-theme-toggle aria-pressed="false" aria-label="Dark theme"' in body
        assert body.index("data-theme-toggle") > body.index('Open NexaLink ↗')
        for pill in ("NexaLink: running", "Callbacks ready", "Exploit server ready"):
            assert pill in body, (path, pill)
        assert " style=" not in body, path                  # CSP style-src 'self': no inline styles
        assert "<script>" not in body and "onclick=" not in body, path
        for nav in ("Labs", "Progress", "Callbacks", "Exploit server", "DNS", "Accounts", "Environment", "Docs"):
            assert f">{nav}</a>" in body, (path, nav)


def test_lab_pages_name_their_lab_for_the_solve_script(env):
    body = html(env.client.get(f"/labs/{BAS}"))
    assert f'<script src="/__solve/notify.js" data-surface="academy" data-lab="{BAS}" defer></script>' in body
    assert 'data-lab=' not in html(env.client.get("/progress")).split("</head>")[0]


def test_security_headers_and_cookie(env):
    r = env.client.get("/")
    assert r.headers["Content-Security-Policy"] == CSP
    assert CSP.startswith("default-src 'self'; script-src 'self'")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Cache-Control"] == "no-store"
    cookie = r.headers.get("Set-Cookie", "")
    assert cookie.startswith(f"{SESSION_COOKIE}=") and SESSION_COOKIE == "nexalink_academy_sid"
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


# ------------------------------------------------------------------------------------------ every page, both modes
@pytest.mark.parametrize("mode", ["vulnerable", "secure"])
def test_every_page_renders_in_both_modes(env, validator, mode):
    for state in validator.labs.values():
        state["mode"] = mode
        state["observations"] = 2
        state["blocked"] = 2 if mode == "secure" else 0
    validator.activity[BAS] = [{"at": "2026-12-24T10:00:01Z", "op": "webhooks.test", "mode": mode,
                                "outcome": "blocked" if mode == "secure" else "attempt",
                                "summary": "loopback refused" if mode == "secure" else "fetched http://127.0.0.1:8001/"}]
    for path in PAGES:
        html(env.client.get(path))
    lab = html(env.client.get(f"/labs/{BAS}"))
    if mode == "secure":
        assert "Running secure: the patched build on the hooks worker" in lab
        assert "Patched build running" in lab and "2 requests blocked since the last reset" in lab
        assert '<span class="outcome-blocked">blocked</span>' in lab
        assert 'title="This lab runs the patched build">Patched build</span>' in html(env.client.get("/"))
    else:
        assert "Running vulnerable: the vulnerable build on the hooks worker" in lab
        assert "Not solved yet" in lab and "2 requests observed" in lab
    status = env.client.get(f"/labs/{BAS}/status").get_json()
    assert status["mode"] == mode and status["activity"][0]["outcome"] in ("blocked", "attempt")


def test_a_solved_lab_shows_its_evidence(env, validator):
    validator.solve(BAS, evidence="delivery secret found in the webhooks.test response")
    body = html(env.client.get(f"/labs/{BAS}"))
    assert "Lab solved" in body and "delivery secret found in the webhooks.test response" in body
    assert '<span class="outcome-solved">solved</span>' in body
    assert env.store.progress(BAS)["status"] == "solved"
    assert 'class="badge b-solved">Solved</span>' in html(env.client.get("/"))


def test_nothing_fails_when_the_validator_and_outside_are_down(offline):
    for path in PAGES:
        body = html(offline.client.get(path))
        assert "NexaLink: unreachable" in body, path
        assert "Callbacks unavailable" in body and "Exploit server unavailable" in body
    assert "Validator unreachable" in html(offline.client.get(f"/labs/{BAS}"))
    for page in ("/callbacks", "/exploit", "/dns"):
        assert "The outside service did not answer" in html(offline.client.get(page))
    assert offline.client.get(f"/labs/{BAS}/status").get_json()["validator_online"] is False
    # actions report the problem instead of failing
    r = offline.post(f"/labs/{BAS}/launch")
    assert r.status_code == 302
    assert "Could not launch the lab" in html(offline.client.get(f"/labs/{BAS}"))
    for path, data in (("/labs/reset-all", {}), ("/labs/mode-all", {"mode": "secure"}), ("/callbacks/clear", {}),
                       ("/dns/clear", {}), ("/exploit/files/delete", {"path": "/x"})):
        assert offline.post(path, data).status_code == 302, path
    r = offline.post("/exploit/files", {"path": "/a", "status": "200", "headers": "", "body": "x"})
    assert r.status_code == 502 and "The file was not saved" in r.get_data(as_text=True)


def test_a_failing_validator_is_not_an_error_page(env, validator):
    validator.fail_with = 500
    for path in PAGES:
        assert env.client.get(path).status_code == 200, path


# ------------------------------------------------------------------------------------------ Labs page
def test_catalogue_cards_and_hero(env):
    body = html(env.client.get("/"))
    for lab in LAB_IDS:
        assert f'href="/labs/{lab}"' in body
    assert body.count('class="card lab-card"') == 4
    for chip in ("All categories", "Basic SSRF (1)", "DNS rebinding (1)", "REST API (1)", "GraphQL API (1)"):
        assert chip in body
    for level in ("Beginner", "Intermediate", "Advanced", "Very Hard", "Insane"):
        assert f"<span>{level}</span>" in body       # the difficulty bars
    assert 'class="ring-track"' in body and 'class="ring-fill"' in body and "0 / 4" in body
    assert '<span class="badge b-cat b-technique">Filter bypass</span>' in body
    assert '<span class="badge b-insane">Insane</span>' in body
    assert '<span class="badge b-cat">Node http and fetch (connectors)</span>' in body
    assert 'data-engine="connectors" data-api="rest"' in body
    for select in ('id="f-difficulty"', 'id="f-status"', 'id="f-api"', 'id="f-engine"', 'id="f-search"'):
        assert select in body


@pytest.mark.parametrize("query, expected", [
    ("category=dns-rebinding", ["rbd-01-preview-rebind"]),
    ("difficulty=Insane", [INSANE]),
    ("api=rest", ["rest-01-import-url-filter"]),
    ("api=graphql", [INSANE]),
    ("engine=hooks", [BAS]),
    ("engine=media", [INSANE]),
    ("status=solved", [BAS]),
    ("status=not_started", ["rbd-01-preview-rebind", "rest-01-import-url-filter", INSANE]),
    ("q=webhook", [BAS]),
    ("q=cwe-367", ["rbd-01-preview-rebind"]),
    ("q=" + HIDDEN, []),
    ("q=media.attach", []),
    ("q=endpoint_url", ["rest-01-import-url-filter"]),
    ("category=rest-api&difficulty=Beginner", []),
])
def test_filters(env, validator, query, expected):
    validator.solve(BAS)
    body = html(env.client.get("/?" + query))
    shown = re.findall(r'<a class="card lab-card" href="/labs/([^"]+)"', body)
    assert shown == expected
    # the empty-state box is always there for the in-page filter; it is hidden while any card shows
    assert ('class="card empty-state hidden" id="lab-empty">No labs match these filters.' in body) == bool(expected)
    assert 'id="lab-empty">No labs match these filters.' in body


def test_hidden_parameter_on_very_hard_and_insane_labs(env, validator):
    validator.solve(INSANE)
    for path in ("/", f"/labs/{INSANE}", f"/labs/{INSANE}/status", "/progress", "/environment", "/accounts"):
        assert HIDDEN not in env.client.get(path).get_data(as_text=True), path
    body = html(env.client.get(f"/labs/{INSANE}"))
    assert '<dt>Vulnerable input</dt><dd class="muted">Found as part of the lab</dd>' in body
    assert "<code>media.attach</code>" not in body
    assert "Solution script" in body and "zzsolutionmarker" in body
    bas = html(env.client.get(f"/labs/{BAS}"))
    assert "<dt>Vulnerable input</dt><dd><code>url</code></dd>" in bas
    assert "<code>webhooks.test</code>" in bas and "Solution script" not in bas


# ------------------------------------------------------------------------------------------ lab page
def test_lab_page_layout(env):
    body = html(env.client.get(f"/labs/{BAS}"))
    assert 'Labs</a> /\n    <a href="/?category=basic">Basic SSRF</a> / BAS-01' in body
    order = ["<h2>Scenario</h2>", "<h2>Lab details</h2>", "<h2>Learning objectives</h2>", "<h2>Prerequisites</h2>",
             "<h2>Accounts</h2>", "<summary>Hints (3)</summary>", "<summary>Solution walkthrough</summary>",
             "<summary>Source-to-sink data flow</summary>", "<summary>Root cause and remediation</summary>",
             "<summary>Vulnerable and secure implementation (source)</summary>",
             "<summary>Reset procedure and manifest</summary>", "<summary>Activity</summary>", "Next lab →",
             "<h2>Lab environment</h2>", ">Launch lab</button>", ">Run against the patched build</button>",
             ">Reset lab</button>", f'btn-block" href="{APP_URL}/integrations/webhooks"', 'data-solve-switch role="group"',
             "data-solve-desktop>Desktop alerts</button>", '<hr class="rule">', "<h2>Check your solution</h2>"]
    positions = [body.index(marker) for marker in order]
    assert positions == sorted(positions)
    assert '<details class="section" id="hints" open>' in body
    # the objective, the account with the configured password, CWEs, the worker and the NexaLink link
    assert "<strong>Objective:</strong> Read the delivery signing secret" in body
    assert f"<td><code>maya.chen</code></td><td><code>{PASSWORD}</code></td><td>Owner, Larkspur Logistics" in body
    assert '<span class="badge b-cwe">CWE-918</span>' in body and '<span class="badge b-cwe">CWE-200</span>' in body
    assert f'href="{APP_URL}/integrations/webhooks" target="_blank" rel="noopener">Open NexaLink ↗</a>' in body
    assert "requests (hooks) <span class=\"muted\">· requests 2.34.2 (Python)</span>" in body
    assert "<code>./nexalink reset bas-01-webhook-loopback</code>" in body
    assert "<code>secret</code> <span class=\"muted\">(token)</span>" in body
    # the walkthrough: Markdown, scripts and inline styles stripped, NexaLink's address as bound
    assert "<table>" in body and "Styled text" in body
    assert "alert(1)" not in body and 'style="color:red"' not in body and "onclick" not in body
    assert f"{APP_URL}/login" in body
    assert "← Previous lab" not in body
    rbd = html(env.client.get("/labs/rbd-01-preview-rebind"))
    assert '<a href="/labs/bas-01-webhook-loopback">BAS-01</a>' in rbd and "Read the URL parsing reference" in rbd
    assert "← Previous lab" in rbd
    assert "None: this lab can be your first." in body


def test_api_lab_names_its_api_and_entry_point(env):
    body = html(env.client.get("/labs/rest-01-import-url-filter"))
    assert "<dt>API</dt><dd>REST · <code>/api/v1/connectors</code>" in body
    assert f'<a href="{APP_URL}/developers#connectors" target="_blank" rel="noopener">' in body
    assert "<dt>Technique</dt><dd>Filter bypass</dd>" in body
    assert '<span class="badge b-cat b-technique">Filter bypass</span>' in body


def test_walkthrough_follows_the_bound_address(tmp_path, validator, outside):
    lan = Env(tmp_path, validator, outside, public_app_url="http://192.168.1.50:9080")
    body = html(lan.client.get(f"/labs/{BAS}"))
    assert "http://192.168.1.50:9080/login" in body and "http://127.0.0.1:9080/login" not in body
    assert 'href="http://192.168.1.50:9080/integrations/webhooks"' in body
    env_page = html(lan.client.get("/environment", headers={"Host": "192.168.1.50:9090"}))
    assert "This run is bound to a network address" in env_page
    assert "<code>192.168.1.50:9090</code>" in env_page


def test_source_regions_side_by_side(env):
    body = html(env.client.get(f"/labs/{BAS}"))
    assert '<div class="code-pair">' in body
    assert "services/hooks/worker/ops/webhooks.py:7-10" in body
    assert "services/hooks/worker/ops/webhooks.py:15-17" in body
    assert body.count('<span class="ln sink">') == 2      # requests.post(...) and safe_fetch(...)
    js = html(env.client.get("/labs/rest-01-import-url-filter"))
    assert "services/connectors/worker/ops/fetch.js:5-8" in js and 'class="ln sink"' in js
    php = html(env.client.get(f"/labs/{INSANE}"))
    assert "services/media/worker/Ops.php:5-10" in php and php.count('class="ln sink"') >= 3
    missing = html(env.client.get("/labs/rbd-01-preview-rebind"))
    assert missing.count('<p class="code-missing">') == 2
    assert "Source not available: region rbd-01-vulnerable is not in unfurl.py yet." in missing
    assert "Source not available in this build." in missing


def test_region_extraction_edge_cases(tmp_path):
    src = FIXTURES / "sources"
    assert render_region(src, "services/hooks/worker/ops/webhooks.py#empty-region")["available"] is False
    assert render_region(src, "../../conftest.py#x")["available"] is False
    assert render_region(src, "services/hooks/worker/ops/webhooks.py")["available"] is False
    assert render_region(src, "")["available"] is False
    assert render_region(tmp_path / "nowhere", "a.py#b")["available"] is False
    text = "# @region a\nx = 1\n# @region a-b\ny = 2\n# @endregion a-b\n# @endregion a\n"
    lines, first = extract_region(text, "a")
    assert first == 2 and lines[0] == "x = 1" and lines[-1] == "# @endregion a-b"
    assert extract_region(text, "a-b") == (["y = 2"], 4)
    region = render_region(src, "services/hooks/worker/ops/webhooks.py#bas-01-vulnerable")
    assert any('<span class="tok-k">def</span>' in l["html"] for l in region["lines"])


# ------------------------------------------------------------------------------------------ actions
def test_lab_actions_call_the_validator(env, validator):
    r = env.post(f"/labs/{BAS}/launch")
    assert r.status_code == 302 and r.headers["Location"].endswith(f"/labs/{BAS}#status")
    assert validator.requests("POST", f"/v1/labs/{BAS}/launch")
    env.post(f"/labs/{BAS}/mode", {"mode": "secure"})
    assert validator.requests("POST", f"/v1/labs/{BAS}/mode")[-1]["json"] == {"mode": "secure"}
    assert validator.labs[BAS]["mode"] == "secure"
    assert env.post(f"/labs/{BAS}/mode", {"mode": "other"}).status_code == 400
    env.post(f"/labs/{BAS}/reset")
    assert validator.requests("POST", f"/v1/labs/{BAS}/reset")
    assert env.store.progress(BAS)["resets"] == 1
    env.post("/labs/reset-all", {"next": "environment"})
    assert validator.requests("POST", "/v1/reset-all")
    env.post("/labs/mode-all", {"mode": "vulnerable"})
    assert validator.requests("POST", "/v1/mode-all")[-1]["json"] == {"mode": "vulnerable"}
    for call in validator.calls:
        assert call["headers"]["x-academy-token"] == "academy-token-for-tests"
    validator.reset_problems = ["imports worker: not answering"]
    env.post(f"/labs/{BAS}/reset")
    assert "Reset recorded, with warnings: imports worker: not answering" in html(env.client.get(f"/labs/{BAS}"))


def test_posts_need_the_csrf_token(env, validator):
    for path in (f"/labs/{BAS}/launch", f"/labs/{BAS}/reset", "/labs/reset-all", "/progress/reset",
                 "/callbacks/clear", "/exploit/files", "/dns/records", "/dns/clear"):
        r = env.client.post(path, data={"mode": "secure"})
        assert r.status_code == 400, path
    assert not validator.requests("POST")


def test_hints_are_revealed_one_at_a_time(env):
    body = html(env.client.get(f"/labs/{BAS}"))
    assert "Show first hint" in body and "What does the test button do" not in body
    env.post(f"/labs/{BAS}/hints")
    body = html(env.client.get(f"/labs/{BAS}"))
    assert "What does the test button do" in body and "only listens on 127.0.0.1" not in body
    assert "Show next hint (2 of 3)" in body
    env.post(f"/labs/{BAS}/hints")
    env.post(f"/labs/{BAS}/hints")
    env.post(f"/labs/{BAS}/hints")
    body = html(env.client.get(f"/labs/{BAS}"))
    assert "All hints revealed." in body and env.store.progress(BAS)["hints_revealed"] == 3
    assert "3 of 3 hints revealed" in html(env.client.get("/progress"))


def test_progress_page_and_clearing(env, validator):
    validator.solve(BAS)
    env.post(f"/labs/{INSANE}/hints")
    body = html(env.client.get("/progress"))
    assert "1 of 4 labs solved" in body and ">Reset all progress</button>" in body
    assert ">Reset all labs</button>" in body and 'data-solve-switch role="group"' in body
    assert "<td>solved</td>" in body                       # recent activity
    env.post("/progress/reset", {"lab_id": INSANE})
    assert env.store.progress(INSANE)["status"] == "not_started"
    assert env.store.progress(BAS)["status"] == "solved"
    env.post("/progress/reset")
    validator.labs[BAS]["solved"] = False
    assert env.store.all_progress() == {}
    assert env.post("/progress/reset", {"lab_id": "no-such-lab"}).status_code == 404


def test_unknown_lab_is_404(env):
    r = env.client.get("/labs/no-such-lab")
    assert r.status_code == 404 and "That page does not exist." in r.get_data(as_text=True)


# ------------------------------------------------------------------------------------------ other pages
def test_accounts_page(env):
    body = html(env.client.get("/accounts"))
    for user, role, workspace in (("maya.chen", "Owner", "Larkspur Logistics"), ("leo.martins", "Admin", "Larkspur"),
                                  ("omar.haddad", "Member", "Larkspur Logistics"),
                                  ("priya.nair", "Owner", "Bluefin Analytics")):
        assert f"<td><code>{user}</code></td>" in body and role in body and workspace in body
    assert body.count(f"<code>{PASSWORD}</code>") == 4
    assert '<a href="/labs/rest-01-import-url-filter"><code>REST-01</code></a>' in body
    assert f'href="{APP_URL}/login"' in body


def test_environment_page(env, validator):
    validator.labs[BAS]["mode"] = "secure"
    body = html(env.client.get("/environment", headers={"Host": "127.0.0.1:9090"}))
    for worker in ("previews", "hooks", "imports", "feeds", "connectors", "media", "export"):
        assert f"<td><code>{worker}</code></td>" in body
    assert "python 3.12.16 · requests 2.34.2" in body and "node 22.21.1" in body
    assert "Node http 22.21.1 (JavaScript)" in body
    assert "2 of 7 running" not in body and "3 of 7 running" in body
    assert "<td><code>web</code></td>" in body and "NexaLink 1.0" in body
    assert '<span class="badge b-active">Secure</span>' in body
    assert f"<code>{APP_URL}</code>" in body and "<code>127.0.0.1:9090</code>" in body
    assert "This run is bound to a network address" not in body
    assert "Exploit server, callbacks and DNS ready" in body


def test_docs(env):
    body = html(env.client.get("/docs"))
    assert ">Architecture</a>" in body and ">Remediation</a>" in body and ">Extra notes on parsers</a>" in body
    assert "Readme" not in body and "Installation" not in body      # missing docs are simply not listed
    page = html(env.client.get("/docs/architecture"))
    assert 'href="/docs/remediation#rules"' in page and 'href="/docs/security-model"' in page
    assert env.client.get("/docs/installation").status_code == 404
    assert env.client.get("/docs/README").status_code == 404
    assert env.client.get("/docs/..%2Fconftest").status_code == 404


def test_docs_never_show_the_internal_contracts(env):
    # docs/contracts.md is the builders' address and port map: listing it would hand out every lab's target.
    assert "contracts" not in html(env.client.get("/docs")).lower()
    assert env.client.get("/docs/contracts").status_code == 404


def test_docs_folder_missing(tmp_path, validator, outside):
    bare = Env(tmp_path, validator, outside, docs_dir=tmp_path / "no-docs")
    assert "The documentation is not included in this build yet." in html(bare.client.get("/docs"))


def test_empty_catalogue_still_renders(tmp_path, validator, outside):
    bare = Env(tmp_path, validator, outside, labs_dir=tmp_path / "no-labs")
    assert "No labs are installed in this build yet." in html(bare.client.get("/"))
    for path in ("/progress", "/environment", "/accounts"):
        html(bare.client.get(path))


def test_healthz(env):
    assert env.client.get("/healthz").get_json() == {"ok": True, "service": "academy", "labs": 4}
