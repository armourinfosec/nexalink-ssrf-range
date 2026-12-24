"""README, docs, banner, brand files, the generated catalogue and the mechanics sheet (PLAN §9.3, §9.4).

Standard library only. The catalogue check runs the real generator with --check, so a manifest change without a
regenerated catalogue fails here.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[2]
README = APP / "README.md"

LOGO_BLOCK = """<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/brand/armour-infosec-on-dark-1200.png">
    <img src=".github/brand/armour-infosec-on-light-1200.png" alt="Armour Infosec" width="360">
  </picture>
</p>"""

LICENSE_SECTION = """## License

[MIT](LICENSE) © 2026 Armour Infosec.

The Armour Infosec name and logo are trademarks of Armour Infosec and are not licensed under the MIT
licence. The fictional companies, people and data in this lab are invented for training."""

# templates/brand/*.png, copied unchanged
BRAND_SHA256 = {
    "armour-infosec-on-dark-1200.png": "e7c8913643ee9329e482827f53fb3f16c7de60ac0412575a1fa1c1b590303d2a",
    "armour-infosec-on-light-1200.png": "e24bfd5fabbf3d50fb59c50cd12c239195092145f455f7eaf0063c9df75a7cf5",
}

DOCS = ("architecture", "installation", "lab-catalog", "security-model", "troubleshooting", "ssrf-fundamentals",
        "url-parsing-reference", "cloud-metadata", "attacker-tools", "remediation")
OWN_TEXT_FILES = [README, APP / "MECHANICS.md", APP / "mechanics.json"] + [APP / "docs" / f"{d}.md" for d in DOCS]

TOKEN_PATTERNS = {
    "AWS access key id": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "long hex string": re.compile(r"\b[0-9a-fA-F]{32,}\b"),
    "base32 token": re.compile(r"\b(?=[a-z2-7]*[2-7])(?=[a-z2-7]*[a-z])[a-z2-7]{16,}\b"),
    "JSON web token": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "base64 blob": re.compile(r"(?=[A-Za-z0-9+/]*\d)(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[a-z])[A-Za-z0-9+/]{40,}"),
}


def readme() -> str:
    return README.read_text(encoding="utf-8")


def launcher_verbs() -> list[str]:
    help_text = (APP / "nexalink").read_text(encoding="utf-8").splitlines()[1:16]
    return [m.group(1) for line in help_text if (m := re.match(r"#\s+\./nexalink (\S+)", line))]


def png_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()[:24]
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise AssertionError(f"{path.name} is not a PNG")
    return struct.unpack(">II", data[16:24])


class ReadmeLayout(unittest.TestCase):
    def test_logo_block_comes_first(self):
        self.assertTrue(readme().startswith(LOGO_BLOCK + "\n"))

    def test_banner_follows_the_logo_and_precedes_the_title(self):
        text = readme()
        banner = text.index('<img src=".github/banner.png"')
        title = text.index("\n# ")
        self.assertLess(len(LOGO_BLOCK), banner)
        self.assertLess(banner, title)
        self.assertIn("77", text[banner:text.index(">", banner)])
        self.assertEqual(text[title + 1:text.index("\n", title + 1)], "# NexaLink SSRF Range")

    def test_intentionally_vulnerable_warning_is_near_the_top(self):
        head = readme()[:4000]
        self.assertIn("Intentionally vulnerable", head)
        self.assertIn("`127.0.0.1` by default", head)
        self.assertIn("./nexalink up 192.168.1.7", head)
        self.assertIn("trusted, isolated lab network", head)
        self.assertIn("never be exposed", head)

    def test_every_launcher_verb_is_documented(self):
        verbs = launcher_verbs()
        self.assertEqual(verbs, ["up", "stop", "down", "status", "logs", "reset", "mode", "test"])
        text = readme()
        for verb in verbs:
            self.assertIn(f"./nexalink {verb}", text)

    def test_quick_start_names_both_addresses_and_the_accounts(self):
        text = readme()
        for needle in ("http://127.0.0.1:9080", "http://127.0.0.1:9090", "maya.chen", "leo.martins", "omar.haddad",
                       "priya.nair", "NexaLink!2026", "NEXALINK_LAB_PASSWORD"):
            self.assertIn(needle, text)

    def test_required_sections_in_order(self):
        text = readme()
        sections = ["## What is inside", "## Requirements", "## Quick start", "## Launcher commands", "## Labs",
                    "## Attacker tools", "## Completion and modes", "## Tests", "## Security model",
                    "## Troubleshooting", "## License"]
        positions = [text.index(s + "\n") for s in sections]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("TOTAL: <n> passed, 0 failed, 0 skipped", text)

    def test_license_section_is_last_and_verbatim(self):
        self.assertTrue(readme().rstrip().endswith(LICENSE_SECTION))
        self.assertEqual(readme().count("## License"), 1)

    def test_relative_links_resolve(self):
        for path in [README] + [APP / "docs" / f"{d}.md" for d in DOCS]:
            text = path.read_text(encoding="utf-8")
            targets = re.findall(r"\]\(([^)\s#]+)(?:#[^)]*)?\)", text) + re.findall(r'(?:src|srcset)="([^"]+)"', text)
            for target in targets:
                if re.match(r"^[a-z]+:", target):
                    continue
                self.assertTrue((path.parent / target).exists(), f"{path.name}: broken link {target}")


class Docs(unittest.TestCase):
    def test_every_document_exists_with_a_title(self):
        for name in DOCS:
            text = (APP / "docs" / f"{name}.md").read_text(encoding="utf-8")
            self.assertTrue(text.startswith("# "), name)

    def test_docs_are_in_the_academys_reading_order(self):
        views = (APP / "services/academy/academy/views.py").read_text(encoding="utf-8")
        for name in DOCS:
            self.assertIn(f'"{name}":', views, f"the dashboard does not list docs/{name}.md")

    def test_installation_doc_covers_the_bind_address(self):
        text = (APP / "docs/installation.md").read_text(encoding="utf-8")
        self.assertIn("./nexalink up 192.168.1.7", text)
        self.assertIn("127.0.0.1", text)
        self.assertIn("trusted, isolated lab network", text)

    def test_no_token_shaped_strings(self):
        for path in OWN_TEXT_FILES:
            text = path.read_text(encoding="utf-8")
            for label, pattern in TOKEN_PATTERNS.items():
                match = pattern.search(text)
                self.assertIsNone(match, f"{path.relative_to(APP)}: {label}: {match and match.group(0)}")

    def test_cloud_metadata_doc_ships_a_working_signer(self):
        text = (APP / "docs/cloud-metadata.md").read_text(encoding="utf-8")
        code = re.search(r"### With the Python standard library.*?```python\n(.*?)```", text, re.S).group(1)
        compile(code, "s3get.py", "exec")
        self.assertLessEqual(len(code.strip().splitlines()), 32)
        for needle in ("AWS4-HMAC-SHA256", "eu-west-2", "x-amz-security-token", "/storage"):
            self.assertIn(needle, code)
        for needle in ('--aws-sigv4 "aws:amz:eu-west-2:s3"', "addressing_style", "PUT /latest/api/token",
                       "X-aws-ec2-metadata-token-ttl-seconds", "<AccessKeyId>"):
            self.assertIn(needle, text)


class Catalogue(unittest.TestCase):
    def generator(self):
        spec = importlib.util.spec_from_file_location("generate_lab_catalog", APP / "tools/generate_lab_catalog.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_markers_once_each_in_the_labs_section(self):
        text = readme()
        self.assertEqual(text.count("<!-- catalogue:start -->"), 1)
        self.assertEqual(text.count("<!-- catalogue:end -->"), 1)
        labs = text.index("## Labs\n")
        self.assertLess(labs, text.index("<!-- catalogue:start -->"))
        self.assertLess(text.index("<!-- catalogue:end -->"), text.index("## Attacker tools\n"))

    def test_catalogue_and_readme_match_the_manifests(self):
        proc = subprocess.run([sys.executable, "tools/generate_lab_catalog.py", "--check"], cwd=APP,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_yaml_subset_reader(self):
        gen = self.generator()
        text = """id: x-01   # comment
number: 7
title: "A \\"quoted\\" title: with colon"
single: 'it''s here # not a comment'
summary: >
  Folded text that
  spans lines.

  Second paragraph.
scenario: |
  Line one
    indented
plain_multi: this is a plain
  scalar on two lines
empty:
seq:
- a
- b: 1
  c: [x, "y, z", {k: v}]
- - nested
nested:
  url: http://127.0.0.1:8001/x?a=b
engine: {worker: hooks, client: requests, version: "2.34.2", language: Python}
multi: [one,
  two]
scalars: [true, false, null, 1.5, -3]
hints:
  - "First: look"
  - >-
    folded item
    continued
"""
        self.assertEqual(gen.load_yaml(text), {
            "id": "x-01", "number": 7, "title": 'A "quoted" title: with colon', "single": "it's here # not a comment",
            "summary": "Folded text that spans lines.\nSecond paragraph.\n", "scenario": "Line one\n  indented\n",
            "plain_multi": "this is a plain scalar on two lines", "empty": None,
            "seq": ["a", {"b": 1, "c": ["x", "y, z", {"k": "v"}]}, ["nested"]],
            "nested": {"url": "http://127.0.0.1:8001/x?a=b"},
            "engine": {"worker": "hooks", "client": "requests", "version": "2.34.2", "language": "Python"},
            "multi": ["one", "two"], "scalars": [True, False, None, 1.5, -3],
            "hints": ["First: look", "folded item continued"]})

    def test_catalogue_groups_labs_by_level_and_api(self):
        gen = self.generator()
        labs = [{"id": "a", "number": 1, "code": "BAS-01", "title": "T", "category": "Basic SSRF",
                 "difficulty": "Beginner", "engine": {"worker": "hooks", "client": "requests"},
                 "application": {"feature": "Webhooks", "route": "POST /x"}, "completion": {"type": "value-disclosure"}},
                {"id": "b", "number": 29, "code": "REST-01", "title": "R", "category": "REST API", "api": "rest",
                 "difficulty": "Intermediate", "completion": {"type": "target-event", "event": "ledger.hit"}},
                {"id": "c", "number": 54, "code": "GQL-VH-01", "title": "G", "category": "GraphQL API",
                 "api": "graphql", "difficulty": "Very Hard", "completion": {"type": "blind-use"}}]
        self.assertEqual([gen.group_of(lab) for lab in labs], ["own", "api", "hard"])
        catalog = gen.render_catalog(labs)
        self.assertIn("## The range's own labs (1)", catalog)
        self.assertIn("## API labs (29)", catalog)
        self.assertIn("## Very Hard and Insane API labs (54)", catalog)
        self.assertIn("target-event `ledger.hit`", catalog)
        self.assertIn("3 lab manifests present so far", catalog)
        section = gen.render_readme_section(labs)
        self.assertTrue(section.startswith("<!-- catalogue:start -->") and section.endswith("<!-- catalogue:end -->"))
        self.assertIn("| API labs | REST API | 1 | REST-01 | 1 Intermediate |", section)


class Banner(unittest.TestCase):
    def test_banner_png_is_1280_by_640(self):
        self.assertEqual(png_size(APP / ".github/banner.png"), (1280, 640))

    def test_banner_html_carries_the_ranges_parts(self):
        html = (APP / ".github/banner.html").read_text(encoding="utf-8")
        for needle in ("#1f8f3a", "#17702d", "#4cc46a", "NexaLink", "Armour Infosec · Training Range",
                       "Server-Side", "Request Forgery", '<span class="accent">Training Range</span>',
                       "77 hands-on SSRF labs, from loopback and cloud metadata to DNS rebinding, gopher and",
                       "server-side browsers, each with a patched build.",
                       '<span class="chip count">77 labs</span>', "10 categories", "REST · SOAP · GraphQL",
                       "Python · Node · PHP · Chromium", "CWE-918", "Secure builds", "BAS-01",
                       "/integrations/webhooks/&lt;id&gt;/test", "Send a test event to your endpoint",
                       "http://127.0.0.1:8001/", "200 OK: Webhook service console",
                       "Intentionally vulnerable &mdash; runs on localhost only, never expose it to a network."):
            self.assertIn(needle, html)
        self.assertNotIn("NexaMart", html)

    def test_brand_logos_are_the_templates_unchanged(self):
        for name, digest in BRAND_SHA256.items():
            self.assertEqual(hashlib.sha256((APP / ".github/brand" / name).read_bytes()).hexdigest(), digest, name)
            self.assertEqual(png_size(APP / ".github/brand" / name)[0], 1200)


def const(rel: str, name: str) -> float:
    """A numeric constant `NAME = <number or product>` in a source file."""
    text = (APP / rel).read_text(encoding="utf-8")
    match = re.search(rf"\b{name}\s*[:=]\s*([0-9.]+(?:\s*\*\s*[0-9.]+)*)", text)
    if not match:
        raise AssertionError(f"{name} not found in {rel}")
    value = 1.0
    for part in match.group(1).split("*"):
        value *= float(part)
    return value


def compose_mem(service: str) -> int:
    text = (APP / "docker-compose.yml").read_text(encoding="utf-8")
    block = re.search(rf"^  {re.escape(service)}:.*?(?=^  \S|^\S|\Z)", text, re.S | re.M)
    if block is None:
        block = re.search(rf"^{re.escape(service)}:.*?(?=^\S|\Z)", text, re.S | re.M)
    match = re.search(r"mem_limit:\s*(\d+)m", block.group(0))
    if not match:
        raise AssertionError(f"no mem_limit for {service}")
    return int(match.group(1))


class Mechanics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sheet = json.loads((APP / "mechanics.json").read_text(encoding="utf-8"))
        cls.values = {item["name"]: item for item in cls.sheet["values"]}

    def value(self, name):
        return self.values[name]["value"]

    def test_format(self):
        self.assertEqual(self.sheet["version"], 1)
        names = [item["name"] for item in self.sheet["values"]]
        self.assertEqual(len(names), len(set(names)))
        for item in self.sheet["values"]:
            self.assertLessEqual(set(item), {"name", "group", "value", "unit", "source", "estimated"}, item)
            self.assertIsInstance(item["group"], str)
            self.assertIsInstance(item["value"], (int, float, str, bool))
            self.assertTrue(item.get("source") or item.get("estimated") is True, item["name"])
            if item.get("source"):
                path = item["source"].split()[0].split("#")[0]
                if "/" in path or path.startswith("."):
                    self.assertTrue((APP / path).exists() or path.startswith("PLAN.md"),
                                    f"{item['name']}: no such file {path}")

    def test_markdown_lists_every_value(self):
        text = (APP / "MECHANICS.md").read_text(encoding="utf-8")
        for name in self.values:
            self.assertIn(f"| {name} |", text)

    def test_values_match_the_policy(self):
        policy = json.loads((APP / "services/_shared/policy.json").read_text(encoding="utf-8"))
        self.assertEqual(self.value("max redirects"), policy["max_redirects"])
        self.assertEqual(self.value("connect timeout"), policy["connect_timeout_s"])
        self.assertEqual(self.value("total timeout"), policy["total_timeout_s"])
        self.assertEqual(self.value("max response size"), policy["max_bytes"])
        self.assertEqual(self.value("allowed ports"), ", ".join(str(p) for p in policy["ports"]))
        self.assertEqual(self.value("allowed schemes"), ", ".join(policy["schemes"]))

    def test_values_match_env_example_and_the_launcher(self):
        env = {}
        for line in (APP / ".env.example").read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                env[key.strip()] = value.strip()
        self.assertEqual(self.value("app port"), int(env["APP_PORT"]))
        self.assertEqual(self.value("dashboard port"), int(env["DASHBOARD_PORT"]))
        self.assertEqual(self.value("default password"), env["NEXALINK_LAB_PASSWORD"])
        self.assertEqual(self.value("default lab mode"), env["NEXALINK_DEFAULT_MODE"])
        for name, key in (("edge subnet", "EDGE_NET"), ("front subnet", "FRONT_NET"), ("appnet subnet", "APP_NET"),
                          ("corpnet subnet", "CORP_NET"), ("control subnet", "CONTROL_NET"),
                          ("simulated internet subnet", "INET_NET")):
            self.assertEqual(self.value(name), f"{env[key]}.0/24")
        launcher = (APP / "nexalink").read_text(encoding="utf-8")
        self.assertIn("EDGE_NET=172.31.100", launcher)
        self.assertIn("INET_NET=198.51.100", launcher)
        main_py = (APP / "main.py").read_text(encoding="utf-8")
        self.assertIn('"EDGE_NET": "172.31.105"', main_py)
        self.assertIn('"INET_NET": "192.0.2"', main_py)

    def test_values_match_the_code(self):
        checks = {
            "job timeout": ("services/_shared/python/nexalink_worker/runtime.py", "JOB_TIMEOUT_S"),
            "job timeout (Node worker)": ("services/_shared/node/worker.js", "JOB_TIMEOUT_MS"),
            "render limit": ("services/export/worker/ops/_engine.py", "RENDER_LIMIT_S"),
            "solve timer": ("services/academy/academy/solve.py", "TIMER_SECONDS"),
            "solve stream poll": ("services/academy/academy/solve.py", "STREAM_POLL_SECONDS"),
            "solve stream keepalive": ("services/academy/academy/solve.py", "KEEPALIVE_SECONDS"),
            "solve replay window": ("services/academy/academy/solve.py", "REPLAY_SECONDS"),
            "unlisted host archive answer delay": ("services/ledger/service/app.py", "ARCHIVE_DELAY"),
            "metrics agent answer delay": ("services/corpsim/service/app.py", "metrics_delay: float"),
            "max URL length": ("services/_shared/python/nexalink_fetch/safe.py", "MAX_URL"),
            "vulnerable client response cap": ("services/_shared/python/nexalink_fetch/clients.py", "MAX_BYTES"),
            "internal request body cap": ("services/_shared/python/nexalink_common/httpd.py", "MAX_BODY"),
            "exploit server files max": ("services/outside/service/server.py", "MAX_FILES"),
            "jobs kept": ("services/validator/validator/store.py", "keep_jobs: int"),
            "token value length": ("services/validator/validator/manifests.py", "length: int"),
            "web product port": ("services/web/nexalink/config.py", "PRODUCT_PORT"),
            "web internal port": ("services/web/nexalink/config.py", "INTERNAL_PORT"),
            "session lifetime": ("services/web/nexalink/config.py", "self.session_hours"),
            "GraphQL batch max": ("services/web/nexalink/api/graphql.py", "MAX_BATCH"),
            "SOAP timestamp skew": ("services/web/nexalink/api/soap.py", "MAX_SKEW_S"),
            "storage clock skew allowed": ("services/storage/service/sigv4.py", "SKEW"),
            "presigned URL lifetime": ("services/storage/service/app.py", "PRESIGN_SECONDS"),
            "presigned URL max lifetime": ("services/storage/service/sigv4.py", "MAX_PRESIGN"),
            "scratch object max size": ("services/storage/service/app.py", "MAX_PUT"),
            "scratch objects max": ("services/storage/service/app.py", "MAX_SCRATCH"),
        }
        for name, (rel, const_name) in checks.items():
            self.assertEqual(float(self.value(name)), const(rel, const_name), name)
        self.assertIn("RECONCILE_INTERVAL\", \"30\"", (APP / "services/validator/validator/config.py").read_text())
        self.assertEqual(self.value("reconciler interval"), 30)
        self.assertIn("limit_conn solve_streams 20;", (APP / "services/gateway/nginx.conf").read_text())
        self.assertIn("now + 3600", (APP / "services/validator/validator/service.py").read_text())
        self.assertEqual(self.value("credential lifetime"), 3600)
        self.assertIn("1 <= ttl <= 21600", (APP / "services/imds/service/server.py").read_text())

    def test_memory_limits_match_compose(self):
        for name, service in (("gateway memory limit", "gateway"), ("web memory limit", "web"),
                              ("academy memory limit", "academy"), ("validator memory limit", "validator"),
                              ("worker memory limit", "x-worker"), ("imports memory limit", "imports"),
                              ("media memory limit", "media"), ("export memory limit", "export"),
                              ("target memory limit", "x-target"), ("ledger memory limit", "ledger"),
                              ("storage memory limit", "storage"), ("imds memory limit", "imds"),
                              ("cache memory limit", "cache"), ("outside memory limit", "outside"),
                              ("e2e memory limit", "e2e")):
            self.assertEqual(self.value(name), compose_mem(service), name)


if __name__ == "__main__":
    unittest.main()
