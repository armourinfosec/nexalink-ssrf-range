#!/usr/bin/env python3
"""NexaLink SSRF Range: start it, or check it in a throwaway copy (Python 3.11+, standard library only).

    python3 main.py [address]              ./nexalink up [address], then open the training dashboard
    python3 main.py --screenshot out.png   a picture of the dashboard's Labs page, taken in a throwaway copy
    python3 main.py --self-test out.json   a short scripted session in a throwaway copy: sign in as maya.chen, move
                                           through NexaLink's pages, solve BAS-01 and CLD-01, check the dashboard

The throwaway copy is the compose project `nexalink-ssrf-selftest`, with its own subnets (172.31.105-109.0/24 and
192.0.2.0/24), random ports on 127.0.0.1 and fresh volumes, so a running range and its progress are never touched. It
is removed afterwards whatever the result. The picture and the session are taken from the e2e container (the
learner's position: it reaches NexaLink and the dashboard through the gateway only), with its Chromium.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import webbrowser
from pathlib import Path

APP = Path(__file__).resolve().parent
RANGE_PROJECT = "nexalink-ssrf-range"
SELFTEST_PROJECT = "nexalink-ssrf-selftest"
SELFTEST_NETS = {"EDGE_NET": "172.31.105", "FRONT_NET": "172.31.106", "APP_NET": "172.31.107",
                 "CORP_NET": "172.31.108", "CONTROL_NET": "172.31.109", "INET_NET": "192.0.2"}
NET_VARS = tuple(SELFTEST_NETS)
SELFTEST_LABS = ("bas-01-webhook-loopback", "cld-01-instance-user-data")
STEPS = ("move", "act", "hud")
UP_TIMEOUT_S = 300
RUN_TIMEOUT_S = 600

# ---------------------------------------------------------------------------------------------------------------
# Scripts run inside the e2e container (python - < script). They see APP_URL and ACADEMY_URL (the gateway) and the
# nexalink_e2e helpers; /out is the host folder the result is written to.
# ---------------------------------------------------------------------------------------------------------------
_WAIT_READY = r'''
import json, sys, time
from nexalink_e2e import ACADEMY_URL, APP_URL, Http

def wait_ready(timeout=240):
    """Until NexaLink answers and the dashboard's pills say the range is running."""
    deadline, last = time.time() + timeout, ""
    while time.time() < deadline:
        try:
            app, academy = Http(APP_URL).get("/login"), Http(ACADEMY_URL).get("/")
            ready = (app.status == 200 and academy.status == 200 and
                     all(f'<span class="dot ok"></span>{t}' in academy.text
                         for t in ("NexaLink: running", "Callbacks ready", "Exploit server ready")))
            if ready:
                return True, "ready"
            last = f"NexaLink {app.status}, dashboard {academy.status}"
        except OSError as exc:
            last = str(exc)
        time.sleep(2)
    return False, last
'''

SCREENSHOT_SCRIPT = _WAIT_READY + r'''
import os
from playwright.sync_api import sync_playwright

ok, detail = wait_ready()
print(f"range: {detail}", file=sys.stderr)
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH", "/usr/bin/chromium"),
                                args=["--no-sandbox", "--disable-dev-shm-usage"])
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    # "load", not "networkidle": the solve notifications keep a stream open on every page.
    page.goto(ACADEMY_URL + "/", wait_until="load", timeout=60000)
    page.wait_for_function("document.fonts.status === 'loaded'", timeout=15000)
    page.wait_for_timeout(800)
    page.screenshot(path="/out/screenshot.png")
    browser.close()
print(json.dumps({"ok": ok, "detail": detail}))
'''

SELFTEST_SCRIPT = _WAIT_READY + r'''
import importlib.util, traceback
from pathlib import Path
import yaml
from nexalink_e2e import Academy, App, Blocked, Ctx

LABS = ("bas-01-webhook-loopback", "cld-01-instance-user-data")
PAGES = ("/", "/links", "/integrations/webhooks", "/integrations/connectors", "/data/imports", "/feeds",
         "/monitors", "/settings/profile")
steps = []

def step(name, passed, detail):
    steps.append({"step": name, "passed": bool(passed), "detail": detail})

ok, detail = wait_ready()
if not ok:
    for name in ("move", "act", "hud"):
        step(name, False, f"the range did not become ready: {detail}")
else:
    academy = Academy()
    # move: sign in and walk through NexaLink's pages as the learner does
    try:
        app = App("maya.chen")
        seen = [path for path in PAGES if app.get(path).status == 200]
        step("move", len(seen) == len(PAGES),
             f"signed in as maya.chen and opened {len(seen)} of {len(PAGES)} NexaLink pages: {', '.join(seen)}")
    except Exception as exc:
        step("move", False, f"signing in or opening pages failed: {exc}")
    # act: solve BAS-01 and CLD-01 with their exploits, as the lab tests do
    solved, notes = [], []
    for lab_id in LABS:
        try:
            lab = yaml.safe_load(Path(f"/opt/nexalink/labs/{lab_id}/lab-manifest.yaml").read_text(encoding="utf-8"))
            spec = importlib.util.spec_from_file_location("exploit_" + lab_id.replace("-", "_"),
                                                          f"/opt/nexalink/e2e/exploits/{lab_id}.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            academy.prepare(lab_id, "vulnerable")
            module.exploit(Ctx(lab, "vulnerable", academy))
            state = academy.wait_solved(lab_id, getattr(module, "TIMEOUT", 10) + 5)
            solved.append(lab["code"])
            notes.append(f"{lab['code']} solved: {state.get('evidence') or 'no evidence line'}")
        except Blocked as exc:
            notes.append(f"{lab_id}: blocked: {exc}")
        except Exception as exc:
            notes.append(f"{lab_id}: {type(exc).__name__}: {exc}")
    step("act", len(solved) == len(LABS), "; ".join(notes))
    # hud: the dashboard shows the solves and its status pills; NexaLink carries the solve notification
    try:
        home = academy.get("/").text
        pills = [t for t in ("NexaLink: running", "Callbacks ready", "Exploit server ready")
                 if f'<span class="dot ok"></span>{t}' in home]
        shown = []
        for lab_id in LABS:
            status = academy.status(lab_id)
            page = academy.get(f"/labs/{lab_id}").text
            if status.get("progress_status") == "solved" and 'b-solved" id="progress-badge">Solved' in page:
                shown.append(lab_id)
        app_page = App("maya.chen").get("/").text
        notify = '/__solve/notify.js' in app_page and Http(APP_URL).get("/__solve/notify.js").status == 200
        step("hud", len(pills) == 3 and len(shown) == len(LABS) and notify,
             f"status pills ok: {', '.join(pills) or 'none'}; solved on the dashboard: {', '.join(shown) or 'none'}; "
             f"NexaLink solve notification: {'present' if notify else 'missing'}")
    except Exception as exc:
        step("hud", False, f"reading the dashboard failed: {exc}")
Path("/out/self-test.json").write_text(json.dumps({"version": 1, "steps": steps}, indent=2), encoding="utf-8")
print(json.dumps({"version": 1, "steps": steps}))
'''


# ---------------------------------------------------------------------------------------------------------------
# Arguments, .env and the throwaway copy's environment
# ---------------------------------------------------------------------------------------------------------------
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="main.py", description="Start the NexaLink SSRF Range, or check it in a "
                                     "throwaway copy.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--screenshot", metavar="FILE.png", type=Path,
                       help="save a picture of the dashboard's Labs page (throwaway copy) and exit")
    group.add_argument("--self-test", metavar="FILE.json", type=Path, dest="self_test",
                       help="run a short scripted session in a throwaway copy, save the results and exit")
    parser.add_argument("address", nargs="?", default=None,
                        help="start on this IPv4 address of this machine instead of 127.0.0.1 (trusted lab "
                             "networks only)")
    parser.add_argument("--no-browser", action="store_true", help="do not open the dashboard after starting")
    args = parser.parse_args(argv)
    if args.address and (args.screenshot or args.self_test):
        parser.error("an address only applies to starting the range; the throwaway copy always uses 127.0.0.1")
    return args


def read_env_file(path: Path) -> dict[str, str]:
    """KEY=VALUE lines of a .env file (comments and blank lines ignored, surrounding quotes removed)."""
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            values[key] = value
    return values


def ensure_env(app_dir: Path = APP) -> dict[str, str]:
    """Create .env from .env.example once, as the launcher does (every `change-me` becomes 48 random hex digits);
    afterwards .env is only read, never changed."""
    env_path = app_dir / ".env"
    if not env_path.exists():
        lines = []
        for line in (app_dir / ".env.example").read_text(encoding="utf-8").splitlines():
            match = re.fullmatch(r"([A-Z0-9_]+)=change-me", line)
            lines.append(f"{match.group(1)}={secrets.token_hex(24)}" if match else line)
        env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("Created .env with random internal secrets.")
    return read_env_file(env_path)


def selftest_env(base: dict[str, str], dotenv: dict[str, str]) -> dict[str, str]:
    """The environment of the throwaway copy, built the way `./nexalink test` builds its own: the .env values, then
    loopback, the self-test subnets and random host ports, which win over both the shell and .env."""
    env = dict(base)
    env.update(dotenv)
    env.update(SELFTEST_NETS)
    env.update({"BIND_ADDRESS": "127.0.0.1", "APP_PORT": "", "DASHBOARD_PORT": "",
                "COMPOSE_PROJECT_NAME": SELFTEST_PROJECT})
    return env


def compose(*args: str) -> list[str]:
    return ["docker", "compose", "-p", SELFTEST_PROJECT, *args]


# ---------------------------------------------------------------------------------------------------------------
# Docker checks (the same as the launcher's)
# ---------------------------------------------------------------------------------------------------------------
def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=APP, text=True, **kw)


def docker_version(runner=run) -> str:
    proc = runner(["docker", "version", "--format", "{{.Server.Version}}"], capture_output=True)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def docker_problem(version: str) -> str | None:
    if not version:
        return "Docker is required, and its daemon must be running: https://docs.docker.com/engine/install/"
    try:
        major = int(version.split(".", 1)[0])
    except ValueError:
        major = 0
    if major < 28:
        return f"Docker Engine 28 or newer is required (isolated internal network gateway). Found: {version}"
    return None


def docker_networks(runner=run) -> list[tuple[str, list[str], str]]:
    """(name, subnets, bridge interface) of every Docker network on this machine."""
    ids = runner(["docker", "network", "ls", "-q", "--no-trunc"], capture_output=True).stdout.split()
    out = []
    for net_id in ids:
        proc = runner(["docker", "network", "inspect", net_id, "--format",
                       "{{.Name}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}"], capture_output=True)
        if proc.returncode != 0 or "|" not in proc.stdout:
            continue
        name, subnets = proc.stdout.strip().split("|", 1)
        out.append((name, subnets.split(), "br-" + net_id[:12]))
    return out


def host_routes(runner=run) -> list[tuple[str, str]]:
    """(destination, device) of every IPv4 host route."""
    proc = runner(["ip", "-4", "route", "show"], capture_output=True)
    routes = []
    for line in proc.stdout.splitlines() if proc.returncode == 0 else []:
        words = line.split()
        if not words:
            continue
        dev = words[words.index("dev") + 1] if "dev" in words[:-1] else ""
        routes.append((words[0], dev))
    return routes


def subnet_clashes(project: str, prefixes: list[str], networks: list[tuple[str, list[str], str]],
                   routes: list[tuple[str, str]]) -> list[str]:
    """The launcher's check_subnets: a /24 another Docker network or a host route already uses. The project's own
    networks (and the host route of its own edge bridge) do not count."""
    others = [(name, subnets) for name, subnets, _ in networks if not name.startswith(f"{project}_")]
    own_bridges = {bridge for name, _, bridge in networks if name.startswith(f"{project}_")}
    clashes = []
    for prefix in prefixes:
        subnet = f"{prefix}.0/24"
        user = next((name for name, subnets in others if subnet in subnets), None)
        if user:
            clashes.append(f"{subnet} ({user})")
        elif any(dest == subnet and dev not in own_bridges for dest, dev in routes):
            clashes.append(f"{subnet} (a host route)")
    return clashes


# ---------------------------------------------------------------------------------------------------------------
# The throwaway copy
# ---------------------------------------------------------------------------------------------------------------
class Refused(Exception):
    """The throwaway copy cannot start (Docker missing or too old, a subnet in use)."""


class SelfTestCopy:
    """Start nexalink-ssrf-selftest, run a script in its e2e container, and always remove it again."""

    def __init__(self, runner=run, out=sys.stderr, app_dir: Path = APP):
        self.runner, self.out, self.app_dir = runner, out, app_dir
        self.env: dict[str, str] = {}
        self.started = False

    def say(self, text: str) -> None:
        print(text, file=self.out, flush=True)

    def preflight(self) -> None:
        problem = docker_problem(docker_version(self.runner))
        if problem:
            raise Refused(problem)
        clashes = subnet_clashes(SELFTEST_PROJECT, list(SELFTEST_NETS.values()), docker_networks(self.runner),
                                 host_routes(self.runner))
        if clashes:
            raise Refused("Subnet already in use: " + ", ".join(clashes) + ". The self-test copy needs "
                          "172.31.105-109.0/24 and 192.0.2.0/24; remove a leftover copy with: docker compose -p "
                          f"{SELFTEST_PROJECT} --profile \"*\" down --volumes --remove-orphans")
        self.env = selftest_env(dict(os.environ), ensure_env(self.app_dir))

    def compose(self, *args: str, **kw) -> subprocess.CompletedProcess:
        return self.runner(compose(*args), env=self.env, **kw)

    def start(self) -> None:
        self.say(f"== Building the images and starting the throwaway copy ({SELFTEST_PROJECT})")
        if self.compose("--profile", "*", "build").returncode != 0:
            raise RuntimeError("building the images failed")
        self.started = True
        if self.compose("up", "-d", "--wait", "--wait-timeout", str(UP_TIMEOUT_S)).returncode != 0:
            self.compose("ps")
            raise RuntimeError("the throwaway copy did not become healthy")

    def run_script(self, script: str, out_dir: Path) -> subprocess.CompletedProcess:
        return self.compose("--profile", "test", "run", "--rm", "--no-deps", "-T",
                            "-u", f"{os.getuid()}:{os.getgid()}", "-v", f"{out_dir}:/out", "e2e", "python", "-",
                            input=script, capture_output=True, timeout=RUN_TIMEOUT_S)

    def remove(self) -> None:
        if self.started:
            self.say(f"== Removing the throwaway copy ({SELFTEST_PROJECT})")
            self.compose("--profile", "*", "down", "--volumes", "--remove-orphans", capture_output=True)
            self.started = False


def write_result(path: Path, steps: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "steps": steps}, indent=2) + "\n", encoding="utf-8")


def failed_steps(reason: str) -> list[dict]:
    return [{"step": name, "passed": False, "detail": reason} for name in STEPS]


def screenshot(target: Path, copy: SelfTestCopy | None = None) -> int:
    copy = copy or SelfTestCopy()
    try:
        copy.preflight()
    except Refused as exc:
        print(exc, file=sys.stderr)
        return 2
    try:
        copy.start()
        with tempfile.TemporaryDirectory(prefix="nexalink-shot-") as tmp:
            proc = copy.run_script(SCREENSHOT_SCRIPT, Path(tmp))
            sys.stderr.write(proc.stderr[-2000:] if proc.stderr else "")
            picture = Path(tmp) / "screenshot.png"
            if proc.returncode != 0 or not picture.is_file():
                print("The screenshot could not be taken.", file=sys.stderr)
                return 1
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(picture, target)
        print(f"Saved {target}")
        return 0
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"The screenshot could not be taken: {exc}", file=sys.stderr)
        return 1
    finally:
        copy.remove()


def self_test(target: Path, copy: SelfTestCopy | None = None) -> int:
    copy = copy or SelfTestCopy()
    try:
        copy.preflight()
    except Refused as exc:
        print(exc, file=sys.stderr)
        write_result(target, failed_steps(f"the throwaway copy was not started: {exc}"))
        return 2
    steps = failed_steps("not run")
    try:
        copy.start()
        with tempfile.TemporaryDirectory(prefix="nexalink-selftest-") as tmp:
            proc = copy.run_script(SELFTEST_SCRIPT, Path(tmp))
            sys.stderr.write(proc.stderr[-4000:] if proc.stderr else "")
            result = Path(tmp) / "self-test.json"
            if result.is_file():
                steps = json.loads(result.read_text(encoding="utf-8"))["steps"]
            else:
                last = ((proc.stderr or "").strip().splitlines() or ["no output"])[-1]
                steps = failed_steps(f"the scripted session stopped (exit {proc.returncode}): {last}")
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        steps = failed_steps(f"the throwaway copy failed: {exc}")
    finally:
        copy.remove()
    write_result(target, steps)
    for item in steps:
        print(f"  {item['step']:5} {'passed' if item['passed'] else 'FAILED'}  {item['detail']}")
    return 0 if all(item["passed"] for item in steps) else 1


def dashboard_url(runner=run) -> str:
    proc = runner(["docker", "compose", "-p", RANGE_PROJECT, "port", "gateway", "8090"], capture_output=True)
    endpoint = proc.stdout.strip().splitlines()[0] if proc.returncode == 0 and proc.stdout.strip() else ""
    return f"http://{endpoint}" if endpoint else "http://127.0.0.1:9090"


def start(address: str | None, open_browser: bool = True, runner=run) -> int:
    cmd = [str(APP / "nexalink"), "up"] + ([address] if address else [])
    code = runner(cmd).returncode
    if code != 0:
        return code
    url = dashboard_url(runner)
    print(f"Training dashboard: {url}")
    if open_browser:
        webbrowser.open(url)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.screenshot:
        return screenshot(args.screenshot.resolve())
    if args.self_test:
        return self_test(args.self_test.resolve())
    return start(args.address, open_browser=not args.no_browser)


if __name__ == "__main__":
    sys.exit(main())
