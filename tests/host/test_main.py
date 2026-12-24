"""main.py: argument handling, .env creation, the throwaway copy's environment, the subnet check, and the order of
what `--screenshot` and `--self-test` do. Standard library only; nothing is built or started: every Docker call goes
to a recording fake runner.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("nexalink_main", APP / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)


def launcher_test_nets() -> dict[str, str]:
    text = (APP / "nexalink").read_text(encoding="utf-8")
    block = text[text.index("  test)"):]
    return dict(re.findall(r"\b([A-Z]+_NET)=([0-9.]+)", block[:block.index("check_subnets")]))


def example_nets() -> dict[str, str]:
    values = main.read_env_file(APP / ".env.example")
    return {k: v for k, v in values.items() if k.endswith("_NET")}


class FakeRunner:
    """Records every command; answers Docker the way a healthy host would, unless told otherwise."""

    def __init__(self, networks=(), routes="", version="28.5.2", fail=(), on_run=None):
        self.calls: list[tuple[list[str], dict]] = []
        self.networks, self.routes, self.version, self.fail, self.on_run = list(networks), routes, version, fail, on_run

    def __call__(self, cmd, **kw):
        self.calls.append((list(cmd), kw))
        out, code = "", 0
        if cmd[:2] == ["docker", "version"]:
            out, code = (self.version, 0) if self.version else ("", 1)
        elif cmd[:3] == ["docker", "network", "ls"]:
            out = "\n".join(f"{i:064x}" for i in range(1, len(self.networks) + 1))
        elif cmd[:3] == ["docker", "network", "inspect"]:
            name, subnets = self.networks[int(cmd[3], 16) - 1]
            out = f"{name}|{' '.join(subnets)} \n"
        elif cmd[:3] == ["ip", "-4", "route"]:
            out = self.routes
        elif cmd[:2] == ["docker", "compose"]:
            verb = next((w for w in cmd[4:] if w in ("build", "up", "run", "down", "ps", "port")), "")
            if verb in self.fail:
                code = 1
            elif verb == "run" and self.on_run:
                out_dir = Path(cmd[cmd.index("-v") + 1].split(":", 1)[0])
                self.on_run(out_dir, kw.get("input", ""))
        return subprocess.CompletedProcess(cmd, code, out, "")

    def compose_verbs(self) -> list[str]:
        verbs = []
        for cmd, _ in self.calls:
            if cmd[:2] == ["docker", "compose"]:
                verbs.append(next((w for w in cmd[4:] if w in ("build", "up", "run", "down", "ps", "port")), "?"))
        return verbs


def temp_app(test: unittest.TestCase) -> Path:
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    path = Path(tmp.name)
    (path / ".env.example").write_text((APP / ".env.example").read_text(encoding="utf-8"), encoding="utf-8")
    return path


def quiet(fn, *args, **kw):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return fn(*args, **kw)


class Arguments(unittest.TestCase):
    def test_no_arguments_starts_the_range(self):
        args = main.parse_args([])
        self.assertIsNone(args.screenshot)
        self.assertIsNone(args.self_test)
        self.assertIsNone(args.address)

    def test_screenshot_and_self_test_take_a_path(self):
        self.assertEqual(main.parse_args(["--screenshot", "shots/now.png"]).screenshot, Path("shots/now.png"))
        self.assertEqual(main.parse_args(["--self-test", "out.json"]).self_test, Path("out.json"))
        for argv in (["--screenshot"], ["--self-test"]):
            with self.assertRaises(SystemExit):
                quiet(main.parse_args, argv)

    def test_the_two_checks_exclude_each_other_and_an_address(self):
        for argv in (["--screenshot", "a.png", "--self-test", "b.json"], ["--screenshot", "a.png", "192.168.1.7"],
                     ["--self-test", "b.json", "192.168.1.7"]):
            with self.assertRaises(SystemExit):
                quiet(main.parse_args, argv)

    def test_an_address_is_passed_to_the_launcher(self):
        runner = FakeRunner()
        code = quiet(main.start, "192.168.1.7", open_browser=False, runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls[0][0], [str(APP / "nexalink"), "up", "192.168.1.7"])
        self.assertEqual(quiet(main.start, None, open_browser=False, runner=FakeRunner()), 0)

    def test_the_dashboard_address_comes_from_the_running_gateway(self):
        class Port(FakeRunner):
            def __call__(self, cmd, **kw):
                if cmd[-2:] == ["gateway", "8090"]:
                    return subprocess.CompletedProcess(cmd, 0, "192.168.1.7:9090\n", "")
                return super().__call__(cmd, **kw)
        self.assertEqual(main.dashboard_url(Port()), "http://192.168.1.7:9090")
        self.assertEqual(main.dashboard_url(FakeRunner(fail=("port",))), "http://127.0.0.1:9090")


class Environment(unittest.TestCase):
    def test_env_is_created_once_like_the_launcher_does(self):
        app = temp_app(self)
        values = quiet(main.ensure_env, app)
        text = (app / ".env").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"(?m)^[A-Z0-9_]+=change-me$")
        example = main.read_env_file(app / ".env.example")
        for key, value in example.items():
            if value == "change-me":
                self.assertRegex(values[key], r"^[0-9a-f]{48}$", key)
            else:
                self.assertEqual(values[key], value, key)
        again = quiet(main.ensure_env, app)
        self.assertEqual(again, values)
        self.assertEqual((app / ".env").read_text(encoding="utf-8"), text)

    def test_the_copy_runs_on_loopback_with_random_ports_and_its_own_subnets(self):
        base = {"PATH": "/usr/bin", "BIND_ADDRESS": "192.168.1.7", "APP_PORT": "9080", "EDGE_NET": "172.31.90"}
        dotenv = {"SERVICE_KEY": "x" * 48, "BIND_ADDRESS": "192.168.1.7", "APP_PORT": "9080", "CORP_NET": "172.31.93"}
        env = main.selftest_env(base, dotenv)
        self.assertEqual(env["BIND_ADDRESS"], "127.0.0.1")
        self.assertEqual((env["APP_PORT"], env["DASHBOARD_PORT"]), ("", ""))
        self.assertEqual(env["SERVICE_KEY"], "x" * 48)
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["COMPOSE_PROJECT_NAME"], "nexalink-ssrf-selftest")
        for key, value in main.SELFTEST_NETS.items():
            self.assertEqual(env[key], value)

    def test_the_copy_sets_every_subnet_the_range_and_the_test_copy_set(self):
        self.assertEqual(set(main.SELFTEST_NETS), set(example_nets()))
        self.assertEqual(set(main.SELFTEST_NETS), set(launcher_test_nets()))

    def test_the_three_projects_never_share_a_subnet(self):
        own, test, selftest = set(example_nets().values()), set(launcher_test_nets().values()), \
            set(main.SELFTEST_NETS.values())
        self.assertEqual(len(selftest), 6)
        self.assertFalse(selftest & own)
        self.assertFalse(selftest & test)
        self.assertEqual(main.SELFTEST_NETS["INET_NET"], "192.0.2")     # TEST-NET-1, never routed

    def test_compose_commands_name_the_selftest_project(self):
        self.assertEqual(main.compose("up", "-d")[:4], ["docker", "compose", "-p", "nexalink-ssrf-selftest"])
        self.assertNotEqual(main.SELFTEST_PROJECT, main.RANGE_PROJECT)


class SubnetCheck(unittest.TestCase):
    PREFIXES = list(main.SELFTEST_NETS.values())

    def test_another_network_on_a_selftest_subnet_is_a_clash(self):
        nets = [("nexalink-ssrf-range_front", ["172.31.91.0/24"], "br-a"), ("other_lab", ["172.31.106.0/24"], "br-b")]
        self.assertEqual(main.subnet_clashes(main.SELFTEST_PROJECT, self.PREFIXES, nets, []),
                         ["172.31.106.0/24 (other_lab)"])

    def test_the_projects_own_networks_and_bridge_routes_do_not_count(self):
        nets = [("nexalink-ssrf-selftest_edge", ["172.31.105.0/24"], "br-0123456789ab")]
        routes = [("172.31.105.0/24", "br-0123456789ab")]
        self.assertEqual(main.subnet_clashes(main.SELFTEST_PROJECT, self.PREFIXES, nets, routes), [])

    def test_a_host_route_is_a_clash(self):
        routes = [("default", "eth0"), ("192.0.2.0/24", "wg0")]
        self.assertEqual(main.subnet_clashes(main.SELFTEST_PROJECT, self.PREFIXES, [], routes),
                         ["192.0.2.0/24 (a host route)"])

    def test_routes_and_networks_are_read_from_docker_and_ip(self):
        runner = FakeRunner(networks=[("bridge", ["172.17.0.0/16"])],
                            routes="default via 192.168.1.1 dev eth0\n192.0.2.0/24 dev wg0 scope link\n")
        self.assertEqual(main.docker_networks(runner)[0][:2], ("bridge", ["172.17.0.0/16"]))
        self.assertIn(("192.0.2.0/24", "wg0"), main.host_routes(runner))

    def test_docker_version_check(self):
        self.assertIn("required", main.docker_problem(""))
        self.assertIn("28 or newer", main.docker_problem("27.5.1"))
        self.assertIsNone(main.docker_problem("28.5.2"))


class ThrowawayCopy(unittest.TestCase):
    def copy(self, runner) -> "main.SelfTestCopy":
        return main.SelfTestCopy(runner=runner, out=io.StringIO(), app_dir=temp_app(self))

    def target(self, name: str) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name) / "shots" / name

    def test_a_taken_subnet_refuses_before_anything_starts(self):
        runner = FakeRunner(networks=[("someone_else", ["172.31.107.0/24"])])
        self.assertEqual(quiet(main.screenshot, self.target("a.png"), self.copy(runner)), 2)
        self.assertEqual(runner.compose_verbs(), [])
        target = self.target("r.json")
        runner = FakeRunner(routes="192.0.2.0/24 dev tun0\n")
        self.assertEqual(quiet(main.self_test, target, self.copy(runner)), 2)
        self.assertEqual(runner.compose_verbs(), [])
        result = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(result["version"], 1)
        self.assertEqual([s["step"] for s in result["steps"]], ["move", "act", "hud"])
        self.assertTrue(all(not s["passed"] and "Subnet already in use" in s["detail"] for s in result["steps"]))

    def test_an_old_docker_refuses_before_anything_starts(self):
        runner = FakeRunner(version="27.1.0")
        self.assertEqual(quiet(main.screenshot, self.target("a.png"), self.copy(runner)), 2)
        self.assertEqual(runner.compose_verbs(), [])

    def test_screenshot_builds_starts_captures_and_removes(self):
        def on_run(out_dir: Path, script: str):
            self.assertIn("page.screenshot", script)
            (out_dir / "screenshot.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
        runner = FakeRunner(on_run=on_run)
        target = self.target("now.png")
        self.assertEqual(quiet(main.screenshot, target, self.copy(runner)), 0)
        self.assertEqual(target.read_bytes(), b"\x89PNG\r\n\x1a\nfake")
        self.assertEqual(runner.compose_verbs(), ["build", "up", "run", "down"])
        compose_calls = [(cmd, kw) for cmd, kw in runner.calls if cmd[:2] == ["docker", "compose"]]
        build, up, run, down = (cmd for cmd, _ in compose_calls)
        self.assertEqual(build[4:], ["--profile", "*", "build"])
        self.assertEqual(up[4:7], ["up", "-d", "--wait"])
        self.assertEqual(run[4:10], ["--profile", "test", "run", "--rm", "--no-deps", "-T"])
        self.assertEqual(run[-3:], ["e2e", "python", "-"])
        self.assertEqual(down[4:], ["--profile", "*", "down", "--volumes", "--remove-orphans"])
        for _, kw in compose_calls:
            self.assertEqual(kw["env"]["BIND_ADDRESS"], "127.0.0.1")
            self.assertEqual(kw["env"]["INET_NET"], "192.0.2")
            self.assertEqual(kw["env"]["APP_PORT"], "")

    def test_self_test_writes_the_steps_from_the_session(self):
        steps = [{"step": "move", "passed": True, "detail": "opened 8 of 8 NexaLink pages"},
                 {"step": "act", "passed": True, "detail": "BAS-01 solved; CLD-01 solved"},
                 {"step": "hud", "passed": True, "detail": "status pills ok"}]

        def on_run(out_dir: Path, script: str):
            for needle in ("bas-01-webhook-loopback", "cld-01-instance-user-data", "maya.chen", "/__solve/notify.js"):
                self.assertIn(needle, script)
            (out_dir / "self-test.json").write_text(json.dumps({"version": 1, "steps": steps}))
        runner = FakeRunner(on_run=on_run)
        target = self.target("self-test.json")
        self.assertEqual(quiet(main.self_test, target, self.copy(runner)), 0)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"version": 1, "steps": steps})
        self.assertEqual(runner.compose_verbs(), ["build", "up", "run", "down"])

    def test_a_copy_that_does_not_start_is_still_removed_and_reported(self):
        runner = FakeRunner(fail=("up",))
        target = self.target("self-test.json")
        self.assertEqual(quiet(main.self_test, target, self.copy(runner)), 1)
        self.assertEqual(runner.compose_verbs()[-1], "down")
        result = json.loads(target.read_text(encoding="utf-8"))
        self.assertTrue(all(not s["passed"] for s in result["steps"]))
        runner = FakeRunner(fail=("up",))
        self.assertEqual(quiet(main.screenshot, self.target("a.png"), self.copy(runner)), 1)
        self.assertEqual(runner.compose_verbs()[-1], "down")

    def test_a_session_that_stops_early_fails_every_step(self):
        runner = FakeRunner(on_run=lambda out_dir, script: None)
        target = self.target("self-test.json")
        self.assertEqual(quiet(main.self_test, target, self.copy(runner)), 1)
        steps = json.loads(target.read_text(encoding="utf-8"))["steps"]
        self.assertEqual([s["step"] for s in steps], ["move", "act", "hud"])
        self.assertFalse(any(s["passed"] for s in steps))


class ContainerScripts(unittest.TestCase):
    def test_the_scripts_compile(self):
        compile(main.SCREENSHOT_SCRIPT, "screenshot", "exec")
        compile(main.SELFTEST_SCRIPT, "self-test", "exec")

    def test_the_session_checks_the_dashboard_markup_it_relies_on(self):
        base = (APP / "services/academy/academy/templates/base.html").read_text(encoding="utf-8")
        self.assertIn('<span class="dot {{ pill.state }}"></span>{{ pill.text }}', base)
        views = (APP / "services/academy/academy/views.py").read_text(encoding="utf-8")
        for text in ("NexaLink: running", "Callbacks ready", "Exploit server ready"):
            self.assertIn(f'"text": "{text}"', views)
            self.assertIn(text, main.SELFTEST_SCRIPT)
        lab_page = (APP / "services/academy/academy/templates/lab.html").read_text(encoding="utf-8")
        self.assertIn('id="progress-badge">{{ status_labels[display_status] }}', lab_page)
        nginx = (APP / "services/gateway/nginx.conf").read_text(encoding="utf-8")
        self.assertIn("/__solve/notify.js", nginx)

    def test_the_pages_the_session_visits_exist_in_nexalink(self):
        routes = set()
        for path in (APP / "services/web/nexalink/views").glob("*.py"):
            routes |= set(re.findall(r'@bp\.(?:get|route)\("([^"]+)"', path.read_text(encoding="utf-8")))
        pages = re.search(r"PAGES = \((.*?)\)\n", main.SELFTEST_SCRIPT, re.S).group(1)
        for page in re.findall(r'"([^"]+)"', pages):
            self.assertIn(page, routes)

    def test_the_labs_the_session_solves_exist(self):
        for lab_id in main.SELFTEST_LABS:
            self.assertIn(lab_id, main.SELFTEST_SCRIPT)
            self.assertTrue((APP / "labs" / lab_id / "lab-manifest.yaml").is_file(), f"labs/{lab_id}/lab-manifest.yaml")
            self.assertTrue((APP / "tests/e2e/exploits" / f"{lab_id}.py").is_file(), f"tests/e2e/exploits/{lab_id}.py")


if __name__ == "__main__":
    unittest.main()
