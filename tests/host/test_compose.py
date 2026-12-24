"""The compose file's guarantees, read with the real `docker compose config` (PLAN §2.2, §6.1), and the launcher's
subnet clash check against a real Docker network. Standard library only.

    python3 -m unittest tests/host/test_compose.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[2]
WORKERS = {"previews", "hooks", "imports", "feeds", "connectors", "media", "export"}
CLASH_NET = "nexalink-ssrf-probe-clash"
CLASH_PREFIX = "172.31.99"     # inside the block this range reserves, used by none of its projects


def compose_config() -> dict:
    env = {k: v for k, v in os.environ.items()
           if k not in ("BIND_ADDRESS", "APP_PORT", "DASHBOARD_PORT") and not k.endswith("_NET")}
    r = subprocess.run(["docker", "compose", "--profile", "*", "config", "--format", "json"], cwd=APP, env=env,
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise AssertionError("docker compose config failed: " + r.stderr[:400])
    return json.loads(r.stdout)


class ComposeConfig(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = compose_config()
        cls.services = cls.cfg["services"]

    def test_every_service_is_hardened(self):
        for name, svc in self.services.items():
            with self.subTest(service=name):
                self.assertTrue(svc.get("read_only"), "read-only root filesystem")
                self.assertEqual(svc.get("cap_drop"), ["ALL"])
                self.assertIn("no-new-privileges:true", svc.get("security_opt") or [])
                self.assertFalse(svc.get("privileged"))
                self.assertNotIn("network_mode", svc)
                self.assertNotIn("pid", svc)
                self.assertNotIn("ipc", svc)
                self.assertFalse(svc.get("devices"))
                self.assertTrue(svc.get("pids_limit"), "a pids limit")
                self.assertTrue(svc.get("mem_limit"), "a memory limit")
                for vol in svc.get("volumes") or []:
                    self.assertEqual(vol.get("type"), "volume", f"only named volumes, not {vol}")

    def test_workers_hold_only_the_capabilities_netinit_needs(self):
        for name in WORKERS:
            with self.subTest(worker=name):
                svc = self.services[name]
                self.assertEqual(sorted(svc.get("cap_add") or []), ["NET_ADMIN", "SETGID", "SETPCAP", "SETUID"])
                self.assertEqual(svc.get("entrypoint"), None, "the image entrypoint (netinit) is kept")
                self.assertEqual(sorted(svc["networks"]), ["appnet", "corpnet", "inet"])
        for name, svc in self.services.items():
            if name not in WORKERS:
                self.assertFalse(svc.get("cap_add"), f"{name} adds no capability")

    def test_only_the_gateway_is_on_the_edge_and_publishes(self):
        for name, svc in self.services.items():
            with self.subTest(service=name):
                if name == "gateway":
                    self.assertEqual(sorted(svc["networks"]), ["edge", "front"])
                    self.assertEqual({p["host_ip"] for p in svc["ports"]}, {"127.0.0.1"})
                else:
                    self.assertNotIn("edge", svc.get("networks") or {})
                    self.assertFalse(svc.get("ports"))

    def test_workers_are_never_on_the_control_or_front_network(self):
        for name in WORKERS:
            self.assertNotIn("control", self.services[name]["networks"])
            self.assertNotIn("front", self.services[name]["networks"])

    def test_networks(self):
        nets = self.cfg["networks"]
        self.assertEqual(nets["edge"]["driver_opts"]["com.docker.network.bridge.enable_ip_masquerade"], "false")
        self.assertFalse(nets["edge"].get("internal"))
        for name in ("front", "appnet", "corpnet", "control", "inet"):
            with self.subTest(network=name):
                self.assertTrue(nets[name]["internal"])
                self.assertEqual(nets[name]["driver_opts"]["com.docker.network.bridge.gateway_mode_ipv4"], "isolated")
        subnets = {n: nets[n]["ipam"]["config"][0]["subnet"] for n in nets}
        self.assertEqual(subnets, {"edge": "172.31.90.0/24", "front": "172.31.91.0/24", "appnet": "172.31.92.0/24",
                                   "corpnet": "172.31.93.0/24", "control": "172.31.94.0/24",
                                   "inet": "203.0.113.0/24"})

    def test_every_container_resolves_through_the_range_only(self):
        for name, svc in self.services.items():
            self.assertEqual(svc.get("dns"), ["203.0.113.10"], name)


class SubnetClash(unittest.TestCase):
    """`up` refuses a subnet that another Docker network already uses (a real, throwaway network of our own)."""

    def setUp(self):
        self.docker = shutil.which("docker")
        self.assertTrue(self.docker, "docker is required for this test")
        subprocess.run([self.docker, "network", "rm", CLASH_NET], capture_output=True)
        r = subprocess.run([self.docker, "network", "create", "--internal", "--subnet", f"{CLASH_PREFIX}.0/24",
                            CLASH_NET], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.tmp = Path(tempfile.mkdtemp(prefix="nexalink-clash-"))
        shutil.copy2(APP / "nexalink", self.tmp / "nexalink")
        env_text = (APP / ".env.example").read_text().replace("CORP_NET=172.31.93", f"CORP_NET={CLASH_PREFIX}")
        (self.tmp / ".env.example").write_text(env_text)
        (self.tmp / ".env").write_text(env_text)

    def tearDown(self):
        subprocess.run([self.docker, "network", "rm", CLASH_NET], capture_output=True)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_up_refuses_a_subnet_in_use(self):
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        # docker: real for version and network queries; anything that would build or start fails the test
        (bin_dir / "docker").write_text(
            "#!/usr/bin/env bash\n"
            f'case "$1" in version|network) exec {self.docker} "$@" ;; esac\n'
            'if [ "$1" = compose ] && [ "$2" = version ]; then exec ' + self.docker + ' "$@"; fi\n'
            'echo "unexpected docker $*" >&2; exit 99\n')
        (bin_dir / "docker").chmod(0o755)
        env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
        env.pop("BIND_ADDRESS", None)
        r = subprocess.run([str(self.tmp / "nexalink"), "up"], cwd=self.tmp, env=env, capture_output=True,
                           text=True, timeout=120)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn(f"Subnet already in use: {CLASH_PREFIX}.0/24 ({CLASH_NET})", r.stderr)
        self.assertNotIn("unexpected docker", r.stderr)


if __name__ == "__main__":
    unittest.main()
