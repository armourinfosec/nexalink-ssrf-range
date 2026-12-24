"""`./nexalink up [address]`: the start address is checked before anything is built or started, reaches compose as
BIND_ADDRESS for that run only, and is never written to a file.

Standard library only (run by `./nexalink test`, or `python3 -m unittest tests/launcher/test_launcher_address.py`).
The launcher runs from a temporary copy with a fake `docker` and `curl` on PATH, so nothing real is built,
started or touched; the compose default is checked with the real `docker compose config` when Docker is present.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[2]
NOT_HERE = "203.0.113.77"     # TEST-NET-3: documentation range, never on a real interface

FAKE_DOCKER = r"""#!/usr/bin/env bash
case "$1" in
  network) exec "$REAL_DOCKER" "$@" ;;   # the subnet check reads the real networks (read-only)
esac
echo "$* | BIND_ADDRESS=${BIND_ADDRESS:-}" >> "$FAKE_LOG"
case "$1" in
  version) echo 28.5.2; exit 0 ;;
  compose)
    shift
    case "$1" in
      version) echo "Docker Compose version v2.40.3" ;;
      ps) echo gateway ;;
      up) echo "${BIND_ADDRESS}" > "$FAKE_STATE" ;;
      port) if [ -s "$FAKE_STATE" ]; then
              if [ "$3" = 8080 ]; then echo "$(cat "$FAKE_STATE"):9080"; else echo "$(cat "$FAKE_STATE"):9090"; fi
            fi ;;
    esac
    exit 0 ;;
esac
exit 0
"""


def local_lan_address() -> str | None:
    """A non-loopback IPv4 address of this machine, if it has one."""
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[2] == "inet":
            addr = parts[3].split("/")[0]
            if not addr.startswith("127."):
                return addr
    return None


def digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


class LauncherAddress(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="nexalink-launcher-"))
        self.lab = self.tmp / "lab"
        self.lab.mkdir()
        shutil.copy2(APP / "nexalink", self.lab / "nexalink")
        shutil.copy2(APP / ".env.example", self.lab / ".env.example")
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        (bin_dir / "docker").write_text(FAKE_DOCKER)
        (bin_dir / "curl").write_text("#!/bin/sh\nexit 0\n")
        for name in ("docker", "curl"):
            (bin_dir / name).chmod(0o755)
        self.log = self.tmp / "docker.log"
        self.state = self.tmp / "bound"
        self.env = dict(os.environ, PATH=f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                        FAKE_LOG=str(self.log), FAKE_STATE=str(self.state),
                        REAL_DOCKER=shutil.which("docker") or "/usr/bin/docker")
        self.env.pop("BIND_ADDRESS", None)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_launcher(self, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([str(self.lab / "nexalink"), *args], cwd=self.lab, env=env or self.env,
                              capture_output=True, text=True, timeout=120)

    def docker_calls(self) -> list[str]:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def compose_up_calls(self) -> list[str]:
        return [c for c in self.docker_calls() if c.startswith("compose up ")]

    # ------------------------------------------------------------------ refused addresses
    def test_bad_addresses_are_refused_before_anything_starts(self):
        (self.lab / ".env").write_text((self.lab / ".env.example").read_text())
        before = digest(self.lab / ".env")
        for bad in ("0.0.0.0", "999.1.1.1", "example.com", NOT_HERE, "192.168.1", "1.2.3.4.5", "-h"):
            with self.subTest(address=bad):
                r = self.run_launcher("up", bad)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                reason = r.stderr.strip()
                self.assertTrue(reason and len(reason.splitlines()) == 1, reason)
                self.assertEqual(self.docker_calls(), [], f"{bad}: docker was called")
                self.assertEqual(digest(self.lab / ".env"), before, f"{bad}: .env changed")

    def test_refusal_does_not_create_env(self):
        r = self.run_launcher("up", "0.0.0.0")
        self.assertEqual(r.returncode, 2)
        self.assertFalse((self.lab / ".env").exists())
        self.assertEqual(self.docker_calls(), [])

    def test_reasons_name_the_problem(self):
        self.assertIn("0.0.0.0", self.run_launcher("up", "0.0.0.0").stderr)
        self.assertIn("Not an IPv4 address", self.run_launcher("up", "example.com").stderr)
        self.assertIn("0-255", self.run_launcher("up", "999.1.1.1").stderr)
        self.assertIn("not an address of this machine", self.run_launcher("up", NOT_HERE).stderr)

    # ------------------------------------------------------------------ accepted addresses
    def test_no_address_binds_loopback_even_if_the_environment_says_otherwise(self):
        (self.lab / ".env").write_text((self.lab / ".env.example").read_text())
        before = digest(self.lab / ".env")
        env = dict(self.env, BIND_ADDRESS="192.0.2.10")
        r = self.run_launcher("up", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.compose_up_calls(), ["compose up -d --remove-orphans | BIND_ADDRESS=127.0.0.1"])
        self.assertIn("http://127.0.0.1:9080", r.stdout)
        self.assertIn("http://127.0.0.1:9090", r.stdout)
        self.assertNotIn("WARNING", r.stdout + r.stderr)
        self.assertEqual(digest(self.lab / ".env"), before)

    def test_localhost_means_loopback(self):
        r = self.run_launcher("up", "localhost")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.compose_up_calls(), ["compose up -d --remove-orphans | BIND_ADDRESS=127.0.0.1"])

    def test_lan_address_for_this_run_only(self):
        addr = local_lan_address()
        self.assertIsNotNone(addr, "this machine has no non-loopback IPv4 address to test with")
        (self.lab / ".env").write_text((self.lab / ".env.example").read_text())
        before = digest(self.lab / ".env")
        r = self.run_launcher("up", addr)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.compose_up_calls(), [f"compose up -d --remove-orphans | BIND_ADDRESS={addr}"])
        out = r.stdout + r.stderr
        self.assertIn(f"http://{addr}:9080", out)
        self.assertIn(f"http://{addr}:9090", out)
        self.assertIn("trusted, isolated lab network", out)
        self.assertIn("./nexalink up (no address)", out)
        # never written anywhere
        self.assertEqual(digest(self.lab / ".env"), before)
        for path in self.lab.rglob("*"):
            if path.is_file():
                self.assertNotIn(addr, path.read_text(errors="replace"), f"{path.name} holds the address")
        # status reads the address from the running gateway, not from a file
        r = self.run_launcher("status")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"http://{addr}:9080", r.stdout + r.stderr)
        # up again without an address returns to loopback
        r = self.run_launcher("up")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.compose_up_calls()[-1], "compose up -d --remove-orphans | BIND_ADDRESS=127.0.0.1")

    # ------------------------------------------------------------------ static guarantees
    def test_help_shows_the_address(self):
        r = self.run_launcher("help")
        self.assertIn("up [address]", r.stdout)

    def test_test_command_stays_on_loopback(self):
        text = (APP / "nexalink").read_text()
        test_branch = text.split("\n  test)\n", 1)[1].split("\n    ;;\n", 1)[0]
        self.assertIn("export BIND_ADDRESS=127.0.0.1", test_branch)

    def test_files_keep_the_loopback_default(self):
        self.assertIn("BIND_ADDRESS=127.0.0.1", (APP / ".env.example").read_text().splitlines())
        compose = (APP / "docker-compose.yml").read_text()
        self.assertIn('"${BIND_ADDRESS:-127.0.0.1}:${APP_PORT-9080}:8080"', compose)
        self.assertIn('"${BIND_ADDRESS:-127.0.0.1}:${DASHBOARD_PORT-9090}:8090"', compose)

    def test_compose_config_defaults_to_loopback(self):
        self.assertTrue(shutil.which("docker"), "docker is required for this test")
        env = {k: v for k, v in os.environ.items() if k not in ("BIND_ADDRESS", "APP_PORT", "DASHBOARD_PORT")}
        r = subprocess.run(["docker", "compose", "--profile", "*", "config", "--format", "json"], cwd=APP, env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr[:400])
        import json
        cfg = json.loads(r.stdout)
        published = {name: svc.get("ports") or [] for name, svc in cfg["services"].items() if svc.get("ports")}
        self.assertEqual(sorted(published), ["gateway"], "only the gateway publishes ports")
        self.assertEqual({p.get("host_ip") for p in published["gateway"]}, {"127.0.0.1"})
        self.assertEqual(sorted(str(p.get("published")) for p in published["gateway"]), ["9080", "9090"])


if __name__ == "__main__":
    unittest.main()
