"""Every lab, three ways (PLAN §8): the exploit solves the vulnerable build; the same exploit is refused by the
patched build (unsolved, and the academy shows it as blocked); a benign use of the feature looks the same in both.

Each lab has tests/e2e/exploits/<lab-id>.py with:
  exploit(ctx)   the attack from the learner's position; raises Blocked when a step cannot go on
  benign(ctx)    an ordinary use of the same feature; returns what the learner sees (compared across builds)
  TIMEOUT        optional: seconds to wait for the solve once exploit() returns (default 10)
Very Hard and Insane labs run labs/<id>/solution.py instead of exploit() (PLAN §8, "Solutions").
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import LABS_DIR, load_labs
from nexalink_e2e import ACADEMY_URL, APP_URL, PASSWORD, Blocked, Ctx

LABS = load_labs()
HARD = ("Very Hard", "Insane")
EXPLOITS = Path(__file__).parent / "exploits"


@pytest.fixture(autouse=True)
def empty_attacker_tools(academy):
    """Every lab test starts with an empty exploit server and DNS zone: exploits publish pages and records, and the
    exploit server keeps at most 30 files."""
    academy.clear_attacker_tools()


def exploit_module(lab: dict):
    path = EXPLOITS / f"{lab['id']}.py"
    if not path.is_file():
        pytest.fail(f"{lab['id']}: no exploit at tests/e2e/exploits/{lab['id']}.py")
    spec = importlib.util.spec_from_file_location(f"exploit_{lab['id'].replace('-', '_')}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_solution(lab: dict, timeout: float = 300) -> subprocess.CompletedProcess:
    script = LABS_DIR / lab["id"] / "solution.py"
    if not script.is_file():
        pytest.fail(f"{lab['id']}: no solution.py")
    return subprocess.run([sys.executable, "-I", str(script), "--app", APP_URL, "--academy", ACADEMY_URL,
                           "--user", "maya.chen", "--password", PASSWORD],
                          capture_output=True, text=True, timeout=timeout)


def attack(lab: dict, ctx: Ctx) -> str:
    """Run the lab's attack; return 'done' or 'blocked'."""
    if lab["difficulty"] in HARD:
        proc = run_solution(lab)
        sys.stdout.write(proc.stdout[-3000:])
        sys.stderr.write(proc.stderr[-3000:])
        return "done" if proc.returncode == 0 else "blocked"
    try:
        exploit_module(lab).exploit(ctx)
    except Blocked as exc:
        print(f"{lab['code']}: blocked: {exc}")
        return "blocked"
    return "done"


@pytest.mark.parametrize("lab", LABS, ids=[lab["code"] for lab in LABS])
def test_vulnerable_build_is_exploitable(lab, academy):
    academy.prepare(lab["id"], "vulnerable")
    outcome = attack(lab, Ctx(lab, "vulnerable", academy))
    assert outcome == "done", f"{lab['code']}: the attack did not complete against the vulnerable build"
    timeout = getattr(exploit_module(lab), "TIMEOUT", 10) if lab["difficulty"] not in HARD else 20
    state = academy.wait_solved(lab["id"], timeout)
    assert state["evidence"], f"{lab['code']}: solved without an evidence line"


@pytest.mark.parametrize("lab", LABS, ids=[lab["code"] for lab in LABS])
def test_secure_build_blocks_the_same_attack(lab, academy):
    academy.prepare(lab["id"], "secure")
    attack(lab, Ctx(lab, "secure", academy))
    time.sleep(3)
    state = academy.status(lab["id"])
    assert not state["solved"], f"{lab['code']}: the patched build was solved: {state.get('evidence')}"
    assert (state.get("blocked") or 0) >= 1, f"{lab['code']}: the patched build recorded no blocked request"


@pytest.mark.parametrize("lab", LABS, ids=[lab["code"] for lab in LABS])
def test_benign_use_is_the_same_in_both_builds(lab, academy):
    module = exploit_module(lab)
    seen = {}
    for mode in ("vulnerable", "secure"):
        academy.prepare(lab["id"], mode)
        seen[mode] = module.benign(Ctx(lab, mode, academy))
        state = academy.status(lab["id"])
        assert not state["solved"], f"{lab['code']}: benign use solved the lab in the {mode} build"
        # Ordinary use is allowed use: the patched build must not refuse it (a check that only compares the two
        # builds would also pass when both fail the same way).
        assert not state.get("blocked"), f"{lab['code']}: the {mode} build refused benign use: {seen[mode]!r}"
    assert seen["vulnerable"] == seen["secure"], f"{lab['code']}: benign use differs: {seen}"
