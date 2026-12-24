"""Shared fixtures for the end-to-end suites (run inside the e2e container, from the learner's position)."""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
import yaml

from nexalink_e2e import ACADEMY_URL, APP_URL, Academy, Http

LABS_DIR = Path(os.environ.get("LABS_DIR", "/opt/nexalink/labs"))


def load_labs() -> list[dict]:
    labs = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(LABS_DIR.glob("*/lab-manifest.yaml"))]
    return sorted(labs, key=lambda lab: lab["number"])


@pytest.fixture(scope="session", autouse=True)
def range_ready():
    """Wait until the gateway serves both NexaLink and the academy (the test copy may still be warming up)."""
    deadline = time.time() + 180
    last = ""
    while time.time() < deadline:
        try:
            app = Http(APP_URL).get("/login")
            academy = Http(ACADEMY_URL).get("/healthz")
            if app.status == 200 and academy.status == 200:
                return
            last = f"app {app.status}, academy {academy.status}"
        except OSError as exc:
            last = str(exc)
        time.sleep(2)
    pytest.fail(f"the range did not become ready: {last}")


@pytest.fixture(scope="session")
def academy() -> Academy:
    return Academy()
