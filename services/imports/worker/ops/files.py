"""Keep the runtime configuration files under /run/nexalink in step with the per-reset values."""
from __future__ import annotations

from .. import runtime_files


def register(worker):
    def rewrite(_changed: dict) -> None:
        runtime_files.write_all(worker.slots)      # all files, from every slot seeded so far

    worker.seed_hooks.append(rewrite)
    runtime_files.write_all(worker.slots)
