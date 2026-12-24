"""Start ledger: only the control API on the control address :7200 at first; the five apps open on the corpnet address
when the validator seeds their ports."""
from __future__ import annotations

import os

from nexalink_common import httpd

from .app import State, build_control
from .kit import Events, secrets


def main() -> None:
    keys = secrets()
    corp = httpd.interface_address(os.environ.get("CORP_NET", "172.31.93"))
    control = httpd.interface_address(os.environ.get("CONTROL_NET", "172.31.94"))
    state = State(Events("ledger", token=keys.get("TARGET_TOKEN", "")), host=corp)
    print(f"ledger: apps on {corp} at their seeded ports, control on {control}:7200", flush=True)
    httpd.serve(build_control(state, keys.get("TARGET_CONTROL_KEY", "")), control, 7200, background=False)


if __name__ == "__main__":
    main()
