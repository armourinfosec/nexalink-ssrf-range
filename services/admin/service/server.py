"""Start the Ops Console: the console on the corpnet address :80, its control API on the control address :7200."""
from __future__ import annotations

import os

from nexalink_common import httpd

from .app import State, build_app, build_control
from .kit import Events, secrets


def main() -> None:
    keys = secrets()
    state = State(Events("admin", token=keys.get("TARGET_TOKEN", "")))
    corp = httpd.interface_address(os.environ.get("CORP_NET", "172.31.93"))
    control = httpd.interface_address(os.environ.get("CONTROL_NET", "172.31.94"))
    httpd.serve(build_control(state, keys.get("TARGET_CONTROL_KEY", "")), control, 7200)
    print(f"admin: console on {corp}:80, control on {control}:7200", flush=True)
    httpd.serve(build_app(state), corp, 80, background=False)


if __name__ == "__main__":
    main()
