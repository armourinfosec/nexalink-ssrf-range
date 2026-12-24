"""Start corpsim: config and wiki on corpnet :80, CI on corpnet :8080, the metrics agent on its per-reset port (opened at
the first seed) and the control API on the control address :7200. The inet address is used only for the CI test
hook's outgoing connections; nothing listens there."""
from __future__ import annotations

import os

from nexalink_common import httpd

from .app import State, build_ci, build_control, build_web, storage_presigner, validator_session
from .kit import Events, secrets


def main() -> None:
    keys = secrets()
    token = keys.get("TARGET_TOKEN", "")
    validator = os.environ.get("VALIDATOR_CONTROL_URL", "http://validator:7100")
    corp_net = os.environ.get("CORP_NET", "172.31.93")
    corp = httpd.interface_address(corp_net)
    control = httpd.interface_address(os.environ.get("CONTROL_NET", "172.31.94"))
    state = State(Events("corpsim", url=validator, token=token), metrics_host=corp,
                  session_valid=validator_session(validator, token),
                  presign=storage_presigner(f"http://{corp_net}.50:9001"))
    httpd.serve(build_control(state, keys.get("TARGET_CONTROL_KEY", "")), control, 7200)
    httpd.serve(build_ci(state), corp, 8080)
    print(f"corpsim: config and wiki on {corp}:80, CI on {corp}:8080, metrics on its seeded port, "
          f"control on {control}:7200", flush=True)
    httpd.serve(build_web(state), corp, 80, background=False)


if __name__ == "__main__":
    main()
