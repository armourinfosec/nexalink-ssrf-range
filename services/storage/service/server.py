"""Start storage: the S3 endpoint on the front and corpnet addresses :9000, the internal endpoint on corpnet :9001 and
the control API on the control address :7200."""
from __future__ import annotations

import os

from nexalink_common import httpd

from .app import State, build_control, build_internal, build_s3, validator_lookup
from .kit import Events, secrets


def main() -> None:
    keys = secrets()
    token = keys.get("TARGET_TOKEN", "")
    validator = os.environ.get("VALIDATOR_CONTROL_URL", "http://validator:7100")
    front = httpd.interface_address(os.environ.get("FRONT_NET", "172.31.91"))
    corp = httpd.interface_address(os.environ.get("CORP_NET", "172.31.93"))
    control = httpd.interface_address(os.environ.get("CONTROL_NET", "172.31.94"))
    state = State(Events("storage", url=validator, token=token), lookup=validator_lookup(validator, token))
    httpd.serve(build_control(state, keys.get("TARGET_CONTROL_KEY", "")), control, 7200)
    httpd.serve(build_internal(state), corp, 9001)
    httpd.serve(build_s3(state), front, 9000)
    print(f"storage: S3 on {front}:9000 and {corp}:9000, internal on {corp}:9001, control on {control}:7200",
          flush=True)
    httpd.serve(build_s3(state), corp, 9000, background=False)


if __name__ == "__main__":
    main()
