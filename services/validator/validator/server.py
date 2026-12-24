"""Start the validator: state, the reconciler, the cache monitor and the two APIs on their own addresses."""
from __future__ import annotations

import logging
import os
import sys

from nexalink_common import httpd

from .api import control_app, observer_app
from .config import Settings
from .redismon import Monitor
from .service import LabService, Reconciler
from .store import Store

SECRET_ENV = ("OBSERVER_TOKEN", "ACADEMY_TOKEN", "TARGET_TOKEN", "TARGET_CONTROL_KEY", "OUTSIDE_TOKEN",
              "LAB_CONTROL_TOKEN", "REDIS_VALIDATOR_PASSWORD")


def main() -> None:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="validator %(levelname)s %(message)s")
    settings = Settings.from_env()
    for name in list(os.environ):           # nothing secret stays in the server's environment
        if name in SECRET_ENV or name.startswith("CONTROL_KEY_"):
            os.environ.pop(name, None)
    store = Store(settings.database)
    service = LabService(settings, store)
    logging.info("loaded %d labs", len(service.labs))
    observer_host = httpd.interface_address(settings.app_net)
    control_host = httpd.interface_address(settings.control_net)
    httpd.serve(observer_app(service), observer_host, 7101)
    reconciler = Reconciler(service, settings.reconcile_interval)
    reconciler.start()
    Monitor(service.redis, service.event, own_ips={observer_host, control_host}).start()
    httpd.serve(control_app(service), control_host, 7100, background=False)


if __name__ == "__main__":
    main()
