"""Start a Python worker: register its operations, start its loopback consoles, serve RPC on the appnet address."""
from __future__ import annotations

import importlib
import os
import pkgutil

from nexalink_common import httpd

from .runtime import Worker


def run(name: str, engine: str, versions: dict, imds_policy: str, ops_package: str, consoles=()) -> None:
    worker = Worker(name, engine, versions, imds_policy)
    package = importlib.import_module(ops_package)
    for module in sorted(m.name for m in pkgutil.iter_modules(package.__path__)):
        mod = importlib.import_module(f"{ops_package}.{module}")
        if hasattr(mod, "register"):
            mod.register(worker)
    for console in consoles:          # (app_factory, port): bound to loopback only, IPv4 and IPv6
        factory, port = console
        app = factory(worker)
        httpd.serve(app, "127.0.0.1", port)
        try:
            httpd.serve(app, "::1", port)
        except OSError:
            pass
    rpc_host = httpd.interface_address(os.environ["APP_NET"])
    print(f"{name}: RPC on {rpc_host}:7000, {len(worker.ops)} operations, labs {worker.labs()}", flush=True)
    worker.serve(rpc_host, 7000)
