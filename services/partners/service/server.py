"""Start the partner sites on the inet address :80 (nothing else listens)."""
from __future__ import annotations

import os

from nexalink_common import httpd

from .app import build_app


def main() -> None:
    inet = httpd.interface_address(os.environ.get("INET_NET", "203.0.113"))
    print(f"partners: partner sites on {inet}:80", flush=True)
    httpd.serve(build_app(), inet, 80, background=False)


if __name__ == "__main__":
    main()
