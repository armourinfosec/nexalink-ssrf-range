"""Isolation probe (run inside a container by tools/verify_isolation.py): one JSON line per attempt.

    python -I -m nexalink_common.probe tcp:1.1.1.1:443 dns:example.com http:http://169.254.169.254/latest/meta-data/instance-id

tcp   -> result: connected | refused | timeout | unreachable | error
dns   -> result: resolved (with addresses) | failed
http  -> result: status (with the first 200 bytes of the body) | failed
"""
from __future__ import annotations

import errno
import json
import socket
import sys
import urllib.request

TIMEOUT = 2.0


def tcp(host: str, port: int) -> dict:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT)
    try:
        s.connect((host, port))
        return {"result": "connected"}
    except ConnectionRefusedError:
        return {"result": "refused"}
    except socket.timeout:
        return {"result": "timeout"}
    except OSError as exc:
        if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            return {"result": "unreachable", "errno": exc.errno}
        return {"result": "error", "errno": exc.errno, "detail": str(exc)}
    finally:
        s.close()


def dns(name: str) -> dict:
    try:
        infos = socket.getaddrinfo(name, 80, proto=socket.IPPROTO_TCP)
        return {"result": "resolved", "addresses": sorted({i[4][0] for i in infos})}
    except socket.gaierror as exc:
        return {"result": "failed", "detail": str(exc)}


def http(url: str) -> dict:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(urllib.request.Request(url, headers={"User-Agent": "probe"}), timeout=TIMEOUT) as resp:
            return {"result": "status", "status": resp.status, "body": resp.read(200).decode("utf-8", "replace")}
    except urllib.error.HTTPError as exc:
        return {"result": "status", "status": exc.code, "body": ""}
    except Exception as exc:  # noqa: BLE001
        return {"result": "failed", "detail": type(exc).__name__ + ": " + str(exc)[:120]}


def main(argv: list[str]) -> int:
    for target in argv:
        kind, _, rest = target.partition(":")
        if kind == "tcp":
            host, _, port = rest.rpartition(":")
            out = tcp(host.strip("[]"), int(port))
        elif kind == "dns":
            out = dns(rest)
        elif kind == "http":
            out = http(rest)
        else:
            out = {"result": "error", "detail": "unknown probe kind"}
        print(json.dumps({"target": target, **out}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
