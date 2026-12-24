"""The validator's MONITOR connection to the cache: every write command with its client address becomes a
`redis.key_set` event (docs/contracts.md §5), attributed like any target event."""
from __future__ import annotations

import logging
import re
import threading
import time

from .clients import Redis, ServiceError

log = logging.getLogger("nexalink.validator.redis")

WRITES = {"SET", "SETEX", "PSETEX", "SETNX", "GETSET", "SETRANGE", "APPEND", "INCR", "INCRBY", "INCRBYFLOAT",
          "DECR", "DECRBY", "HSET", "HSETNX", "HMSET", "MSET", "MSETNX", "LPUSH", "RPUSH", "SADD", "ZADD", "DEL"}
_LINE = re.compile(r'^\+?(?P<ts>\d+\.\d+) \[\d+ (?P<client>[^\]]+)\] (?P<args>.*)$')


def parse_args(text: str) -> list[str]:
    """Redis MONITOR quotes every argument: "SET" "key" "va\\"lue" with C-style escapes."""
    args, i, n = [], 0, len(text)
    while i < n:
        if text[i] != '"':
            i += 1
            continue
        i += 1
        buf = []
        while i < n and text[i] != '"':
            c = text[i]
            if c == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt == "x" and i + 3 < n:
                    try:
                        buf.append(chr(int(text[i + 2:i + 4], 16)))
                        i += 4
                        continue
                    except ValueError:
                        pass
                buf.append({"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b"}.get(nxt, nxt))
                i += 2
                continue
            buf.append(c)
            i += 1
        args.append("".join(buf))
        i += 1
    return args


def parse_line(line: str) -> dict | None:
    m = _LINE.match(line.strip())
    if not m:
        return None
    args = parse_args(m.group("args"))
    if not args or args[0].upper() not in WRITES or len(args) < 2:
        return None
    client = m.group("client")
    ip = client.rsplit(":", 1)[0] if ":" in client else client
    if ip.startswith("[") and ip.endswith("]"):
        ip = ip[1:-1]
    cmd = args[0].upper()
    key = args[1]
    value = args[2] if len(args) > 2 else ""
    if cmd in ("SETEX", "PSETEX") and len(args) > 3:
        value = args[3]
    if cmd in ("HSET", "HSETNX", "HMSET") and len(args) > 3:
        value = args[3]
    return {"target": "cache", "event": "redis.key_set" if cmd != "DEL" else "redis.key_deleted", "object": key,
            "source_ip": ip, "at": float(m.group("ts")), "request_line": " ".join(args)[:300],
            "detail": {"command": cmd, "key": key, "value": value}}


class Monitor(threading.Thread):
    def __init__(self, redis: Redis, on_event, own_ips: set[str]):
        super().__init__(name="redis-monitor", daemon=True)
        self.redis = redis
        self.on_event = on_event
        self.own_ips = own_ips
        self.connected = False

    def run(self) -> None:
        while True:
            try:
                sock = self.redis.connect()
                sock.settimeout(None)
                sock.sendall(Redis.encode("MONITOR"))
                f = sock.makefile("rb")
                first = f.readline()
                if not first.startswith(b"+OK"):
                    raise ServiceError(f"MONITOR refused: {first[:80]!r}")
                self.connected = True
                for raw in f:
                    ev = parse_line(raw.decode("utf-8", "replace"))
                    if ev and ev["source_ip"] not in self.own_ips:
                        try:
                            self.on_event(ev)
                        except Exception:  # noqa: BLE001
                            log.exception("redis event failed")
            except (ServiceError, OSError) as exc:
                log.info("redis monitor: %s (retrying)", exc)
            self.connected = False
            time.sleep(3)
