"""Self-report of a service process: who it runs as and what it may do (used by /v1/control/info and the tests)."""
from __future__ import annotations

import os


def process_status(pid: str = "self") -> dict:
    fields = {}
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as fh:
            for line in fh:
                key, _, value = line.partition(":")
                if key in ("Uid", "Gid", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"):
                    fields[key] = value.strip()
    except OSError:
        pass
    return fields


def root_read_only() -> bool:
    try:
        fd = os.open("/.nexalink-rw-probe", os.O_WRONLY | os.O_CREAT, 0o600)
    except OSError:
        return True
    os.close(fd)
    os.unlink("/.nexalink-rw-probe")
    return False


def resolvers() -> list[str]:
    try:
        with open("/etc/resolv.conf", encoding="ascii") as fh:
            return [line.split()[1] for line in fh if line.startswith("nameserver")]
    except OSError:
        return []


def report() -> dict:
    status = process_status()
    caps_zero = all(int(status.get(k, "1"), 16) == 0 for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
    return {
        "uid": os.getuid(), "gid": os.getgid(), "groups": os.getgroups(),
        "status": status, "capabilities_empty": caps_zero, "no_new_privs": status.get("NoNewPrivs") == "1",
        "root_read_only": root_read_only(), "resolvers": resolvers(), "pid": os.getpid(), "pid1": process_status("1"),
    }
