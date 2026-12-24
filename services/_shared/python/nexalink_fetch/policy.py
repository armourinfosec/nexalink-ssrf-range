"""The destination policy: which addresses, schemes and ports a server-side request may use (PLAN §5.0).

The policy file is `services/_shared/policy.json`, installed as /opt/nexalink/policy.json (or NEXALINK_POLICY).
`${INET_NET}` is replaced with the environment's INET_NET (default 203.0.113).

Classification works on addresses, never on names (R3): an IPv6 address that embeds an IPv4 address
(IPv4-mapped ::ffff:0:0/96, IPv4-compatible ::/96, NAT64 64:ff9b::/96, 6to4 2002::/16, Teredo 2001::/32) is
unwrapped first. Only an IPv4 address (or its IPv4-mapped form) inside `allow_networks` and not in
`deny_addresses` is allowed; every other IPv6 destination is refused (there is no IPv6 internet in the range),
whatever it carries.
"""
from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

_CANDIDATES = (
    os.environ.get("NEXALINK_POLICY", ""),
    "/opt/nexalink/policy.json",
    str(Path(__file__).resolve().parents[2] / "policy.json"),       # services/_shared/policy.json in a checkout
)

NAT64 = ipaddress.ip_network("64:ff9b::/96")
SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
TEREDO = ipaddress.ip_network("2001::/32")
COMPATIBLE = ipaddress.ip_network("::/96")


@dataclass
class Policy:
    schemes: tuple[str, ...] = ("http", "https")
    ports: tuple[int, ...] = (80, 443, 8080)
    allow_networks: tuple = ()
    deny_addresses: frozenset = frozenset()
    max_redirects: int = 3
    connect_timeout_s: float = 5.0
    total_timeout_s: float = 10.0
    max_bytes: int = 2 * 1024 * 1024
    content_types: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict, inet_net: str | None = None) -> "Policy":
        net = inet_net or os.environ.get("INET_NET") or "203.0.113"

        def expand(value):
            return str(value).replace("${INET_NET}", net)

        return cls(
            schemes=tuple(s.lower() for s in data.get("schemes", ("http", "https"))),
            ports=tuple(int(p) for p in data.get("ports", (80, 443, 8080))),
            allow_networks=tuple(ipaddress.ip_network(expand(n), strict=False) for n in data.get("allow_networks", ())),
            deny_addresses=frozenset(ipaddress.ip_address(expand(a)) for a in data.get("deny_addresses", ())),
            max_redirects=int(data.get("max_redirects", 3)),
            connect_timeout_s=float(data.get("connect_timeout_s", 5)),
            total_timeout_s=float(data.get("total_timeout_s", 10)),
            max_bytes=int(data.get("max_bytes", 2 * 1024 * 1024)),
            content_types={k: tuple(v) for k, v in (data.get("content_types") or {}).items()},
        )

    def default_port(self, scheme: str) -> int:
        return 443 if scheme == "https" else 80

    def allows_address(self, address: str) -> bool:
        """R3: classify one resolved address (after unwrapping)."""
        ip = unwrap(address)
        if ip is None or ip.version != 4:
            return False
        original = ipaddress.ip_address(str(address).split("%", 1)[0])
        if original.version == 6 and original.ipv4_mapped is None:
            # NAT64, 6to4, Teredo and IPv4-compatible addresses are IPv6 destinations: refused even when the
            # address they carry is allowed (only an IPv4-mapped answer is the IPv4 address itself)
            return False
        if ip in self.deny_addresses:
            return False
        return any(ip in net for net in self.allow_networks)

    def allows_content_type(self, purpose: str, content_type: str) -> bool:
        prefixes = self.content_types.get(purpose) or ()
        if not prefixes:
            return True
        value = (content_type or "").split(";", 1)[0].strip().lower()
        return any(value.startswith(p) for p in prefixes)


def unwrap(address: str):
    """The IPv4 address an IPv6 address carries, the IPv4 address itself, or the IPv6 address when it carries none.
    Returns None for something that is not an address."""
    try:
        ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return None
    if ip.version == 4:
        return ip
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    packed = int(ip)
    if ip in NAT64:
        return ipaddress.IPv4Address(packed & 0xFFFFFFFF)
    if ip in SIX_TO_FOUR:
        return ipaddress.IPv4Address((packed >> 80) & 0xFFFFFFFF)
    if ip in TEREDO:
        # the Teredo client address is the low 32 bits, inverted; the server address follows the prefix
        return ipaddress.IPv4Address((packed & 0xFFFFFFFF) ^ 0xFFFFFFFF)
    if ip in COMPATIBLE and packed > 1:
        return ipaddress.IPv4Address(packed & 0xFFFFFFFF)
    return ip


_cached: Policy | None = None


def load(path: str | None = None, inet_net: str | None = None) -> Policy:
    """The installed policy (cached when called without arguments)."""
    global _cached
    if path is None and inet_net is None and _cached is not None:
        return _cached
    candidates = (path,) if path else _CANDIDATES
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            with open(candidate, encoding="utf-8") as fh:
                policy = Policy.from_dict(json.load(fh), inet_net)
            if path is None and inet_net is None:
                _cached = policy
            return policy
    raise RuntimeError("destination policy not found (services/_shared/policy.json → /opt/nexalink/policy.json)")
