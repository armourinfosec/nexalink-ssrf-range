"""Settings from the environment (docs/contracts.md §1, §2)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field

WORKERS = ("previews", "hooks", "imports", "feeds", "connectors", "media", "export")
WORKER_OCTET = {name: 101 + i for i, name in enumerate(WORKERS)}
TARGETS = {"admin": 40, "corpsim": 41, "ledger": 42, "imds": 43, "storage": 44}   # control-network octets
MODES = ("vulnerable", "secure")


@dataclass
class Settings:
    app_net: str = "172.31.92"
    corp_net: str = "172.31.93"
    control_net: str = "172.31.94"
    inet_net: str = "203.0.113"
    labs_dir: str = "/opt/nexalink/labs"
    database: str = "/data/validator.db"
    default_mode: str = "vulnerable"
    observer_token: str = ""
    academy_token: str = ""
    target_token: str = ""
    target_control_key: str = ""
    outside_token: str = ""
    lab_control_token: str = ""
    redis_password: str = ""
    control_keys: dict = field(default_factory=dict)
    reconcile_interval: float = 30.0
    job_grace_s: float = 20.0
    timeout: float = 8.0

    @classmethod
    def from_env(cls, env=os.environ) -> "Settings":
        s = cls(app_net=env.get("APP_NET", "172.31.92"), corp_net=env.get("CORP_NET", "172.31.93"),
                control_net=env.get("CONTROL_NET", "172.31.94"), inet_net=env.get("INET_NET", "203.0.113"),
                labs_dir=env.get("LABS_DIR", "/opt/nexalink/labs"), database=env.get("DATABASE_PATH", "/data/validator.db"),
                default_mode=env.get("NEXALINK_DEFAULT_MODE", "vulnerable"),
                observer_token=env.get("OBSERVER_TOKEN", ""), academy_token=env.get("ACADEMY_TOKEN", ""),
                target_token=env.get("TARGET_TOKEN", ""), target_control_key=env.get("TARGET_CONTROL_KEY", ""),
                outside_token=env.get("OUTSIDE_TOKEN", ""), lab_control_token=env.get("LAB_CONTROL_TOKEN", ""),
                redis_password=env.get("REDIS_VALIDATOR_PASSWORD", ""),
                control_keys={w: env.get(f"CONTROL_KEY_{w.upper()}", "") for w in WORKERS},
                reconcile_interval=float(env.get("RECONCILE_INTERVAL", "30")))
        if s.default_mode not in MODES:
            s.default_mode = "vulnerable"
        return s

    # -- addresses -------------------------------------------------------------------------------------------------
    def worker_url(self, name: str) -> str:
        return f"http://{self.app_net}.{WORKER_OCTET[name]}:7000"

    def target_url(self, name: str) -> str:
        return f"http://{self.control_net}.{TARGETS[name]}:7200"

    @property
    def web_url(self) -> str:
        return f"http://{self.control_net}.20:9000"

    @property
    def outside_url(self) -> str:
        return f"http://{self.control_net}.45:7300"

    @property
    def redis_host(self) -> str:
        return f"{self.app_net}.60"

    def worker_for_ip(self, ip: str) -> str | None:
        """A worker from any of its addresses (appnet, corpnet, inet)."""
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        for name, octet in WORKER_OCTET.items():
            if ip in (f"{self.corp_net}.{octet}", f"{self.inet_net}.{octet}", f"{self.app_net}.{octet}"):
                return name
        return None
