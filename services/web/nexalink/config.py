"""NexaLink settings, read once from the environment."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent
WORKER_OCTET = {"previews": 101, "hooks": 102, "imports": 103, "feeds": 104, "connectors": 105, "media": 106,
                "export": 107}
SECRET_ENV = ("WEB_SECRET_KEY", "SERVICE_KEY", "LAB_CONTROL_TOKEN", "REDIS_WEB_PASSWORD", "OPS_PLATFORM_PASSWORD",
              "NEXALINK_LAB_PASSWORD")
PRODUCT_PORT = 8000
INTERNAL_PORT = 9000


class Settings:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.data_dir = Path(env.get("DATA_DIR", "/data"))
        self.seed_dir = Path(env.get("SEED_DIR", str(PKG_DIR.parent / "data" / "seed")))
        self.secret_key = env.get("WEB_SECRET_KEY") or secrets.token_hex(32)
        self.service_key = env.get("SERVICE_KEY", "")
        self.lab_control_token = env.get("LAB_CONTROL_TOKEN", "")
        self.redis_password = env.get("REDIS_WEB_PASSWORD", "")
        self.member_password = env.get("NEXALINK_LAB_PASSWORD", "NexaLink!2026")
        self.platform_password = env.get("OPS_PLATFORM_PASSWORD") or secrets.token_urlsafe(18)
        self.default_mode = env.get("NEXALINK_DEFAULT_MODE", "vulnerable")
        if self.default_mode not in ("vulnerable", "secure"):
            self.default_mode = "vulnerable"
        self.app_net = env.get("APP_NET", "172.31.92")
        self.front_net = env.get("FRONT_NET", "172.31.91")
        self.control_net = env.get("CONTROL_NET", "172.31.94")
        self.hash_method = env.get("NEXALINK_HASH_METHOD", "pbkdf2:sha256:120000")
        self.rpc_timeout = float(env.get("NEXALINK_RPC_TIMEOUT", "90"))
        self.session_hours = 8

    @property
    def db_path(self) -> Path:
        return self.data_dir / "web.db"

    def worker_url(self, worker: str) -> str:
        return f"http://{self.app_net}.{WORKER_OCTET[worker]}:7000"

    @property
    def cache_host(self) -> str:
        return f"{self.app_net}.60"
