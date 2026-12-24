"""Runtime configuration of the academy (environment variables only)."""
from __future__ import annotations

import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

_PKG_DIR = Path(__file__).resolve().parent
_APP_DIR = _PKG_DIR.parent.parent.parent  # services/academy/academy -> app/


def _first_existing(*candidates: Path) -> Path:
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[0]


@dataclass
class Settings:
    secret_key: str
    database_path: Path
    labs_dir: Path
    docs_dir: Path
    sources_dir: Path
    validator_url: str
    academy_token: str
    outside_url: str
    outside_token: str
    public_app_url: str
    account_password: str
    validator_timeout: float = 6.0
    reset_timeout: float = 90.0
    outside_timeout: float = 4.0
    # Solve notification: the dashboard's published port (academy_url for requests from the NexaLink origin), and
    # whether this process may run the server-side solve check (the timer elects one process with a file lock).
    public_dashboard_port: str = "9090"
    solve_timer: bool = False


def _persistent_key(database_path: Path) -> str:
    """Without ACADEMY_SECRET_KEY, every gunicorn worker must still sign sessions with the same key: keep one
    random key next to the progress database (created once, atomically)."""
    path = database_path.parent / ".academy-secret-key"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        for _ in range(40):           # another worker may be writing it right now
            key = path.read_text(encoding="ascii").strip()
            if key:
                return key
            time.sleep(0.05)
        return secrets.token_hex(32)
    except OSError:
        return secrets.token_hex(32)
    key = secrets.token_hex(32)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(key)
    return key


def load_settings(**overrides) -> Settings:
    env = os.environ
    database_path = Path(overrides.get("database_path") or env.get("DATABASE_PATH", "/data/academy.db"))
    settings = Settings(
        secret_key=overrides.get("secret_key") or env.get("ACADEMY_SECRET_KEY") or _persistent_key(database_path),
        database_path=database_path,
        labs_dir=Path(env["LABS_DIR"]) if env.get("LABS_DIR") else _first_existing(
            Path("/opt/nexalink/labs"), _APP_DIR / "labs"),
        docs_dir=Path(env["DOCS_DIR"]) if env.get("DOCS_DIR") else _first_existing(
            Path("/opt/nexalink/docs"), _APP_DIR / "docs"),
        # Lab sources for the code view; the manifests' paths are relative to app/.
        sources_dir=Path(env["SOURCES_DIR"]) if env.get("SOURCES_DIR") else _first_existing(
            Path("/opt/nexalink/src-view"), _APP_DIR),
        validator_url=env.get("VALIDATOR_URL", "http://validator:7100").rstrip("/"),
        academy_token=env.get("ACADEMY_TOKEN", ""),
        outside_url=env.get("OUTSIDE_URL", "http://outside:7300").rstrip("/"),
        outside_token=env.get("OUTSIDE_TOKEN", ""),
        public_app_url=env.get("PUBLIC_APP_URL", "http://127.0.0.1:9080").rstrip("/"),
        account_password=env.get("NEXALINK_LAB_PASSWORD", "NexaLink!2026"),
        validator_timeout=float(env.get("VALIDATOR_TIMEOUT", "6")),
        public_dashboard_port=env.get("PUBLIC_DASHBOARD_PORT") or "9090",
        solve_timer=env.get("SOLVE_TIMER", "0") == "1",
    )
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings
