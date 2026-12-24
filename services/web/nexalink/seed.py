"""Seed loading and dataset restore (contracts §8, §12).

A dataset is a group of tables. Restoring it deletes those tables' rows, inserts the core seed file
`data/seed/<dataset>.json` ({table: [rows]}) and calls `seed(db, dataset)` of every feature module that declares the
dataset. Users' passwords are written as markers ("member", "platform") and hashed here.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

from .db import insert_rows, transaction
from .schema import CORE_DATASETS, SCHEMA


class SeedManager:
    def __init__(self, settings, features):
        self.settings = settings
        self.features = features
        self.datasets: dict[str, list[str]] = {k: list(v) for k, v in CORE_DATASETS.items()}
        for mod in features.modules:
            for name, tables in (getattr(mod, "DATASETS", None) or {}).items():
                merged = self.datasets.setdefault(name, [])
                merged.extend(t for t in tables if t not in merged)
        self._hashes: dict[str, str] = {}

    # -- schema and first start ----------------------------------------------------------------------------------
    def schema_sql(self) -> str:
        return SCHEMA + "\n".join(getattr(m, "SCHEMA", "") or "" for m in self.features.modules)

    def version(self) -> str:
        h = hashlib.sha256(self.schema_sql().encode())
        for path in sorted(Path(self.settings.seed_dir).glob("*.json")):
            h.update(path.name.encode())
            h.update(path.read_bytes())
        for name in sorted(self.datasets):
            h.update(f"{name}:{','.join(self.datasets[name])}".encode())
        for mod in self.features.modules:
            h.update(mod.__name__.encode())
        return h.hexdigest()[:16]

    def initialise(self, db: sqlite3.Connection) -> None:
        """Create the schema; on a new install or a changed seed or schema, start from a clean database."""
        db.executescript("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);")
        row = db.execute("SELECT value FROM meta WHERE key = 'seed_version'").fetchone()
        version = self.version()
        if row is not None and row[0] == version:
            db.executescript(self.schema_sql())
            self.sync_passwords(db)
            return
        tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                           "AND name NOT LIKE 'sqlite_%'")]
        for t in tables:
            db.execute(f"DROP TABLE IF EXISTS {t}")
        db.executescript(self.schema_sql())
        self.restore(db, [])
        db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('seed_version', ?)", (version,))

    def sync_passwords(self, db: sqlite3.Connection) -> None:
        """Keep seeded accounts on the passwords in the environment when they change between starts."""
        users = self._load("accounts").get("users", [])
        for marker in ("member", "platform"):
            names = [u["username"] for u in users if u.get("password", "member") == marker]
            if not names:
                continue
            row = db.execute("SELECT password_hash FROM users WHERE username = ?", (names[0],)).fetchone()
            plain = self.settings.platform_password if marker == "platform" else self.settings.member_password
            if row is not None and not check_password_hash(row[0], plain):
                new = self._password(marker)
                db.executemany("UPDATE users SET password_hash = ? WHERE username = ?", [(new, n) for n in names])

    # -- restore ---------------------------------------------------------------------------------------------------
    def _load(self, name: str) -> dict:
        path = Path(self.settings.seed_dir) / f"{name}.json"
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def _password(self, marker: str) -> str:
        if marker not in self._hashes:
            plain = self.settings.platform_password if marker == "platform" else self.settings.member_password
            self._hashes[marker] = generate_password_hash(plain, method=self.settings.hash_method)
        return self._hashes[marker]

    def restore(self, db: sqlite3.Connection, names: list[str]) -> list[str]:
        unknown = [n for n in names if n not in self.datasets]
        if unknown:
            raise KeyError(f"unknown datasets: {', '.join(unknown)}")
        chosen = list(names) or list(self.datasets)
        with transaction(db):
            for name in chosen:
                for table in self.datasets[name]:
                    db.execute(f"DELETE FROM {table}")
                data = self._load(name)
                for table, rows in data.items():
                    if table == "users":
                        rows = [dict({k: v for k, v in r.items() if k != "password"},
                                     password_hash=self._password(r.get("password", "member"))) for r in rows]
                    insert_rows(db, table, rows)
                for mod in self.features.modules:
                    if name in (getattr(mod, "DATASETS", None) or {}) and hasattr(mod, "seed"):
                        mod.seed(db, name)
        return chosen
