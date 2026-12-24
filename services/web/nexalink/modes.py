"""Modes of API-layer handlers, set by the validator through /internal/modes and kept in the database."""
from __future__ import annotations

from flask import current_app

from . import db

MODES = ("vulnerable", "secure")


def mode(key: str) -> str:
    row = db.one("SELECT mode FROM handler_modes WHERE key = ?", (key,))
    if row and row["mode"] in MODES:
        return row["mode"]
    return current_app.config["SETTINGS"].default_mode


def set_modes(values: dict) -> dict:
    for key, value in values.items():
        if value not in MODES or not isinstance(key, str) or not key or len(key) > 80:
            raise ValueError("modes are vulnerable or secure")
    for key, value in values.items():
        db.execute("INSERT OR REPLACE INTO handler_modes (key, mode) VALUES (?, ?)", (key, value))
    return all_modes()


def all_modes() -> dict:
    return {r["key"]: r["mode"] for r in db.query("SELECT key, mode FROM handler_modes ORDER BY key")}
