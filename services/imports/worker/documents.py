"""Reading what an import fetched: CSV, JSON, iCalendar, and the short previews the pages show.

Nothing here opens a connection; the operations hand in the bytes they received.
"""
from __future__ import annotations

import csv
import io
import json

MAX_ROWS = 200            # rows kept with an import (the import page shows them)
PREVIEW_ROWS = 20         # rows shown straight after an import
TREE_CHARS = 8000         # the JSON tree preview
RECORD_KEYS = ("records", "items", "data", "results", "links", "rows", "contacts", "events")


class Unreadable(Exception):
    """The body arrived but is not the kind of document the feature imports. `excerpt` is what the page shows."""

    def __init__(self, message: str, excerpt: str = ""):
        super().__init__(message)
        self.message = message
        self.excerpt = excerpt


def excerpt(body: bytes, limit: int) -> str:
    """The start of a body as text; NUL separators (as in /proc files) become line breaks so it stays readable."""
    return body[:limit].decode("utf-8", "replace").replace("\x00", "\n")


def preview(body: bytes, limit: int = 512) -> str:
    return excerpt(body, limit)


# -- CSV --------------------------------------------------------------------------------------------------------------
def read_csv(body: bytes) -> dict:
    if b"\x00" in body[:4096]:
        raise Unreadable("That file isn't a text CSV file. It starts with:", excerpt(body, 1024))
    if body.lstrip()[:1] == b"<":
        raise Unreadable("That looks like a web page, not a CSV file. It starts with:", excerpt(body, 1024))
    text = body.decode("utf-8-sig", "replace")
    try:
        sample = text[:4096]
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t") if "\n" in sample else csv.excel
    except csv.Error:
        dialect = csv.excel
    try:
        rows = [r for r in csv.reader(io.StringIO(text), dialect) if any(c.strip() for c in r)]
    except csv.Error as exc:
        raise Unreadable(f"We couldn't read that file as CSV ({exc}). It starts with:", excerpt(body, 1024)) from None
    if len(rows) < 2:
        raise Unreadable("We couldn't find any rows in that file. It starts with:", excerpt(body, 1024))
    header = []
    for i, name in enumerate(rows[0]):
        name = name.strip() or f"column_{i + 1}"
        header.append(name if name not in header else f"{name}_{i + 1}")
    records = [{h: (r[i].strip() if i < len(r) else "") for i, h in enumerate(header)} for r in rows[1:]]
    return {"kind": "csv", "columns": header[:20], "rows": records[:MAX_ROWS], "row_count": len(records)}


# -- JSON -------------------------------------------------------------------------------------------------------------
def _records(data):
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if isinstance(data, dict):
        for key in RECORD_KEYS:
            if isinstance(data.get(key), list):
                return [r for r in data[key] if isinstance(r, dict)]
        for value in data.values():
            if isinstance(value, list) and value and all(isinstance(r, dict) for r in value):
                return value
    return []


def _flat(record: dict) -> dict:
    out = {}
    for k, v in record.items():
        out[str(k)] = v if isinstance(v, (str, int, float, bool)) or v is None else json.dumps(v, ensure_ascii=False)
    return out


def read_json(body: bytes) -> dict:
    try:
        data = json.loads(body.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        raise Unreadable("We couldn't read that as JSON. It starts with:", excerpt(body, 300)) from None
    records = [_flat(r) for r in _records(data)]
    columns: list[str] = []
    for r in records[:MAX_ROWS]:
        for k in r:
            if k not in columns:
                columns.append(k)
    tree = json.dumps(data, indent=2, ensure_ascii=False)
    if len(tree) > TREE_CHARS:
        tree = tree[:TREE_CHARS] + "\n…"
    return {"kind": "json", "tree": tree, "columns": columns[:20], "rows": records[:MAX_ROWS],
            "row_count": len(records)}


# -- iCalendar --------------------------------------------------------------------------------------------------------
def _unfold(text: str) -> list[str]:
    lines: list[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw[:1] in (" ", "\t") and lines:
            lines[-1] += raw[1:]
        else:
            lines.append(raw)
    return lines


def _when(value: str) -> str:
    v = value.strip()
    if len(v) >= 8 and v[:8].isdigit():
        out = f"{v[0:4]}-{v[4:6]}-{v[6:8]}"
        if len(v) >= 13 and v[8] == "T":
            out += f" {v[9:11]}:{v[11:13]}"
        return out
    return v


def read_ics(body: bytes) -> dict:
    text = body.decode("utf-8-sig", "replace")
    if "BEGIN:VCALENDAR" not in text[:2048].upper():
        raise Unreadable("This doesn't look like a calendar. The server returned:", excerpt(body, 1024))
    events, current = [], None
    for line in _unfold(text):
        name, _, value = line.partition(":")
        key = name.split(";", 1)[0].strip().upper()
        if key == "BEGIN" and value.strip().upper() == "VEVENT":
            current = {}
        elif key == "END" and value.strip().upper() == "VEVENT":
            if current is not None:
                events.append(current)
            current = None
        elif current is not None and key in ("SUMMARY", "DTSTART", "DTEND", "LOCATION", "UID"):
            current[key] = value.strip()
    rows = [{"summary": e.get("SUMMARY", "(no title)"), "starts": _when(e.get("DTSTART", "")),
             "ends": _when(e.get("DTEND", "")), "location": e.get("LOCATION", "")} for e in events]
    if not rows:
        raise Unreadable("The calendar has no events. The server returned:", excerpt(body, 1024))
    return {"kind": "ics", "columns": ["summary", "starts", "ends", "location"], "rows": rows[:MAX_ROWS],
            "row_count": len(rows)}


# -- CSV or JSON, whichever it is --------------------------------------------------------------------------------------
def read_any(body: bytes, content_type: str = "", fmt: str = "") -> dict:
    """An import whose format is given (csv, json) or guessed from the body."""
    fmt = (fmt or "").lower()
    head = body.lstrip()[:1]
    if fmt == "json" or (not fmt and (head in (b"{", b"[") or "json" in content_type.lower())):
        return read_json(body)
    if fmt == "csv" or not fmt:
        try:
            return read_csv(body)
        except Unreadable as exc:
            if fmt:
                raise
            raise Unreadable("We couldn't read that file as CSV or JSON. It starts with:", exc.excerpt) from None
    raise Unreadable("Choose csv or json as the format.")
