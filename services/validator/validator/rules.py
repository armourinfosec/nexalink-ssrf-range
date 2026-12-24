"""Completion rules (PLAN §7.2). Pure functions: the service feeds them state, they return verdicts.

value-disclosure  the lab's value is in the output of a vulnerable job of the lab, and in none of its inputs (nor in
                  an exploit-server file or DNS record: the caller checks those through outside)
target-event      the designated target event, from the lab's worker, inside a vulnerable job window of the lab
credential-use    storage served the designated object to credentials minted for the lab
callback          the callback listener heard from the lab's worker inside a vulnerable job window of the lab
blind-use         the business action succeeded with the lab's value, after an oracle job of the lab reached it
                  (value-disclosure may also name an oracle: the value counts only after a job of the lab read it)
"""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass

from .manifests import LabSpec

ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"   # base32, lower case


def generate_values(lab: LabSpec) -> dict:
    out = {}
    for v in lab.values:
        if v.kind == "port":
            lo, hi = v.range
            out[v.name] = str(lo + secrets.randbelow(hi - lo + 1))
        else:
            out[v.name] = "".join(secrets.choice(ALPHABET) for _ in range(v.length))
    return out


def slots_for(lab: LabSpec, values: dict) -> dict[str, dict[str, str]]:
    """{service: {slot: value}} for one lab's values."""
    out: dict[str, dict[str, str]] = {}
    for v in lab.values:
        for service, slot in v.seed:
            out.setdefault(service, {})[slot] = values[v.name]
    return out


_WS = re.compile(r"\s+")


def contains(text: str, value: str) -> bool:
    """The value appears in the text, also when a renderer broke it across lines or changed its case."""
    if not value or not text:
        return False
    if value in text:
        return True
    squeezed = _WS.sub("", text)
    return value in squeezed or value in squeezed.lower()


def in_inputs(inputs: str, value: str) -> bool:
    return bool(value) and value in (inputs or "")


@dataclass
class Verdict:
    solved: bool
    evidence: str = ""


def _render(template, values: dict):
    if isinstance(template, str):
        return re.sub(r"\{(\w+)\}", lambda m: str(values.get(m.group(1), m.group(0))), template)
    return template


def event_matches(spec: dict, event: dict, values: dict) -> bool:
    """spec: {target, event, object?, match?: {k: [allowed]}, match_min?: {k: n}, match_prefix?: {k: prefix}}."""
    if spec.get("target") and spec["target"] != event.get("target"):
        return False
    if spec.get("event") and spec["event"] != event.get("event"):
        return False
    if spec.get("object") is not None and str(_render(spec["object"], values)) != str(event.get("object")):
        return False
    detail = event.get("detail") or {}
    for key, allowed in (spec.get("match") or {}).items():
        allowed = [str(_render(a, values)) for a in (allowed if isinstance(allowed, list) else [allowed])]
        if str(detail.get(key, "")).strip().lower() not in [a.lower() for a in allowed]:
            return False
    for key, minimum in (spec.get("match_min") or {}).items():
        try:
            if float(str(detail.get(key, "")).strip()) < float(minimum):
                return False
        except ValueError:
            return False
    for key, prefix in (spec.get("match_prefix") or {}).items():
        if not str(detail.get(key, "")).startswith(str(_render(prefix, values))):
            return False
    return True


def describe_fetches(worker: str, fetches: list[dict], limit: int = 2) -> str:
    """'hooks connected to 127.0.0.1:8001 (http://127.0.0.1:8001/)' for the evidence line."""
    parts = []
    for f in fetches:
        # Some clients (requests, WeasyPrint's own fetcher) record the host and port, not the URL.
        host = f.get("host") or ""
        target = f.get("url") or (f"{host}:{f['port']}" if host and f.get("port") else host)
        where = f"{f['connected']}:{f['port']}" if f.get("connected") and f.get("port") else (f.get("connected") or "")
        if not target and not where:
            continue
        parts.append(f"{target} ({where})" if target and where and where not in target else target or where)
        if len(parts) >= limit:
            break
    if not parts:
        return f"{worker} made the request"
    return f"{worker} fetched " + " then ".join(parts)


def blocked_summary(worker: str, fetches: list[dict], inputs: str) -> str:
    """The patched build refused: name the destination when the job's inputs show one."""
    urls = re.findall(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>\\]{1,200}", inputs or "")
    target = urls[0] if urls else ""
    return f"the patched build refused the request{(' to ' + target) if target else ''}"


def safe_json(obj) -> str:
    try:
        return json.dumps(obj, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(obj)
