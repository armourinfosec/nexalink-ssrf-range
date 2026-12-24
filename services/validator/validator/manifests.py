"""Lab manifests (docs/contracts.md §10), as the validator needs them."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .config import TARGETS, WORKERS

COMPLETION_TYPES = ("value-disclosure", "target-event", "credential-use", "callback", "blind-use")
VALUE_KINDS = ("token", "blind", "port")
SEED_SERVICES = set(WORKERS) | set(TARGETS) | {"cache", "cache-acl"}


class ManifestError(ValueError):
    pass


@dataclass
class ValueSpec:
    name: str
    kind: str
    length: int = 20
    range: tuple[int, int] | None = None
    seed: list[tuple[str, str]] = field(default_factory=list)   # (service, slot)


@dataclass
class LabSpec:
    lab_id: str
    number: int
    code: str
    title: str
    worker: str
    ops: list[str]
    values: list[ValueSpec]
    completion: dict
    cloud: dict
    reset: dict
    web_modes: list[str]
    data: dict

    @property
    def ctype(self) -> str:
        return self.completion["type"]

    def value(self, name: str) -> ValueSpec | None:
        return next((v for v in self.values if v.name == name), None)

    @property
    def completion_ops(self) -> list[str]:
        return list(self.completion.get("ops") or self.ops)


def _parse_value(raw: dict, source: str) -> ValueSpec:
    kind = raw.get("kind")
    if kind not in VALUE_KINDS:
        raise ManifestError(f"{source}: value kind must be one of {VALUE_KINDS}")
    seeds = []
    for target in raw.get("seed") or []:
        service, _, slot = str(target).partition(":")
        if service not in SEED_SERVICES or not slot:
            raise ManifestError(f"{source}: bad seed target {target!r}")
        seeds.append((service, slot))
    rng = raw.get("range")
    if kind == "port" and not (isinstance(rng, list) and len(rng) == 2 and rng[0] < rng[1]):
        raise ManifestError(f"{source}: a port value needs range [lo, hi]")
    return ValueSpec(name=str(raw["name"]), kind=kind, length=int(raw.get("length") or (8 if kind == "blind" else 20)),
                     range=tuple(rng) if rng else None, seed=seeds)


def values_from_elsewhere(comp: dict, ops: list[str], values: list[ValueSpec]) -> list[ValueSpec]:
    """The lab's values that its last step accepts from the learner, who could have got them anywhere, another lab's
    bug included: for blind-use the completion value (the business action takes it); for value-disclosure the lab's
    other values, when the last step is not every operation of the lab (a business action hands back the secret in
    exchange for a value that another operation of the lab finds, as REST-INS-02 and GQL-INS-02 do)."""
    if comp.get("type") == "blind-use":
        return [v for v in values if v.name == comp.get("value")]
    if comp.get("type") == "value-disclosure" and set(comp.get("ops") or ops) != set(ops):
        return [v for v in values if v.name != comp.get("value")]
    return []


def check_operation_named(comp: dict, ops: list[str], values: list[ValueSpec]) -> str | None:
    """None when a completion that depends on a value from elsewhere names the operation of this lab that has to have
    reached that value's place first (completion.oracle: an event of the target the value lives on, raised during a
    job of that operation); otherwise what is missing."""
    outside = values_from_elsewhere(comp, ops, values)
    if not outside:
        return None
    oracle = comp.get("oracle") or {}
    if not oracle.get("event"):
        return f"its last step accepts {', '.join(v.name for v in outside)} from anywhere: it needs completion.oracle"
    named = list(oracle.get("ops") or (ops if len(ops) == 1 else []))
    if not named:
        return "completion.oracle.ops must name the operation that has to have been used (the lab has several)"
    final = set(comp.get("ops") or []) if comp.get("type") == "value-disclosure" else set()
    if not set(named) <= set(ops) - final:
        return "completion.oracle.ops must be operations of the lab other than its last step"
    places = {service for v in outside for service, _slot in v.seed}
    if oracle.get("target") not in places:
        return f"completion.oracle.target must be where {', '.join(v.name for v in outside)} lives ({sorted(places)})"
    return None


def parse(data: dict, source: str) -> LabSpec:
    for key in ("id", "number", "code", "title", "engine", "application", "completion"):
        if key not in data:
            raise ManifestError(f"{source}: missing {key}")
    worker = (data.get("engine") or {}).get("worker")
    if worker not in WORKERS:
        raise ManifestError(f"{source}: engine.worker must be one of {WORKERS}")
    comp = dict(data["completion"])
    if comp.get("type") not in COMPLETION_TYPES:
        raise ManifestError(f"{source}: completion.type must be one of {COMPLETION_TYPES}")
    values = [_parse_value(v, source) for v in data.get("values") or []]
    names = {v.name for v in values}
    if comp["type"] in ("value-disclosure", "blind-use") and comp.get("value") not in names:
        raise ManifestError(f"{source}: completion.value must name one of the lab's values")
    if comp["type"] in ("target-event", "blind-use") and not (comp.get("target") and comp.get("event")):
        raise ManifestError(f"{source}: completion needs target and event")
    if comp["type"] == "blind-use" and not (comp.get("oracle") or {}).get("event"):
        raise ManifestError(f"{source}: blind-use needs an oracle event")
    cloud = dict(data.get("cloud") or {})
    if comp["type"] == "credential-use" and not (cloud.get("bucket") and cloud.get("key")):
        raise ManifestError(f"{source}: credential-use needs cloud.bucket and cloud.key")
    ops = list((data["application"] or {}).get("operations") or [])
    if not ops:
        raise ManifestError(f"{source}: application.operations is empty")
    missing = check_operation_named(comp, ops, values)
    if missing:
        raise ManifestError(f"{source}: {missing}")
    return LabSpec(lab_id=str(data["id"]), number=int(data["number"]), code=str(data["code"]),
                   title=str(data["title"]), worker=worker, ops=ops, values=values, completion=comp, cloud=cloud,
                   reset=dict(data.get("reset") or {}), web_modes=list(data.get("web_modes") or []), data=data)


def load_labs(labs_dir: str | Path) -> list[LabSpec]:
    labs = []
    for path in sorted(Path(labs_dir).glob("*/lab-manifest.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        lab = parse(data, str(path))
        if lab.lab_id != path.parent.name:
            raise ManifestError(f"{path}: id does not match the folder name")
        labs.append(lab)
    labs.sort(key=lambda lab: lab.number)
    ops: dict[tuple[str, str], str] = {}
    for lab in labs:
        for op in lab.ops:
            key = (lab.worker, op)
            if key in ops:
                raise ManifestError(f"operation {op} on {lab.worker} belongs to {ops[key]} and {lab.lab_id}")
            ops[key] = lab.lab_id
    return labs
