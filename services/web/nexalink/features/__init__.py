"""Feature modules (docs/contracts.md §12): every `features/<worker>_<area>.py`, imported in name order.

A module may define `bp` (a Blueprint), `SCHEMA`, `DATASETS` with `seed(db, dataset)` and `PANELS`.
REST, SOAP and GraphQL parts register themselves when the module is imported.
"""
from __future__ import annotations

import importlib
import pkgutil
from types import ModuleType


def discover() -> list[ModuleType]:
    names = sorted(m.name for m in pkgutil.iter_modules(__path__) if not m.name.startswith("_"))
    return [importlib.import_module(f"{__name__}.{name}") for name in names]


class FeatureSet:
    def __init__(self, modules: list[ModuleType]):
        self.modules = list(modules)
        self.panels: dict[str, list[tuple[str, object]]] = {}
        for mod in self.modules:
            for slot, template, context_fn in getattr(mod, "PANELS", None) or []:
                self.panels.setdefault(slot, []).append((template, context_fn))

    def blueprints(self):
        return [mod.bp for mod in self.modules if getattr(mod, "bp", None) is not None]
