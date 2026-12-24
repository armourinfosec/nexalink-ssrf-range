"""Lab catalogue: loads and validates labs/<id>/lab-manifest.yaml (docs/contracts.md §10) and walkthrough.md.

    python -m academy.catalog [labs_dir]     # validate every manifest and print a one-line summary
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

REQUIRED_KEYS = (
    "id", "number", "code", "title", "category", "difficulty", "summary", "scenario", "objective", "application",
    "engine", "cwe", "learning_objectives", "prerequisites", "completion", "reset", "implementation",
    "source_to_sink", "root_cause", "secure_implementation", "remediation", "hints", "regression_test",
    "walkthrough",
)
REQUIRED_NESTED = {
    "application": ("feature", "route", "entry", "operations", "vulnerable_parameter", "accounts"),
    "engine": ("worker", "client", "version", "language"),
    "cwe": ("primary", "related"),
    "completion": ("type", "condition", "evidence"),
    "reset": ("procedure",),
    "implementation": ("vulnerable", "secure"),
    "secure_implementation": ("summary",),
}

# Category title -> (slug, code prefix, one-line description), in catalogue order (PLAN §4).
CATEGORIES = {
    "Basic SSRF": ("basic", "BAS", "Loopback and internal hosts reached through an ordinary fetch."),
    "Cloud metadata": ("cloud-metadata", "CLD", "The instance metadata service and the credentials it hands out."),
    "Filter bypass": ("filter-bypass", "FLT", "Blocklists, allowlists and parsers that disagree about a URL."),
    "Redirects": ("redirects", "RED", "A checked first URL that hands the request on to another."),
    "DNS rebinding": ("dns-rebinding", "RBD", "A name that resolves one way at check time and another at use."),
    "URL schemes": ("url-schemes", "SCH", "file, gopher, dict and other schemes a client still speaks."),
    "Blind SSRF": ("blind", "BLD", "Requests whose response you never see: timing, callbacks, side effects."),
    "Documents and renderers": ("documents", "DOC", "HTML, SVG and PDF renderers that fetch what they draw."),
    "Second-order": ("second-order", "SO", "A URL stored now and fetched later by a background job."),
    "Request headers": ("headers", "HDR", "Host, forwarding and callback headers that steer a request."),
    # API labs (templates/api-labs.md): the category is the API; the technique is one of the ten categories above.
    "REST API": ("rest-api", "REST", "JSON over HTTP: bodies, query strings, batch and import endpoints."),
    "SOAP API": ("soap-api", "SOAP", "SOAP envelopes, WSDLs, WS-Addressing headers and faults."),
    "GraphQL API": ("graphql-api", "GQL", "Queries, mutations, variables, fragments and introspection."),
}
CATEGORY_ORDER = list(CATEGORIES)
API_CATEGORIES = {"REST API": "rest", "SOAP API": "soap", "GraphQL API": "graphql"}
API_LABELS = {"rest": "REST", "soap": "SOAP", "graphql": "GraphQL"}
API_ORDER = ("rest", "soap", "graphql")
TECHNIQUE_TITLES = {slug: title for title, (slug, _p, _d) in CATEGORIES.items() if title not in API_CATEGORIES}
CATEGORY_BY_SLUG = {slug: title for title, (slug, _p, _d) in CATEGORIES.items()}
DIFFICULTIES = ("Beginner", "Intermediate", "Advanced", "Very Hard", "Insane")
# Levels whose lab page and catalogue entry do not name the vulnerable parameter (templates/hard-labs.md).
HIDDEN_PARAMETER_LEVELS = ("Very Hard", "Insane")
LEVEL_CODES = {"Very Hard": "VH", "Insane": "INS"}
# The fetch workers (PLAN §2.3): the engine filter and the card badge.
ENGINE_LABELS = {
    "previews": "requests (previews)",
    "hooks": "requests (hooks)",
    "imports": "libcurl and urllib (imports)",
    "feeds": "requests and feedparser (feeds)",
    "connectors": "Node http and fetch (connectors)",
    "media": "PHP curl (media)",
    "export": "WeasyPrint and Chromium (export)",
}
ENGINE_ORDER = tuple(ENGINE_LABELS)
COMPLETION_TYPES = ("value-disclosure", "target-event", "credential-use", "callback", "blind-use")
COMPLETION_LABELS = {
    "value-disclosure": "A per-reset value appears in what NexaLink returned or delivered, and in none of your inputs",
    "target-event": "An internal system records the designated effect, caused by a NexaLink worker",
    "credential-use": "Cloud credentials a NexaLink worker received are used against the simulated storage",
    "callback": "A NexaLink worker contacts your callback listener",
    "blind-use": "The business action succeeds with the per-reset value, after requests NexaLink sent for you",
}
PRIMARY_CWE = "CWE-918"

# The published NexaLink accounts (synthetic). Every other account has a random, unpublished password.
ACCOUNTS = {
    "maya.chen": {"display": "Maya Chen", "role": "Owner", "workspace": "Larkspur Logistics",
                  "note": "The default account for most labs"},
    "leo.martins": {"display": "Leo Martins", "role": "Admin", "workspace": "Larkspur Logistics",
                    "note": "Admin pages: members, trusted domains, the CI integration"},
    "omar.haddad": {"display": "Omar Haddad", "role": "Member", "workspace": "Larkspur Logistics",
                    "note": "Member-only views"},
    "priya.nair": {"display": "Priya Nair", "role": "Owner", "workspace": "Bluefin Analytics",
                   "note": "Enterprise workspace with the trusted-domains policy and the beta API"},
}
SIGN_IN_PATH = "/login"
_CODE_REF = re.compile(r"^[\w./-]+#[\w.-]+$")
_LAB_CODE = re.compile(r"^(?P<prefix>[A-Z]+)(?:-(?P<level>VH|INS))?-(?P<n>\d{2})$")


class ManifestError(ValueError):
    pass


@dataclass
class Lab:
    data: dict
    walkthrough_md: str
    path: Path

    def __getattr__(self, item):  # template access: lab.title, lab.hints, ...
        try:
            return self.data[item]
        except KeyError as exc:
            raise AttributeError(item) from exc

    @property
    def lab_code(self) -> str:
        return str(self.data["code"])

    @property
    def category_slug(self) -> str:
        return CATEGORIES[self.data["category"]][0]

    @property
    def technique(self) -> str:
        """The technique (category slug) an API lab teaches, else empty."""
        return str(self.data.get("technique") or "")

    @property
    def technique_title(self) -> str:
        return TECHNIQUE_TITLES.get(self.technique, "")

    @property
    def technique_titles(self) -> list[str]:
        return [TECHNIQUE_TITLES.get(str(t), str(t)) for t in (self.data.get("techniques") or [])]

    @property
    def api(self) -> str:
        return str(self.data.get("api") or "")

    @property
    def api_label(self) -> str:
        return API_LABELS.get(self.api, "")

    @property
    def api_entry(self) -> dict:
        return self.data.get("api_entry") or {}

    @property
    def difficulty_class(self) -> str:
        return "b-" + self.data["difficulty"].lower().replace(" ", "-")

    @property
    def hides_parameter(self) -> bool:
        """Very Hard and Insane labs leave finding the vulnerable input to the learner."""
        return self.data["difficulty"] in HIDDEN_PARAMETER_LEVELS

    @property
    def worker(self) -> str:
        return str(self.data["engine"]["worker"])

    @property
    def service(self) -> str:
        return self.worker

    @property
    def engine_label(self) -> str:
        return ENGINE_LABELS.get(self.worker, self.worker)

    @property
    def engine_slug(self) -> str:
        return self.worker

    @property
    def engine_text(self) -> str:
        """For example "requests 2.34.2 (Python)"."""
        eng = self.data["engine"]
        return f"{eng['client']} {eng['version']} ({eng['language']})".replace("  ", " ")

    @property
    def app_path(self) -> str:
        """The NexaLink page the lab opens (application.entry), always a path."""
        entry = str(self.data["application"].get("entry") or "/").strip()
        return entry if entry.startswith("/") else "/" + entry

    @property
    def account_rows(self) -> list[dict]:
        rows = []
        for username in self.data["application"]["accounts"] or []:
            info = ACCOUNTS.get(str(username), {})
            rows.append({"username": str(username), "role": info.get("role", ""),
                         "workspace": info.get("workspace", ""), "sign_in": SIGN_IN_PATH})
        return rows

    @property
    def values_list(self) -> list[dict]:
        return [v for v in (self.data.get("values") or []) if isinstance(v, dict)]

    @property
    def solution_code(self) -> str:
        """The reference solution script of a Very Hard or Insane lab, when it is shipped with the manifest."""
        name = self.data.get("solution")
        if not name:
            return ""
        path = (self.path.parent / str(name)).resolve()
        try:
            path.relative_to(self.path.parent.resolve())
            return path.read_text(encoding="utf-8")
        except (ValueError, OSError):
            return ""


def _non_empty_list(data: dict, key: str, source: str) -> None:
    if not isinstance(data.get(key), list) or not data[key]:
        raise ManifestError(f"{source}: {key} must be a non-empty list")


def validate_manifest(data: dict, source: str = "manifest") -> None:
    if not isinstance(data, dict):
        raise ManifestError(f"{source}: not a mapping")
    missing = [key for key in REQUIRED_KEYS if key not in data]
    if missing:
        raise ManifestError(f"{source}: missing keys {missing}")
    for section, keys in REQUIRED_NESTED.items():
        value = data[section]
        if not isinstance(value, dict):
            raise ManifestError(f"{source}: {section} must be a mapping")
        absent = [key for key in keys if key not in value]
        if absent:
            raise ManifestError(f"{source}: {section} missing {absent}")
    if not isinstance(data["number"], int) or data["number"] < 1:
        raise ManifestError(f"{source}: number must be a positive integer")
    category = data["category"]
    if category not in CATEGORIES:
        raise ManifestError(f"{source}: unknown category {category!r}")
    if data["difficulty"] not in DIFFICULTIES:
        raise ManifestError(f"{source}: unknown difficulty {data['difficulty']!r}")
    code = _LAB_CODE.match(str(data["code"]))
    if not code:
        raise ManifestError(f"{source}: code must look like BAS-01 or REST-VH-01")
    if code.group("prefix") != CATEGORIES[category][1]:
        raise ManifestError(f"{source}: a {category} lab's code starts with {CATEGORIES[category][1]}")
    if code.group("level") != LEVEL_CODES.get(data["difficulty"]):
        raise ManifestError(f"{source}: the code's level part does not match difficulty {data['difficulty']}")
    if category in API_CATEGORIES:
        if data.get("api") != API_CATEGORIES[category]:
            raise ManifestError(f"{source}: api must be {API_CATEGORIES[category]!r} for {category}")
        if data.get("technique") not in TECHNIQUE_TITLES:
            raise ManifestError(f"{source}: an API lab needs a technique, one of {sorted(TECHNIQUE_TITLES)}")
        entry = data.get("api_entry")
        if not isinstance(entry, dict) or not entry.get("endpoint") or not entry.get("docs"):
            raise ManifestError(f"{source}: api_entry needs endpoint and docs")
    elif "api" in data or "api_entry" in data:
        raise ManifestError(f"{source}: api and api_entry are for the API categories only")
    if "techniques" in data:
        techniques = data["techniques"]
        if not isinstance(techniques, list) or not techniques or any(t not in TECHNIQUE_TITLES for t in techniques):
            raise ManifestError(f"{source}: techniques must list category slugs, from {sorted(TECHNIQUE_TITLES)}")
    if data["cwe"]["primary"] != PRIMARY_CWE:
        raise ManifestError(f"{source}: cwe.primary must be {PRIMARY_CWE} (server-side request forgery)")
    if not isinstance(data["cwe"]["related"] or [], list):
        raise ManifestError(f"{source}: cwe.related must be a list")
    if data["engine"]["worker"] not in ENGINE_LABELS:
        raise ManifestError(f"{source}: engine.worker must be one of {list(ENGINE_LABELS)}")
    if data["completion"]["type"] not in COMPLETION_TYPES:
        raise ManifestError(f"{source}: unknown completion type {data['completion']['type']!r}")
    _non_empty_list(data["application"], "operations", f"{source}: application")
    for key in ("hints", "learning_objectives", "source_to_sink", "remediation"):
        _non_empty_list(data, key, source)
    if not isinstance(data["prerequisites"], list):
        raise ManifestError(f"{source}: prerequisites must be a list (it may be empty)")
    if len(data["hints"]) < 3:
        raise ManifestError(f"{source}: at least three hints are required")
    if "values" in data and not isinstance(data["values"], list):
        raise ManifestError(f"{source}: values must be a list")
    _non_empty_list(data["reset"], "procedure", f"{source}: reset")
    accounts = data["application"]["accounts"]
    if not isinstance(accounts, list):
        raise ManifestError(f"{source}: application.accounts must be a list of usernames")
    for account in accounts:
        if str(account) not in ACCOUNTS:
            raise ManifestError(f"{source}: unknown account {account!r} (published: {list(ACCOUNTS)})")
    if not str(data["application"]["entry"] or "").startswith("/"):
        raise ManifestError(f"{source}: application.entry must be a NexaLink path starting with /")
    for kind in ("vulnerable", "secure"):
        if not _CODE_REF.match(str(data["implementation"][kind])):
            raise ManifestError(f"{source}: implementation.{kind} must look like path/to/file#region")
    if data["difficulty"] in HIDDEN_PARAMETER_LEVELS and not data.get("solution"):
        raise ManifestError(f"{source}: Very Hard and Insane labs name their solution script")


def load_manifest_file(path: Path) -> dict:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ManifestError(f"{path}: invalid YAML ({exc})") from None
    validate_manifest(data, str(path))
    if data["id"] != Path(path).parent.name:
        raise ManifestError(f"{path}: id {data['id']!r} must match its folder name")
    return data


class Catalog:
    def __init__(self, labs_dir: Path):
        self.labs_dir = Path(labs_dir)
        self.labs: list[Lab] = []
        self.by_id: dict[str, Lab] = {}
        self.by_code: dict[str, Lab] = {}
        self.reload()

    def reload(self) -> None:
        labs: list[Lab] = []
        if self.labs_dir.is_dir():
            for manifest in sorted(self.labs_dir.glob("*/lab-manifest.yaml")):
                data = load_manifest_file(manifest)
                walkthrough = manifest.parent / str(data.get("walkthrough") or "walkthrough.md")
                text = walkthrough.read_text(encoding="utf-8") if walkthrough.is_file() else ""
                labs.append(Lab(data=data, walkthrough_md=text, path=manifest))
        labs.sort(key=lambda lab: lab.data["number"])
        seen_ids, seen_codes, seen_numbers = set(), set(), set()
        for lab in labs:
            for value, seen, what in ((lab.id, seen_ids, "id"), (lab.lab_code, seen_codes, "code"),
                                      (lab.number, seen_numbers, "number")):
                if value in seen:
                    raise ManifestError(f"duplicate lab {what} {value!r}")
                seen.add(value)
        self.labs = labs
        self.by_id = {lab.id: lab for lab in labs}
        self.by_code = {lab.lab_code: lab for lab in labs}

    def get(self, lab_id: str) -> Lab | None:
        return self.by_id.get(lab_id)

    def categories(self) -> list[str]:
        """Categories present, in catalogue order."""
        present = {lab.category for lab in self.labs}
        return [c for c in CATEGORY_ORDER if c in present]

    def engines(self) -> list[tuple[str, str]]:
        present = {lab.worker for lab in self.labs}
        return [(w, ENGINE_LABELS[w]) for w in ENGINE_ORDER if w in present]

    def apis(self) -> list[tuple[str, str]]:
        present = {lab.api for lab in self.labs if lab.api}
        return [(a, API_LABELS[a]) for a in API_ORDER if a in present]


def main(argv: list[str]) -> int:
    labs_dir = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parents[3] / "labs"
    try:
        catalog = Catalog(labs_dir)
    except ManifestError as exc:
        print(f"FAIL {exc}")
        return 1
    by_level = {d: sum(1 for lab in catalog.labs if lab.difficulty == d) for d in DIFFICULTIES}
    print(f"OK {len(catalog.labs)} labs in {labs_dir}: " + ", ".join(f"{d} {n}" for d, n in by_level.items()))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main(sys.argv))
