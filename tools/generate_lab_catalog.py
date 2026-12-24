#!/usr/bin/env python3
"""Write the lab catalogue from the lab manifests (standard library only).

    python3 tools/generate_lab_catalog.py           write docs/lab-catalog.md and the README's catalogue section
    python3 tools/generate_lab_catalog.py --check   exit 1 when either is out of date (nothing is written)

Every lab's catalogue entry comes from labs/<id>/lab-manifest.yaml (docs/contracts.md §10). The README's section
sits between the markers `<!-- catalogue:start -->` and `<!-- catalogue:end -->`. A labs/ folder that holds only
some of the planned manifests is listed as it is; a manifest that cannot be read is an error, never skipped.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

APP = Path(__file__).resolve().parents[1]
PLANNED = 77
START = "<!-- catalogue:start -->"
END = "<!-- catalogue:end -->"
LEVELS = ("Beginner", "Intermediate", "Advanced", "Very Hard", "Insane")
HARD = ("Very Hard", "Insane")
CATEGORIES = ("Basic SSRF", "Cloud metadata", "Filter bypass", "Redirects", "DNS rebinding", "URL schemes",
              "Blind SSRF", "Documents and renderers", "Second-order", "Request headers")
API_CATEGORIES = ("REST API", "SOAP API", "GraphQL API")
API_NAMES = {"rest": "REST API", "soap": "SOAP API", "graphql": "GraphQL API"}
COMPLETIONS = ("value-disclosure", "target-event", "credential-use", "callback", "blind-use")


# ---------------------------------------------------------------------------------------------------------------
# A YAML subset reader: block mappings and sequences, flow collections, plain, quoted and block scalars, comments.
# That is everything the manifests use (PyYAML is not part of the standard library).
# ---------------------------------------------------------------------------------------------------------------
class YamlError(ValueError):
    pass


_INT = re.compile(r"^[-+]?\d+$")
_FLOAT = re.compile(r"^[-+]?\d+\.\d+$")


def _plain(text: str):
    text = text.strip()
    if text in ("", "~", "null", "Null", "NULL"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if _INT.match(text):
        return int(text)
    if _FLOAT.match(text):
        return float(text)
    return text


def _strip_comment(text: str) -> str:
    """Drop a trailing ` # comment` that is outside quotes."""
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "\"'" and (i == 0 or text[i - 1] in " [{,:"):
            end = _find_quote_end(text, i)
            if end < 0:
                return text.rstrip()
            i = end + 1
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _unquote_double(body: str) -> str:
    out, i = [], 0
    escapes = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "/": "/", "0": "\0", " ": " "}
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            if nxt in "xuU":
                width = {"x": 2, "u": 4, "U": 8}[nxt]
                out.append(chr(int(body[i + 2:i + 2 + width], 16)))
                i += 2 + width
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_quote_end(text: str, start: int) -> int:
    """Index of the closing quote for the quote at `start`, or -1."""
    quote = text[start]
    i = start + 1
    while i < len(text):
        ch = text[i]
        if quote == '"' and ch == "\\":
            i += 2
            continue
        if ch == quote:
            if quote == "'" and i + 1 < len(text) and text[i + 1] == "'":
                i += 2
                continue
            return i
        i += 1
    return -1


def _quoted(text: str) -> str:
    end = _find_quote_end(text, 0)
    if end != len(text) - 1:
        raise YamlError(f"bad quoted scalar: {text[:60]}")
    body = text[1:-1]
    return _unquote_double(body) if text[0] == '"' else body.replace("''", "'")


class _Flow:
    """Flow collections: [a, b], {k: v, k2: [x]}."""

    def __init__(self, text: str):
        self.s, self.pos = text, 0

    def parse(self):
        value = self.value()
        self.ws()
        if self.pos != len(self.s):
            raise YamlError(f"trailing text in flow collection: {self.s[self.pos:self.pos + 40]}")
        return value

    def ws(self):
        while self.pos < len(self.s) and self.s[self.pos] in " \t\n":
            self.pos += 1

    def value(self, key: bool = False):
        self.ws()
        if self.pos >= len(self.s):
            raise YamlError("unexpected end of flow collection")
        ch = self.s[self.pos]
        if ch == "[":
            return self.seq()
        if ch == "{":
            return self.map()
        if ch in "\"'":
            end = _find_quote_end(self.s, self.pos)
            if end < 0:
                raise YamlError("unterminated quote in flow collection")
            raw = self.s[self.pos:end + 1]
            self.pos = end + 1
            return _quoted(raw)
        start = self.pos
        while self.pos < len(self.s):
            ch = self.s[self.pos]
            if ch in ",]}":
                break
            if key and ch == ":" and (self.pos + 1 == len(self.s) or self.s[self.pos + 1] in " ,}]"):
                break
            self.pos += 1
        return _plain(self.s[start:self.pos])

    def seq(self):
        self.pos += 1
        items = []
        self.ws()
        if self.s[self.pos:self.pos + 1] == "]":
            self.pos += 1
            return items
        while True:
            items.append(self.value())
            self.ws()
            ch = self.s[self.pos:self.pos + 1]
            self.pos += 1
            if ch == "]":
                return items
            if ch != ",":
                raise YamlError("expected , or ] in flow sequence")
            self.ws()
            if self.s[self.pos:self.pos + 1] == "]":
                self.pos += 1
                return items

    def map(self):
        self.pos += 1
        out = {}
        self.ws()
        if self.s[self.pos:self.pos + 1] == "}":
            self.pos += 1
            return out
        while True:
            key = self.value(key=True)
            self.ws()
            if self.s[self.pos:self.pos + 1] == ":":
                self.pos += 1
                self.ws()
                val = None if self.s[self.pos:self.pos + 1] in (",", "}") else self.value()
            else:
                val = None
            out[str(key)] = val
            self.ws()
            ch = self.s[self.pos:self.pos + 1]
            self.pos += 1
            if ch == "}":
                return out
            if ch != ",":
                raise YamlError("expected , or } in flow mapping")
            self.ws()
            if self.s[self.pos:self.pos + 1] == "}":
                self.pos += 1
                return out


def _balanced(text: str) -> bool:
    depth, i = 0, 0
    while i < len(text):
        ch = text[i]
        if ch in "\"'" and (i == 0 or text[i - 1] in " [{,:"):
            end = _find_quote_end(text, i)
            if end < 0:
                return False
            i = end + 1
            continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        i += 1
    return depth <= 0


def _split_key(content: str) -> tuple[str, str] | None:
    """'key: rest' -> (key, rest); None when the line is not a mapping entry."""
    if content[0] in "\"'":
        end = _find_quote_end(content, 0)
        if end < 0 or content[end + 1:end + 2] != ":":
            return None
        rest = content[end + 2:]
        if rest and rest[0] not in " \t":
            return None
        return _quoted(content[:end + 1]), rest.strip()
    if content[0] in "[{":
        return None
    match = re.match(r"^([^:#]+?)\s*:(?:\s+|$)(.*)$", content)
    if not match:
        return None
    return match.group(1).strip(), match.group(2)


class _Block:
    def __init__(self, text: str):
        self.lines = text.replace("\r\n", "\n").replace("\t", "    ").split("\n")
        self.i = 0

    @staticmethod
    def indent(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def skip(self):
        while self.i < len(self.lines):
            stripped = self.lines[self.i].strip()
            if stripped == "" or stripped.startswith("#") or stripped in ("---", "..."):
                self.i += 1
            else:
                break

    def peek(self):
        self.skip()
        if self.i >= len(self.lines):
            return None
        line = self.lines[self.i]
        return self.indent(line), line.strip()

    def node(self, indent: int):
        nxt = self.peek()
        if nxt is None or nxt[0] < indent:
            return None
        ind, content = nxt
        if content == "-" or content.startswith("- "):
            return self.seq(ind)
        if _split_key(content) is None:
            self.i += 1
            return self.inline(content, ind - 1)
        return self.map(ind)

    def map(self, indent: int) -> dict:
        out: dict = {}
        while True:
            nxt = self.peek()
            if nxt is None or nxt[0] < indent:
                return out
            ind, content = nxt
            if ind > indent:
                raise YamlError(f"line {self.i + 1}: unexpected indentation")
            if content == "-" or content.startswith("- "):
                return out
            pair = _split_key(content)
            if pair is None:
                raise YamlError(f"line {self.i + 1}: expected 'key: value'")
            key, rest = pair
            self.i += 1
            out[key] = self.value(rest, indent)

    def seq(self, indent: int) -> list:
        items: list = []
        while True:
            nxt = self.peek()
            if nxt is None or nxt[0] < indent:
                return items
            ind, content = nxt
            if ind > indent:
                raise YamlError(f"line {self.i + 1}: unexpected indentation")
            if not (content == "-" or content.startswith("- ")):
                return items
            body = content[1:].lstrip()
            if body == "":
                self.i += 1
                items.append(self.node(indent + 1))
                continue
            offset = ind + (len(content) - len(body))
            if body == "-" or body.startswith("- "):
                self.lines[self.i] = " " * offset + body        # "- - x" starts a sequence at the body's column
                items.append(self.seq(offset))
                continue
            if body[0] not in "[{\"'|>" and _split_key(body) is not None:
                self.lines[self.i] = " " * offset + body        # "- key: v" starts a mapping at the body's column
                items.append(self.map(offset))
                continue
            self.i += 1
            items.append(self.value(body, indent))

    def value(self, rest: str, indent: int):
        rest = _strip_comment(rest)
        if rest[:1] in ("|", ">") and re.fullmatch(r"[|>][-+]?\d?", rest):
            return self.block_scalar(rest, indent)
        if rest == "":
            nxt = self.peek()
            if nxt is None:
                return None
            ind, content = nxt
            if ind > indent:
                return self.node(ind)
            if ind == indent and (content == "-" or content.startswith("- ")):
                return self.seq(ind)
            return None
        return self.inline(rest, indent)

    def inline(self, rest: str, indent: int):
        """A scalar or flow collection that starts on this line and may continue on deeper-indented lines."""
        if rest[0] in "[{":
            text = rest
            while not _balanced(text):
                if self.i >= len(self.lines):
                    raise YamlError("unterminated flow collection")
                text += " " + _strip_comment(self.lines[self.i].strip())
                self.i += 1
            return _Flow(text).parse()
        if rest[0] in "\"'":
            text = rest
            while _find_quote_end(text, 0) < 0:
                if self.i >= len(self.lines):
                    raise YamlError("unterminated quoted scalar")
                nxt = self.lines[self.i].strip()
                text += ("\n" if nxt == "" else " ") + nxt
                self.i += 1
            end = _find_quote_end(text, 0)
            tail = _strip_comment(text[end + 1:])
            if tail:
                raise YamlError(f"text after a quoted scalar: {tail[:40]}")
            return _quoted(text[:end + 1])
        parts = [rest]
        while self.i < len(self.lines):
            line = self.lines[self.i]
            if line.strip() == "":
                look = self.i + 1
                while look < len(self.lines) and self.lines[look].strip() == "":
                    look += 1
                if look < len(self.lines) and self.indent(self.lines[look]) > indent \
                        and not self.lines[look].strip().startswith("#"):
                    parts.append("\n")
                    self.i = look
                    continue
                break
            if self.indent(line) <= indent or line.strip().startswith("#"):
                break
            parts.append(_strip_comment(line.strip()))
            self.i += 1
        text = ""
        for part in parts:
            text = text + part if (part == "\n" or text.endswith("\n") or not text) else text + " " + part
        return _plain(text) if len(parts) == 1 else text.strip()

    def block_scalar(self, header: str, indent: int) -> str:
        style, chomp = header[0], ("-" if "-" in header else "+" if "+" in header else "")
        lines: list[str] = []
        block_indent = None
        while self.i < len(self.lines):
            line = self.lines[self.i]
            if line.strip() == "":
                lines.append("")
                self.i += 1
                continue
            ind = self.indent(line)
            if block_indent is None:
                if ind <= indent:
                    break
                block_indent = ind
            if ind < block_indent:
                break
            lines.append(line[block_indent:])
            self.i += 1
        trailing = 0
        while lines and lines[-1] == "":
            lines.pop()
            trailing += 1
        if style == "|":
            text = "\n".join(lines)
        else:   # folded: single line breaks become spaces, blank lines and more-indented lines keep theirs
            pieces = []
            for idx, line in enumerate(lines):
                prev = lines[idx - 1] if idx else None
                if prev is None:
                    pieces.append(line)
                elif line == "":
                    pieces.append("\n")
                elif prev == "":
                    pieces.append(line)
                elif line.startswith(" ") or prev.startswith(" "):
                    pieces.append("\n" + line)
                else:
                    pieces.append(" " + line)
            text = "".join(pieces)
        if not lines:
            return ""
        if chomp == "-":
            return text
        if chomp == "+":
            return text + "\n" * (trailing + 1)
        return text + "\n"


def load_yaml(text: str):
    parser = _Block(text)
    nxt = parser.peek()
    if nxt is None:
        return None
    result = parser.node(nxt[0])
    if parser.peek() is not None:
        raise YamlError(f"line {parser.i + 1}: unexpected content")
    return result


# ---------------------------------------------------------------------------------------------------------------
# Catalogue
# ---------------------------------------------------------------------------------------------------------------
def load_labs(labs_dir: Path) -> list[dict]:
    labs = []
    for path in sorted(labs_dir.glob("*/lab-manifest.yaml")):
        try:
            data = load_yaml(path.read_text(encoding="utf-8"))
        except (YamlError, ValueError, IndexError) as exc:
            raise SystemExit(f"{path.relative_to(labs_dir.parent)}: cannot read the manifest: {exc}")
        if not isinstance(data, dict):
            raise SystemExit(f"{path.relative_to(labs_dir.parent)}: the manifest is not a mapping")
        missing = [k for k in ("id", "number", "code", "title", "category", "difficulty") if data.get(k) in (None, "")]
        if missing:
            raise SystemExit(f"{path.relative_to(labs_dir.parent)}: missing {', '.join(missing)}")
        if data["id"] != path.parent.name:
            raise SystemExit(f"{path.relative_to(labs_dir.parent)}: id {data['id']!r} is not the folder name")
        labs.append(data)
    return sorted(labs, key=lambda lab: int(lab["number"]))


def group_of(lab: dict) -> str:
    if lab.get("difficulty") in HARD:
        return "hard"
    if lab.get("api") or lab.get("category") in API_CATEGORIES:
        return "api"
    return "own"


def category_of(lab: dict) -> str:
    if group_of(lab) != "own":
        return API_NAMES.get(str(lab.get("api") or "").lower(), lab.get("category") or "API")
    return str(lab.get("category"))


def _cell(value) -> str:
    text = " ".join(str(value if value is not None else "").split())
    return text.replace("|", "\\|")


def engine_label(lab: dict) -> str:
    engine = lab.get("engine") or {}
    client, worker = engine.get("client"), engine.get("worker")
    if client and worker:
        return f"{client} (`{worker}`)"
    return str(client or worker or "")


def completion_label(lab: dict) -> str:
    completion = lab.get("completion") or {}
    kind = completion.get("type") or ""
    if kind in ("target-event", "blind-use") and completion.get("event"):
        return f"{kind} `{completion['event']}`"
    return str(kind)


def where_label(lab: dict) -> str:
    app = lab.get("application") or {}
    feature, route = app.get("feature"), app.get("route")
    if feature and route:
        return f"{_cell(feature)}, `{_cell(route)}`"
    return _cell(feature or route or "")


def _ordered(names, preferred) -> list[str]:
    names = list(dict.fromkeys(names))
    return [n for n in preferred if n in names] + sorted(n for n in names if n not in preferred)


def _range(labs: list[dict]) -> str:
    numbers = [int(lab["number"]) for lab in labs]
    if not numbers:
        return ""
    return str(min(numbers)) if min(numbers) == max(numbers) else f"{min(numbers)}–{max(numbers)}"


GROUP_TITLES = {"own": "The range's own labs", "api": "API labs", "hard": "Very Hard and Insane API labs"}


def render_catalog(labs: list[dict]) -> str:
    out = ["# Lab catalogue", "",
           "<!-- Generated by tools/generate_lab_catalog.py from labs/*/lab-manifest.yaml: do not edit by hand. -->",
           ""]
    if len(labs) == PLANNED:
        out.append(f"NexaLink's {PLANNED} labs, in catalogue order. Every lab's primary weakness is CWE-918 "
                   "(server-side request forgery), and every lab has a patched build you can switch to from its page "
                   "in the training dashboard.")
    else:
        out.append(f"This catalogue lists the {len(labs)} lab manifests present so far; the range plans {PLANNED}. "
                   "Every lab's primary weakness is CWE-918 (server-side request forgery).")
    if not labs:
        return "\n".join(out + ["", "No lab manifests are present yet.", ""])
    out += ["", "## Summary", "", "| Level | Labs |", "|---|---|"]
    levels = Counter(lab.get("difficulty") for lab in labs)
    for level in _ordered(levels, LEVELS):
        out.append(f"| {_cell(level)} | {levels[level]} |")
    out.append(f"| **Total** | **{len(labs)}** |")
    out += ["", "| How a lab is solved | Labs |", "|---|---|"]
    kinds = Counter((lab.get("completion") or {}).get("type") or "not set" for lab in labs)
    for kind in _ordered(kinds, COMPLETIONS):
        out.append(f"| `{_cell(kind)}` | {kinds[kind]} |")
    out += ["", "How each kind is checked is described in the README (*Completion and modes*): the dashboard decides "
            "from what NexaLink's own services did, never from what you typed.", ""]
    for group in ("own", "api", "hard"):
        members = [lab for lab in labs if group_of(lab) == group]
        if not members:
            continue
        out += [f"## {GROUP_TITLES[group]} ({_range(members)})", ""]
        cats = _ordered([category_of(lab) for lab in members], CATEGORIES + API_CATEGORIES)
        for cat in cats:
            rows = [lab for lab in members if category_of(lab) == cat]
            out += [f"### {cat}", "", "| # | Code | Title | Level | Engine | Where | Completion |",
                    "|---|---|---|---|---|---|---|"]
            for lab in rows:
                out.append(f"| {lab['number']} | {_cell(lab['code'])} | {_cell(lab['title'])} | "
                           f"{_cell(lab['difficulty'])} | {_cell(engine_label(lab))} | {where_label(lab)} | "
                           f"{_cell(completion_label(lab))} |")
            out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


def render_readme_section(labs: list[dict]) -> str:
    out = [START, ""]
    if len(labs) == PLANNED:
        out.append(f"**{PLANNED} labs** on five levels. The full table, with each lab's engine, feature and completion "
                   "rule, is in [docs/lab-catalog.md](docs/lab-catalog.md).")
    else:
        out.append(f"**{len(labs)} of {PLANNED} planned labs** are present so far. The full table is in "
                   "[docs/lab-catalog.md](docs/lab-catalog.md).")
    if labs:
        out += ["", "| Group | Category | Labs | Codes | Levels |", "|---|---|---|---|---|"]
    for group in ("own", "api", "hard"):
        members = [lab for lab in labs if group_of(lab) == group]
        for cat in _ordered([category_of(lab) for lab in members], CATEGORIES + API_CATEGORIES):
            rows = [lab for lab in members if category_of(lab) == cat]
            codes = ", ".join(_cell(lab["code"]) for lab in rows)
            levels = Counter(lab.get("difficulty") for lab in rows)
            level_text = ", ".join(f"{levels[lv]} {lv}" for lv in _ordered(levels, LEVELS))
            out.append(f"| {GROUP_TITLES[group]} | {cat} | {len(rows)} | {codes} | {level_text} |")
    levels = Counter(lab.get("difficulty") for lab in labs)
    out += ["", "By level: " + (", ".join(f"{lv} {levels[lv]}" for lv in _ordered(levels, LEVELS)) or "none yet")
            + f"; {len(labs)} in total.", "", END]
    return "\n".join(out)


def splice_readme(readme: str, section: str) -> str:
    if readme.count(START) != 1 or readme.count(END) != 1 or readme.index(START) > readme.index(END):
        raise SystemExit(f"README.md must contain {START} and {END} once each, in that order")
    head, rest = readme.split(START, 1)
    _, tail = rest.split(END, 1)
    return head + section + tail


def main(argv: list[str] | None = None, app_dir: Path = APP) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 when the catalogue or the README is stale")
    args = parser.parse_args(argv)
    labs = load_labs(app_dir / "labs")
    catalog_path, readme_path = app_dir / "docs" / "lab-catalog.md", app_dir / "README.md"
    catalog = render_catalog(labs)
    if not readme_path.is_file():
        print("README.md is missing", file=sys.stderr)
        return 1
    readme_now = readme_path.read_text(encoding="utf-8")
    readme = splice_readme(readme_now, render_readme_section(labs))
    if args.check:
        stale = []
        if not catalog_path.is_file() or catalog_path.read_text(encoding="utf-8") != catalog:
            stale.append("docs/lab-catalog.md")
        if readme != readme_now:
            stale.append("README.md (catalogue section)")
        if stale:
            print("Out of date: " + ", ".join(stale) + ". Run: python3 tools/generate_lab_catalog.py", file=sys.stderr)
            return 1
        print(f"Catalogue up to date ({len(labs)} labs).")
        return 0
    catalog_path.parent.mkdir(parents=True, exist_ok=True)
    catalog_path.write_text(catalog, encoding="utf-8")
    if readme != readme_now:
        readme_path.write_text(readme, encoding="utf-8")
    print(f"Wrote docs/lab-catalog.md and the README catalogue section ({len(labs)} of {PLANNED} labs).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
