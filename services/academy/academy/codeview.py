"""Shows the vulnerable and secure implementations of a lab (Python, JavaScript or PHP).

The manifest names a region (`services/hooks/worker/ops/webhooks.py#bas-01-vulnerable`). The lines between a
comment `@region <name>` and the matching `@endregion` are shown, read as text (never imported or executed), with a
small regex highlighter. Lines that send the outgoing request (or check its destination) are marked.
A missing file or region gives a neutral "source not available" entry, never an error.
"""
from __future__ import annotations

import html
import re
from pathlib import Path

# Where a request leaves the worker, or where its destination is checked: requests, urllib, pycurl, the shared
# nexalink_fetch helpers, feedparser, WeasyPrint, Playwright/Chromium, Node http/https/fetch, PHP curl and streams.
SINK_PATTERN = re.compile(
    r"(\brequests\.(?:get|post|put|head|request|Session)\b|\bsession\.(?:get|post|request|send)\(|"
    r"\burlopen\(|\burllib_fetch\(|\bcurl_fetch\(|\bsafe_fetch\(|\bsafeFetch\(|\bSafeFetch::|\bcheck_url\(|"
    r"\bsetopt\(\s*(?:pycurl\.)?URL\b|\.perform\(|\bfeedparser\.parse\(|\bHTML\(\s*(?:url|string)=|"
    r"\burl_fetcher\b|\.goto\(|\bpage\.(?:setContent|set_content)\(|\bfetch\(|\bhttps?\.(?:get|request)\(|"
    r"\bcurl_(?:exec|setopt|init)\(|\bfile_get_contents\(|\bfopen\(|\bgethostbyname\(|\bgetaddrinfo\(|"
    r"\bdns\.(?:lookup|resolve)\w*\()")

LANGUAGES = {".py": "python", ".php": "php", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript"}
KEYWORDS = {
    "python": "and as assert async await break class continue def del elif else except False finally for from "
              "global if import in is lambda None nonlocal not or pass raise return True try while with yield",
    "php": "abstract and array as break callable case catch class clone const continue declare default do echo "
           "else elseif empty extends final finally fn for foreach function global if implements include instanceof "
           "interface isset list match namespace new null or private protected public readonly require return "
           "static switch throw trait try use var while yield true false self",
    "javascript": "async await break case catch class const continue debugger default delete do else export extends "
                  "false finally for function if import in instanceof let new null of return static super switch "
                  "this throw true try typeof undefined var void while with yield",
}
_TOKEN = {
    "python": re.compile(r"(?P<c>#.*$)|(?P<s>[rbfu]{0,2}(\"\"\"|'''|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'))"
                         r"|(?P<n>\b\d[\d_]*(?:\.\d+)?\b)|(?P<w>[A-Za-z_]\w*)"),
    "php": re.compile(r"(?P<c>//.*$|#(?!\[).*$|/\*.*?\*/|^\s*\*.*$)|(?P<s>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
                      r"|(?P<n>\b\d+(?:\.\d+)?\b)|(?P<w>\$?[A-Za-z_]\w*)"),
    "javascript": re.compile(r"(?P<c>//.*$|/\*.*?\*/|^\s*\*.*$)"
                             r"|(?P<s>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)"
                             r"|(?P<n>\b\d+(?:\.\d+)?\b)|(?P<w>[A-Za-z_$][\w$]*)"),
}


def language_of(path: str) -> str:
    return LANGUAGES.get(Path(path).suffix.lower(), "text")


def highlight_line(line: str, language: str) -> str:
    pattern = _TOKEN.get(language)
    if pattern is None:
        return html.escape(line)
    keywords = set(KEYWORDS.get(language, "").split())
    out: list[str] = []
    pos = 0
    for match in pattern.finditer(line):
        kind = match.lastgroup
        text = match.group(0)
        cls = None
        if kind in ("c", "s", "n"):
            cls = kind
        elif kind == "w":
            if text in keywords:
                cls = "k"
            elif line[match.end():match.end() + 1] == "(":
                cls = "f"
        if cls is None:
            continue
        out.append(html.escape(line[pos:match.start()]))
        out.append(f'<span class="tok-{cls}">{html.escape(text)}</span>')
        pos = match.end()
    out.append(html.escape(line[pos:]))
    return "".join(out)


def extract_region(source: str, region: str) -> tuple[list[str], int] | None:
    """Return (dedented lines, number of the first non-blank line) between `@region <region>` and its
    `@endregion` (the matching name, or a bare `@endregion`)."""
    lines = source.splitlines()
    start = None
    opener = re.compile(r"@region\s+" + re.escape(region) + r"(?![\w.-])")
    closer = re.compile(r"@endregion(?:\s+" + re.escape(region) + r"(?![\w.-])|\s*$)")
    for index, line in enumerate(lines):
        if start is None:
            if opener.search(line):
                start = index + 1
        elif closer.search(line.rstrip(" */->")) or closer.search(line):
            body = lines[start:index]
            while body and not body[0].strip():
                body, start = body[1:], start + 1
            while body and not body[-1].strip():
                body = body[:-1]
            if not body:
                return None
            return _dedent(body), start + 1
    return None


def _dedent(lines: list[str]) -> list[str]:
    indents = [len(line) - len(line.lstrip()) for line in lines if line.strip()]
    cut = min(indents) if indents else 0
    return [line[cut:] if len(line) >= cut else line.lstrip() for line in lines]


def render_region(sources_dir: Path, reference: str, mark_sinks: bool = True) -> dict:
    """Load `path#region` (relative to `sources_dir`) and return a render-ready dict."""
    path_text, _, region = str(reference or "").partition("#")
    entry = {"available": False, "reference": reference, "path": path_text, "region": region,
             "language": language_of(path_text), "reason": "Source not available in this build."}
    if not path_text or not region:
        return entry
    root = Path(sources_dir).resolve()
    try:
        path = (root / path_text).resolve()
        path.relative_to(root)
    except (ValueError, OSError):
        return entry
    try:
        if not path.is_file():
            return entry
        found = extract_region(path.read_text(encoding="utf-8", errors="replace"), region)
    except OSError:
        return entry
    if not found:
        entry["reason"] = f"Source not available: region {region} is not in {path.name} yet."
        return entry
    lines, first = found
    rendered = []
    for offset, raw in enumerate(lines):
        stripped = raw.strip()
        is_comment = stripped.startswith(("#", "//", "*", "/*"))
        rendered.append({
            "number": first + offset,
            "html": highlight_line(raw, entry["language"]),
            "sink": mark_sinks and not is_comment and bool(SINK_PATTERN.search(raw)),
        })
    entry.update(available=True, lines=rendered, first_line=first, last_line=first + len(lines) - 1)
    return entry
