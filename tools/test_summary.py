#!/usr/bin/env python3
"""Counts for `./nexalink test`: one record per suite, then a TOTAL line.

    python3 tools/test_summary.py record --name NAME --kind KIND --exit CODE --log FILE >> results.jsonl
    python3 tools/test_summary.py summarize results.jsonl      # per-suite lines + TOTAL; exit 0 only if all green

Kinds and the output they are counted from:

    pytest     the final pytest summary ("153 passed, 1 skipped in 10.2s"; errors count as failed, xfailed as
               skipped, xpassed as failed)
    unittest   "Ran N tests" and "OK" / "OK (skipped=K)" / "FAILED (failures=F, errors=E, skipped=K)"
    result     a "RESULT: passed=N failed=M skipped=K" line (the plain PHP test runner)
    node       node --test with the TAP reporter: "# pass N", "# fail N", "# cancelled N", "# skipped N", "# todo N"
               (cancelled counts as failed, todo as skipped)
    tap        TAP output: "ok N" / "not ok N" lines and a "1..N" plan (tools/verify_isolation.py); a missing plan
               or fewer results than planned counts as a crash
    command    a single check: passed when the command exits 0

A suite whose command exits non-zero, or whose counts cannot be read, is a crashed suite and counts as one
failure (on top of any failures it reported). The run is green only with 0 failed and 0 skipped.
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


@dataclass
class Suite:
    name: str
    kind: str
    exit: int
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    crashed: bool = False
    note: str = ""


def _last(pattern: str, text: str):
    matches = list(re.finditer(pattern, text, re.M))
    return matches[-1] if matches else None


def parse(name: str, kind: str, exit_code: int, text: str) -> Suite:
    text = ANSI.sub("", text)
    s = Suite(name=name, kind=kind, exit=exit_code)
    found = False
    if kind == "pytest":
        # the last line that looks like a pytest summary
        line = _last(r"^=*\s*((?:\d+ (?:passed|failed|skipped|errors?|xfailed|xpassed|deselected|warnings?)"
                     r"(?:, )?)+)(?: in [\d.]+s.*)?\s*=*\s*$", text)
        if line:
            found = True
            for count, word in re.findall(r"(\d+) (passed|failed|skipped|errors?|xfailed|xpassed)", line.group(1)):
                n = int(count)
                if word == "passed":
                    s.passed += n
                elif word in ("failed", "error", "errors", "xpassed"):
                    s.failed += n
                elif word in ("skipped", "xfailed"):
                    s.skipped += n
    elif kind == "unittest":
        ran = _last(r"^Ran (\d+) tests? in ", text)
        verdict = _last(r"^(OK|FAILED)(?: \(([^)]*)\))?\s*$", text)
        if ran and verdict:
            found = True
            total = int(ran.group(1))
            details = dict(re.findall(r"(\w+)=(\d+)", verdict.group(2) or ""))
            s.failed = int(details.get("failures", 0)) + int(details.get("errors", 0)) \
                + int(details.get("unexpected_successes", 0))
            s.skipped = int(details.get("skipped", 0)) + int(details.get("expected_failures", 0))
            s.passed = max(0, total - s.failed - s.skipped)
    elif kind == "result":
        m = _last(r"^RESULT: passed=(\d+) failed=(\d+) skipped=(\d+)\s*$", text)
        if m:
            found = True
            s.passed, s.failed, s.skipped = (int(g) for g in m.groups())
    elif kind == "node":
        counts = {k: int(v) for k, v in re.findall(r"^# (pass|fail|cancelled|skipped|todo) (\d+)\s*$", text, re.M)}
        if "pass" in counts and "fail" in counts:
            found = True
            s.passed = counts["pass"]
            s.failed = counts["fail"] + counts.get("cancelled", 0)
            s.skipped = counts.get("skipped", 0) + counts.get("todo", 0)
    elif kind == "tap":
        plan = _last(r"^1\.\.(\d+)\s*$", text)
        results = re.findall(r"^(not ok|ok)\b[^\n]*", text, re.M)
        if plan and results:
            found = True
            for line in re.findall(r"^(?:not ok|ok)\b[^\n]*", text, re.M):
                if re.search(r"#\s*(SKIP|TODO)\b", line, re.I):
                    s.skipped += 1
                elif line.startswith("not ok"):
                    s.failed += 1
                else:
                    s.passed += 1
            missing = int(plan.group(1)) - len(results)
            if missing > 0:
                s.failed += missing
                s.note = f"{missing} planned checks did not run"
    elif kind == "command":
        found = True
        if exit_code == 0:
            s.passed = 1
    else:
        raise ValueError(f"unknown suite kind: {kind}")

    if not found:
        s.crashed, s.failed = True, s.failed + 1
        s.note = "crashed: no test counts in its output"
    elif exit_code != 0 and kind == "command":
        s.crashed, s.failed = True, s.failed + 1
        s.note = f"exit code {exit_code}"
    elif exit_code != 0 and s.failed == 0:
        s.crashed, s.failed = True, 1
        s.note = f"crashed: exit code {exit_code} with no failure reported"
    if s.passed + s.failed + s.skipped == 0:
        s.crashed, s.failed = True, 1
        s.note = "crashed: no tests ran"
    return s


def summarize(suites: list[Suite]) -> tuple[list[str], bool]:
    lines = []
    width = max((len(s.name) for s in suites), default=10)
    for s in suites:
        green = s.failed == 0 and s.skipped == 0 and not s.crashed
        label = "passed" if green else ("CRASHED" if s.crashed else ("FAILED" if s.failed else "SKIPPED"))
        counts = f"{s.passed} passed, {s.failed} failed, {s.skipped} skipped"
        lines.append(f"  {label:<8} {s.name:<{width}}  {counts}" + (f"  ({s.note})" if s.note else ""))
    passed = sum(s.passed for s in suites)
    failed = sum(s.failed for s in suites)
    skipped = sum(s.skipped for s in suites)
    ok = bool(suites) and failed == 0 and skipped == 0
    lines.append(f"TOTAL: {passed} passed, {failed} failed, {skipped} skipped")
    lines.append("ALL TEST SUITES PASSED" if ok else "SOME TESTS FAILED OR WERE SKIPPED")
    return lines, ok


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("--name", required=True)
    rec.add_argument("--kind", required=True, choices=["pytest", "unittest", "result", "node", "tap", "command"])
    rec.add_argument("--exit", type=int, required=True)
    rec.add_argument("--log", type=Path, required=True)
    summ = sub.add_parser("summarize")
    summ.add_argument("results", type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "record":
        text = args.log.read_text(errors="replace") if args.log.exists() else ""
        print(json.dumps(asdict(parse(args.name, args.kind, args.exit, text))))
        return 0
    suites = []
    if args.results.exists():
        for line in args.results.read_text().splitlines():
            if line.strip():
                suites.append(Suite(**json.loads(line)))
    lines, ok = summarize(suites)
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
