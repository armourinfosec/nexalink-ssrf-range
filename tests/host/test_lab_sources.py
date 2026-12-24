"""Every lab is complete on disk: the code its manifest points at exists, and its learner files and exploit are present.

The dashboard's code view shows `implementation.vulnerable` / `.secure` (`path#region`) and quietly says "source not
available" when a region is missing, so a wrong name would only show as an empty panel. This test makes it fail.
"""
from __future__ import annotations

import importlib.util
import re
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[2]
EXPECTED_LABS = 77
HARD = {"Very Hard", "Insane"}


def _labs() -> list[dict]:
    spec = importlib.util.spec_from_file_location("generate_lab_catalog", APP / "tools/generate_lab_catalog.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.load_labs(APP / "labs")


def region_body(source: str, region: str) -> list[str] | None:
    """The lines between `@region <region>` and its `@endregion` (named or bare), as the dashboard reads them."""
    opener = re.compile(r"@region\s+" + re.escape(region) + r"(?![\w.-])")
    closer = re.compile(r"@endregion(?:\s+" + re.escape(region) + r"(?![\w.-])|\s*(?:\*/|-->)?\s*$)")
    lines, start = source.splitlines(), None
    for index, line in enumerate(lines):
        if start is None:
            if opener.search(line):
                start = index + 1
        elif closer.search(line):
            body = [text for text in lines[start:index] if text.strip()]
            return body or None
    return None


class LabSources(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.labs = _labs()

    def test_every_planned_lab_has_a_manifest(self):
        self.assertEqual(len(self.labs), EXPECTED_LABS, "labs/*/lab-manifest.yaml")
        self.assertEqual(sorted(int(lab["number"]) for lab in self.labs), list(range(1, EXPECTED_LABS + 1)))
        codes = [lab["code"] for lab in self.labs]
        self.assertEqual(len(codes), len(set(codes)), "lab codes are unique")

    def test_implementation_regions_exist_and_differ(self):
        problems = []
        for lab in self.labs:
            bodies = {}
            for kind in ("vulnerable", "secure"):
                reference = (lab.get("implementation") or {}).get(kind) or ""
                path, _, region = reference.partition("#")
                source = APP / path
                if not path or not region:
                    problems.append(f"{lab['code']}: implementation.{kind} is not path#region: {reference!r}")
                elif path.startswith("services/academy/") or not source.is_file():
                    problems.append(f"{lab['code']}: implementation.{kind}: no such service file {path}")
                else:
                    body = region_body(source.read_text(encoding="utf-8"), region)
                    if body is None:
                        problems.append(f"{lab['code']}: implementation.{kind}: region {region!r} missing or empty "
                                        f"in {path}")
                    bodies[kind] = body
            if bodies.get("vulnerable") and bodies.get("vulnerable") == bodies.get("secure"):
                problems.append(f"{lab['code']}: the vulnerable and secure regions are the same code")
        self.assertEqual(problems, [])

    def test_learner_files_and_exploits_are_present(self):
        problems = []
        for lab in self.labs:
            folder = APP / "labs" / lab["id"]
            if not (folder / "walkthrough.md").is_file():
                problems.append(f"{lab['code']}: labs/{lab['id']}/walkthrough.md is missing")
            if lab["difficulty"] in HARD and not (folder / "solution.py").is_file():
                problems.append(f"{lab['code']}: labs/{lab['id']}/solution.py is missing")
            if not (APP / "tests/e2e/exploits" / f"{lab['id']}.py").is_file():
                problems.append(f"{lab['code']}: tests/e2e/exploits/{lab['id']}.py is missing")
        self.assertEqual(problems, [])


class RegionReader(unittest.TestCase):
    def test_reads_python_js_and_php_markers(self):
        source = ("x = 1\n# @region a-vulnerable\nfetch(url)\n# @endregion a-vulnerable\n"
                  "// @region a-secure\nsafeFetch(url)\n// @endregion\n")
        self.assertEqual(region_body(source, "a-vulnerable"), ["fetch(url)"])
        self.assertEqual(region_body(source, "a-secure"), ["safeFetch(url)"])
        self.assertIsNone(region_body(source, "a"))                 # a prefix of a name is not the name
        self.assertIsNone(region_body("# @region b\n\n# @endregion b\n", "b"))


if __name__ == "__main__":
    unittest.main()
