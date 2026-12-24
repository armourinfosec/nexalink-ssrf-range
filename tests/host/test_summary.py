"""The summary of `./nexalink test` (tools/test_summary.py and its use in the launcher): one TOTAL line across all
suites, and success only with 0 failed and 0 skipped. A crashed suite counts as a failure.

Standard library only: python3 -m unittest tests/launcher/test_summary.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(APP / "tools"))

import test_summary as ts  # noqa: E402


def suite(text: str, kind: str = "pytest", exit_code: int = 0, name: str = "s") -> ts.Suite:
    return ts.parse(name, kind, exit_code, text)


class Parsing(unittest.TestCase):
    def test_pytest_summaries(self):
        s = suite(".....\n153 passed, 1 skipped in 10.17s\n")
        self.assertEqual((s.passed, s.failed, s.skipped, s.crashed), (153, 0, 1, False))
        s = suite("F..\n= 1 failed, 51 passed in 9.38s =\n", exit_code=1)
        self.assertEqual((s.passed, s.failed, s.skipped, s.crashed), (51, 1, 0, False))
        s = suite("54 passed in 61.10s (0:01:01)\n")
        self.assertEqual((s.passed, s.failed, s.skipped), (54, 0, 0))
        s = suite("3 passed, 2 errors in 1.0s\n", exit_code=1)
        self.assertEqual((s.passed, s.failed), (3, 2))
        s = suite("4 passed, 1 xfailed, 1 xpassed in 1.0s\n", exit_code=1)
        self.assertEqual((s.passed, s.failed, s.skipped), (4, 1, 1))

    def test_unittest_summaries(self):
        s = suite("..........\n----\nRan 10 tests in 0.475s\n\nOK\n", "unittest")
        self.assertEqual((s.passed, s.failed, s.skipped), (10, 0, 0))
        s = suite("Ran 10 tests in 0.5s\n\nOK (skipped=2)\n", "unittest")
        self.assertEqual((s.passed, s.failed, s.skipped), (8, 0, 2))
        s = suite("Ran 10 tests in 0.5s\n\nFAILED (failures=1, errors=2, skipped=1)\n", "unittest", 1)
        self.assertEqual((s.passed, s.failed, s.skipped), (6, 3, 1))

    def test_result_line(self):
        s = suite("  ok x\nALL 88 TESTS PASSED\nRESULT: passed=88 failed=0 skipped=0\n", "result")
        self.assertEqual((s.passed, s.failed, s.skipped), (88, 0, 0))
        s = suite("RESULT: passed=88 failed=0 skipped=1\n", "result")
        self.assertEqual(s.skipped, 1)
        s = suite("RESULT: passed=30 failed=1 skipped=0\n", "result", 1)
        self.assertEqual((s.passed, s.failed), (30, 1))

    def test_node_test_runner(self):
        tap = "TAP version 13\nok 1 - a\n1..4\n# tests 4\n# suites 0\n# pass 4\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n"
        s = suite(tap, "node")
        self.assertEqual((s.passed, s.failed, s.skipped, s.crashed), (4, 0, 0, False))
        s = suite("# tests 4\n# pass 2\n# fail 1\n# cancelled 1\n# skipped 0\n# todo 0\n", "node", 1)
        self.assertEqual((s.passed, s.failed, s.skipped), (2, 2, 0))
        s = suite("# tests 3\n# pass 2\n# fail 0\n# cancelled 0\n# skipped 1\n# todo 0\n", "node")
        self.assertEqual((s.passed, s.skipped), (2, 1))
        self.assertTrue(suite("Error: no Chromium-based browser\n", "node", 1).crashed)

    def test_tap_counts(self):
        s = suite("ok 1 - a\nok 2 - b\nok 3 - c\n1..3\n# 3 passed, 0 failed\n", "tap")
        self.assertEqual((s.passed, s.failed, s.skipped, s.crashed), (3, 0, 0, False))
        s = suite("ok 1 - a\nnot ok 2 - b  # detail\n1..2\n", "tap", 1)
        self.assertEqual((s.passed, s.failed, s.crashed), (1, 1, False))
        s = suite("ok 1 - a # SKIP no docker\nok 2 - b\n1..2\n", "tap")
        self.assertEqual((s.passed, s.skipped), (1, 1))

    def test_tap_with_fewer_results_than_planned_fails(self):
        s = suite("1..5\nok 1 - a\nok 2 - b\n", "tap")
        self.assertEqual((s.passed, s.failed), (2, 3))

    def test_tap_without_a_plan_is_a_crash(self):
        s = suite("ok 1 - a\nTraceback (most recent call last):\n", "tap", 1)
        self.assertTrue(s.crashed)

    def test_command(self):
        self.assertEqual(suite("all datasets up to date\n", "command").passed, 1)
        s = suite("1 dataset(s) differ\n", "command", 1)
        self.assertEqual((s.passed, s.failed, s.crashed), (0, 1, True))


class Crashes(unittest.TestCase):
    def test_no_counts_is_a_crash(self):
        s = suite("Traceback (most recent call last):\n  ...\nImportError: boom\n", exit_code=1)
        self.assertTrue(s.crashed)
        self.assertEqual(s.failed, 1)

    def test_nonzero_exit_without_failures_is_a_crash(self):
        s = suite("10 passed in 1.0s\n", exit_code=137)
        self.assertTrue(s.crashed)
        self.assertEqual((s.passed, s.failed), (10, 1))

    def test_empty_output_is_a_crash(self):
        for kind in ("pytest", "unittest", "result", "tap"):
            with self.subTest(kind=kind):
                s = suite("", kind, 0)
                self.assertTrue(s.crashed)
                self.assertEqual(s.failed, 1)

    def test_no_tests_ran_is_a_crash(self):
        s = suite("no tests ran in 0.01s\n", exit_code=5)
        self.assertTrue(s.crashed)
        self.assertEqual(s.failed, 1)


class Summary(unittest.TestCase):
    def test_green_only_with_nothing_failed_or_skipped(self):
        green = [suite("10 passed in 1s\n", name="a"), suite("RESULT: passed=5 failed=0 skipped=0\n", "result", name="b")]
        lines, ok = ts.summarize(green)
        self.assertTrue(ok)
        self.assertIn("TOTAL: 15 passed, 0 failed, 0 skipped", lines)
        self.assertEqual(lines[-1], "ALL TEST SUITES PASSED")

    def test_a_skip_is_not_green(self):
        lines, ok = ts.summarize([suite("10 passed, 1 skipped in 1s\n")])
        self.assertFalse(ok)
        self.assertIn("TOTAL: 10 passed, 0 failed, 1 skipped", lines)
        self.assertNotIn("ALL TEST SUITES PASSED", lines)

    def test_a_failure_or_crash_is_not_green(self):
        for bad in (suite("1 failed, 9 passed in 1s\n", exit_code=1), suite("", exit_code=1)):
            lines, ok = ts.summarize([suite("10 passed in 1s\n"), bad])
            self.assertFalse(ok)
            self.assertNotIn("ALL TEST SUITES PASSED", lines)

    def test_no_suites_is_not_green(self):
        self.assertFalse(ts.summarize([])[1])

    def test_command_line_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            results = tmp / "results.jsonl"
            for name, kind, code, text in [("people", "pytest", 0, "153 passed in 10s\n"),
                                           ("media", "result", 0, "RESULT: passed=88 failed=0 skipped=0\n"),
                                           ("e2e", "pytest", 1, "1 failed, 53 passed in 60s\n")]:
                log = tmp / f"{name}.log"
                log.write_text(text)
                out = subprocess.run([sys.executable, str(APP / "tools" / "test_summary.py"), "record", "--name",
                                      name, "--kind", kind, "--exit", str(code), "--log", str(log)],
                                     capture_output=True, text=True, check=True).stdout
                json.loads(out)
                with results.open("a") as fh:
                    fh.write(out)
            r = subprocess.run([sys.executable, str(APP / "tools" / "test_summary.py"), "summarize", str(results)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("TOTAL: 294 passed, 1 failed, 0 skipped", r.stdout)
            self.assertIn("SOME TESTS FAILED OR WERE SKIPPED", r.stdout)


class Launcher(unittest.TestCase):
    """The launcher counts every suite through tools/test_summary.py and exits with its verdict."""

    def setUp(self):
        text = (APP / "nexalink").read_text()
        self.test_branch = text.split("\n  test)\n", 1)[1].split("\n    ;;\n", 1)[0]
        self.suites = (APP / "tests" / "suites.sh").read_text()

    def test_every_suite_declares_how_it_is_counted(self):
        self.assertIn(". tests/suites.sh", self.test_branch)
        calls = [l.strip() for l in self.suites.splitlines() if l.strip().startswith("run_suite ")]
        self.assertGreaterEqual(len(calls), 3)
        for call in calls:
            kind = call.split('"')[2].split()[0] if call.count('"') >= 2 else ""
            self.assertIn(kind, {"pytest", "unittest", "result", "node", "tap", "command"}, call)

    def test_exit_status_comes_from_the_summary(self):
        self.assertIn("tools/test_summary.py summarize", self.test_branch)
        self.assertNotIn('echo "ALL TEST SUITES PASSED"', self.test_branch)

    def test_the_isolation_suite_runs_against_the_test_copy_and_has_a_lan_phase(self):
        self.assertIn('tools/verify_isolation.py --project "$ISO_PROJECT"', self.suites)
        self.assertIn("--lan-phase", self.suites)

    def test_the_test_copy_has_its_own_subnets_and_random_ports(self):
        for setting in ("EDGE_NET=172.31.100", "FRONT_NET=172.31.101", "APP_NET=172.31.102", "CORP_NET=172.31.103",
                        "CONTROL_NET=172.31.104", "INET_NET=198.51.100", 'APP_PORT=""', 'DASHBOARD_PORT=""'):
            self.assertIn(setting, self.test_branch)
        self.assertIn('iso --profile "*" down --volumes --remove-orphans', self.test_branch)

    def test_a_copy_that_does_not_start_is_recorded_as_a_failure(self):
        self.assertIn('record_crash "Start the disposable test copy"', self.suites)


if __name__ == "__main__":
    unittest.main()
