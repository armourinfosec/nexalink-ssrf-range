"""Clearing progress on the dashboard sticks, against the real validator and the relay's timer: a lab solved in its
current generation stays cleared after "Reset all progress" and after its own "Clear progress", although the lab
itself stays solved (clearing progress does not reset labs), and a new solve after a reset is recorded again."""
from __future__ import annotations

import re
import time

from conftest import load_labs
from nexalink_e2e import Ctx
from test_labs import exploit_module

LAB = next((lab for lab in load_labs() if lab["code"] == "BAS-01"), None)
RELAY_TICKS_S = 7          # the relay runs every 2 s: three of its runs, each re-reading the validator


def solve_bas01(academy) -> None:
    academy.prepare(LAB["id"], "vulnerable")
    exploit_module(LAB).exploit(Ctx(LAB, "vulnerable", academy))
    academy.wait_solved(LAB["id"], 20)
    academy.wait_for(LAB["id"], lambda s: s["progress_status"] == "solved", 20, "the solve in the progress")


def solved_on_progress_page(academy) -> tuple[int, int]:
    match = re.search(r"(\d+) of (\d+) labs solved", academy.get("/progress").text)
    assert match, "the Progress page shows no count"
    return int(match.group(1)), int(match.group(2))


def after_the_relay_and_page_loads(academy) -> dict:
    time.sleep(RELAY_TICKS_S)
    for path in ("/", "/progress", f"/labs/{LAB['id']}"):
        assert academy.get(path).status == 200, path
    return academy.status(LAB["id"])


def test_cleared_progress_stays_cleared_and_a_new_solve_counts(academy):
    assert LAB, "BAS-01 is missing from the catalogue"
    solve_bas01(academy)
    academy.action("/progress/reset")
    state = after_the_relay_and_page_loads(academy)
    assert state["solved"], "clearing progress reset the lab itself"
    assert state["progress_status"] != "solved", "the cleared solve came back"
    solved, total = solved_on_progress_page(academy)
    assert (solved, total) == (0, len(load_labs())), f"{solved} of {total} labs solved after Reset all progress"

    solve_bas01(academy)                                 # reset (a new generation), then solved again
    assert solved_on_progress_page(academy)[0] == 1
    academy.action("/progress/reset", {"lab_id": LAB["id"]})
    state = after_the_relay_and_page_loads(academy)
    assert state["solved"] and state["progress_status"] != "solved", "the lab's cleared solve came back"
    assert solved_on_progress_page(academy)[0] == 0
