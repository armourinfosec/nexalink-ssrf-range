"""The dashboard's gunicorn workers start together on a new, empty database.

Each worker's create_app opens the progress store and then the solve store on the same SQLite file. On a fresh volume
two of them used to switch it to WAL and create the schema at the same moment, and one could fail its start with
"database is locked". Only one process at a time may create the database; the others wait and then find it ready.

The race is short, so each round starts several processes released together by a barrier, on a new database, and
the rounds repeat for about half a minute. The processes are started fresh ("spawn"), not forked: the test process
already runs other tests' threads, and a fork can copy a lock one of them holds.
"""
from __future__ import annotations

import multiprocessing
import sqlite3
import tempfile
import time
import traceback
from pathlib import Path

import pytest

from academy.solve import SolveStore
from academy.store import ProgressStore

PROCESSES = 6
SECONDS = 30
MAX_ROUNDS = 400


def _start_like_a_worker(path: str, barrier, errors) -> None:
    """What create_app does with the database, in the same order."""
    try:
        barrier.wait(timeout=20)
        ProgressStore(Path(path))
        SolveStore(Path(path))
    except BaseException:   # noqa: BLE001 - every failure is reported to the test
        errors.put(traceback.format_exc(limit=3))


def _one_round(ctx, path: Path) -> list[str]:
    barrier = ctx.Barrier(PROCESSES)
    errors = ctx.Queue()
    procs = [ctx.Process(target=_start_like_a_worker, args=(str(path), barrier, errors)) for _ in range(PROCESSES)]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(timeout=60)
        if proc.is_alive():
            proc.kill()
            proc.join()
    found = []
    while not errors.empty():
        found.append(errors.get())
    found += [f"a worker did not finish (exit code {proc.exitcode})" for proc in procs if proc.exitcode != 0
              and not found]
    return found


def test_workers_starting_together_on_a_new_database_all_start():
    ctx = multiprocessing.get_context("spawn")
    rounds, failures = 0, []
    deadline = time.monotonic() + SECONDS
    with tempfile.TemporaryDirectory() as tmp:
        while time.monotonic() < deadline and rounds < MAX_ROUNDS and not failures:
            path = Path(tmp) / f"round-{rounds}" / "academy.db"
            failures = _one_round(ctx, path)
            rounds += 1
    assert not failures, f"round {rounds} of {PROCESSES} workers on a new database:\n" + "\n".join(failures)
    assert rounds >= 20, f"only {rounds} rounds ran"


def test_the_database_is_ready_and_in_wal_mode_after_a_start_together():
    ctx = multiprocessing.get_context("spawn")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "academy.db"
        assert _one_round(ctx, path) == []
        db = sqlite3.connect(path)
        try:
            assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        finally:
            db.close()
    assert {"lab_progress", "activity", "progress_cleared", "solve_feed", "solve_generations",
            "solve_state"} <= tables


def test_an_existing_database_with_progress_opens_unchanged(tmp_path):
    path = tmp_path / "academy.db"
    store = ProgressStore(path)
    store.mark_started("BAS-01")
    assert store.mark_solved("BAS-01", "the metadata answer came back", generation=1)
    assert store.reveal_hint("BAS-02", 3) == 1
    solves = SolveStore(path)
    solves.set_cursor(41)
    before_progress = store.all_progress()
    before_activity = store.activity(limit=100)
    with sqlite3.connect(path) as db:
        before_rows = {name: db.execute(f"SELECT * FROM {name} ORDER BY 1").fetchall()
                       for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                                 "AND name NOT LIKE 'sqlite_%'").fetchall()}

    ctx = multiprocessing.get_context("spawn")
    assert _one_round(ctx, path) == []

    reopened = ProgressStore(path)
    assert reopened.all_progress() == before_progress
    assert reopened.activity(limit=100) == before_activity
    assert SolveStore(path).cursor() == 41
    with sqlite3.connect(path) as db:
        after_rows = {name: db.execute(f"SELECT * FROM {name} ORDER BY 1").fetchall() for name in before_rows}
    assert after_rows == before_rows


if __name__ == "__main__":   # pragma: no cover
    pytest.main([__file__, "-q"])
