"""Clearing progress sticks. "Reset all progress" and a lab's "Clear progress" remove the learner's record; the
validator still reports the lab solved in its current generation (clearing progress does not reset the labs), so the
relay's sync, its solve feed and every page load must not record that solve again. A new solve after the clear is
recorded as usual: in a new generation after a reset, or in the same generation for a lab that was not solved yet."""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

from academy import solve
from academy import store as store_module
from academy.store import ProgressStore

LAB = "bas-01-webhook-loopback"
OTHER = "rbd-01-preview-rebind"


def ago(seconds: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_everything(env) -> None:
    """Everything that mirrors the validator's verdicts: the relay (sync_states and the solve feed) and the pages."""
    solve.tick(env.app)
    for path in ("/", "/progress", f"/labs/{LAB}", f"/labs/{OTHER}", f"/labs/{LAB}/status", f"/labs/{OTHER}/status"):
        assert env.client.get(path).status_code == 200, path
    solve.tick(env.app)


def status(env, lab: str) -> str:
    return env.store.progress(lab)["status"]


def test_reset_all_progress_sticks_although_the_lab_is_still_solved(env, validator):
    validator.solve(LAB, at=ago(20))
    read_everything(env)
    assert status(env, LAB) == "solved"
    feed_before = env.solve_store.last_id()
    env.post("/progress/reset")
    for _ in range(2):
        read_everything(env)
        assert status(env, LAB) != "solved"
    assert "0 of 4 labs solved" in env.client.get("/progress").get_data(as_text=True)
    assert env.client.get(f"/labs/{LAB}/status").get_json()["progress_status"] != "solved"
    # the lab itself was not reset, and no solve message is sent or replayed again
    assert validator.labs[LAB]["solved"] and validator.labs[LAB]["generation"] == 1
    assert validator.requests("POST", f"/v1/labs/{LAB}/reset") == []
    assert validator.requests("POST", "/v1/reset-all") == []
    assert env.solve_store.last_id() == feed_before
    assert [row["lab"] for row in env.solve_store.replay(ago(600))] == []


def test_clearing_one_lab_sticks_and_keeps_the_others(env, validator):
    validator.solve(LAB, at=ago(20))
    validator.solve(OTHER, at=ago(15))
    read_everything(env)
    assert status(env, LAB) == status(env, OTHER) == "solved"
    env.post("/progress/reset", {"lab_id": LAB})
    for _ in range(2):
        read_everything(env)
        assert status(env, LAB) != "solved"
        assert status(env, OTHER) == "solved"
    assert [row["lab"] for row in env.solve_store.replay(ago(600))] == [OTHER]


def test_a_solve_the_relay_has_not_seen_yet_does_not_come_back_either(env, validator):
    validator.solve(LAB, at=ago(5))
    env.post("/progress/reset")                          # cleared before the relay's next tick
    read_everything(env)
    assert status(env, LAB) != "solved"
    assert env.solve_store.after(0) == [] or all(row["kind"] != "solved" for row in env.solve_store.after(0))


def test_solving_again_after_a_reset_is_recorded(env, validator):
    validator.solve(LAB, at=ago(20))
    read_everything(env)
    env.post("/progress/reset")
    read_everything(env)
    assert status(env, LAB) != "solved"
    env.post(f"/labs/{LAB}/reset")                       # a new generation of the lab
    validator.solve(LAB)
    read_everything(env)
    assert status(env, LAB) == "solved"
    assert [(row["lab"], row["generation"]) for row in env.solve_store.replay(ago(600))] == [(LAB, 2)]


def test_a_lab_cleared_before_its_first_solve_records_that_solve(env, validator):
    env.post("/progress/reset")                          # nothing solved yet: generation 1
    env.post(f"/labs/{LAB}/launch")                       # relaunched, same generation
    validator.solve(LAB)
    read_everything(env)
    assert status(env, LAB) == "solved"
    env.post("/progress/reset", {"lab_id": LAB})
    read_everything(env)
    assert status(env, LAB) != "solved"
    env.post(f"/labs/{LAB}/reset")
    validator.solve(LAB)
    read_everything(env)
    assert status(env, LAB) == "solved"


def test_the_store_compares_generations(tmp_path):
    store = ProgressStore(tmp_path / "academy.db")
    assert store.mark_solved(LAB, "seen", ago(60), generation=3)
    store.reset_progress(LAB, {LAB: 3})
    assert not store.mark_solved(LAB, "seen", ago(1), generation=3)     # the cleared solve, whatever its time
    assert not store.mark_solved(LAB, "seen", ago(90), generation=2)
    assert store.mark_solved(LAB, "seen", ago(1), generation=4)
    store.reset_progress(None, {LAB: 4, OTHER: 0})
    assert not store.mark_solved(LAB, "seen", ago(1), generation=4)
    assert store.mark_solved(OTHER, "seen", ago(1), generation=1)


def test_without_a_generation_the_time_of_the_clear_decides(tmp_path):
    """The validator was unreachable when progress was cleared, so no generation is known: an earlier solve stays
    cleared and a later one is recorded."""
    store = ProgressStore(tmp_path / "academy.db")
    assert store.mark_solved(LAB, "seen", ago(60), generation=1)
    store.reset_progress(None)
    assert not store.mark_solved(LAB, "seen", ago(60), generation=1)
    assert not store.mark_solved(OTHER, "seen", ago(30))
    assert store.mark_solved(LAB, "seen", ago(-5), generation=2)


def test_a_validator_that_starts_its_numbering_again_does_not_lock_a_lab(env, validator):
    """The validator's data was removed (generations start at 1 again): a cleared generation ahead of the lab's
    current one belongs to the old numbering, so the time of the clear decides for it from then on."""
    for _ in range(3):
        env.post(f"/labs/{LAB}/reset")                   # generation 4
    validator.solve(LAB, at=ago(30))
    read_everything(env)
    env.post("/progress/reset")
    read_everything(env)
    assert status(env, LAB) != "solved"
    validator.labs[LAB].update(generation=1, solved=False, solved_at=None, last_reset_at=None)
    validator.solves.clear()
    validator.seq = 0
    read_everything(env)
    validator.solve(LAB, at=ago(-2))                     # a new solve, after the clear, in generation 1
    read_everything(env)
    assert status(env, LAB) == "solved"


def clear_between_the_check_and_the_write(monkeypatch, module, clear) -> threading.Thread:
    """The dashboard runs in two processes (gunicorn workers): the relay's timer in one, the learner's "Clear
    progress" in either. Runs `clear` from another thread, as that other process would, right after the next read of
    the cleared markers in `module`, and gives it time to finish unless the reader's transaction holds it back."""
    real = module.cleared_markers
    other = threading.Thread(target=clear)

    def markers_then_the_clear(db):
        markers = real(db)
        if other.ident is None:
            other.start()
            other.join(timeout=1.5)        # done at once, unless the reader holds the database for its write
        return markers

    monkeypatch.setattr(module, "cleared_markers", markers_then_the_clear)
    return other


def test_a_clear_from_the_other_process_between_the_relays_check_and_its_write_sticks(tmp_path, monkeypatch):
    """The cause of the end-to-end failure: the relay read the cleared markers (none for this solve yet), the clear
    committed in the other process, and the relay then wrote the solve it had already checked, into the row the clear
    had just deleted. Checking the markers and writing the solve must be one transaction."""
    path = tmp_path / "academy.db"
    relay, web = ProgressStore(path), ProgressStore(path)     # one per process: they share no thread lock
    assert relay.mark_solved(LAB, "seen", ago(5), generation=2)
    other = clear_between_the_check_and_the_write(monkeypatch, store_module, lambda: web.reset_progress(LAB, {LAB: 2}))
    relay.mark_solved(LAB, "seen", ago(5), generation=2)    # the relay's sync, with what the validator reports
    other.join(timeout=15)
    monkeypatch.undo()
    assert not other.is_alive(), "the clear never finished"
    assert web.is_cleared(LAB, 2, ago(5))
    assert relay.progress(LAB)["status"] != "solved", "the cleared solve came back"
    assert relay.mark_solved(LAB, "seen", ago(1), generation=3)     # a new generation still counts


def test_a_solve_message_checked_before_a_clear_is_not_sent_after_it(tmp_path, monkeypatch):
    """The same race in the solve feed: a solve the relay checked before the clear is not recorded (or sent to an open
    stream) after it."""
    path = tmp_path / "academy.db"
    feed, web = solve.SolveStore(path), ProgressStore(path)
    other = clear_between_the_check_and_the_write(monkeypatch, solve, lambda: web.reset_progress(LAB, {LAB: 2}))
    feed.record(LAB, 2, "Webhook loopback", ago(5), seq=7)
    if other.ident is None:              # the feed wrote without reading the markers: the clear comes just after
        other.start()
    other.join(timeout=15)
    monkeypatch.undo()
    assert not other.is_alive(), "the clear never finished"
    assert [row for row in feed.after(0) if row["kind"] == "solved" and not row.get("cleared")] == []
    assert feed.replay(ago(600)) == []
    # recorded just before the clear, not yet sent: an open stream leaves it out once the clear is made
    assert feed.record(OTHER, 1, "Preview rebinding", ago(3), seq=8)
    web.reset_progress(OTHER, {OTHER: 1})
    assert [row for row in feed.after(0) if row["kind"] == "solved" and not row.get("cleared")] == []
    assert feed.record(LAB, 3, "Webhook loopback", ago(1), seq=9)   # a new generation still counts
    assert [(row["lab"], row["generation"]) for row in feed.after(0) if not row.get("cleared")] == [(LAB, 3)]
