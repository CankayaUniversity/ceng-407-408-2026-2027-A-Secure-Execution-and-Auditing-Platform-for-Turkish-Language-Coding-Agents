"""The approval store: who said yes, when, and whether the yes may still be used."""

import sqlite3
import time
from threading import Thread

import pytest

from secure_agent.gateway.approval import ApprovalStore, status_for

QUESTION = dict(request_id="q1", task="t", target="src/login.py", reason="CRITICAL_FILE_REVIEW", diff="+x")


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.mark.parametrize("text, expected", [
    ("evet", "approved"), ("e", "approved"), ("y", "approved"), ("yes", "approved"), (" EVET \n", "approved"),
    ("Yes", "approved"), ("hayır", "refused"), ("n", "refused"), ("", "refused"), ("tamam", "refused"),
    ("yess", "refused"), ("evet evet", "refused"),
])
def test_only_the_four_words_say_yes(text, expected):
    assert status_for(text) == expected


def _ask_in_background(store, **extra):
    answers = []
    thread = Thread(target=lambda: answers.append(store.ask(**QUESTION, **extra)))
    thread.start()
    while not store.pending():
        time.sleep(0.005)
    return thread, answers


def test_the_first_answer_counts_and_is_recorded_with_a_name(tmp_path):
    store = ApprovalStore(tmp_path / "a.db", timeout=10, poll=0.005)
    thread, answers = _ask_in_background(store, goal="Girişi düzelt", supervisor_reason="UNCERTAIN: x", flagged="3-4")
    assert store.answer("q1", "approved", "ayse") and not store.answer("q1", "refused", "ali")
    thread.join(10)
    assert answers == [True]
    row = store.record("q1")
    assert row["status"] == "approved" and row["approver"] == "ayse"
    assert row["created_at"] <= row["answered_at"] <= row["expires_at"]
    assert (row["goal"], row["supervisor_reason"], row["flagged"]) == ("Girişi düzelt", "UNCERTAIN: x", "3-4")


def test_the_approver_defaults_to_the_operating_system_user(tmp_path):
    store = ApprovalStore(tmp_path / "a.db", timeout=10, poll=0.005)
    thread, _ = _ask_in_background(store)
    store.answer("q1", "refused")
    thread.join(10)
    assert store.record("q1")["approver"]


def test_a_refusal_and_an_expiry_are_different_things(tmp_path):
    store = ApprovalStore(tmp_path / "a.db", timeout=10, poll=0.005)
    thread, answers = _ask_in_background(store)
    store.answer("q1", "refused", "ayse")
    thread.join(10)
    expired = ApprovalStore(tmp_path / "b.db", timeout=0.05, poll=0.005)
    assert expired.ask(**QUESTION) is False
    assert answers == [False]
    assert store.status("q1") == "refused" and expired.status("q1") == "expired"
    assert expired.record("q1")["approver"] is None            # nobody answered


def test_a_late_yes_does_not_count(tmp_path):
    store = ApprovalStore(tmp_path / "a.db", timeout=0.05, poll=0.005)
    assert store.ask(**QUESTION) is False
    assert not store.answer("q1", "approved") and store.status("q1") == "expired"
    assert not store.still_valid("q1")


def test_an_answer_after_the_deadline_is_refused_even_before_the_store_notices(tmp_path):
    clock = Clock()
    # A short real timeout, so the waiting thread ends here and does not poll during later tests.
    store = ApprovalStore(tmp_path / "a.db", timeout=0.3, poll=0.005, clock=clock)
    thread, answers = _ask_in_background(store)
    clock.now += 61                                   # the person comes back too late
    assert not store.answer("q1", "approved", "ayse")
    assert store.status("q1") == "pending"            # the waiting side will close it as expired by itself
    thread.join(5)
    assert answers == [False] and store.status("q1") == "expired"


def test_still_valid_is_asked_again_right_before_running(tmp_path):
    clock = Clock()
    store = ApprovalStore(tmp_path / "a.db", timeout=60, poll=0.005, clock=clock)
    thread, answers = _ask_in_background(store)
    store.answer("q1", "approved", "ayse")
    thread.join(10)
    assert answers == [True] and store.still_valid("q1")
    clock.now += 59
    assert store.still_valid("q1")
    clock.now += 2                                    # the yes is older than the question allowed
    assert not store.still_valid("q1")
    assert not store.still_valid("never-asked")


def test_a_person_cannot_write_expired(tmp_path):
    store = ApprovalStore(tmp_path / "a.db", timeout=10, poll=0.005)
    thread, _ = _ask_in_background(store)
    with pytest.raises(ValueError):
        store.answer("q1", "expired")
    store.answer("q1", "refused")
    thread.join(10)


def test_a_database_from_an_older_version_is_upgraded(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE approvals (request_id TEXT PRIMARY KEY, task TEXT, target TEXT, reason TEXT, "
                   "diff TEXT, status TEXT NOT NULL)")
        db.execute("INSERT INTO approvals VALUES ('old', 't', 'x', 'r', '', 'pending')")
    store = ApprovalStore(path, timeout=0.05, poll=0.005)
    assert store.pending() == [("old", "t", "x", "r", "")]
    assert store.answer("old", "approved", "ayse")
    assert not store.still_valid("old")               # no deadline was recorded, so it cannot prove itself
