import threading

import pytest

from secure_agent.security.human_review import ReviewBroker, ReviewError


def _open(b, h="h1"):
    return b.open(task_id="t", request_id="r", arguments_hash=h, payload={"a": 1})


def test_approve_unblocks_wait():
    b = ReviewBroker(timeout_seconds=5)
    r = _open(b)
    threading.Timer(0.05, lambda: b.resolve(r.review_id, "APPROVE", expected_hash="h1")).start()
    assert b.wait(r.review_id) == "APPROVED"
    assert b.pending() == []


def test_reject():
    b = ReviewBroker(timeout_seconds=5)
    r = _open(b)
    b.resolve(r.review_id, "REJECT")
    assert b.wait(r.review_id) == "REJECTED"


def test_timeout_fails_closed():
    b = ReviewBroker(timeout_seconds=0.05)
    r = _open(b)
    assert b.wait(r.review_id) == "TIMEOUT"
    with pytest.raises(ReviewError):
        b.resolve(r.review_id, "APPROVE")


def test_double_resolve_rejected():
    b = ReviewBroker(timeout_seconds=5)
    r = _open(b)
    b.resolve(r.review_id, "APPROVE")
    with pytest.raises(ReviewError):
        b.resolve(r.review_id, "APPROVE")
    assert b.get(r.review_id).state == "APPROVED"


def test_wrong_hash_does_not_resolve():
    b = ReviewBroker(timeout_seconds=5)
    r = _open(b)
    with pytest.raises(ReviewError):
        b.resolve(r.review_id, "APPROVE", expected_hash="other")
    assert b.get(r.review_id).state == "PENDING"


def test_unknown_and_bad_decision():
    b = ReviewBroker(timeout_seconds=5)
    with pytest.raises(ReviewError):
        b.resolve("x", "APPROVE")
    with pytest.raises(ReviewError):
        b.wait("x")
    r = _open(b)
    with pytest.raises(ReviewError):
        b.resolve(r.review_id, "MAYBE")


def test_pending_limit():
    b = ReviewBroker(timeout_seconds=5, max_pending=1)
    _open(b)
    with pytest.raises(ReviewError):
        _open(b)


def test_events_and_callback_errors_swallowed():
    seen = []

    def cb(name, data):
        seen.append(name)
        raise RuntimeError("ui down")

    b = ReviewBroker(timeout_seconds=5, on_event=cb)
    r = _open(b)
    b.resolve(r.review_id, "APPROVE")
    assert seen == ["review_requested", "review_resolved"]
