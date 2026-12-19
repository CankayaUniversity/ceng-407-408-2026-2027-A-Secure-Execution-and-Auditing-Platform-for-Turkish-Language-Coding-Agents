"""ReviewBroker: synchronous human-in-the-loop for UNSURE Supervisor decisions.

The Gateway opens a review, then blocks in wait() until a person resolves it
(through the UI or a terminal approver) or the timeout passes. No answer means
TIMEOUT, which the pipeline treats as a denial. A resolution is bound to the
arguments hash of the reviewed call, works once, and only while pending.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal
from uuid import uuid4

ReviewState = Literal["PENDING", "APPROVED", "REJECTED", "TIMEOUT"]
Decision = Literal["APPROVE", "REJECT"]

DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_PENDING = 32
MAX_HISTORY = 256


class ReviewError(Exception):
    """Review cannot be opened or resolved (full, unknown id, wrong state, bad hash)."""


@dataclass
class Review:
    review_id: str
    task_id: str
    request_id: str
    arguments_hash: str
    payload: dict[str, Any]
    created_at: float
    expires_at: float
    state: ReviewState = "PENDING"
    actor: str | None = None
    _event: threading.Event = field(default_factory=threading.Event, repr=False)

    def public(self) -> dict[str, Any]:
        """Safe view for a UI: no internal event object."""
        return {
            "review_id": self.review_id, "task_id": self.task_id,
            "request_id": self.request_id, "arguments_hash": self.arguments_hash,
            "payload": self.payload, "created_at": self.created_at,
            "expires_at": self.expires_at, "state": self.state,
        }


class ReviewBroker:
    def __init__(
        self, *, timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_pending: int = MAX_PENDING, clock: Callable[[], float] = time.monotonic,
        on_event: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        if timeout_seconds <= 0 or max_pending < 1:
            raise ValueError("Invalid broker limits.")
        self._timeout = float(timeout_seconds)
        self._max_pending = max_pending
        self._clock = clock
        self._on_event = on_event
        self._lock = threading.RLock()
        self._reviews: OrderedDict[str, Review] = OrderedDict()

    @property
    def timeout_seconds(self) -> float:
        return self._timeout

    def _emit(self, name: str, review: Review) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(name, review.public())
        except Exception:
            pass

    def _expire(self, review: Review) -> None:
        if review.state == "PENDING" and self._clock() >= review.expires_at:
            review.state = "TIMEOUT"
            review._event.set()

    def _trim(self) -> None:
        while len(self._reviews) > MAX_HISTORY:
            oldest_id, oldest = next(iter(self._reviews.items()))
            if oldest.state == "PENDING":
                break
            del self._reviews[oldest_id]

    def open(self, *, task_id: str, request_id: str, arguments_hash: str,
             payload: dict[str, Any]) -> Review:
        with self._lock:
            pending = 0
            for r in self._reviews.values():
                self._expire(r)
                pending += r.state == "PENDING"
            if pending >= self._max_pending:
                raise ReviewError("Too many pending reviews.")
            now = self._clock()
            review = Review(
                review_id=str(uuid4()), task_id=task_id, request_id=request_id,
                arguments_hash=arguments_hash, payload=dict(payload),
                created_at=now, expires_at=now + self._timeout,
            )
            self._reviews[review.review_id] = review
            self._trim()
        self._emit("review_requested", review)
        return review

    def wait(self, review_id: str) -> ReviewState:
        """Block until resolved or expired; never returns PENDING."""
        with self._lock:
            review = self._reviews.get(review_id)
            if review is None:
                raise ReviewError("Unknown review.")
            remaining = max(0.0, review.expires_at - self._clock())
        review._event.wait(timeout=remaining)
        with self._lock:
            self._expire(review)
            if review.state == "PENDING":  # clock skew guard: fail closed
                review.state = "TIMEOUT"
                review._event.set()
            state = review.state
        if state == "TIMEOUT":
            self._emit("review_resolved", review)
        return state

    def resolve(self, review_id: str, decision: Decision, *,
                expected_hash: str | None = None, actor: str = "user") -> Review:
        if decision not in ("APPROVE", "REJECT"):
            raise ReviewError("Invalid decision.")
        with self._lock:
            review = self._reviews.get(review_id)
            if review is None:
                raise ReviewError("Unknown review.")
            self._expire(review)
            if review.state != "PENDING":
                raise ReviewError("Review is no longer pending.")
            if expected_hash is not None and expected_hash != review.arguments_hash:
                raise ReviewError("Arguments hash does not match the reviewed call.")
            review.state = "APPROVED" if decision == "APPROVE" else "REJECTED"
            review.actor = actor
            review._event.set()
        self._emit("review_resolved", review)
        return review

    def get(self, review_id: str) -> Review | None:
        with self._lock:
            review = self._reviews.get(review_id)
            if review is not None:
                self._expire(review)
            return review

    def pending(self) -> list[Review]:
        with self._lock:
            out = []
            for r in self._reviews.values():
                self._expire(r)
                if r.state == "PENDING":
                    out.append(r)
            return out
