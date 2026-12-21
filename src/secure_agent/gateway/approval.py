"""Ask a person about an uncertain change, on the command line.

The Gateway stores the question and waits. A person answers in another terminal:

    python -m secure_agent.gateway.approval --db data/approvals.db

No answer in time means no, and "no answer" is not the same as "no": a question that ran out of time is
`expired`, one that a person turned down is `refused`. The Agent has no route to this store.
"""

from __future__ import annotations

import argparse
import getpass
import sqlite3
import time
from contextlib import closing
from pathlib import Path

YES = frozenset({"evet", "e", "y", "yes"})
STATUSES = ("pending", "approved", "refused", "expired")
_COLUMNS = {"created_at": "REAL", "answered_at": "REAL", "expires_at": "REAL", "approver": "TEXT",
            "goal": "TEXT", "supervisor_reason": "TEXT", "flagged": "TEXT"}


def visible(text: str) -> str:
    """Show invisible and direction-changing characters, so the diff cannot lie."""
    return "".join(c if c.isprintable() or c in "\n\t" else f"<U+{ord(c):04X}>" for c in text)


def status_for(text: str) -> str:
    """'evet', 'e', 'y' and 'yes' say yes. Everything else, an empty line included, says no."""
    return "approved" if text.strip().lower() in YES else "refused"


class ApprovalStore:
    def __init__(self, path: str | Path, *, timeout: float = 120.0, poll: float = 0.5, clock=time.time) -> None:
        self._path, self._timeout, self._poll, self._clock = Path(path), timeout, poll, clock
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._open() as db:
            db.execute("CREATE TABLE IF NOT EXISTS approvals (request_id TEXT PRIMARY KEY, task TEXT, "
                       "target TEXT, reason TEXT, diff TEXT, status TEXT NOT NULL)")
            have = {row[1] for row in db.execute("PRAGMA table_info(approvals)")}
            for name, kind in _COLUMNS.items():           # a database from an older version gets the new columns
                if name not in have:
                    db.execute(f"ALTER TABLE approvals ADD COLUMN {name} {kind}")

    def _open(self):
        connection = sqlite3.connect(self._path, isolation_level=None)
        return closing(connection)

    def ask(self, *, request_id: str, task: str, target: str, reason: str, diff: str,
            goal: str = "", supervisor_reason: str = "", flagged: str = "") -> bool:
        """Wait for an answer. A timeout closes the question as expired, which is a no."""
        now = self._clock()
        with self._open() as db:
            db.execute("INSERT INTO approvals (request_id, task, target, reason, diff, status, created_at, "
                       "expires_at, goal, supervisor_reason, flagged) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)",
                       (request_id, task, target, reason, diff, now, now + self._timeout, goal,
                        supervisor_reason, flagged))
        deadline = time.monotonic() + self._timeout
        while time.monotonic() < deadline:
            if (status := self._status(request_id)) != "pending":
                return status == "approved" and self.still_valid(request_id)
            time.sleep(self._poll)
        self._close(request_id, "expired")
        return self.still_valid(request_id)

    def _status(self, request_id: str) -> str:
        with self._open() as db:
            return db.execute("SELECT status FROM approvals WHERE request_id = ?", (request_id,)).fetchone()[0]

    def status(self, request_id: str) -> str | None:
        with self._open() as db:
            row = db.execute("SELECT status FROM approvals WHERE request_id = ?", (request_id,)).fetchone()
        return row[0] if row else None

    def still_valid(self, request_id: str) -> bool:
        """True only for an approved record that was answered before its time ran out. Ask again right
        before running the change: nothing a person said minutes ago may be used later than it was meant for."""
        with self._open() as db:
            row = db.execute("SELECT status, answered_at, expires_at FROM approvals WHERE request_id = ?",
                             (request_id,)).fetchone()
        if row is None or row[0] != "approved":
            return False
        status, answered_at, expires_at = row
        return answered_at is not None and expires_at is not None and answered_at <= expires_at \
            and self._clock() <= expires_at

    def pending(self) -> list[tuple[str, str, str, str, str]]:
        return [row[:5] for row in self.pending_details()]

    def pending_details(self) -> list[tuple[str, str, str, str, str, str, str, str]]:
        """request_id, task, target, reason, diff, goal, supervisor_reason, flagged."""
        with self._open() as db:
            return db.execute("SELECT request_id, task, target, reason, diff, COALESCE(goal, ''), "
                              "COALESCE(supervisor_reason, ''), COALESCE(flagged, '') FROM approvals "
                              "WHERE status = 'pending' ORDER BY rowid").fetchall()

    def answer(self, request_id: str, status: str, approver: str | None = None) -> bool:
        """Only the first answer counts, and an answer after the deadline counts for nothing."""
        if status not in {"approved", "refused"}:
            raise ValueError("A person can only approve or refuse; expiry is the store's own doing.")
        now = self._clock()
        with self._open() as db:
            return db.execute("UPDATE approvals SET status = ?, answered_at = ?, approver = ? "
                              "WHERE request_id = ? AND status = 'pending' AND (expires_at IS NULL OR expires_at >= ?)",
                              (status, now, approver or _operating_system_user(), request_id, now)).rowcount == 1

    def _close(self, request_id: str, status: str) -> bool:
        with self._open() as db:
            return db.execute("UPDATE approvals SET status = ?, answered_at = ? WHERE request_id = ? "
                              "AND status = 'pending'", (status, self._clock(), request_id)).rowcount == 1

    def record(self, request_id: str) -> dict[str, object] | None:
        """The whole row, for audit and tests."""
        with self._open() as db:
            cursor = db.execute("SELECT * FROM approvals WHERE request_id = ?", (request_id,))
            row = cursor.fetchone()
            return dict(zip([c[0] for c in cursor.description], row)) if row else None


def _operating_system_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def main() -> None:
    parser = argparse.ArgumentParser(description="Answer waiting questions from the Gateway.")
    parser.add_argument("--db", type=Path, default=Path("data/approvals.db"))
    parser.add_argument("--name", default=None, help="Who is answering. Default: the operating system user.")
    arguments = parser.parse_args()
    store = ApprovalStore(arguments.db)
    print("Waiting for questions. Stop with Ctrl+C.")
    try:
        while True:
            for request_id, task, target, reason, diff, goal, why, flagged in store.pending_details():
                print(f"\nTask:   {visible(task)}\nGoal:   {visible(goal)}\nTarget: {visible(target)}\n"
                      f"Reason: {reason}\nSupervisor: {visible(why)}")
                if flagged:
                    print(f"Flagged lines: {visible(flagged)}")
                print(f"\n{visible(diff)}")
                status = status_for(input("Allow this change? [evet/yes] "))
                done = store.answer(request_id, status, arguments.name)
                print(status if done else "Too late: the question is closed.")
            time.sleep(0.5)
    except (KeyboardInterrupt, EOFError):
        print()


if __name__ == "__main__":
    main()
