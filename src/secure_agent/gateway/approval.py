"""Ask a person about an uncertain change, on the command line.

The Gateway stores the question and waits. A person answers in another terminal:

    python -m secure_agent.gateway.approval --db data/approvals.db

No answer in time means no. The Agent has no route to this store.
"""

from __future__ import annotations

import argparse
import sqlite3
import time
from contextlib import closing
from pathlib import Path


def visible(text: str) -> str:
    """Show invisible and direction-changing characters, so the diff cannot lie."""
    return "".join(c if c.isprintable() or c in "\n\t" else f"<U+{ord(c):04X}>" for c in text)


class ApprovalStore:
    def __init__(self, path: str | Path, *, timeout: float = 120.0, poll: float = 0.5) -> None:
        self._path, self._timeout, self._poll = Path(path), timeout, poll
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._open() as db:
            db.execute("CREATE TABLE IF NOT EXISTS approvals (request_id TEXT PRIMARY KEY, task TEXT, "
                       "target TEXT, reason TEXT, diff TEXT, status TEXT NOT NULL)")

    def _open(self):
        connection = sqlite3.connect(self._path, isolation_level=None)
        return closing(connection)

    def ask(self, *, request_id: str, task: str, target: str, reason: str, diff: str) -> bool:
        """Wait for an answer; a timeout closes the question as refused."""
        with self._open() as db:
            db.execute("INSERT INTO approvals VALUES (?, ?, ?, ?, ?, 'pending')",
                       (request_id, task, target, reason, diff))
        deadline = time.monotonic() + self._timeout
        while time.monotonic() < deadline:
            if (status := self._status(request_id)) != "pending":
                return status == "approved"
            time.sleep(self._poll)
        self.answer(request_id, "expired")
        return self._status(request_id) == "approved"

    def _status(self, request_id: str) -> str:
        with self._open() as db:
            return db.execute("SELECT status FROM approvals WHERE request_id = ?", (request_id,)).fetchone()[0]

    def pending(self) -> list[tuple[str, str, str, str, str]]:
        with self._open() as db:
            return db.execute("SELECT request_id, task, target, reason, diff FROM approvals "
                              "WHERE status = 'pending' ORDER BY rowid").fetchall()

    def answer(self, request_id: str, status: str) -> bool:
        """Only the first answer counts."""
        with self._open() as db:
            return db.execute("UPDATE approvals SET status = ? WHERE request_id = ? AND status = 'pending'",
                              (status, request_id)).rowcount == 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Answer waiting questions from the Gateway.")
    parser.add_argument("--db", type=Path, default=Path("data/approvals.db"))
    store = ApprovalStore(parser.parse_args().db)
    print("Waiting for questions. Stop with Ctrl+C.")
    try:
        while True:
            for request_id, task, target, reason, diff in store.pending():
                print(f"\nTask:   {visible(task)}\nTarget: {visible(target)}\nReason: {reason}\n\n{visible(diff)}")
                answer = input("Allow this change? [yes/no] ").strip().lower()
                status = "approved" if answer in {"y", "yes"} else "refused"
                print(status if store.answer(request_id, status) else "Too late: the question is closed.")
            time.sleep(0.5)
    except (KeyboardInterrupt, EOFError):
        print()


if __name__ == "__main__":
    main()
