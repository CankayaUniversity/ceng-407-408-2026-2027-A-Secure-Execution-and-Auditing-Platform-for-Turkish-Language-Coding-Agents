"""Context Builder: what the Supervisor knows about each task's files.

Keeps, per task, the text the agent last SAW for each file (a delivered READ
result or its own EDIT) and the files the agent itself wrote. The Code Judge uses
the first as "old content" for a diff and the second as the code a TEST run would
execute. Memory only, bounded; losing state never grants anything because missing
context leads to UNSURE / human review, not to ALLOW.
"""

from __future__ import annotations

from threading import RLock

MAX_FILES_PER_TASK = 64
MAX_BYTES_PER_TASK = 1_048_576
MAX_TASKS = 256


class TaskContextStore:
    def __init__(self) -> None:
        self._lock = RLock()
        self._seen: dict[str, dict[str, str]] = {}
        self._edited: dict[str, dict[str, str]] = {}
        self._overflow: set[str] = set()

    def _size(self, task_id: str) -> int:
        return sum(len(t.encode("utf-8")) for t in self._seen.get(task_id, {}).values()) + sum(
            len(t.encode("utf-8")) for t in self._edited.get(task_id, {}).values()
        )

    def _trim_tasks(self) -> None:
        while len(self._seen) > MAX_TASKS:
            oldest = next(iter(self._seen))
            self._seen.pop(oldest, None)
            self._edited.pop(oldest, None)
            self._overflow.discard(oldest)

    def _remember(self, task_id: str, path: str, text: str, *, edited: bool) -> None:
        with self._lock:
            seen = self._seen.setdefault(task_id, {})
            seen.pop(path, None)
            seen[path] = text
            if edited:
                files = self._edited.setdefault(task_id, {})
                files.pop(path, None)
                files[path] = text
            # Over the limits: drop the oldest merely-read files first.
            while (len(seen) > MAX_FILES_PER_TASK or self._size(task_id) > MAX_BYTES_PER_TASK):
                droppable = [p for p in seen if p not in self._edited.get(task_id, {})]
                if droppable:
                    seen.pop(droppable[0], None)
                    continue
                # Only edited files left: forget the oldest one and remember that.
                edited_files = self._edited.get(task_id, {})
                if not edited_files:
                    break
                oldest = next(iter(edited_files))
                edited_files.pop(oldest, None)
                seen.pop(oldest, None)
                self._overflow.add(task_id)
            self._trim_tasks()

    def record_read(self, task_id: str, path: str, text: str) -> None:
        self._remember(task_id, path, text, edited=False)

    def record_edit(self, task_id: str, path: str, content: str) -> None:
        self._remember(task_id, path, content, edited=True)

    def last_seen(self, task_id: str, path: str) -> str | None:
        with self._lock:
            return self._seen.get(task_id, {}).get(path)

    def edited_files(self, task_id: str) -> dict[str, str]:
        with self._lock:
            return dict(self._edited.get(task_id, {}))

    def overflowed(self, task_id: str) -> bool:
        with self._lock:
            return task_id in self._overflow
