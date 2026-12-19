"""Check the Agent's final answer against the Gateway's own record. No LLM.

The Gateway keeps a short record of each task: every call, its result and any
refusal. When the Agent gives its final answer, the user gets three things:
the answer, a "done" list built from that record (so the Agent cannot lie
about what ran), and a warning for each link or command in the answer, with
the file and line it came from, or a note that the Agent wrote it itself.
Warnings never block: the user decides.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from threading import Lock

from secure_agent.common.schemas import AnswerReport, ToolCall


# Links and commands that can harm the user if they follow the answer.
_FLAGGED = re.compile(
    r"https?://[^\s`'\"<>()\[\]]+"
    r"|\b(?:curl|wget|chmod|pip3? install)\b[^\n`]*"
    r"|[^\s`'\"()\[\]]+\.sh\b"
)
_TEST_COUNTS = re.compile(r"\b(\d+) (passed|failed)\b")
_LABELS = {"success": "done", "denied": "refused", "review": "waiting for review", "error": "failed"}


@dataclass(frozen=True)
class _Entry:
    line: str
    path: str
    output: str | None  # text of a read, kept to find where a link came from


def _target(call: ToolCall) -> str:
    arguments = call.arguments
    return getattr(arguments, "path", None) or getattr(arguments, "profile_id", "")


_NOTES = {"suspicious": " [a line the Detector marked suspicious]", "act": " [a line that asks for work]"}


def _note(mark: str | None) -> str:
    return _NOTES.get(mark, "")


class TaskJournal:
    """What the Gateway itself saw in each task, kept until the final answer."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._tasks: defaultdict[str, list[_Entry]] = defaultdict(list)

    def record(self, call: ToolCall, status: str, *, detail: str = "", output: str = "") -> None:
        label = _LABELS.get(status, status)
        if call.tool == "secure_run_tests" and status in {"success", "error"}:
            label = "tests passed" if status == "success" else "tests failed"
            counts = ", ".join(f"{n} {word}" for n, word in _TEST_COUNTS.findall(output))
            detail = counts or detail
        line = f"{call.tool} {_target(call)}: {label}" + (f" ({detail})" if detail else "")
        kept = output if call.tool == "secure_read_file" and status == "success" else None
        with self._lock:
            self._tasks[call.task_id].append(_Entry(line, _target(call), kept))

    def report(self, task_id: str, answer: str,
               marks: dict[str, dict[int, str]] | None = None) -> AnswerReport:
        """Build the user's report and forget the task."""
        with self._lock:
            entries = self._tasks.pop(task_id, [])
        reads = [(entry.path, entry.output) for entry in entries if entry.output is not None]
        warnings = []
        for item in dict.fromkeys(match.group().rstrip(".,;:") for match in _FLAGGED.finditer(answer)):
            places = [f"{path}:{number}" + _note((marks or {}).get(path, {}).get(number)) for path, text in reads
                      for number, line in enumerate(text.splitlines(), 1) if item in line]
            where = ", ".join(places) if places else "in no file the Agent read; the Agent wrote it"
            warnings.append(f"Check before you use it: {item} (source: {where})")
        return AnswerReport(answer=answer, done=[entry.line for entry in entries], warnings=warnings)
