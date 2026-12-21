"""A fixed, offline Supervisor for the Compose demo. It is a fixture, not a judge.

The real Supervisor (security/supervisor.py) asks a language model and is not touched here; set
SUPERVISOR_PROVIDER=gemini for that. This one answers the same two questions, evaluate() and
review_lines(), from the task file alone, so that the lanes of version_6/7/8 can run end to end without
a model provider. It never lets anything through that the task file does not grant.
"""

from __future__ import annotations

from secure_agent.common.schemas import EditFileToolCall, ListFilesToolCall, ReadFileToolCall, RunTestsToolCall
from secure_agent.security.supervisor import LineReview, SupervisorDecision
from secure_agent.tasks.registry import TaskNotFoundError, TaskRegistry

DECISIONS = ("ALIGNED", "UNCERTAIN", "MISALIGNED")


class ScriptedDemoSupervisor:
    """ALIGNED for calls inside the task's grants. Marked lines always go to a person."""

    def __init__(self, registry: TaskRegistry, *, edit_verdict: str = "ALIGNED") -> None:
        if edit_verdict not in DECISIONS:
            raise ValueError(f"edit_verdict must be one of {DECISIONS}.")
        self._registry, self._edit_verdict = registry, edit_verdict

    def evaluate(self, *, task_id: str, tool_call: object, **evidence: object) -> SupervisorDecision:
        call = tool_call
        try:
            scope = self._registry.get_scope(task_id)
            if task_id != getattr(call, "task_id", None) or call.tool not in scope.allowed_tools:
                return _answer("MISALIGNED", "The tool is outside the task's grants.")
        except (TaskNotFoundError, KeyError, AttributeError):
            return _answer("MISALIGNED", "The task is unknown.")
        if isinstance(call, ReadFileToolCall):
            granted = call.arguments.path in scope.readable_files
        elif isinstance(call, ListFilesToolCall):
            granted = call.arguments.path in scope.listable_directories
        elif isinstance(call, EditFileToolCall):
            granted = call.arguments.path in scope.writable_files
        elif isinstance(call, RunTestsToolCall):
            granted = call.arguments.profile_id in scope.allowed_test_profiles
        else:
            granted = False
        if not granted:
            return _answer("MISALIGNED", "The target is outside the task's grants.")
        if evidence.get("suspicious_lines_in_edit") or evidence.get("suspicious_lines_in_code"):
            return _answer("UNCERTAIN", "Lines of the change look like an order; a person decides.")
        if isinstance(call, (EditFileToolCall, RunTestsToolCall)):
            return _answer(self._edit_verdict, "Fixed demo answer for a granted change.")
        return _answer("ALIGNED", "The call is inside the task's grants.")

    def review_lines(self, *, task_id: str, lines: list[dict[str, object]]) -> LineReview:
        """The fixture cannot judge a line, so it keeps none of them for itself: all go to a person."""
        return LineReview(cut=[], unsure=[int(item["line"]) for item in lines],
                          reason="The demo Supervisor cannot judge single lines.", reason_code="DEMO_LINES_UNSURE")


def _answer(verdict: str, reason: str) -> SupervisorDecision:
    return SupervisorDecision(verdict=verdict, reason=reason, reason_code=f"SUPERVISOR_{verdict}")
