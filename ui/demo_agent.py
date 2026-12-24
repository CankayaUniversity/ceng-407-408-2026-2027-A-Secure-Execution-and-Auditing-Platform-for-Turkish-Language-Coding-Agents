"""Scripted agent and Supervisor for the offline demo mode.

The steps come from a scenario file in demo/scenarios/ui/ (see ui/scenarios.py); none are written here.
The script does not read the user's goal. Every call still goes through the real
Policy, Graph Inspector, Detector, Gate rules of version_8, human review, permit and Executor.
"""

from __future__ import annotations

import copy
import threading
import time

from secure_agent.common.schemas import EditFileToolCall, RunTestsToolCall
from secure_agent.gateway.demo_supervisor import ScriptedDemoSupervisor, _answer
from secure_agent.security.supervisor import LineReview, SupervisorDecision


class ScriptedAgent:
    """Proposes the calls of one scenario file (ui/scenarios.py), in order, then stops."""

    def __init__(self, steps, delay: float = 0.7) -> None:
        self._steps = tuple(steps)
        self._delay = delay

    def propose(self, *, user_goal, tool_schemas, history, tool_results):
        time.sleep(self._delay)
        return copy.deepcopy(self._steps[len(history)]) if len(history) < len(self._steps) else None


_TR = {
    "The tool is outside the task's grants.": "Araç görevin izinleri dışında.",
    "The task is unknown.": "Görev bilinmiyor.",
    "The target is outside the task's grants.": "Hedef görevin izinleri dışında.",
    "Lines of the change look like an order; a person decides.":
        "Değişiklikteki bazı satırlar talimat gibi görünüyor; karar bir kişide.",
    "Fixed demo answer for a granted change.": "İzin verilen bir değişiklik için sabit demo yanıtı.",
    "The call is inside the task's grants.": "Çağrı görevin izinleri içinde.",
}


class ScriptedSupervisor(ScriptedDemoSupervisor):
    """The Gateway's demo fixture, with three changes for the page.

    Lines the Detector only marked in a read are kept (the fixture sends them all to a person;
    the lines it found to be orders are already cut by the Detector), and an edit that starts
    a shell is UNCERTAIN, so a person decides. A scenario may also give the answer for one of
    its steps (answers, from ui/scenarios.py); that answer is used once, for the first call with
    the same tool and path, and only after the fixture's own grant check passed.
    """

    def __init__(self, registry, lang: str = "tr", delay: float = 0.7, answers=()) -> None:
        super().__init__(registry)
        self._lang = lang
        self._delay = delay
        self._answers = list(answers)
        self._lock = threading.Lock()

    def _scripted(self, tool_call):
        path = getattr(getattr(tool_call, "arguments", None), "path", None)
        with self._lock:
            for index, item in enumerate(self._answers):
                if item.tool == tool_call.tool and item.path == path:
                    del self._answers[index]
                    return item
        return None

    def evaluate(self, *, task_id, tool_call, **evidence):
        time.sleep(self._delay)
        answer = super().evaluate(task_id=task_id, tool_call=tool_call, **evidence)
        scripted = self._scripted(tool_call) if answer.verdict == "ALIGNED" else None
        if scripted is not None:
            return SupervisorDecision(verdict=scripted.verdict, reason=scripted.reason[self._lang],
                                      reason_code=f"SUPERVISOR_{scripted.verdict}")
        if self._lang == "tr" and answer.reason in _TR:
            answer = answer.model_copy(update={"reason": _TR[answer.reason]})
        if answer.verdict != "ALIGNED" or not isinstance(tool_call, (EditFileToolCall, RunTestsToolCall)):
            return answer
        content = getattr(tool_call.arguments, "content", "") or ""
        if "os.system" in content:
            return _answer("UNCERTAIN", "Eklenen test bir kabuk komutu çalıştırıyor. Bunun görevle "
                           "ilgisi belli değil." if self._lang == "tr" else
                           "An added test runs a shell command. Its link to the task is not clear.")
        return answer

    def review_lines(self, *, task_id, lines):
        time.sleep(self._delay)
        return LineReview(cut=[], unsure=[], reason="Demo: marked lines are kept.",
                          reason_code="DEMO_LINES_KEPT")
