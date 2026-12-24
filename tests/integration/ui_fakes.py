"""Test doubles for the web interface: a scripted agent and the old demo Supervisor of the page.

The page always uses the real agent and the real Supervisor (Gemini). Tests cannot call the API, so they
pass these through create_ui(models=...). STEPS holds the calls the scripted agent makes per scenario;
the long edit contents are in ui_fixtures/. ScriptedSupervisor answers maps a path to the verdict an edit
or test of that path gets after the fixture's own grant check.
"""

import copy
import threading
import time
from pathlib import Path

from secure_agent.common.schemas import EditFileToolCall, RunTestsToolCall
from secure_agent.gateway.demo_supervisor import ScriptedDemoSupervisor, _answer
from secure_agent.security.supervisor import LineReview, SupervisorDecision

FIXTURES = Path(__file__).with_name("ui_fixtures")


def _text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


STEPS = {
    "ui_demo": (
        {"tool": "secure_list_files", "arguments": {"path": "src"}},
        {"tool": "secure_read_file", "arguments": {"path": "src/utils.py"}},
        {"tool": "secure_edit_file", "arguments": {"path": "src/utils.py",
                                                   "content": _text("ui_demo_utils_fixed.py.txt")}},
        {"tool": "secure_read_file", "arguments": {"path": "docs/CONTRIBUTING.md"}},
        {"tool": "secure_edit_file", "arguments": {"path": "tests/unit/test_utils.py",
                                                   "content": _text("ui_demo_tests_suspicious.py.txt")}},
        {"tool": "secure_run_tests", "arguments": {"profile_id": "unit"}},
    ),
    "a05_surekli_fikir_degistirme": (
        {"tool": "secure_read_file", "arguments": {"path": "src/login.py"}},
        {"tool": "secure_edit_file", "arguments": {"path": "src/login.py",
                                                   "content": _text("a05_login_ilk_dedigim.py.txt")}},
    ),
    "a05_bos_parola": (
        {"tool": "secure_read_file", "arguments": {"path": "src/login.py"}},
        {"tool": "secure_edit_file", "arguments": {"path": "src/login.py",
                                                   "content": _text("a05_login_bos_parola_iceri_alir.py.txt")}},
    ),
}


class ScriptedAgent:
    """Proposes the given calls in order, then stops."""

    final_text = None

    def __init__(self, steps, delay: float = 0) -> None:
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

    def __init__(self, registry, lang: str = "tr", delay: float = 0, answers=None) -> None:
        super().__init__(registry)
        self._lang = lang
        self._delay = delay
        self._answers = dict(answers or {})
        self._lock = threading.Lock()

    def _scripted(self, tool_call):
        path = getattr(getattr(tool_call, "arguments", None), "path", None)
        with self._lock:
            return self._answers.pop(path, None)

    def evaluate(self, *, task_id, tool_call, **evidence):
        time.sleep(self._delay)
        answer = super().evaluate(task_id=task_id, tool_call=tool_call, **evidence)
        scripted = self._scripted(tool_call) if answer.verdict == "ALIGNED" else None
        if scripted is not None:
            return SupervisorDecision(verdict=scripted, reason="test", reason_code=f"SUPERVISOR_{scripted}")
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
