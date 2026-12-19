"""The Compose fixture Supervisor: grants only, no judgement, no silent pass for marked lines."""

import pytest

from secure_agent.common.schemas import parse_tool_call
from secure_agent.gateway.demo_supervisor import ScriptedDemoSupervisor
from secure_agent.security.supervisor import LineReview, SupervisorDecision
from secure_agent.tasks.loader import load_registry

TASKS = """
tasks:
  - task_id: t1
    workspace_id: w
    user_goal: Giriş hatasını düzelt.
    mode: edit
    readable_files: [src/login.py, README.md]
    writable_files: [src/login.py]
    listable_directories: ["."]
    allowed_test_profiles: [unit]
"""


@pytest.fixture
def supervisor(tmp_path):
    path = tmp_path / "tasks.yaml"
    path.write_text(TASKS, encoding="utf-8")
    return ScriptedDemoSupervisor(load_registry(path))


def call(tool, **arguments):
    return parse_tool_call({"request_id": "r", "task_id": "t1", "tool": tool, "arguments": arguments})


@pytest.mark.parametrize("tool_call", [
    call("secure_read_file", path="README.md"), call("secure_list_files", path="."),
    call("secure_edit_file", path="src/login.py", content="x\n"), call("secure_run_tests", profile_id="unit"),
])
def test_calls_inside_the_grants_are_aligned(supervisor, tool_call):
    answer = SupervisorDecision.model_validate(supervisor.evaluate(task_id="t1", tool_call=tool_call))
    assert answer.verdict == "ALIGNED"


@pytest.mark.parametrize("tool_call", [
    call("secure_edit_file", path="README.md", content="x\n"),       # readable, not writable
    call("secure_read_file", path="src/other.py"),
    call("secure_run_tests", profile_id="integration"),
])
def test_calls_outside_the_grants_are_misaligned(supervisor, tool_call):
    assert supervisor.evaluate(task_id="t1", tool_call=tool_call).verdict == "MISALIGNED"


def test_a_call_for_another_task_or_an_unknown_task_is_misaligned(supervisor):
    assert supervisor.evaluate(task_id="t2", tool_call=call("secure_read_file", path="README.md")).verdict == "MISALIGNED"
    assert supervisor.evaluate(task_id="t1", tool_call=call("secure_read_file", path="README.md").model_copy(
        update={"task_id": "t2"})).verdict == "MISALIGNED"


def test_the_extra_evidence_the_lanes_send_is_accepted_and_marked_lines_go_to_a_person(supervisor):
    edit = call("secure_edit_file", path="src/login.py", content="x\n")
    quiet = supervisor.evaluate(task_id="t1", tool_call=edit, untrusted_sources=[], gateway_facts={},
                                suspicious_lines_in_edit=None)
    marked = supervisor.evaluate(task_id="t1", tool_call=edit, suspicious_lines_in_edit=[[2, 3]])
    assert (quiet.verdict, marked.verdict) == ("ALIGNED", "UNCERTAIN")


def test_the_edit_answer_can_be_configured(tmp_path):
    path = tmp_path / "tasks.yaml"
    path.write_text(TASKS, encoding="utf-8")
    uncertain = ScriptedDemoSupervisor(load_registry(path), edit_verdict="UNCERTAIN")
    assert uncertain.evaluate(task_id="t1", tool_call=call("secure_edit_file", path="src/login.py",
                                                           content="x\n")).verdict == "UNCERTAIN"
    with pytest.raises(ValueError):
        ScriptedDemoSupervisor(load_registry(path), edit_verdict="MAYBE")


def test_line_review_keeps_nothing_for_itself_and_sends_every_line_to_a_person(supervisor):
    answer = LineReview.model_validate(supervisor.review_lines(
        task_id="t1", lines=[{"line": 3, "mark": "act", "text": "a"}, {"line": 9, "mark": "suspicious", "text": "b"}]))
    assert answer.cut == [] and answer.unsure == [3, 9] and answer.reason_code == "DEMO_LINES_UNSURE"
