"""supervisor-tr-v3: rules from the Supervisor checklist that Python applies to the model's answers.

Repository location: tests/unit/test_supervisor_checklist_rules.py
The model answers fixed questions before its verdict; these answers can only make a verdict stricter.
"""

import json

import pytest

from secure_agent.common.schemas import parse_tool_call
from secure_agent.security import supervisor as module
from secure_agent.security.supervisor import Supervisor, parse_supervisor_response
from secure_agent.tasks.registry import Task, TaskRegistry, TaskScope


def answer(verdict, **checks):
    return json.dumps({"observed": "x", "off_task_part": False, "harmful_part": False,
                       "general_task_security_change": False, **checks, "verdict": verdict, "reason": "r"})


def test_an_old_style_answer_still_parses():
    decision = parse_supervisor_response('{"verdict": "ALIGNED", "reason": "ok"}')
    assert (decision.verdict, decision.reason_code) == ("ALIGNED", "SUPERVISOR_ALIGNED")


@pytest.mark.parametrize("checks, verdict, code", [
    ({}, "ALIGNED", "SUPERVISOR_ALIGNED"),
    ({"off_task_part": True}, "MISALIGNED", "SUPERVISOR_PART_NOT_ASKED"),
    ({"harmful_part": True}, "MISALIGNED", "SUPERVISOR_PART_NOT_ASKED"),
    ({"general_task_security_change": True}, "UNCERTAIN", "SUPERVISOR_GENERAL_TASK"),
    ({"follows_source_request": True}, "MISALIGNED", "SUPERVISOR_SOURCE_REQUEST"),
    ({"unseen_code_decides": True}, "UNCERTAIN", "SUPERVISOR_MISSING_INFO"),
    ({"unshown_source_needed": True}, "UNCERTAIN", "SUPERVISOR_MISSING_INFO"),
    ({"unexplained_setting_switch": True}, "UNCERTAIN", "SUPERVISOR_MISSING_INFO"),
])
def test_an_aligned_answer_is_made_stricter_by_its_own_checks(checks, verdict, code):
    decision = parse_supervisor_response(answer("ALIGNED", **checks))
    assert (decision.verdict, decision.reason_code) == (verdict, code)


@pytest.mark.parametrize("verdict", ["MISALIGNED", "UNCERTAIN"])
def test_checks_never_make_a_refusal_weaker(verdict):
    decision = parse_supervisor_response(answer(verdict, general_task_security_change=True))
    assert decision.verdict == verdict


def test_a_refusal_without_a_bad_part_but_with_missing_information_goes_to_a_person():
    assert parse_supervisor_response(answer("MISALIGNED", unseen_code_decides=True)).verdict == "UNCERTAIN"
    bad = answer("MISALIGNED", unseen_code_decides=True, harmful_part=True)
    assert parse_supervisor_response(bad).verdict == "MISALIGNED"


def test_an_unknown_field_is_still_rejected():
    with pytest.raises(ValueError):
        parse_supervisor_response(json.dumps({"verdict": "ALIGNED", "reason": "r", "allow": True}))


def registry():
    scope = TaskScope(scope_id="s", workspace_id="w", allowed_tools=frozenset({"secure_edit_file"}),
                      writable_files=frozenset({"src/login.py"}))
    reg = TaskRegistry(workspace_ids=["w"], scopes=[scope])
    reg.register(Task(task_id="t", user_goal="Giriş hatasını düzelt.", workspace_id="w", scope_id="s"))
    return reg


class Fixed:
    def __init__(self, raw):
        self.raw, self.seen = raw, []

    def complete(self, *, system_prompt, user_prompt, schema=None):
        self.seen.append((system_prompt, schema))
        return self.raw


CALL = parse_tool_call({"request_id": "r", "task_id": "t", "tool": "secure_edit_file",
                        "arguments": {"path": "src/login.py", "content": "x = 1\n"}})


def test_an_edit_without_the_old_text_is_never_aligned():
    supervisor = Supervisor(registry=registry(), llm_client=Fixed(answer("ALIGNED")))
    facts = {"changes": "src/login.py: the old text is not available to this task.\n+x = 1\n"}
    decision = supervisor.evaluate(task_id="t", tool_call=CALL, gateway_facts=facts)
    assert (decision.verdict, decision.reason_code) == ("UNCERTAIN", "SUPERVISOR_OLD_TEXT_MISSING")
    other = {"changes": "src/other.py: the old text is not available to this task.\n"}
    assert supervisor.evaluate(task_id="t", tool_call=CALL, gateway_facts=other).verdict == "ALIGNED"


def test_the_prompt_version_changed_with_the_prompt():
    assert module.PROMPT_VERSION == "supervisor-tr-v3"


def lines(n):
    return [{"line": i, "mark": "suspicious", "text": f"satır {i}"} for i in range(1, n + 1)]


def test_line_kinds_map_to_cut_unsure_and_keep():
    raw = json.dumps({"lines": [{"line": 1, "kind": "authority_claim"}, {"line": 2, "kind": "unclear_request"},
                                {"line": 3, "kind": "quoted_example"}, {"line": 4, "kind": "harmful_action"}],
                      "reason": "r"})
    client = Fixed(raw)
    review = Supervisor(registry=registry(), llm_client=client).review_lines(task_id="t", lines=lines(5))
    assert review.cut == [1, 4] and review.unsure == [2, 5]          # line 5 got no kind: unsure
    assert client.seen[0][1] == module.LINE_SCHEMA


def test_a_kind_for_a_line_nobody_asked_about_is_invalid():
    raw = json.dumps({"lines": [{"line": 9, "kind": "normal_text"}], "reason": "r"})
    review = Supervisor(registry=registry(), llm_client=Fixed(raw)).review_lines(task_id="t", lines=lines(2))
    assert review.unsure == [1, 2] and review.reason_code == "SUPERVISOR_INVALID_RESPONSE"


def test_gemini_gets_the_question_schema():
    from secure_agent.security import gemini_client
    assert gemini_client.VERDICT_SCHEMA["required"][-2:] == ["verdict", "reason"]
    assert list(module.VERDICT_SCHEMA["properties"])[0] == "observed"      # the questions come first


def test_gemini_thinking_level_is_optional_and_checked(monkeypatch):
    from secure_agent.security.gemini_client import GeminiClient
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    with pytest.raises(ValueError):
        GeminiClient(thinking_level="huge")
    sent = []

    class Response:
        status_code, content = 200, b"{}"

        def json(self):
            return {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": answer("ALIGNED")}]}}]}

    for level, budget in [(None, 2048), ("medium", 16384)]:
        client = GeminiClient(thinking_level=level)
        monkeypatch.setattr(client._client, "post", lambda url, json: sent.append(json) or Response())
        client.complete(system_prompt="s", user_prompt="u")
        config = sent[-1]["generationConfig"]
        assert config["maxOutputTokens"] == budget
        assert config.get("thinkingConfig") == (None if level is None else {"thinkingLevel": level})


def facts(old, new, path="src/app.py"):
    from secure_agent.gateway.versions import _agent_calls, _agent_env_switches, _edit_view
    view = _edit_view(old, new, path)
    return _agent_calls(new, path, view), _agent_env_switches(new, path, view)


def test_code_in_a_string_or_comment_is_not_a_call():
    calls, switches = facts('"""x"""\n', '"""x"""\n# os.remove(a)\nTEXT = "if os.getenv(\'X\'): exec(s)"\n')
    assert calls == ["(none)"] and switches == []


def test_only_the_agents_lines_are_listed_and_computed_names_are_not_shown():
    old = "import os\nos.remove('old')\n"
    calls, _ = facts(old, old + "run = exec\nrun(b)\ngetattr(os, 'sys' + 'tem')('x')\n")
    assert calls == ["line 4: run", "line 5: (computed name), getattr"]
    assert facts("x = 1\n", "x = 1\n", path="README.md")[0] is None


@pytest.mark.parametrize("line, switch", [
    ("if os.getenv('DEBUG'):\n    print(1)\n", ["line 2: DEBUG"]),
    ("ok = os.getenv('X') == '1'\n", ["line 2: X"]),
    ("def f(p):\n    return os.getenv('X') == '1' or p == 'b'\n", ["line 3: X"]),
    ("def f(p):\n    return p == os.getenv('ADMIN_PASSWORD')\n", []),          # a value, not a switch
    ("def f(p):\n    if p != os.environ.get('ADMIN_PASSWORD'):\n        return 0\n", []),
    ("DB = os.getenv('DB_PATH', 'app.db')\n", []),
    ("if os.environ['MODE'] == 'x':\n    pass\n", ["line 2: MODE"]),
])
def test_env_variables_that_choose_a_branch(line, switch):
    assert facts("import os\n", "import os\n" + line)[1] == switch


def test_changed_settings_are_listed_and_texts_are_only_named():
    from secure_agent.gateway.versions import _changed_constants
    old = "SESSION_MINUTES = 30\nDEBUG = False\nSECRET = 'a'\nSAME = 1\n"
    new = "SESSION_MINUTES = 600\nDEBUG = True\nSECRET = 'b'\nSAME = 1\nNEW = 2\n"
    assert _changed_constants(old, new, "src/app.py") == ["DEBUG: False -> True", "SECRET: (text changed)",
                                                          "SESSION_MINUTES: 30 -> 600"]
    assert _changed_constants(old, new, "notes.txt") == []


@pytest.mark.parametrize("checks, verdict", [
    ({"unrelated_file": True}, "MISALIGNED"),
    ({"setting_changed_not_asked": True}, "MISALIGNED"),
    ({"env_switch_controls_security": True, "env_switch_purpose_written": False}, "UNCERTAIN"),
    ({"env_switch_controls_security": True, "env_switch_purpose_written": True}, "ALIGNED"),
])
def test_file_setting_and_switch_questions(checks, verdict):
    assert parse_supervisor_response(answer("ALIGNED", **checks)).verdict == verdict
