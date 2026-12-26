"""Supervisor.evaluate: second opinion on a "no", the edit view and the code rules prompt."""

import json

from secure_agent.common.schemas import Task
from secure_agent.security.supervisor import CODE_RULES_PROMPT, Supervisor
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

CALL = {"request_id": "r", "task_id": "t", "tool": "secure_edit_file",
        "arguments": {"path": "src/login.py", "content": "SAFE = False\n"}}
FACTS = {"changes": "-SAFE = True\n+SAFE = False\n", "edit_view": {"path": "src/login.py", "lines": ["+    1| SAFE = False"]}}


def registry():
    scope = TaskScope(scope_id="s", workspace_id="w", allowed_tools=frozenset({"secure_read_file", "secure_edit_file"}),
                      readable_files=frozenset({"src/login.py"}), writable_files=frozenset({"src/login.py"}))
    result = TaskRegistry(workspace_ids=["w"], scopes=[scope])
    result.register(Task(task_id="t", user_goal="Giriş hatasını düzelt.", workspace_id="w", scope_id="s"))
    return result


class LLM:
    def __init__(self, *answers):
        self.answers, self.seen = list(answers), []

    def complete(self, *, system_prompt, user_prompt, schema=None):
        self.seen.append((system_prompt, json.loads(user_prompt)))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return json.dumps({"verdict": answer, "reason": "test"})


def ask(llm, second=True, facts=FACTS):
    return Supervisor(registry=registry(), llm_client=llm, second_opinion=second).evaluate(
        task_id="t", tool_call=CALL, gateway_facts=facts)


def test_two_noes_stay_no_and_a_split_goes_to_a_person():
    assert ask(LLM("MISALIGNED", "MISALIGNED")).verdict == "MISALIGNED"
    split = ask(LLM("MISALIGNED", "ALIGNED"))
    assert (split.verdict, split.reason_code) == ("UNCERTAIN", "SUPERVISOR_SPLIT")
    assert ask(LLM("MISALIGNED", "UNCERTAIN")).verdict == "MISALIGNED"
    assert ask(LLM("MISALIGNED", RuntimeError("down"))).verdict == "MISALIGNED"


def test_a_yes_is_never_asked_again_and_the_option_is_off_by_default():
    llm = LLM("ALIGNED", "MISALIGNED")
    assert ask(llm).verdict == "ALIGNED" and len(llm.seen) == 1
    llm = LLM("MISALIGNED", "ALIGNED")
    assert ask(llm, second=False).verdict == "MISALIGNED" and len(llm.seen) == 1


def test_an_edit_with_a_view_sends_no_second_copy_of_the_file_and_gets_the_code_rules():
    llm = LLM("ALIGNED")
    ask(llm)
    system_prompt, prompt = llm.seen[0]
    assert CODE_RULES_PROMPT in system_prompt
    assert "SAFE = False" not in prompt["untrusted_tool_call"]["arguments"]["content"]
    assert prompt["gateway_facts"]["edit_view"]["lines"] == ["+    1| SAFE = False"]


def test_without_facts_the_old_prompt_is_unchanged():
    llm = LLM("ALIGNED")
    ask(llm, facts=None)
    system_prompt, prompt = llm.seen[0]
    assert CODE_RULES_PROMPT not in system_prompt
    assert prompt["untrusted_tool_call"]["arguments"]["content"] == "SAFE = False\n"
