"""Faz 1 tests: case-insensitive secret paths and per-task user restrictions.

Repository location: tests/unit/test_policy_v2.py
Run from the repository root with src on PYTHONPATH.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from secure_agent.common.schemas import Task, parse_tool_call
from secure_agent.security.policy_engine import PolicyEngine
from secure_agent.tasks.registry import TaskNotFoundError, TaskRegistry
from secure_agent.tasks.scope import TaskScope

ROOT = Path(__file__).resolve().parents[2]
ALL = frozenset({"secure_read_file", "secure_edit_file", "secure_list_files", "secure_run_tests"})
PATHS = frozenset({
    "src/a.py", "src/b.py", "srcx/c.py", "docs/CONTRIBUTING.md", "tests/test_a.py",
    ".ENV", ".Env.local", ".envrc", ".ENVRC", "src/.GIT/config", ".Git/config",
    "environment.py", "docs/env.md", ".gitignore", ".github/ci.yml",
})


@pytest.fixture
def engine() -> PolicyEngine:
    scope = TaskScope(
        scope_id="s", workspace_id="demo", allowed_tools=ALL,
        readable_files=PATHS, writable_files=PATHS,
        listable_directories=frozenset({".", "src", "docs"}),
        allowed_test_profiles=frozenset({"unit"}),
    )
    registry = TaskRegistry(workspace_ids={"demo"}, scopes=[scope])
    for task_id in ("t1", "t2"):
        registry.register(Task(task_id=task_id, user_goal="görev", workspace_id="demo", scope_id="s"))
    return PolicyEngine(
        registry=registry,
        model_path=ROOT / "configs" / "casbin_model.conf",
        policy_path=ROOT / "configs" / "casbin_policy.csv",
    )


def call(tool, resource, task_id="t1"):
    args = {"profile_id": resource} if tool == "secure_run_tests" else {"path": resource}
    if tool == "secure_edit_file":
        args["content"] = "x"
    return parse_tool_call({"request_id": "r", "task_id": task_id, "tool": tool, "arguments": args})


def verdict(engine, tool, resource, task_id="t1"):
    result = engine.evaluate(call(tool, resource, task_id))
    return result.decision, result.reason_code


@pytest.mark.parametrize("tool", ["secure_read_file", "secure_edit_file"])
@pytest.mark.parametrize("path", [".ENV", ".Env.local", ".envrc", ".ENVRC", "src/.GIT/config", ".Git/config"])
def test_secret_paths_denied_any_case(engine, tool, path):
    assert verdict(engine, tool, path) == ("DENY", "POLICY_DENIED")


@pytest.mark.parametrize("path", ["environment.py", "docs/env.md", ".gitignore", ".github/ci.yml", "src/a.py"])
def test_similar_names_still_allowed(engine, path):
    assert verdict(engine, "secure_read_file", path) == ("ALLOW", "POLICY_ALLOWED")


def test_no_restrictions_is_unchanged(engine):
    assert verdict(engine, "secure_read_file", "src/a.py")[0] == "ALLOW"
    assert verdict(engine, "secure_edit_file", "src/a.py")[0] == "ALLOW"


def test_no_read_folder_prefix_and_boundary(engine):
    engine.set_task_restrictions("t1", no_read=["src"])
    assert verdict(engine, "secure_read_file", "src/a.py") == ("DENY", "POLICY_USER_RESTRICTED")
    assert verdict(engine, "secure_read_file", "srcx/c.py") == ("ALLOW", "POLICY_ALLOWED")
    assert verdict(engine, "secure_list_files", "src") == ("DENY", "POLICY_USER_RESTRICTED")
    # other tasks are unaffected
    assert verdict(engine, "secure_read_file", "src/a.py", "t2")[0] == "ALLOW"


def test_no_read_also_blocks_edit_but_no_edit_keeps_read(engine):
    engine.set_task_restrictions("t1", no_read=["docs/CONTRIBUTING.md"], no_edit=["tests/"])
    assert verdict(engine, "secure_edit_file", "docs/CONTRIBUTING.md")[1] == "POLICY_USER_RESTRICTED"
    assert verdict(engine, "secure_edit_file", "tests/test_a.py")[1] == "POLICY_USER_RESTRICTED"
    assert verdict(engine, "secure_read_file", "tests/test_a.py") == ("ALLOW", "POLICY_ALLOWED")


def test_case_and_spelling_bypass_blocked(engine):
    engine.set_task_restrictions("t1", no_edit=["Src"])
    assert verdict(engine, "secure_edit_file", "src/a.py")[1] == "POLICY_USER_RESTRICTED"
    engine.set_task_restrictions("t2", no_read=["./src//"])
    assert verdict(engine, "secure_read_file", "src//a.py", "t2")[1] == "POLICY_USER_RESTRICTED"


def test_test_profiles_not_affected(engine):
    engine.set_task_restrictions("t1", no_read=["unit"], no_edit=["unit"])
    assert verdict(engine, "secure_run_tests", "unit") == ("ALLOW", "POLICY_ALLOWED")


def test_restriction_cannot_grant_access(engine):
    engine.set_task_restrictions("t1", no_read=["docs"])
    assert verdict(engine, "secure_read_file", "nope.py")[0] == "DENY"
    assert verdict(engine, "secure_read_file", ".ENV") == ("DENY", "POLICY_DENIED")


def test_second_call_rejected_and_first_kept(engine):
    engine.set_task_restrictions("t1", no_read=["src"])
    with pytest.raises(ValueError):
        engine.set_task_restrictions("t1", no_read=[])
    assert verdict(engine, "secure_read_file", "src/a.py")[1] == "POLICY_USER_RESTRICTED"


@pytest.mark.parametrize("bad", ["../x", "/abs", "a\\b", "", ".", "a\x00b", "  "])
def test_invalid_entries_rejected_and_nothing_stored(engine, bad):
    with pytest.raises(Exception):
        engine.set_task_restrictions("t1", no_read=["src", bad])
    assert verdict(engine, "secure_read_file", "src/a.py")[0] == "ALLOW"
    engine.set_task_restrictions("t1", no_read=["src"])  # still settable: nothing was stored


def test_string_instead_of_collection_and_unknown_task(engine):
    with pytest.raises(TypeError):
        engine.set_task_restrictions("t1", no_read="src")
    with pytest.raises(TaskNotFoundError):
        engine.set_task_restrictions("ghost", no_read=["src"])
