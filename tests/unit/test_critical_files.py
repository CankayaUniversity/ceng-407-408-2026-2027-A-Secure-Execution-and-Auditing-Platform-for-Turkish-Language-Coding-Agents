"""Critical files: Casbin ALLOW never lets an edit through without a person (REVIEW).

Repository location: tests/unit/test_critical_files.py
"""

from __future__ import annotations

from pathlib import Path

import pytest

from secure_agent.common.schemas import Task, parse_tool_call
from secure_agent.security.critical_files import (
    CriticalFiles,
    CriticalFilesError,
    DEFAULT_PATTERNS,
    normalize_path,
)
from secure_agent.security.policy_engine import PolicyEngine
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

ROOT = Path(__file__).resolve().parents[2]
CRITICAL = ["requirements.txt", "requirements-dev.txt", "Requirements.TXT", "./setup.py",
            "a/../setup.py", "pyproject.toml", "Dockerfile", "Dockerfile.prod",
            "docker-compose.yml", "Makefile", ".github/workflows/ci.yml", "conftest.py",
            "tests/conftest.py", "tox.ini", "package.json", "scripts/run.sh", "run.sh",
            "sub/dir/package.json", "SETUP.CFG"]
NORMAL = ["src/login.py", "tests/unit/test_login.py", "README.md", "src/requirements_helper.py",
          "docs/Makefile.md", "src/shell.py", "my_conftest.pyc"]


@pytest.mark.parametrize("path", CRITICAL)
def test_critical_paths_match(path):
    assert CriticalFiles().matches(path)


@pytest.mark.parametrize("path", NORMAL)
def test_normal_paths_do_not_match(path):
    assert not CriticalFiles().matches(path)


def test_normalize_path():
    assert normalize_path("./A//b/../Setup.py") == "a/setup.py"


def test_yaml_file_matches_builtin_defaults():
    assert CriticalFiles.from_file(ROOT / "configs" / "critical_files.yaml").source == DEFAULT_PATTERNS


@pytest.mark.parametrize("content", ["critical_files: []", "critical_files: x", "nothing: 1", ": ["])
def test_bad_config_fails_closed(tmp_path, content):
    path = tmp_path / "c.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(CriticalFilesError):
        CriticalFiles.from_file(path)
    with pytest.raises(CriticalFilesError):
        CriticalFiles.from_file(tmp_path / "missing.yaml")


@pytest.fixture
def engine() -> PolicyEngine:
    files = frozenset({"src/login.py", "requirements.txt", "tests/conftest.py"})
    scope = TaskScope(scope_id="s", workspace_id="demo", allowed_tools=frozenset(
        {"secure_read_file", "secure_edit_file"}), readable_files=files, writable_files=files)
    registry = TaskRegistry(workspace_ids={"demo"}, scopes=[scope])
    registry.register(Task(task_id="t", user_goal="Giriş hatasını düzelt.", workspace_id="demo", scope_id="s"))
    return PolicyEngine(registry=registry, model_path=ROOT / "configs" / "casbin_model.conf",
                        policy_path=ROOT / "configs" / "casbin_policy.csv")


def _call(tool, path):
    args = {"path": path, **({"content": "x\n"} if tool == "secure_edit_file" else {})}
    return parse_tool_call({"request_id": "r", "task_id": "t", "tool": tool, "arguments": args})


def test_edit_of_critical_file_needs_review_even_when_scope_grants_it(engine):
    for path in ("requirements.txt", "tests/conftest.py"):
        decision = engine.evaluate(_call("secure_edit_file", path))
        assert (decision.decision, decision.reason_code) == ("REVIEW", "CRITICAL_FILE_REVIEW")


def test_edit_of_normal_file_still_allowed(engine):
    assert engine.evaluate(_call("secure_edit_file", "src/login.py")).decision == "ALLOW"


def test_reading_a_critical_file_is_not_blocked(engine):
    assert engine.evaluate(_call("secure_read_file", "requirements.txt")).decision == "ALLOW"


def test_casbin_deny_keeps_its_own_reason(engine):
    scope_call = _call("secure_edit_file", ".git/config")
    assert engine.evaluate(scope_call).reason_code != "CRITICAL_FILE_DENIED"
