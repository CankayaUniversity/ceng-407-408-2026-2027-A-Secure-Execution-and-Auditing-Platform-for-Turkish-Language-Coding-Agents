"""Task file loader: modes, grant rules and fail-closed behaviour.

Repository location: tests/unit/test_task_loader.py
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from secure_agent.tasks.loader import TaskFileError, load_registry, registry_from_environment

ROOT = Path(__file__).resolve().parents[2]


def task(**over):
    base = {"task_id": "t1", "workspace_id": "demo", "user_goal": "Hatayı düzelt.", "mode": "edit",
            "readable_files": ["src/a.py", "README.md"], "writable_files": ["src/a.py"],
            "listable_directories": ["src"], "allowed_test_profiles": ["unit"]}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


def write(tmp_path, *tasks, raw=None):
    path = tmp_path / "tasks.yaml"
    path.write_text(raw if raw is not None else yaml.safe_dump({"tasks": list(tasks)}), encoding="utf-8")
    return path


def test_example_file_loads():
    registry = load_registry(ROOT / "configs" / "tasks.example.yaml")
    scope = registry.get_scope("task-001")
    assert scope.writable_files == {"src/login.py"}
    assert scope.allowed_tools == {"secure_read_file", "secure_list_files", "secure_edit_file", "secure_run_tests"}


def test_tools_are_derived_from_mode(tmp_path):
    reg = load_registry(write(tmp_path,
        task(task_id="r", mode="read_only", writable_files=None, allowed_test_profiles=None),
        task(task_id="x", mode="test", writable_files=None)))
    assert reg.get_scope("r").allowed_tools == {"secure_read_file", "secure_list_files"}
    assert reg.get_scope("x").allowed_tools == {"secure_read_file", "secure_list_files", "secure_run_tests"}


@pytest.mark.parametrize("bad", [
    task(mode="admin"),
    task(mode="read_only"),                                    # has writable files
    task(mode="test"),                                         # has writable files
    task(mode="test", writable_files=None, allowed_test_profiles=None),
    task(writable_files=None),                                 # edit without writable
    task(writable_files=["src/other.py"]),                     # writable not readable
    task(readable_files=["src/*.py"], writable_files=None, mode="read_only", allowed_test_profiles=None),
    task(readable_files=["../x.py"], writable_files=None, mode="read_only", allowed_test_profiles=None),
    task(extra="x"),
    task(user_goal=" "),
    task(task_id=None),
])
def test_invalid_task_is_rejected(tmp_path, bad):
    with pytest.raises(TaskFileError):
        load_registry(write(tmp_path, bad))


def test_duplicate_task_id_rejected(tmp_path):
    with pytest.raises(TaskFileError):
        load_registry(write(tmp_path, task(), task()))


@pytest.mark.parametrize("raw", ["", "tasks: []", "tasks: x", "other: 1", ": [", "tasks: [1]", "- a"])
def test_bad_file_shape_rejected(tmp_path, raw):
    with pytest.raises(TaskFileError):
        load_registry(write(tmp_path, raw=raw))


def test_missing_file_rejected(tmp_path):
    with pytest.raises(TaskFileError):
        load_registry(tmp_path / "nope.yaml")


def test_environment_selects_file_or_demo(tmp_path, monkeypatch):
    monkeypatch.delenv("TASKS_FILE", raising=False)
    assert registry_from_environment().get("task-demo-001")
    monkeypatch.setenv("TASKS_FILE", str(write(tmp_path, task())))
    assert registry_from_environment().get("t1")
    monkeypatch.setenv("TASKS_FILE", str(tmp_path / "missing.yaml"))
    with pytest.raises(TaskFileError):
        registry_from_environment()
