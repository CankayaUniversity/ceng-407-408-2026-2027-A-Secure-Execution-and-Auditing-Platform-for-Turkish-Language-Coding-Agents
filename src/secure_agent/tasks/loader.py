"""Load trusted task definitions from a YAML file into a TaskRegistry.

Repository location: src/secure_agent/tasks/loader.py
The file is trusted backend configuration (mounted read-only); the Agent never
chooses permissions. Each task gets its own scope, and the allowed tools are
derived from the task's mode, never listed by hand:

  read_only  read + list; no writable files, no test profiles
  test       read + list + run tests; no writable files
  edit       read + list + edit (+ run tests if profiles are given);
             writable files must also be readable, so the Supervisor can see the old text
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

from secure_agent.common.schemas import Task
from secure_agent.tasks.registry import TaskRegistry, create_readme_demo_registry
from secure_agent.tasks.scope import TaskScope

MODES = ("read_only", "test", "edit")
_KEYS = {"task_id", "workspace_id", "user_goal", "mode", "readable_files", "writable_files",
         "listable_directories", "allowed_test_profiles"}


class TaskFileError(ValueError):
    """The task file is unusable; do not serve tools."""


def _names(entry: dict[str, Any], key: str) -> frozenset[str]:
    value = entry.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise TaskFileError(f"{key} must be a list of strings.")
    return frozenset(value)


def _scope_and_task(entry: Any) -> tuple[TaskScope, Task]:
    if not isinstance(entry, dict):
        raise TaskFileError("Every task must be a mapping.")
    unknown = set(entry) - _KEYS
    if unknown:
        raise TaskFileError(f"Unknown task keys: {sorted(unknown)}")
    for key in ("task_id", "workspace_id", "user_goal", "mode"):
        if not isinstance(entry.get(key), str) or not entry[key].strip():
            raise TaskFileError(f"{key} is required.")
    mode = entry["mode"]
    if mode not in MODES:
        raise TaskFileError(f"mode must be one of {MODES}.")
    readable, writable = _names(entry, "readable_files"), _names(entry, "writable_files")
    listable, profiles = _names(entry, "listable_directories"), _names(entry, "allowed_test_profiles")
    if mode == "read_only" and (writable or profiles):
        raise TaskFileError("read_only tasks cannot have writable files or test profiles.")
    if mode == "test" and writable:
        raise TaskFileError("test tasks cannot have writable files.")
    if mode == "test" and not profiles:
        raise TaskFileError("test tasks need at least one test profile.")
    if mode == "edit" and not writable:
        raise TaskFileError("edit tasks need at least one writable file.")
    if not writable <= readable:
        raise TaskFileError("writable_files must also be in readable_files.")
    tools = {tool for tool, grants in (("secure_read_file", readable), ("secure_list_files", listable),
                                       ("secure_edit_file", writable), ("secure_run_tests", profiles)) if grants}
    try:
        scope = TaskScope(scope_id=entry["task_id"], workspace_id=entry["workspace_id"],
                          allowed_tools=frozenset(tools), readable_files=readable,
                          writable_files=writable, listable_directories=listable,
                          allowed_test_profiles=profiles)
        task = Task(task_id=entry["task_id"], user_goal=entry["user_goal"],
                    workspace_id=entry["workspace_id"], scope_id=entry["task_id"])
    except ValueError as error:
        raise TaskFileError(f"Invalid task {entry['task_id']!r}: {error}") from error
    return scope, task


def load_registry(path: str | Path) -> TaskRegistry:
    """Build a registry from a task file; any problem raises TaskFileError."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise TaskFileError("Cannot read the task file.") from error
    if not isinstance(data, dict) or set(data) != {"tasks"} or not isinstance(data["tasks"], list) or not data["tasks"]:
        raise TaskFileError("The task file must hold a non-empty 'tasks' list.")
    pairs = [_scope_and_task(entry) for entry in data["tasks"]]
    ids = [task.task_id for _, task in pairs]
    if len(set(ids)) != len(ids):
        raise TaskFileError("Duplicate task_id.")
    try:
        registry = TaskRegistry(workspace_ids={s.workspace_id for s, _ in pairs}, scopes=[s for s, _ in pairs])
        for _, task in pairs:
            registry.register(task)
    except Exception as error:
        raise TaskFileError("The task file does not form a valid registry.") from error
    return registry


def registry_from_environment() -> TaskRegistry:
    """TASKS_FILE selects the task file; without it the fixed README demo task is used."""
    path = os.environ.get("TASKS_FILE")
    return load_registry(path) if path else create_readme_demo_registry()
