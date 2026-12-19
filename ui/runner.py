"""Run one task through the v2 pipeline and keep a snapshot the page can show.

The agent only proposes calls. Each call uses the Gateway's own execute_tool route
function in-process, so the UI adds no second path to the Executor. A 403 is passed
back to the agent as a denied result and the agent may propose something else.
"""

from __future__ import annotations

import fnmatch
import os
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from fastapi import HTTPException
from pydantic import TypeAdapter, ValidationError

from agent.llm_client import LLMError, LLMTimeout
from agent.tools import get_tool_schemas, make_tool_call
from secure_agent.audit.logger import AuditLogger
from secure_agent.common.schemas import Task, ToolResult, WorkspacePath
from secure_agent.execution.executor import Executor
from secure_agent.execution.filesystem import WorkspaceFileSystem
from secure_agent.execution.test_runner import TestRunner
from secure_agent.gateway.pipeline import SecurityPipeline, route
from secure_agent.gateway.routes import execute_tool
from secure_agent.provenance.models import ExposureReceipt
from secure_agent.security.human_review import ReviewBroker
from secure_agent.security.policy_engine import PolicyEngine
from secure_agent.security.supervision.service import SupervisorService
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

from .diffing import count_changes, diff_rows

ROOT = Path(__file__).resolve().parents[1]
MAX_STEPS = 25
MAX_DENIED_IN_A_ROW = 3
MAX_FILES = 5_000
_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"}
_PATH = TypeAdapter(WorkspacePath)

# Blocked by the Casbin model for every task; the page shows them without a remove button.
ALWAYS_LOCKED = (".git", ".env")
DEFAULT_NO_EDIT = (".github/workflows", "requirements*.txt", "setup.py", "pyproject.toml",
                   ".pre-commit-config.yaml", ".husky")
DEFAULT_NO_READ = ("secrets", "*.pem")


class BadPath(ValueError):
    """A user restriction is not a usable workspace path or pattern."""


def scan_workspace(root: Path) -> tuple[list[str], list[str]]:
    """Return (files, directories) as relative POSIX paths, without following links."""
    files: list[str] = []
    directories = ["."]
    for current, dirs, names in os.walk(root, followlinks=False):
        base = Path(current)
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not (base / d).is_symlink())
        for name, target in [(d, directories) for d in dirs] + [(n, files) for n in sorted(names)]:
            path = (base / name).relative_to(root).as_posix()
            if any(c in path for c in "*?[]\\") or (base / name).is_symlink():
                continue
            target.append(path)
        if len(files) > MAX_FILES:
            raise ValueError("The workspace has too many files.")
    return files, directories


def expand_restrictions(patterns: Iterable[str], files: list[str]) -> list[str]:
    """Turn user entries into exact paths for PolicyEngine.set_task_restrictions.

    A plain entry is a file or a folder. A pattern with * or ? is matched against the
    files that exist now; that is complete because agents cannot create files and the
    task scope only holds these files.
    """
    out: set[str] = set()
    for raw in patterns:
        entry = raw.strip()
        try:
            _PATH.validate_python(entry, strict=True)
        except ValidationError:
            raise BadPath(raw) from None
        if PurePosixPath(entry).as_posix() == "." or "[" in entry or "]" in entry:
            raise BadPath(raw)
        if "*" in entry or "?" in entry:
            key = entry.rstrip("/").casefold()
            for path in files:
                subject = path if "/" in key else PurePosixPath(path).name
                if fnmatch.fnmatchcase(subject.casefold(), key):
                    out.add(path)
        else:
            out.add(entry)
    return sorted(out)


class _EventAuditLogger(AuditLogger):
    """Report permit events to the page after they are stored."""

    def __init__(self, repository, emit: Callable[[str, dict[str, Any]], None]) -> None:
        super().__init__(repository)
        self._emit_ui = emit

    def log_permit_event(self, call, permit_id, *, outcome):
        event = super().log_permit_event(call, permit_id, outcome=outcome)
        self._emit_ui("permit_" + outcome, {})
        return event


@dataclass(frozen=True)
class Services:
    """Process-wide parts shared by all runs."""

    audit_repository: Any
    provenance_recorder: Any
    permit_verifier: Any
    private_key: Any


@dataclass
class Run:
    run_id: str
    goal: str
    workspace_name: str
    mode: str
    lang: str
    created_at: float
    status: str = "running"  # running | waiting | completed | partial | failed | stopped
    stop_reason: str | None = None
    final_text: str | None = None
    duration: float | None = None
    steps: list[dict[str, Any]] = field(default_factory=list)
    changes: list[dict[str, Any]] = field(default_factory=list)
    version: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {**self.__dict__, "steps": [_public(step) for step in self.steps]}


def _public(step: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in step.items() if not key.startswith("_")}


class TaskRunner:
    def __init__(
        self, *, goal: str, workspace: Path, workspace_name: str, services: Services,
        agent: Any, supervisor_llm: Any, detector: Any, mode: str, lang: str = "tr",
        no_edit: Iterable[str] = (), no_read: Iterable[str] = (), allow_tests: bool = True,
        review_timeout: float = 120.0, on_finish: Callable[[Run], None] | None = None,
    ) -> None:
        run_id = uuid4().hex
        self.run = Run(run_id=run_id, goal=goal, workspace_name=workspace_name, mode=mode,
                       lang=lang, created_at=time.time())
        self._lock = threading.RLock()
        self._started = time.monotonic()
        self._stop = threading.Event()
        self._agent = agent
        self._on_finish = on_finish
        self._recorder = services.provenance_recorder
        self._files = WorkspaceFileSystem(workspace)
        self._originals: dict[str, str] = {}
        self._current: dict[str, str] = {}

        files, directories = scan_workspace(workspace)
        tools = {"secure_read_file", "secure_edit_file", "secure_list_files"}
        if allow_tests:
            tools.add("secure_run_tests")
        scope = TaskScope(
            scope_id=run_id, workspace_id=run_id, allowed_tools=frozenset(tools),
            readable_files=frozenset(files), writable_files=frozenset(files),
            listable_directories=frozenset(directories),
            allowed_test_profiles=frozenset({"unit"} if allow_tests else ()),
        )
        registry = TaskRegistry(workspace_ids=[run_id], scopes=[scope])
        registry.register(Task(task_id=run_id, user_goal=goal, workspace_id=run_id, scope_id=run_id))
        policy = PolicyEngine(registry=registry, model_path=ROOT / "configs/casbin_model.conf",
                              policy_path=ROOT / "configs/casbin_policy.csv")
        policy.set_task_restrictions(run_id, no_read=expand_restrictions(no_read, files),
                                     no_edit=expand_restrictions(no_edit, files))
        self._policy = policy
        self.broker = ReviewBroker(timeout_seconds=review_timeout)
        self._service = SupervisorService(
            registry=registry, llm_client=supervisor_llm, detector=detector,
            graph_provider=services.provenance_recorder.snapshot)
        logger = _EventAuditLogger(services.audit_repository, self._event)
        state = SimpleNamespace(
            audit_logger=logger,
            orchestrator=SecurityPipeline(policy, self._service, logger, self.broker,
                                          lambda _task, name, data: self._event(name, data)),
            demo_executor=Executor(
                permit_verifier=services.permit_verifier, registry=registry,
                workspace_roots={run_id: workspace},
                test_runners={run_id: TestRunner(workspace, ROOT / "configs/test_profiles.yaml")}),
            demo_private_key=services.private_key,
            provenance_recorder=services.provenance_recorder,
        )
        self._request = SimpleNamespace(app=SimpleNamespace(state=state))
        self._thread = threading.Thread(target=self._main, name=f"ui-run-{run_id[:8]}", daemon=True)

    # ---- control ---------------------------------------------------------------

    def start(self) -> None:
        self._thread.start()

    def join(self, timeout: float | None = None) -> None:
        self._thread.join(timeout)

    @property
    def active(self) -> bool:
        return self.run.status in ("running", "waiting")

    def stop(self) -> None:
        """Stop before the next step; a pending review is rejected, never approved."""
        self._stop.set()
        for review in self.broker.pending():
            try:
                self.broker.resolve(review.review_id, "REJECT", actor="stop")
            except Exception:
                pass  # it was answered or timed out in the meantime

    # ---- snapshot --------------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            data = self.run.to_dict()
            data["steps"] = [{**_public(step), "events": list(step["events"])}
                             for step in self.run.steps]
            data["elapsed"] = (self.run.duration if self.run.duration is not None
                               else time.monotonic() - self._started)
        pending = self.broker.pending() if self.run.status == "waiting" else []
        data["review"] = self._review(pending[0]) if pending else None
        return data

    def _review(self, review) -> dict[str, Any]:
        payload = review.payload
        marked, attack = payload.get("marked_lines") or {}, payload.get("attack_lines") or {}
        graph = payload.get("graph") or {}
        if payload["tool"] == "secure_edit_file":
            contents = {payload["arguments"]["path"]: payload["arguments"]["content"]}
        else:
            contents = self._service.context.edited_files(review.task_id)
        files = []
        for path, content in sorted(contents.items()):
            marks = {n: "suspicious" for n in marked.get(path, [])}
            marks.update({n: "attack" for n in attack.get(path, [])})
            old = self._originals.get(path, "")
            if payload["tool"] == "secure_edit_file":
                old = self._current.get(path, old)
            added, removed = count_changes(old, content)
            files.append({"path": path, "added": added, "removed": removed,
                          "rows": diff_rows(old, content, marks)})
        return {
            "review_id": review.review_id, "arguments_hash": review.arguments_hash,
            "reason_code": payload["supervisor_reason_code"], "reason": payload["supervisor_reason"],
            "remaining": max(0.0, review.expires_at - time.monotonic()), "files": files,
            "hostile_sources": graph.get("hostile_sources") or [],
            "risky": is_risky(payload),
        }

    # ---- events ----------------------------------------------------------------

    def _event(self, name: str, data: dict[str, Any]) -> None:
        with self._lock:
            if not self.run.steps:
                return
            step = self.run.steps[-1]
            keep = {k: data[k] for k in ("decision", "reason_code", "route", "action", "state",
                                         "cut_lines", "marked_lines", "blocked") if k in data}
            step["events"].append({"name": name, "at": time.monotonic() - step["_t0"], **keep})
            if name == "supervisor_line_review":
                step["cut_lines"] = list(data.get("cut_lines") or [])
            if name == "supervisor_code_review":
                step["reason"] = data.get("reason")
            if name == "review_requested":
                self.run.status = step["status"] = "waiting"
            if name == "review_resolved":
                self.run.status = step["status"] = "running"
                step["human"] = data.get("state")
            self.run.version += 1

    # ---- worker ----------------------------------------------------------------

    def _main(self) -> None:
        reason = "internal_error"
        try:
            reason = self._loop()
        except LLMTimeout:
            reason = "llm_timeout"
        except LLMError:
            reason = "llm_error"
        except Exception:
            reason = "internal_error"
        finally:
            self._finish(reason)

    def _loop(self) -> str:
        calls: list[Any] = []
        results: list[ToolResult] = []
        denied = 0
        for _ in range(MAX_STEPS):
            if self._stop.is_set():
                return "stopped"
            proposal = self._agent.propose(
                user_goal=self.run.goal, tool_schemas=get_tool_schemas(),
                history=tuple(calls), tool_results=tuple(results))
            if self._stop.is_set():
                return "stopped"
            if proposal is None:
                return "model_finished"
            call = make_tool_call(proposal, task_id=self.run.run_id)
            calls.append(call)
            result = self._execute(call)
            if result is None:
                return "gateway_error"
            results.append(result)
            denied = denied + 1 if result.status == "denied" else 0
            if denied >= MAX_DENIED_IN_A_ROW:
                return "too_many_denied"
        return "max_steps"

    def _execute(self, call) -> ToolResult | None:
        kind = route(call)
        target = call.arguments.profile_id if kind == "TEST" else call.arguments.path
        step = {"n": len(self.run.steps) + 1, "request_id": call.request_id, "kind": kind,
                "target": target, "status": "running", "reason_code": None, "reason": None,
                "human": None, "cut_lines": [], "output": None, "diff": None, "duration": None,
                "events": [], "_t0": time.monotonic()}
        # Read the old text only where policy lets the agent write, never from a locked file.
        if kind == "EDIT" and self._policy.evaluate(call).decision == "ALLOW":
            try:
                self._current[target] = self._files.read_file(target)
            except (OSError, ValueError):
                self._current[target] = ""
            self._originals.setdefault(target, self._current[target])
        with self._lock:
            self.run.steps.append(step)
            self.run.version += 1
        try:
            result = execute_tool(call, self._request)
        except HTTPException as error:
            if error.status_code == 403:
                self._close(step, "denied", reason_code=str(error.detail))
                return ToolResult(request_id=call.request_id, status="denied",
                                  output=str(error.detail), source_id="gateway",
                                  trust_level="untrusted")
            self._close(step, "error", reason_code="GATEWAY_ERROR")
            return None
        if kind == "READ" and result.status == "success":
            self._recorder.record_exposure(ExposureReceipt(
                request_id=call.request_id, task_id=call.task_id, source_id=result.source_id))
        if result.status == "success" and kind == "EDIT":
            new = call.arguments.content
            added, removed = count_changes(self._current[target], new)
            step["diff"] = {"path": target, "added": added, "removed": removed,
                            "rows": diff_rows(self._current[target], new)}
            self._current[target] = new
        self._close(step, "done" if result.status == "success" else
                    "denied" if result.status == "denied" else "error", output=result.output)
        return result

    def _close(self, step: dict[str, Any], status: str, **values: Any) -> None:
        with self._lock:
            step.update(values, status=status, duration=time.monotonic() - step["_t0"])
            self.run.version += 1

    def _finish(self, reason: str) -> None:
        with self._lock:
            statuses = [s["status"] for s in self.run.steps]
            for step in self.run.steps:
                if step["status"] in ("running", "waiting"):
                    step["status"] = "error"
            if reason == "stopped":
                status = "stopped"
            elif "done" not in statuses:
                status = "failed"
            elif reason == "model_finished" and all(s == "done" for s in statuses):
                status = "completed"
            else:
                status = "partial"
            for path, old in sorted(self._originals.items()):
                new = self._current[path]
                if new != old:
                    added, removed = count_changes(old, new)
                    self.run.changes.append({"path": path, "added": added, "removed": removed,
                                             "rows": diff_rows(old, new)})
            self.run.final_text = getattr(self._agent, "final_text", None)
            self.run.stop_reason = reason
            self.run.duration = time.monotonic() - self._started
            self.run.status = status
            self.run.version += 1
        if self._on_finish is not None:
            self._on_finish(self.run)


def is_risky(payload: dict[str, Any]) -> bool:
    """True when approving needs a second confirmation."""
    graph = payload.get("graph") or {}
    return bool(payload.get("attack_lines") or payload.get("marked_lines")
                or graph.get("hostile_sources") or graph.get("flags"))
