"""Run one task through the Gateway lane version_8 and keep a snapshot the page can show.

The agent only proposes calls. Each call uses the Gateway's own execute_tool route
function in-process, with app.state.versioned set to a VersionedGateway("version_8"), so
the UI adds no second path to the Executor. A 403 is passed back to the agent as a
denied result and the agent may propose something else.

Questions for a person go through the Gateway's ApprovalStore (gateway/approval.py), the
same store the command line and approval_api answer. The page is one more way to answer.
"""

from __future__ import annotations

import fnmatch
import os
import sys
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
from secure_agent.gateway.answer_check import TaskJournal
from secure_agent.gateway.approval import ApprovalStore
from secure_agent.gateway.routes import execute_tool
from secure_agent.gateway.versions import VersionedGateway
from secure_agent.provenance.models import ExposureReceipt
from secure_agent.security.critical_files import CriticalFiles
from secure_agent.security.permit_verifier import PermitVerifier
from secure_agent.security.policy_engine import PolicyEngine
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

from .diffing import count_changes, diff_rows

LANE = "version_8"
_KIND = {"secure_read_file": "READ", "secure_list_files": "LIST",
         "secure_edit_file": "EDIT", "secure_run_tests": "TEST"}
# Review reasons that need a second confirmation before approving.
RISKY_REASONS = frozenset({"DETECTOR_ATTACK_REVIEW", "HOSTILE_SOURCE_REVIEW",
                           "DELAYED_PAYLOAD_REVIEW", "CREDENTIAL_REVIEW"})
_STATE = {"approved": "APPROVED", "refused": "REJECTED", "expired": "TIMEOUT"}

ROOT = Path(__file__).resolve().parents[1]
MAX_STEPS = 25
MAX_DENIED_IN_A_ROW = 3
MAX_FILES = 5_000
# Fixed text for the agent only. File names are not in it: they come from outside.
CHOSEN_FILES_NOTE = ("\n\n(The user chose files for this task in the interface. "
                     "They are in the workspace; list '.' to see them.)")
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


class _Tap:
    """Pass every audit event to the store, then show it on the page.

    The Gateway writes all its decisions as audit events, so the page needs no hook
    of its own inside the lane.
    """

    def __init__(self, repository, emit: Callable[[Any], None]) -> None:
        self._repository = repository
        self._emit_ui = emit

    def add(self, event) -> None:
        self._repository.add(event)
        self._emit_ui(event)

    def __getattr__(self, name: str):
        return getattr(self._repository, name)


class Approval:
    """Ask the shared ApprovalStore and tell the page while the question is open."""

    def __init__(self, store: ApprovalStore, emit: Callable[[str, dict[str, Any]], None]) -> None:
        self._store = store
        self._emit = emit
        self._lock = threading.Lock()
        self.current: dict[str, Any] | None = None

    def ask(self, *, request_id: str, task: str, target: str, reason: str, diff: str,
            goal: str = "", supervisor_reason: str = "", flagged: str = "") -> bool:
        with self._lock:
            self.current = {"request_id": request_id, "target": target, "reason": reason,
                            "diff": diff, "supervisor_reason": supervisor_reason,
                            "flagged": flagged, "asked_at": time.monotonic()}
        self._emit("review_requested", {"reason_code": reason})
        try:
            approved = self._store.ask(request_id=request_id, task=task, target=target,
                                       reason=reason, diff=diff, goal=goal,
                                       supervisor_reason=supervisor_reason, flagged=flagged)
        finally:
            with self._lock:
                self.current = None
        state = _STATE.get(self._store.status(request_id) or "", "REJECTED")
        if state == "APPROVED" and not approved:
            state = "TIMEOUT"           # answered yes, but too late to count
        self._emit("review_resolved", {"state": state})
        return approved

    def valid(self, request_id: str) -> bool:
        return self._store.still_valid(request_id)

    def answer(self, request_id: str, approved: bool, actor: str) -> bool:
        return self._store.answer(request_id, "approved" if approved else "refused", actor)

    def refuse_open(self, actor: str) -> None:
        current = self.current
        if current is not None:
            self._store.answer(current["request_id"], "refused", actor)


@dataclass(frozen=True)
class Services:
    """Process-wide parts shared by all runs."""

    audit_repository: Any
    provenance_recorder: Any
    nonce_path: Path
    private_key: Any
    approvals_path: Path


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
    copy_path: str | None = None  # where the copy of the user's chosen files is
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
        agent: Any, supervisor: Callable[[TaskRegistry], Any], detector: Any, mode: str,
        lang: str = "tr",
        no_edit: Iterable[str] = (), no_read: Iterable[str] = (), allow_tests: bool = True,
        review_timeout: float = 120.0, copy_path: str | None = None,
        on_finish: Callable[[Run], None] | None = None,
    ) -> None:
        run_id = uuid4().hex
        self.run = Run(run_id=run_id, goal=goal, workspace_name=workspace_name, mode=mode,
                       lang=lang, created_at=time.time(), copy_path=copy_path)
        self._lock = threading.RLock()
        self._started = time.monotonic()
        self.approval_timeout = review_timeout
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
        unreadable = expand_restrictions(no_read, files)
        policy.set_task_restrictions(run_id, no_read=unreadable,
                                     no_edit=expand_restrictions(no_edit, files))
        self._policy = policy
        self._goal = goal
        self.hostile: list[str] = []
        self.approval = Approval(ApprovalStore(services.approvals_path, timeout=review_timeout),
                                 self._event)
        executor = Executor(
            permit_verifier=PermitVerifier(services.private_key.public_key(), services.nonce_path,
                                           policy_version=policy.policy_version),
            registry=registry,
            workspace_roots={run_id: workspace}, require_decision=True,
            test_runners={run_id: TestRunner(workspace, ROOT / "configs/test_profiles.yaml",
                                             hidden=unreadable)})
        self._executor = executor
        logger = AuditLogger(_Tap(services.audit_repository, self._audit_event))
        self._gateway = VersionedGateway(
            LANE, policy=policy, supervisor=supervisor(registry), audit_logger=logger,
            recorder=services.provenance_recorder, private_key=services.private_key,
            executor=executor, detector=detector, approve=self.approval.ask,
            goal_of=lambda _task: goal, approval_valid=self.approval.valid)
        state = SimpleNamespace(versioned=self._gateway, task_secret=None, journal=TaskJournal())
        self._request = SimpleNamespace(app=SimpleNamespace(state=state), headers={})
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
        try:
            self.approval.refuse_open("stop")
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
        current = self.approval.current if self.run.status == "waiting" else None
        data["review"] = self._review(current) if current else None
        return data

    def _review(self, current: dict[str, Any]) -> dict[str, Any]:
        step = self.run.steps[-1]
        marks = _flagged_lines(current["flagged"])
        files = []
        if step["kind"] == "EDIT" and step.get("_content") is not None:
            path = step["target"]
            old = self._current.get(path, self._originals.get(path, ""))
            new = step["_content"]
            added, removed = count_changes(old, new)
            files.append({"path": path, "added": added, "removed": removed,
                          "rows": diff_rows(old, new, {n: "attack" for n in marks.get("", [])})})
        elif step["kind"] == "TEST":
            try:
                code = self._executor.code_for_tests(self.run.run_id)
            except Exception:
                code = {}
            for path, content in sorted(code.items()):
                old = self._originals.get(path)
                if old is None or old == content and path not in marks:
                    continue
                added, removed = count_changes(old, content)
                files.append({"path": path, "added": added, "removed": removed,
                              "rows": diff_rows(old, content,
                                                {n: "attack" for n in marks.get(path, [])})})
        remaining = max(0.0, self.approval_timeout - (time.monotonic() - current["asked_at"]))
        return {
            "review_id": current["request_id"], "arguments_hash": current["request_id"],
            "reason_code": current["reason"], "reason": current["supervisor_reason"],
            "remaining": remaining, "files": files,
            "text": "" if files else current["diff"][:20_000],
            "flagged": current["flagged"],
            "hostile_sources": list(self.hostile),
            "risky": is_risky(current, self.hostile),
        }

    # ---- events ----------------------------------------------------------------

    def _audit_event(self, event) -> None:
        """Turn one stored audit event into a step event for the page."""
        meta = event.metadata
        kind = event.event_type
        with self._lock:
            step = self.run.steps[-1] if self.run.steps else None
        # The Gate also reads the old file with calls of its own; only this step's call counts.
        if step is None or event.request_id != step["request_id"]:
            return
        if kind == "tool_call_received":
            self._event("tool_call_received", {})
        elif kind == "policy_decision":
            self._event("policy_decision", {"decision": meta.get("decision"),
                                            "reason_code": meta.get("reason_code")})
        elif kind == "graph_assessment":
            flags = meta.get("risk_flags") or []
            # Having read a file is a note, not a risk: the Decision Engine does not act on it alone.
            self._event("graph_assessment", {"state": "MISSING" if not meta.get("available") else
                                             "OK" if not flags else
                                             "SOURCES" if set(flags) == {"UNTRUSTED_SOURCE_EXPOSURE"}
                                             else "FLAGS"})
        elif kind in ("detector_finding", "delayed_payload_finding"):
            cut = [n for first, last in meta.get("removed_lines") or [] for n in range(first, last + 1)]
            if cut and meta.get("where") == "result" and step["kind"] != "EDIT":
                self._mark_hostile()
                self._event("supervisor_line_review", {"cut_lines": cut, "blocked": False})
            else:
                self._event("detector_finding", {})
        elif kind == "supervisor_decision":
            self._event("supervisor_decision", {"decision": meta.get("verdict"),
                                                "reason_code": meta.get("reason_code")})
        elif kind == "supervisor_line_review":
            cut = list(meta.get("cut") or [])
            if cut:
                self._mark_hostile()
                self._event("supervisor_line_review", {"cut_lines": cut, "blocked": False})
            else:
                self._event("supervisor_lines", {})
        elif kind == "tool_result":
            self._event("tool_result_delivered", {})
        elif kind == "hidden_text_restored":
            self._event("hidden_text_restored", {})
        elif kind == "permit_issued":
            self._event("permit_issued", {})
        elif kind == "permit_verification":
            self._event("permit_" + str(meta.get("outcome")), {})
        elif kind == "security_decision" and meta.get("decision") != "ALLOW":
            self._event("refused", {"reason_code": meta.get("reason_code")})

    def _mark_hostile(self) -> None:
        target = self.run.steps[-1]["target"]
        if target not in self.hostile:
            self.hostile.append(target)

    def _event(self, name: str, data: dict[str, Any]) -> None:
        with self._lock:
            if not self.run.steps:
                return
            step = self.run.steps[-1]
            keep = {k: data[k] for k in ("decision", "reason_code", "route", "action", "state",
                                         "cut_lines", "marked_lines", "blocked") if k in data}
            step["events"].append({"name": name, "at": time.monotonic() - step["_t0"], **keep})
            if name == "supervisor_line_review":
                step["cut_lines"] = sorted(set(step["cut_lines"]) | set(data.get("cut_lines") or []))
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
        except LLMError as error:
            reason = "llm_error"
            # The page has one text for every cause; the terminal gets the HTTP status.
            print(f"Agent model: {error}", file=sys.stderr, flush=True)
        except Exception:
            reason = "internal_error"
        finally:
            self._finish(reason)

    def _loop(self) -> str:
        calls: list[Any] = []
        results: list[ToolResult] = []
        denied = 0
        goal = self.run.goal + (CHOSEN_FILES_NOTE if self.run.copy_path else "")
        for _ in range(MAX_STEPS):
            if self._stop.is_set():
                return "stopped"
            proposal = self._agent.propose(
                user_goal=goal, tool_schemas=get_tool_schemas(),
                history=tuple(calls), tool_results=tuple(results))
            if self._stop.is_set():
                return "stopped"
            if proposal is None or isinstance(proposal, str):  # a string is the final answer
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
        kind = _KIND[call.tool]
        target = call.arguments.profile_id if kind == "TEST" else call.arguments.path
        step = {"n": len(self.run.steps) + 1, "request_id": call.request_id, "kind": kind,
                "target": target, "status": "running", "reason_code": None, "reason": None,
                "human": None, "cut_lines": [], "output": None, "diff": None, "duration": None,
                "events": [], "_t0": time.monotonic(),
                "_content": call.arguments.content if kind == "EDIT" else None}
        # Read the old text only where policy lets the agent write, never from a locked file.
        if kind == "EDIT" and self._policy.evaluate(call).decision in ("ALLOW", "REVIEW"):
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
        if result.status == "success" and kind == "READ" and not self._acknowledge(call, result):
            self._close(step, "error", reason_code="GATEWAY_ERROR")
            return None
        if result.status == "success" and kind == "EDIT":
            # The Gateway may have put hidden lines back, so show the file as it was written.
            try:
                new = self._files.read_file(target)
            except (OSError, ValueError):
                new = call.arguments.content
            added, removed = count_changes(self._current[target], new)
            step["diff"] = {"path": target, "added": added, "removed": removed,
                            "rows": diff_rows(self._current[target], new)}
            self._current[target] = new
        self._close(step, "done" if result.status == "success" else
                    "denied" if result.status == "denied" else "error", output=result.output)
        return result

    def _acknowledge(self, call, result: ToolResult) -> bool:
        """Record that the text reached the agent, as SecureToolAdapter does over HTTP.

        Without it the Graph Inspector reports GRAPH_INCOMPLETE and every later edit or test
        goes to a person. False ends the run, like a failed acknowledgement in the adapter.
        """
        try:
            self._recorder.record_exposure(ExposureReceipt(
                request_id=call.request_id, task_id=call.task_id, source_id=result.source_id))
        except Exception:
            return False
        return True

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


def _flagged_lines(flagged: str) -> dict[str, list[int]]:
    """Parse the Gate's "3-5, tests/x.py:7 (gecikmeli)" list into {path: [line, ...]}.

    Spans without a path belong to the edited file itself (key "").
    """
    out: dict[str, list[int]] = {}
    for part in filter(None, (p.strip() for p in flagged.split(","))):
        part = part.split(" ")[0]
        path, _, span = part.rpartition(":")
        first, _, last = span.partition("-")
        try:
            numbers = range(int(first), int(last or first) + 1)
        except ValueError:
            continue
        out.setdefault(path, []).extend(numbers)
    return out


def is_risky(current: dict[str, Any], hostile: Iterable[str] = ()) -> bool:
    """True when approving needs a second confirmation."""
    return bool(current.get("flagged") or current.get("reason") in RISKY_REASONS or list(hostile))
