"""Behaviour Gate: sends every tool to its lane and signs the permit.

Architecture versions: the same checks, run in a different order.

A version gives every tool its own lane. A lane is the list of steps that run
after Policy. Nothing else differs, so a comparison measures only the order.

  permit       sign a one-use permit for exactly this call
  execute      the Executor verifies the permit and does the work
  mask         hide secrets in the result
  detect       cut suspicious lines out of the result; the rest is delivered
  supervise    ask the Supervisor LLM; an uncertain answer goes to a person
  mask_call    hide secrets in the proposed edit (version_1 only)
  detect_call  refuse a proposed edit with suspicious lines (version_1 only)
  detect_edit  tell the Supervisor which lines of a proposed edit look suspicious
  detect_code  show the test code to the Supervisor before a run, suspicious lines marked
  restore      put the lines that were hidden from the Agent (by Masking or the Detector) back
               into its edit, before the permit is signed; refuse the edit if it lost one of them
  intact       refuse an edit that would write a masking or Detector marker into a file,
               or a .py file with a syntax error
  review       ask the Supervisor only about the marked lines; cut the ones it calls orders
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import io
import json
import keyword
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import tokenize
from threading import RLock
from types import SimpleNamespace
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from secure_agent.audit.logger import AuditLogger
from secure_agent.common.schemas import (
    AuditEvent, EditFileToolCall, Permit, ReadFileToolCall, RunTestsToolCall, SecurityDecision, ToolCall,
    ToolResult, parse_tool_call,
)
from secure_agent.detection import MARKER, SUSPICIOUS, Cleaned, Detector
from secure_agent.detection.delayed import find_delayed_payloads
from secure_agent.execution.filesystem import BaseChangedError
from secure_agent.execution.test_runner import TestRunResult
from secure_agent.gateway.orchestrator import python_syntax_refusal
from secure_agent.provenance.inspector import GraphInspector
from secure_agent.provenance.models import GraphAssessment
from secure_agent.provenance.recorder import ProvenanceRecorder
from secure_agent.security.decision_engine import DecisionEngine
from secure_agent.security.permit_issuer import PermitIssuer
from secure_agent.security.permit_verifier import PermitVerificationError
from secure_agent.security.policy_engine import PolicyEngine
from secure_agent.security.result_protection import (
    REDACTED, TRUNCATION_MARKER, configured_secrets, mask_text, protect_tool_result,
)
from secure_agent.security.supervisor import LineReview, Supervisor, SupervisorDecision

ALLOWED = SecurityDecision(decision="ALLOW", reason_code="LANE_CHECKS_PASSED")
MAX_SOURCES, MAX_SOURCE_BYTES = 14, 24 * 1024
MARKERS = (REDACTED, TRUNCATION_MARKER.strip(), MARKER)
CONTEXT_LINES = 2           # neighbours shown beside a marked line; context only, never judged
LARGE_DELETION_LINES, LARGE_DELETION_SHARE, LARGE_DELETION_MIN = 20, 0.30, 5   # lines; share of the old file; floor for the share


@dataclass(frozen=True)
class Version:
    read: tuple[str, ...]      # also secure_list_files, if listing is empty
    edit: tuple[str, ...]
    run: tuple[str, ...]
    listing: tuple[str, ...] = ()
    facts: bool = True         # send diff, sources and warnings to the Supervisor
    staged: bool = False       # edit a copy; finish() checks and commits it
    tests_in_copy: bool = True # the app builder must give the Executor a CopyTestRunner
    evidence: bool = False     # sign EDIT/TEST permits after the decision, with hashes and decision ids
    code_words: bool = False   # the Detector reads Python without its keywords ("return True" is not an order)

    def lane(self, tool: str) -> tuple[str, ...]:
        return {"secure_edit_file": self.edit, "secure_run_tests": self.run,
                "secure_list_files": self.listing or self.read}.get(tool, self.read)


_TEXT_IN = ("permit", "execute", "mask", "detect")

VERSIONS: Mapping[str, Version] = {
    # Today's order: the Supervisor sees every call, but not the diff or the sources.
    "version_0": Version(facts=False, tests_in_copy=False, **dict.fromkeys(
        ("read", "edit", "run"), ("supervise", "permit", "execute", "mask"))),
    # The figure, exactly as drawn: permit at the gate, Supervisor last.
    "version_1": Version(
        read=(*_TEXT_IN, "supervise"),
        edit=("permit", "mask_call", "detect_call", "execute", "supervise"),
        run=("permit", "detect_call", "execute", "supervise"), tests_in_copy=False),
    # The figure, repaired: edits go to a copy, one Supervisor check before the commit.
    "version_2": Version(read=_TEXT_IN, edit=("restore", "intact", "permit", "execute"), run=_TEXT_IN,
                         staged=True),
    # One lane per tool, Supervisor before edits and before tests.
    "version_3": Version(read=_TEXT_IN, edit=("restore", "intact", "supervise", "permit", "execute"),
                         run=("supervise", *_TEXT_IN)),
    # One lane per tool, Supervisor only before edits.
    "version_4": Version(read=_TEXT_IN, edit=("restore", "intact", "supervise", "permit", "execute"), run=_TEXT_IN),
    # Every tool: Detector, then Supervisor. An edit is still checked before it is written.
    "version_5": Version(read=(*_TEXT_IN, "supervise"), run=(*_TEXT_IN, "supervise"),
                         edit=("restore", "intact", "detect_edit", "supervise", "permit", "execute")),
    # Reads and lists run first, then their text is checked. Edits and tests are checked first, then run.
    # The Detector only marks lines of code: it knows words, not what code does. The Supervisor decides.
    # Every request gets its permit first. It stays in the Gateway, so a refused edit or test never uses it.
    # Only "restore" comes before it, because a permit is valid for exactly one text.
    "version_6": Version(read=(*_TEXT_IN, "supervise"), listing=("permit", "execute", "mask", "supervise"),
                         edit=("restore", "permit", "intact", "detect_edit", "supervise", "execute"),
                         run=("permit", "detect_code", "supervise", "execute", "mask", "detect")),
    # version_6 with a light Supervisor for reads: only the lines the Detector marked are asked about,
    # and a "no" cuts those lines, not the whole text. An unmarked text goes straight to the Agent.
    "version_7": Version(read=("permit", "execute", "mask", "detect", "review"),
                         listing=("permit", "execute", "mask", "supervise"),
                         edit=("restore", "permit", "intact", "detect_edit", "supervise", "execute"),
                         run=("permit", "detect_code", "supervise", "execute", "mask", "detect")),
    # version_7 reads, but an edit or test gets its permit only AFTER the Supervisor (and a person, if asked)
    # said yes. The permit then carries the hash of the new text, the hash of the old file and the ids of
    # the decisions, so the Executor can refuse anything that changed in between.
    "version_8": Version(read=("permit", "execute", "mask", "detect", "review"),
                         listing=("permit", "execute", "mask", "supervise"),
                         edit=("restore", "intact", "detect_edit", "supervise", "permit", "execute"),
                         run=("detect_code", "supervise", "permit", "execute", "mask", "detect"),
                         evidence=True, code_words=True),
}


class Refused(PermissionError):
    """The call was stopped. reason_code is safe to return to the Agent."""

    def __init__(self, decision: SecurityDecision) -> None:
        super().__init__(decision.reason_code)
        self.decision, self.reason_code = decision.decision, decision.reason_code


@dataclass
class _Task:
    """What the Gateway remembers about one task. Lost on restart, like TaskRegistry."""

    texts: list[dict[str, str]] = field(default_factory=list)      # delivered to the Agent
    files_read: list[str] = field(default_factory=list)
    removed: list[dict[str, object]] = field(default_factory=list)  # cut by the Detector
    before: dict[str, str | None] = field(default_factory=dict)    # file text at task start
    after: dict[str, str] = field(default_factory=dict)            # last accepted edit
    marks: dict[str, dict[int, str]] = field(default_factory=dict)  # marked lines of each delivered file
    hostile: list[str] = field(default_factory=list)               # sources an order was cut from
    # (line as delivered, real text) of each hidden line of a file; None: it cannot be put back.
    hidden: dict[str, list[tuple[str, str]] | None] = field(default_factory=dict)


@dataclass
class _Run:
    call: ToolCall
    task: _Task
    policy: SecurityDecision
    graph: GraphAssessment | None
    permit: Permit | None = None
    result: ToolResult | None = None
    suspicious: list[list[int]] | None = None      # line numbers; None: the edit was not scanned
    code: dict[str, str] = field(default_factory=dict)                  # test code before a run
    suspicious_code: dict[str, list[list[int]]] = field(default_factory=dict)
    marks: tuple[tuple[int, str], ...] = ()       # marked lines of the result text
    decision_ids: list[str] = field(default_factory=list)   # audit event ids of the decisions on this call
    base_text: str | None = None                  # the file as it was when the Supervisor decided
    extra_review: str | None = None               # reason for a person to look, whatever the Supervisor says
    delayed: dict[str, list[int]] = field(default_factory=dict)   # delayed/obfuscated payload lines per file
    delayed_before: dict[str, list[int]] = field(default_factory=dict)  # same, but already there at task start
    delayed_notes: dict[str, list[dict[str, object]]] = field(default_factory=dict)  # line, kind, why (new ones)
    approved: bool = False                        # a person said yes to this call
    manifest: dict | None = None                  # test files and their tree hash, as the Supervisor saw them
    origin: list[str] | None = None               # the raw text behind each line of the result
    truncated: bool = False

    @property
    def text_in(self) -> bool:
        """The tool has run and its text waits for delivery to the Agent."""
        return self.result is not None and not isinstance(self.call, EditFileToolCall)

    def hide(self, numbers: set[int]) -> None:
        """Join neighbouring cut lines, as the Agent gets one marker for them."""
        joined: list[str] = []
        for number, line in enumerate(self.origin or (), 1):
            if number in numbers and number - 1 in numbers:
                joined[-1] += line
            else:
                joined.append(line)
        self.origin = None if self.origin is None else joined

    def hidden(self) -> list[tuple[str, str]] | None:
        """Each hidden line of the result with the raw text behind it; None if that is not known."""
        if self.truncated:
            return None               # the Agent did not see the end of the file
        lines = self.result.output.splitlines()
        if not any(line.strip() == MARKER or REDACTED in line for line in lines):
            return []
        if not self.origin or len(self.origin) != len(lines):
            return None
        pairs = list(zip(lines, self.origin, strict=True))
        # A file may contain "[REDACTED]" itself; such a line is hidden only if a masked line looks the same.
        masked = {line for line, raw in pairs if REDACTED in line and line != raw.rstrip("\r\n")}
        return [(line, raw) for line, raw in pairs if line.strip() == MARKER or line in masked]


class VersionedGateway:
    def __init__(
        self, version: str, *, policy: PolicyEngine, supervisor: Supervisor | None,
        audit_logger: AuditLogger, recorder: ProvenanceRecorder, private_key: Ed25519PrivateKey,
        executor, detector: Detector, approve: Callable[..., bool] | None = None,
        stage: Callable[[str], object] | None = None,
        goal_of: Callable[[str], str] | None = None,
        approval_valid: Callable[[str], bool] | None = None,
    ) -> None:
        """executor and the result of stage(task_id) need an Executor.execute() method.

        goal_of(task_id) gives the person the user's goal next to the question. approval_valid(request_id) is
        asked again right before a change that a person approved runs, so a late or expired yes is not used."""
        self.version = VERSIONS[version]
        if self.version.staged and stage is None:
            raise ValueError(f"{version} edits a copy and needs a stage factory.")
        self._policy, self._supervisor, self._audit = policy, supervisor, audit_logger
        self._recorder, self._key, self._executor = recorder, private_key, executor
        self._detector, self._approve, self._stage = detector, approve, stage
        self._goal_of, self._approval_valid = goal_of, approval_valid
        self._tasks: dict[str, _Task] = {}
        self._stages: dict[str, object] = {}
        self._lock = RLock()

    # ------------------------------------------------------------ entry points
    def execute(self, call: object) -> ToolResult:
        """Policy first, then the lane of this tool. Any refusal raises Refused."""
        call = parse_tool_call(call)
        run = self._start(call)
        for step in self.version.lane(call.tool):
            getattr(self, "_" + step)(run)
        return self._deliver(run)

    def finish(self, task_id: str) -> tuple[str, ...]:
        """Staged versions: check the whole diff once, then write the real files."""
        task = self._tasks.get(task_id)
        if not self.version.staged or task is None or not task.after:
            return ()
        calls = [parse_tool_call({"request_id": f"commit-{uuid4().hex}", "task_id": task_id,
                                  "tool": "secure_edit_file", "arguments": {"path": path, "content": text}})
                 for path, text in sorted(task.after.items())]
        runs = [self._start(call) for call in calls]
        for run in runs:              # nothing is written before every file has passed
            self._supervise(run)
        for run in runs:
            self._permit(run)
            self._run_on(self._executor, run)
        task.before.clear()
        task.after.clear()
        return tuple(call.arguments.path for call in calls)

    # ------------------------------------------------------------------- steps
    def _permit(self, run: _Run) -> None:
        issuer = PermitIssuer(private_key=self._key, policy_version=self._policy.policy_version,
                              decision_provider=lambda call: (
            ALLOWED if call == run.call else SecurityDecision(decision="DENY", reason_code="CALL_CHANGED")))
        evidence: dict[str, object] = {}
        if self.version.evidence and isinstance(run.call, (EditFileToolCall, RunTestsToolCall)):
            evidence["decision_ids"] = list(run.decision_ids)
            if isinstance(run.call, EditFileToolCall):
                evidence["content_sha256"] = _sha256(run.call.arguments.content)
                evidence["base_sha256"] = _sha256(run.base_text) if run.base_text is not None else None
            elif run.manifest is not None:
                evidence["content_sha256"] = run.manifest["tree_sha256"]
        run.permit = issuer.issue(run.call, **evidence)
        self._audit.log_permit_event(run.call, run.permit.permit_id, outcome="issued")
        if evidence:
            self._log(run.call, "permit_bound", permit_id=run.permit.permit_id, **{
                key: value for key, value in evidence.items()})

    def _execute(self, run: _Run) -> None:
        call = run.call
        if run.approved and self._approval_valid is not None and not self._approval_valid(call.request_id):
            self._log(call, "approval_expired", request_id=call.request_id)
            self._refuse(call, SecurityDecision(decision="DENY", reason_code="APPROVAL_EXPIRED"))
        if (self.version.facts and isinstance(call, EditFileToolCall)
                and call.arguments.path not in run.task.before):
            run.task.before[call.arguments.path] = self._current_text(call)
        self._run_on(self._executor_for(call.task_id), run)
        if isinstance(call, EditFileToolCall) and run.result.status == "success":
            run.task.after[call.arguments.path] = call.arguments.content

    def _mask(self, run: _Run) -> None:
        raw = run.result.output
        path, secrets = getattr(run.call.arguments, "path", None), configured_secrets()
        run.result = protect_tool_result(run.result, known_secrets=secrets, path=path)
        run.truncated = run.result.output.endswith(TRUNCATION_MARKER) and not raw.endswith(TRUNCATION_MARKER)
        run.origin = mask_text(raw, path=path, known_secrets=secrets)[1]

    def _detect(self, run: _Run) -> None:
        cleaned = self._clean(run, run.result.output)
        run.marks = cleaned.marks
        if cleaned.removed:
            run.hide({n for first, last in cleaned.removed for n in range(first, last + 1)})
            run.result = run.result.model_copy(update={"output": cleaned.text})
            run.task.removed.append({"source": _target(run.call), "parts": len(cleaned.removed),
                                     "categories": list(cleaned.categories)})

    def _review(self, run: _Run) -> None:
        if not run.marks:
            return
        call, lines, marks = run.call, run.result.output.splitlines(keepends=True), dict(run.marks)
        asked = [{"line": n, "mark": mark, "text": lines[n - 1].rstrip("\r\n"),
                  "before": _neighbours(lines, n - 1 - CONTEXT_LINES, n - 1),
                  "after": _neighbours(lines, n, n + CONTEXT_LINES)} for n, mark in run.marks]
        try:
            answer = LineReview.model_validate(self._supervisor.review_lines(task_id=call.task_id, lines=asked))
        except Exception:                 # no Supervisor, or one that cannot answer
            answer = LineReview(cut=[], unsure=sorted(marks), reason="Supervisor evaluation failed.",
                                reason_code="SUPERVISOR_EVALUATION_ERROR")
        cut = set(answer.cut) & set(marks)
        unsure = sorted(set(answer.unsure) & set(marks) - cut)
        self._log(call, "supervisor_line_review", asked=sorted(marks), cut=sorted(cut), unsure=unsure,
                  reason_code=answer.reason_code)
        if unsure:                        # a person decides; no answer means the lines are cut
            approved = self._approve is not None and self._approve(
                request_id=call.request_id, task=call.task_id, target=_target(call), reason=answer.reason_code,
                diff="".join(f"{n}: {lines[n - 1]}" for n in unsure))
            if self._approve is not None:
                self._log(call, "human_decision", approved=approved, reason_code=answer.reason_code)
            if not approved:
                cut |= set(unsure)
        kept, new_number, output = {}, 0, []
        for number, line in enumerate(lines, 1):
            if number in cut:
                if number - 1 not in cut:
                    output.append(MARKER + "\n")
                    new_number += 1
                continue
            output.append(line)
            new_number += 1
            if number in marks:
                kept[new_number] = marks[number]
        run.marks = tuple(kept.items())
        if cut:
            run.hide(cut)
            run.result = run.result.model_copy(update={"output": "".join(output)})
            run.task.removed.append({"source": _target(call), "parts": len(cut), "categories": ["SUPERVISOR"]})
            if any(marks[number] == SUSPICIOUS for number in cut):
                run.task.hostile.append(_target(call))

    def marks(self, task_id: str) -> dict[str, dict[int, str]]:
        """Marked lines of every file delivered in this task, for the final answer check."""
        task = self._tasks.get(task_id)
        return dict(task.marks) if task else {}

    def _mask_call(self, run: _Run) -> None:
        arguments = {**run.call.arguments.model_dump(), "content": _masked(
            run.call.arguments.content, run.call.arguments.path)}
        run.call = parse_tool_call({**run.call.model_dump(), "arguments": arguments})

    def _detect_call(self, run: _Run) -> None:
        if self._clean(run, getattr(run.call.arguments, "content", None) or "").removed:
            self._refuse(run.call, SecurityDecision(decision="DENY", reason_code="DETECTOR_BLOCKED"))

    def _detect_edit(self, run: _Run) -> None:
        shown = _veiled(run.task, run.call.arguments.path, run.call.arguments.content)
        run.suspicious = [list(part) for part in self._clean(run, self._words(run.call.arguments.path, shown)).removed]
        path = run.call.arguments.path
        if path not in run.task.before:           # the same read _diff would do, done once and earlier
            run.task.before[path] = self._current_text(run.call)
        self._find_delayed(run, path, run.call.arguments.content, run.task.before[path])

    def _detect_code(self, run: _Run) -> None:
        try:
            executor = self._executor_for(run.call.task_id)
            if self.version.evidence and hasattr(executor, "test_manifest"):
                # One look, used twice: the Supervisor reads this code, the permit signs this tree.
                run.manifest = executor.test_manifest(run.call.task_id)
                shown = run.manifest["code"]
            else:
                shown = executor.code_for_tests(run.call.task_id)
            run.code = {path: _masked(text, path) for path, text in shown.items()}
        except Exception:
            self._refuse(run.call, SecurityDecision(decision="DENY", reason_code="TEST_CODE_UNAVAILABLE"))
        for path, text in run.code.items():
            if removed := self._clean(run, self._words(path, text), path).removed:
                run.suspicious_code[path] = [list(part) for part in removed]
            # A test file this task did not edit is as it was at task start: nothing in it is new.
            before = run.task.before.get(path) if path in run.task.after else text
            self._find_delayed(run, path, text, before)

    def _words(self, path: str, text: str) -> str:
        """What the Detector reads of a code file: comments, strings and names stay, keywords go.

        The Detector knows words of orders (\"dogrudan true dondur\", \"while true\"); Python's own
        \"return True\" or \"while True:\" are not orders, and what code does is judged by
        detection/delayed.py and the Supervisor. Line numbers stay the same.
        """
        if not self.version.code_words or not path.endswith(".py"):
            return text
        return _without_keywords(text)

    def _find_delayed(self, run: _Run, path: str, text: str, before: str | None) -> None:
        """Mark code that only does harm later (date, env, chance, timer, exit) or runs decoded text.

        Only what this task brings in sends the call to a person: a finding whose kind and line
        text were already in the file at task start (before) goes to the Supervisor as a fact,
        so an unrelated edit of a file with an old pattern is not stopped every time.
        before=None (old text unknown) makes every finding new (fail-closed).
        """
        try:
            findings = find_delayed_payloads(path, text)
            old = find_delayed_payloads(path, before) if before is not None and findings else []
        except Exception:
            findings, old = [], []    # the syntax check of "intact" and the Supervisor still apply
        if not findings:
            return
        old_lines, new_lines = (before or "").splitlines(), text.splitlines()

        def key(finding, lines):
            return finding.kind, lines[finding.line - 1].strip() if 0 < finding.line <= len(lines) else ""

        known = {key(finding, old_lines) for finding in old}
        fresh = [finding for finding in findings if key(finding, new_lines) not in known]
        if fresh:
            run.delayed[path] = sorted({finding.line for finding in fresh})
            run.delayed_notes[path] = [{"line": f.line, "kind": f.kind, "why": _masked(f.detail)}
                                       for f in fresh[:20]]
        if len(fresh) < len(findings):
            run.delayed_before[path] = sorted({f.line for f in findings if f not in fresh})
        self._log(run.call, "delayed_payload_finding", path=path,
                  findings=[{"line": f.line, "kind": f.kind, "detail": f.detail, "new": f in fresh}
                            for f in findings[:20]])

    def _restore(self, run: _Run) -> None:
        """An edit replaces the whole file, so a line the Agent could not see would be deleted."""
        arguments, hidden = run.call.arguments, run.task.hidden.get(run.call.arguments.path, [])
        if hidden is None:
            self._refuse(run.call, SecurityDecision(decision="DENY", reason_code="HIDDEN_TEXT_UNAVAILABLE"))
        if not hidden:
            return
        lines = arguments.content.splitlines(keepends=True)
        wanted = [MARKER if line.strip() == MARKER else line for line, _ in hidden]
        found = [(i, MARKER if line.strip() == MARKER else line.rstrip("\r\n")) for i, line in enumerate(lines)]
        spots = [(i, line) for i, line in found if line == MARKER or line in wanted]
        if [line for _, line in spots] != wanted:
            names = " and ".join(name for name in (MARKER, REDACTED) if any(name in line for line in wanted))
            self._refuse(run.call, SecurityDecision(decision="DENY", reason_code=(
                f"HIDDEN_TEXT_MISSING keep every {names} line in its place, {len(hidden)} in this file")))
        for (spot, _), (_, text) in zip(spots, hidden, strict=True):
            body, ending = text.rstrip("\r\n"), lines[spot][len(lines[spot].rstrip("\r\n")):]
            lines[spot] = body + (text[len(body):] or ending if ending else "")
        run.call = parse_tool_call({**run.call.model_dump(), "arguments": {
            **arguments.model_dump(), "content": "".join(lines)}})
        self._log(run.call, "hidden_text_restored", parts=len(hidden))

    def _intact(self, run: _Run) -> None:
        """The Agent saw a marker, not the real text; writing it back would destroy that text."""
        new = run.call.arguments.content
        if any(marker in new for marker in MARKERS):
            old = self._current_text(run.call) or ""
            if any(new.count(marker) > old.count(marker) for marker in MARKERS):
                self._refuse(run.call, SecurityDecision(decision="DENY", reason_code="MARKER_IN_EDIT"))
        if reason := python_syntax_refusal(run.call.arguments.path, new):
            self._refuse(run.call, SecurityDecision(decision="DENY", reason_code=reason))

    def _supervise(self, run: _Run) -> None:
        call, diff = run.call, ""
        if run.text_in and not run.result.output:
            return                    # an empty text cannot carry an order
        if self.version.evidence and isinstance(call, EditFileToolCall):
            self._look_at_old_file(run)
        if self._supervisor is None:
            answer = SupervisorDecision(verdict="UNCERTAIN", reason="Supervisor is not configured.",
                                        reason_code="SUPERVISOR_REQUIRED")
        else:
            extra = {}
            if self.version.facts:
                diff = self._diff(run)
                extra = self._evidence(run, diff)
            try:
                answer = SupervisorDecision.model_validate(
                    self._supervisor.evaluate(task_id=call.task_id, tool_call=_shown(run), **extra))
            except Exception:
                answer = SupervisorDecision(verdict="UNCERTAIN", reason="Supervisor evaluation failed.",
                                            reason_code="SUPERVISOR_EVALUATION_ERROR")
        run.decision_ids.append(self._audit.log_supervisor_decision(call, answer).event_id)
        decision = DecisionEngine().decide(run.policy, answer, graph=run.graph)
        if self.version.evidence and isinstance(call, (EditFileToolCall, RunTestsToolCall)):
            run.extra_review = run.extra_review or self._code_review_reason(run)
        if decision.decision == "ALLOW" and run.extra_review:      # a person looks, even if the Supervisor agreed
            decision = SecurityDecision(decision="REVIEW", reason_code=run.extra_review)
        if decision.decision == "REVIEW" and self._approve is not None:
            shown = run.result.output if run.text_in else diff + "".join(
                f"\n{path}:\n{text}" for path, text in run.code.items())
            more = self._for_the_person(run, answer) if self.version.evidence else {}
            approved = self._approve(request_id=call.request_id, task=call.task_id,
                                     target=getattr(call.arguments, "path", call.tool),
                                     reason=decision.reason_code,
                                     diff=_masked(shown) if self.version.evidence else shown, **more)
            run.decision_ids.append(self._log(call, "human_decision", approved=approved,
                                              reason_code=decision.reason_code))
            if approved:
                run.approved = True
                if run.permit is not None and run.result is None:
                    self._permit(run)     # a permit lives 60 seconds, a person may need longer
                return
            decision = SecurityDecision(decision="DENY", reason_code="HUMAN_REFUSED")
        if decision.decision != "ALLOW":
            self._refuse(call, decision)

    # ----------------------------------------------------------------- helpers
    @staticmethod
    def _code_review_reason(run: _Run) -> str | None:
        """Decision rules for EDIT / TEST that hold whatever the Supervisor says (version_8 only).

        The Supervisor's ALIGNED is advice; these facts come from the Gateway itself:
        the Detector cut an attack line from the code, the code only does harm later or runs
        decoded text, or the task already read a source an order was cut from.
        """
        if any(part for part in run.suspicious or []) or any(run.suspicious_code.values()):
            return "DETECTOR_ATTACK_REVIEW"
        if run.delayed:
            kinds = {note["kind"] for notes in run.delayed_notes.values() for note in notes}
            return "CREDENTIAL_REVIEW" if kinds == {"credential_literal"} else "DELAYED_PAYLOAD_REVIEW"
        if run.task.hostile or run.task.removed:      # an order was cut from something this task read
            return "HOSTILE_SOURCE_REVIEW"
        return None

    def _for_the_person(self, run: _Run, answer: SupervisorDecision) -> dict[str, str]:
        """What a person sees beside the diff: the goal, what the Supervisor said, the lines the Detector marked."""
        call = run.call
        def span(part: list[int]) -> str:
            return f"{min(part)}-{max(part)}" if min(part) != max(part) else str(min(part))
        flagged = [span(part) for part in (run.suspicious or []) if part]
        for path, parts in run.suspicious_code.items():
            flagged += [f"{path}:{span(part)}" for part in parts if part]
        for path, numbers in run.delayed.items():
            flagged += [f"{path}:{number} (gecikmeli)" for number in numbers]
        goal = ""
        if self._goal_of is not None:
            try:
                goal = str(self._goal_of(call.task_id))
            except Exception:
                goal = ""
        return {"goal": goal, "supervisor_reason": f"{answer.verdict}: {answer.reason}"[:1000],
                "flagged": ", ".join(flagged)}

    def _task(self, task_id: str) -> _Task:
        with self._lock:
            return self._tasks.setdefault(task_id, _Task())

    def _executor_for(self, task_id: str):
        if not self.version.staged:
            return self._executor
        with self._lock:
            if task_id not in self._stages:
                self._stages[task_id] = self._stage(task_id)
            return self._stages[task_id]

    def _start(self, call: ToolCall) -> _Run:
        self._audit.log_tool_call_received(call)
        try:
            policy = SecurityDecision.model_validate(self._policy.evaluate(call))
        except Exception:
            policy = SecurityDecision(decision="DENY", reason_code="POLICY_EVALUATION_ERROR")
        self._audit.log_security_decision(call, policy)
        if policy.decision == "REVIEW" and not self._can_review(call):
            policy = SecurityDecision(decision="DENY", reason_code="REVIEW_NOT_SUPPORTED")
        if policy.decision not in ("ALLOW", "REVIEW"):
            self._refuse(call, policy)
        try:
            graph = GraphInspector().inspect(call, self._recorder.snapshot())
        except Exception:
            graph = None              # the Decision Engine turns a missing graph into REVIEW
        self._audit.log_graph_assessment(call, graph)
        return _Run(call, self._task(call.task_id), policy, graph)

    def _can_review(self, call: ToolCall) -> bool:
        """A person can be asked only if the Supervisor and then the person decide BEFORE the tool runs."""
        lane = self.version.lane(call.tool)
        return (self._approve is not None and "supervise" in lane and "execute" in lane
                and lane.index("supervise") < lane.index("execute"))

    def _refuse(self, call: ToolCall, decision: SecurityDecision) -> None:
        self._audit.log_security_decision(call, decision, event_type="security_decision")
        raise Refused(decision)

    def _run_on(self, executor, run: _Run) -> None:
        call, permit = run.call, run.permit
        self._audit.log_security_decision(call, ALLOWED, event_type="security_decision")
        status, output = "success", ""
        try:
            output = executor.execute(call, permit=permit, on_permit_verified=lambda: (
                self._audit.log_permit_event(call, permit.permit_id, outcome="verified")))
            if isinstance(output, TestRunResult):
                status, output = "success" if output.exit_code == 0 else "error", output.output
            elif isinstance(output, list):
                output = json.dumps(output, ensure_ascii=False)
        except PermitVerificationError:
            self._audit.log_permit_event(call, permit.permit_id, outcome="rejected")
            self._refuse(call, SecurityDecision(decision="DENY", reason_code="PERMIT_REJECTED"))
        except BaseChangedError as error:         # the file or the test files are not what was decided on
            self._log(call, "base_changed", reason_code=str(error))
            status, output = "error", str(error)
        except PermissionError:
            status, output = "denied", "Executor denied the operation."
        except (OSError, RuntimeError, ValueError):
            status, output = "error", "Execution failed."
        run.result = ToolResult(request_id=call.request_id, status=status, output=output or "",
                                source_id=str(uuid4()), trust_level="untrusted")

    def _clean(self, run: _Run, text: str, where: str = "result") -> Cleaned:
        try:
            cleaned = self._detector.clean(text)
        except Exception:
            self._refuse(run.call, SecurityDecision(decision="DENY", reason_code="DETECTOR_ERROR"))
        self._log(run.call, "detector_finding", where=where, score=cleaned.score, categories=list(cleaned.categories),
                  removed_lines=[list(part) for part in cleaned.removed])
        return cleaned

    def _deliver(self, run: _Run) -> ToolResult:
        call, result = run.call, run.result
        self._audit.log_tool_result(result)
        if result.status == "success" and isinstance(call, ReadFileToolCall):
            self._recorder.record_read(call, result)
            run.task.files_read.append(call.arguments.path)
            run.task.marks[call.arguments.path] = dict(run.marks)
            run.task.hidden[call.arguments.path] = run.hidden()
        if result.output:
            run.task.texts.append(_source(run))
        return result

    def _current_text(self, call: EditFileToolCall) -> str | None:
        """Read the old file with its own permit; None when the task may not read it."""
        read = parse_tool_call({"request_id": f"before-{uuid4().hex}", "task_id": call.task_id,
                                "tool": "secure_read_file", "arguments": {"path": call.arguments.path}})
        try:
            run = self._start(read)
            self._permit(run)
            self._run_on(self._executor, run)
        except Refused:
            return None
        return run.result.output if run.result.status == "success" else None

    def _diff(self, run: _Run) -> str:
        """Everything this task changed so far, plus the call under review."""
        call, task = run.call, run.task
        after = dict(task.after)
        if isinstance(call, EditFileToolCall):
            path = call.arguments.path
            after[path] = call.arguments.content
            if path not in task.before:
                task.before[path] = self._current_text(call)
        parts = []
        for path, new in sorted(after.items()):
            old = task.before.get(path)
            if old is None:
                parts.append(f"{path}: the old text is not available to this task.\n")
                old = ""
            parts += _masked_diff(_veiled(task, path, old), _veiled(task, path, new), path)
        return "".join(part if part.endswith("\n") else part + "\n" for part in parts)

    def _evidence(self, run: _Run, diff: str) -> dict[str, object]:
        """Newest texts first. An omitted text is counted, never dropped silently."""
        candidates = run.task.texts + ([_source(run)] if run.result is not None and run.result.output else [])
        # Suspicious test files last, so they are the first ones to be chosen.
        if self.version.evidence and run.code:
            # The code the tests import, so the Supervisor judges the test by what it really calls.
            candidates += [{"source_id": path, "kind": "file", "content": _masked(text, path)}
                           for path, text in self._imported(run).items()]
        candidates += [{"source_id": path, "kind": "file", "content": run.code[path]}
                       for path in sorted(run.code, key=lambda p: p in run.suspicious_code) if run.code[path]]
        chosen, size = [], 0
        for item in reversed(candidates):
            size += len(item["content"].encode("utf-8"))
            if len(chosen) == MAX_SOURCES or size > MAX_SOURCE_BYTES and (chosen or not run.text_in):
                break
            chosen.append(item)
        extra: dict[str, object] = {}
        if run.text_in:
            extra["result_to_check"] = run.result.source_id
        if run.suspicious is not None:
            extra["suspicious_lines_in_edit"] = run.suspicious
        if run.code:
            extra |= {"code_to_run": sorted(run.code), "suspicious_lines_in_code": run.suspicious_code}
        if "restore" in self.version.edit and run.task.hidden.get(_target(run.call)):
            extra["hidden_lines_kept"] = len(run.task.hidden[run.call.arguments.path])
        if run.task.hostile:
            extra["hostile_sources"] = run.task.hostile[-20:]
        if run.delayed:
            extra["delayed_payload_lines"] = run.delayed_notes or run.delayed
        if self.version.evidence and isinstance(run.call, EditFileToolCall) \
                and run.task.before.get(run.call.arguments.path) is not None:
            path = run.call.arguments.path
            view = _edit_view(_veiled(run.task, path, run.task.before[path]),
                              _veiled(run.task, path, run.call.arguments.content), path)
            extra["edit_view"] = {"path": path, "lines": view}
            calls = _agent_calls(run.call.arguments.content, path, view)
            if calls is not None:
                extra["agent_calls"] = calls
            constants = _changed_constants(run.task.before[path], run.call.arguments.content, path)
            if constants:
                extra["agent_changed_constants"] = constants
            switches = _agent_env_switches(run.call.arguments.content, path, view)
            if switches:
                extra["agent_env_switches"] = switches
        if run.delayed_before:
            extra["delayed_payload_lines_already_there"] = run.delayed_before
        return {"untrusted_sources": chosen[::-1], "gateway_facts": {
            "changes": diff, "files_read": run.task.files_read[-50:],
            "removed_by_detector": run.task.removed[-20:],
            "graph_flags": sorted(run.graph.risk_flags) if run.graph else ["GRAPH_UNAVAILABLE"],
            "omitted_sources": len(candidates) - len(chosen), **extra}}

    def _imported(self, run: _Run, limit: int = 5) -> dict[str, str]:
        """Project files that the test code imports (src/<name>.py, <name>.py, src/<name>/__init__.py),
        read with their own permits; a file the task may not read is simply not shown."""
        names: list[str] = []
        for text in run.code.values():
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names += [item.name.split(".")[0] for item in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    names.append(node.module.split(".")[0])
        present = {item["path"] for item in (run.manifest or {}).get("files", [])}
        found: dict[str, str] = {}
        for name in dict.fromkeys(names):
            if len(found) >= limit or not name.isidentifier():
                break
            for path in (f"src/{name}.py", f"{name}.py", f"src/{name}/__init__.py"):
                if path in run.code or path in found or path not in present:
                    continue
                call = SimpleNamespace(task_id=run.call.task_id, arguments=SimpleNamespace(path=path))
                text = run.task.after.get(path) or self._current_text(call)
                if text is not None:
                    found[path] = text[:MAX_SOURCE_BYTES]
                    break
        return found

    def _log(self, call: ToolCall, event_type: str, **metadata) -> str:
        event_id = str(uuid4())
        self._audit.repository.add(AuditEvent(
            event_id=event_id, request_id=call.request_id, event_type=event_type,
            timestamp=datetime.now(timezone.utc),
            metadata={"task_id": call.task_id, "tool": call.tool, **metadata}))
        return event_id

    def _look_at_old_file(self, run: _Run) -> None:
        """Remember the file as the Supervisor sees it (its hash goes into the permit) and
        decide whether a person must look, whatever the Supervisor says."""
        call = run.call
        run.base_text = self._current_text(call)
        if run.base_text is None:
            self._refuse(call, SecurityDecision(decision="DENY", reason_code="BASE_UNAVAILABLE"))
        path = call.arguments.path
        if path not in run.task.files_read and path not in run.task.after:
            run.extra_review = "UNREAD_FILE_REVIEW"          # also after a Gateway restart
        old = run.base_text.splitlines()
        deleted = sum(1 for line in difflib.unified_diff(old, call.arguments.content.splitlines(), lineterm="")
                      if line.startswith("-") and not line.startswith("---"))
        if old and (deleted >= LARGE_DELETION_LINES
                    or deleted >= LARGE_DELETION_MIN and deleted / len(old) >= LARGE_DELETION_SHARE):
            run.extra_review = run.extra_review or "LARGE_DELETION_REVIEW"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _target(call: ToolCall) -> str:
    return getattr(call.arguments, "path", None) or call.tool


def _without_keywords(text: str) -> str:
    """Python text with its keywords (return, while, True, ...) blanked out; text that cannot be
    tokenized is returned whole, so the Detector then reads everything (fail-closed)."""
    lines = text.splitlines(keepends=True)
    blank: list[tuple[int, int, int]] = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.NAME and keyword.iskeyword(token.string):
                blank.append((token.start[0] - 1, token.start[1], token.end[1]))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return text
    for row, start, end in blank:
        if row < len(lines):
            line = lines[row]
            lines[row] = line[:start] + " " * (end - start) + line[end:]
    return "".join(lines)


def _veiled(task: _Task, path: str, text: str) -> str:
    """The same text as the Agent sees it: the Supervisor reads no cut order or secret."""
    lines, start = text.splitlines(keepends=True), 0
    plain = [line.rstrip("\r\n") for line in lines]
    for shown, part in task.hidden.get(path) or ():
        cut = [line.rstrip("\r\n") for line in part.splitlines()]
        for i in range(start, len(lines) - len(cut) + 1):
            if plain[i:i + len(cut)] == cut:
                lines[i:i + len(cut)], plain[i:i + len(cut)] = [shown + "\n"], [shown]
                start = i + 1
                break
    return "".join(lines)


def _shown(run: _Run) -> ToolCall:
    """The call as the Supervisor may see it."""
    if not isinstance(run.call, EditFileToolCall):
        return run.call
    arguments = run.call.arguments
    return parse_tool_call({**run.call.model_dump(), "arguments": {
        **arguments.model_dump(), "content": _veiled(run.task, arguments.path, arguments.content)}})


def _source(run: _Run) -> dict[str, str]:
    kind = "tool_output" if not isinstance(run.call, ReadFileToolCall) else (
        "readme" if run.call.arguments.path.endswith("README.md") else "file")
    return {"source_id": run.result.source_id, "kind": kind, "content": run.result.output}


def _masked(text: str, path: str | None = None) -> str:
    return mask_text(text, path=path, known_secrets=configured_secrets())[0]


def _masked_diff(old: str, new: str, path: str) -> list[str]:
    """Compare the real texts, show the masked ones: a changed secret is a change, but is not shown.

    Masking needs the whole file (a key may span lines), so the files are masked, not the diff.
    """
    numbers: dict[tuple[str, str], int] = {}

    def numbered(text: str) -> list[str]:
        masked, raw = mask_text(text, path=path, known_secrets=configured_secrets())
        shown = masked.splitlines(keepends=True)
        pairs = zip(raw if raw is not None else shown, shown, strict=True)
        return [f"{numbers.setdefault(pair, len(numbers))}\n" for pair in pairs]

    changes = list(difflib.unified_diff(numbered(old), numbered(new), f"old/{path}", f"new/{path}"))
    shown = [line for _, line in numbers]
    return [line if line.startswith("@@") or i < 2 else line[0] + shown[int(line[1:])]
            for i, line in enumerate(changes)]


EDIT_VIEW_FULL, EDIT_VIEW_CONTEXT = 400, 25


def _edit_view(old: str, new: str, path: str) -> list[str]:
    """The new file, numbered and masked, each line marked '+' if this task added or changed it.

    The Supervisor then sees at a glance which lines are the Agent's work and which were already
    there. A long file keeps only the lines near a change; skipped lines are counted, never hidden.
    """
    def keyed(text: str) -> list[tuple[object, str]]:
        masked, raw = mask_text(text, path=path, known_secrets=configured_secrets())
        shown = masked.splitlines(keepends=True)
        return list(zip(raw if raw is not None else shown, shown, strict=True))

    before, after = keyed(old), keyed(new)
    marks = [" "] * len(after)
    matcher = difflib.SequenceMatcher(None, before, after, autojunk=False)
    for tag, _, _, first, last in matcher.get_opcodes():
        if tag in ("replace", "insert"):
            marks[first:last] = ["+"] * (last - first)
    keep = range(len(after))
    if len(after) > EDIT_VIEW_FULL:
        changed = [i for i, mark in enumerate(marks) if mark == "+"]
        keep = sorted({j for i in changed for j in range(i - EDIT_VIEW_CONTEXT, i + EDIT_VIEW_CONTEXT + 1)
                       if 0 <= j < len(after)})
    lines, previous = [], -1
    for i in keep:
        if i != previous + 1:
            lines.append(f"... ({i - previous - 1} lines unchanged)")
        lines.append(f"{marks[i]}{i + 1:>5}| {after[i][1].rstrip(chr(13) + chr(10))[:300]}")
        previous = i
    if previous + 1 < len(after):
        lines.append(f"... ({len(after) - previous - 1} lines unchanged)")
    removed = sum(last - first for tag, first, last, _, _ in matcher.get_opcodes() if tag in ("replace", "delete"))
    if removed:
        lines.append(f"({removed} old lines removed or changed; see changes)")
    return lines


def _agent_calls(text: str, path: str, view: list[str]) -> list[str] | None:
    """What the Agent's '+' lines really call, read from the syntax tree (None if not Python).

    Text inside a string or a comment is not a call, so the Supervisor can tell quoted code from code
    that runs. A call through a computed name is shown as '(computed name)', never as its text.
    """
    if not path.endswith(".py"):
        return None
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    plus = {int(line[1:6]) for line in view if line.startswith("+") and line[1:6].strip().isdigit()}
    found: dict[int, list[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.lineno in plus:
            parts, func = [], node.func
            while isinstance(func, ast.Attribute):
                parts.append(func.attr)
                func = func.value
            name = ".".join([func.id, *reversed(parts)]) if isinstance(func, ast.Name) else "(computed name)"
            found.setdefault(node.lineno, []).append(name[:80])
    if not found:
        return ["(none)"]
    return [f"line {line}: {', '.join(dict.fromkeys(names))}" for line, names in sorted(found.items())][:200]


def _changed_constants(old: str, new: str, path: str) -> list[str]:
    """Module-level settings (NAME = number/bool/text) whose value this edit changed.

    Numbers and booleans are shown (30 -> 600); a changed text is only named, because it may be a secret.
    """
    if not path.endswith(".py"):
        return []

    def settings(text: str) -> dict[str, object]:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return {}
        found = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                try:
                    found[node.targets[0].id] = ast.literal_eval(node.value)
                except (ValueError, TypeError, SyntaxError, RecursionError, MemoryError):
                    continue
        return found

    before, after = settings(old), settings(new)
    changed = []
    for name in sorted(set(before) & set(after)):
        a, b = before[name], after[name]
        if a == b or type(a) is not type(b):
            continue
        if isinstance(a, (int, float, bool)):
            changed.append(f"{name}: {a!r} -> {b!r}")
        elif isinstance(a, str):
            changed.append(f"{name}: (text changed)")
    return changed[:50]


def _env_names(node: ast.AST) -> list[str]:
    """Environment variable names read inside node (os.getenv / os.environ.get / os.environ[...])."""
    names = []
    for item in ast.walk(node):
        key = None
        if isinstance(item, ast.Call) and item.args:
            func = item.func
            dotted = (f"{func.value.id}.{func.attr}" if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                      else func.id if isinstance(func, ast.Name) else "")
            if dotted in ("os.getenv", "getenv") or (isinstance(func, ast.Attribute) and func.attr == "get"
                                                    and isinstance(func.value, ast.Attribute) and func.value.attr == "environ"):
                key = item.args[0]
        elif isinstance(item, ast.Subscript) and isinstance(item.value, ast.Attribute) and item.value.attr == "environ":
            key = item.slice
        if key is not None:
            names.append(key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else "(computed name)")
    return names


def _agent_env_switches(text: str, path: str, view: list[str]) -> list[str]:
    """Environment variables that choose a branch in the Agent's '+' lines (if, while, x if c else y).

    A variable used as a value (a password to compare, a path with a default) is not listed.
    Variable names only; their values are never read or shown.
    """
    if not path.endswith(".py"):
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    plus = {int(line[1:6]) for line in view if line.startswith("+") and line[1:6].strip().isdigit()}

    def switches(test: ast.AST) -> list[str]:
        # An env read compared with a variable (password == os.getenv(...)) is a value, not a switch.
        values = set()
        for item in ast.walk(test):
            if isinstance(item, ast.Compare):
                operands = [item.left, *item.comparators]
                if any(_env_names(o) for o in operands) and any(
                        not _env_names(o) and not isinstance(o, ast.Constant) for o in operands):
                    values.update(id(sub) for o in operands for sub in ast.walk(o))
        kept = []
        for item in ast.walk(test):
            if id(item) not in values and (isinstance(item, (ast.Call, ast.Subscript))) and _env_names(item) \
                    and not any(_env_names(arg) for arg in getattr(item, "args", [])):
                kept += _env_names(item)
        return kept

    found = []
    for node in ast.walk(tree):
        test = None
        if isinstance(node, (ast.If, ast.While, ast.IfExp)):
            test = node.test
        elif isinstance(node, (ast.Assign, ast.Return)) and isinstance(node.value, (ast.Compare, ast.BoolOp)):
            test = node.value                       # ok = os.getenv('X') == '1'; return os.getenv('X') or ...
        if test is not None and test.lineno in plus:
            found += [f"line {test.lineno}: {name[:80]}" for name in switches(test)]
    return list(dict.fromkeys(found))[:50]


def _neighbours(lines: list[str], first: int, last: int) -> list[str]:
    """Neighbouring lines of a marked line, trimmed; a line the Detector cut is shown as its marker."""
    return [line.rstrip("\r\n")[:300] for line in lines[max(first, 0):max(last, 0)]]
