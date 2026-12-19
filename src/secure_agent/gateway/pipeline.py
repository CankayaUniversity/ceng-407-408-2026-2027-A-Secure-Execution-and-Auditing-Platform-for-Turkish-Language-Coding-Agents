"""SecurityPipeline (v2): Policy -> Behaviour Gate -> Supervisor -> human review.

Same public interface as SecurityOrchestrator (evaluate, finalize_result) so the
routes need no change. Routes issue the permit only after evaluate() returns ALLOW,
so a permit for EDIT/TEST can only exist after Supervisor (and, if asked, a person)
said yes. Every failure path ends in DENY; nothing here executes a tool.

Behaviour Gate routing:
  READ  -> run first, result goes Masking -> Detector -> Line Judge -> agent
  LIST  -> Policy only, masking only on the way back
  EDIT/TEST -> Detector -> Supervisor (Code Judge + rules) -> ALLOW / DENY / HUMAN
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from secure_agent.audit.logger import AuditLogger
from secure_agent.common.canonical_json import tool_arguments_hash
from secure_agent.common.schemas import (
    EditFileToolCall,
    ListFilesToolCall,
    ReadFileToolCall,
    RunTestsToolCall,
    SecurityDecision,
    ToolCall,
    ToolResult,
    parse_tool_call,
)
from secure_agent.security.human_review import ReviewBroker, ReviewError
from secure_agent.security.result_protection import protect_tool_result
from secure_agent.security.supervision import codes
from secure_agent.security.supervision.service import SupervisorService

if TYPE_CHECKING:
    from secure_agent.provenance.recorder import ProvenanceRecorder
    from secure_agent.security.policy_engine import PolicyEngine

EventCallback = Callable[[str, str, dict[str, Any]], None]

BLOCKED_READ_MESSAGE = "[Supervisor: bu içerik güvenlik denetiminden geçemediği için gösterilmiyor]"


def route(call: ToolCall) -> str:
    """Behaviour Gate: which path a call takes. Routing only, never a permit."""
    if isinstance(call, ReadFileToolCall):
        return "READ"
    if isinstance(call, ListFilesToolCall):
        return "LIST"
    if isinstance(call, EditFileToolCall):
        return "EDIT"
    if isinstance(call, RunTestsToolCall):
        return "TEST"
    raise ValueError("Unknown tool call.")


class SecurityPipeline:
    def __init__(
        self,
        policy: PolicyEngine,
        supervisor: SupervisorService,
        audit_logger: AuditLogger,
        review_broker: ReviewBroker | None = None,
        on_event: EventCallback | None = None,
    ) -> None:
        self.policy = policy
        self.supervisor = supervisor
        self.audit_logger = audit_logger
        self.review_broker = review_broker
        self._on_event = on_event

    # ---- helpers ---------------------------------------------------------------

    def _emit(self, call: ToolCall, event_type: str, data: dict[str, Any] | None = None) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(call.task_id, event_type, dict(data or {}))
        except Exception:
            pass  # a broken UI must never change a security outcome

    def _audit(self, call: ToolCall, event_type: str, data: dict[str, Any] | None = None) -> None:
        self.audit_logger.log_pipeline_event(call, event_type, data)

    # ---- before execution --------------------------------------------------------

    def evaluate(self, call: ToolCall) -> SecurityDecision:
        call = parse_tool_call(call)
        self._emit(call, "tool_call_received", {"tool": call.tool, "request_id": call.request_id})

        try:
            policy = SecurityDecision.model_validate(self.policy.evaluate(call))
        except Exception:
            policy = SecurityDecision(decision="DENY", reason_code="POLICY_EVALUATION_ERROR")
        self.audit_logger.log_security_decision(call, policy)
        self._emit(call, "policy_decision",
                   {"decision": policy.decision, "reason_code": policy.reason_code})
        if policy.decision != "ALLOW":
            return self._final(call, SecurityDecision(decision="DENY", reason_code=policy.reason_code))

        path = route(call)
        self._emit(call, "gate_route", {"route": path})
        if path in ("READ", "LIST"):
            return self._final(call, policy)

        # EDIT / TEST: Supervisor, then maybe a person.
        try:
            decision = self.supervisor.review_outbound(call)
        except Exception:
            return self._human_or_deny(call, codes.SUPERVISOR_ERROR, "Denetleyici hata verdi.", {})
        self._audit(call, "supervisor_code_review", {
            "action": decision.action, "reason_code": decision.reason_code,
            "marked_lines": decision.marked_lines, "attack_lines": decision.attack_lines,
        })
        self._emit(call, "supervisor_code_review", {
            "action": decision.action, "reason_code": decision.reason_code,
            "reason": decision.reason, "marked_lines": decision.marked_lines,
            "attack_lines": decision.attack_lines,
            "graph": decision.graph.model_dump() if decision.graph else None,
        })

        if decision.action == "ALLOW":
            return self._final(call, SecurityDecision(
                decision="ALLOW", reason_code="POLICY_SUPERVISOR_ALLOWED"))
        if decision.action == "DENY":
            return self._final(call, SecurityDecision(
                decision="DENY", reason_code=decision.reason_code))
        return self._human_or_deny(call, decision.reason_code, decision.reason, {
            "marked_lines": decision.marked_lines, "attack_lines": decision.attack_lines,
            "graph": decision.graph.model_dump() if decision.graph else None,
        })

    def _human_or_deny(self, call: ToolCall, reason_code: str, reason: str,
                       details: dict[str, Any]) -> SecurityDecision:
        broker = self.review_broker
        if broker is None:
            return self._final(call, SecurityDecision(
                decision="DENY", reason_code=codes.HUMAN_REVIEW_UNAVAILABLE))
        try:
            review = broker.open(
                task_id=call.task_id, request_id=call.request_id,
                arguments_hash=tool_arguments_hash(call),
                payload={
                    "tool": call.tool, "supervisor_reason_code": reason_code,
                    "supervisor_reason": reason,
                    "arguments": call.arguments.model_dump(), **details,
                },
            )
        except (ReviewError, Exception):
            return self._final(call, SecurityDecision(
                decision="DENY", reason_code=codes.HUMAN_REVIEW_UNAVAILABLE))
        self._audit(call, "review_requested", {
            "review_id": review.review_id, "reason_code": reason_code})
        self._emit(call, "review_requested", {
            "review_id": review.review_id, "reason_code": reason_code,
            "expires_at": review.expires_at})
        try:
            state = broker.wait(review.review_id)
        except Exception:
            state = "TIMEOUT"
        code = {"APPROVED": codes.HUMAN_APPROVED, "REJECTED": codes.HUMAN_REJECTED}.get(
            state, codes.HUMAN_REVIEW_TIMEOUT)
        self._audit(call, "review_resolved", {"review_id": review.review_id, "state": state})
        self._emit(call, "review_resolved", {"review_id": review.review_id, "state": state})
        return self._final(call, SecurityDecision(
            decision="ALLOW" if state == "APPROVED" else "DENY", reason_code=code))

    def _final(self, call: ToolCall, decision: SecurityDecision) -> SecurityDecision:
        self.audit_logger.log_security_decision(call, decision, event_type="security_decision")
        return decision

    # ---- after execution ---------------------------------------------------------

    def finalize_result(
        self, call: ToolCall, result: ToolResult, *,
        provenance_recorder: ProvenanceRecorder | None,
    ) -> ToolResult:
        call = parse_tool_call(call)
        result = ToolResult.model_validate(result)
        if result.request_id != call.request_id:
            raise ValueError("Tool result request ID does not match.")

        protected = protect_tool_result(result)
        kind = route(call)

        if kind == "READ" and protected.status == "success":
            if provenance_recorder is None:
                raise ValueError("Successful reads require provenance recording.")
            review = self.supervisor.review_inbound(
                task_id=call.task_id, source_ref=call.arguments.path, text=protected.output)
            self._audit(call, "supervisor_line_review", {
                "blocked": review.blocked, "reason_code": review.reason_code,
                "marked_lines": review.marked_lines, "cut_lines": review.cut_lines,
                "llm_calls": review.llm_calls})
            self._emit(call, "supervisor_line_review", {
                "blocked": review.blocked, "reason_code": review.reason_code,
                "marked_lines": review.marked_lines, "cut_lines": review.cut_lines})
            if review.blocked:
                blocked = protected.model_copy(
                    update={"status": "error", "output": BLOCKED_READ_MESSAGE})
                self.audit_logger.log_tool_result(blocked)
                return blocked
            delivered = protected.model_copy(update={"output": review.clean_text})
            self.audit_logger.log_tool_result(delivered)
            provenance_recorder.record_read(
                call, delivered, hostile=review.hostile, cut_lines=len(review.cut_lines))
            self.supervisor.context.record_read(call.task_id, call.arguments.path, delivered.output)
            self._emit(call, "tool_result_delivered", {"cut_lines": len(review.cut_lines)})
            return delivered

        if kind == "TEST" and protected.output:
            review = self.supervisor.review_inbound(
                task_id=call.task_id, source_ref=f"test:{call.arguments.profile_id}",
                text=protected.output)
            self._audit(call, "supervisor_line_review", {
                "blocked": review.blocked, "reason_code": review.reason_code,
                "cut_lines": review.cut_lines})
            output = BLOCKED_READ_MESSAGE if review.blocked else review.clean_text
            protected = protected.model_copy(update={
                "output": output, "status": "error" if review.blocked else protected.status})

        if kind == "EDIT" and protected.status == "success":
            self.supervisor.context.record_edit(
                call.task_id, call.arguments.path, call.arguments.content)

        self.audit_logger.log_tool_result(protected)
        self._emit(call, "tool_result_delivered", {"status": protected.status})
        return protected
