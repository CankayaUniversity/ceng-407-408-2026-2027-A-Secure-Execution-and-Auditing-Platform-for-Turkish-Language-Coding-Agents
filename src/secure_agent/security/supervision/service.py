"""SupervisorService: the facade the gateway pipeline talks to.

review_inbound(): READ results and test output (Detector -> Line Judge).
review_outbound(): EDIT and TEST calls (Detector -> graph view -> Code Judge ->
Decision Rules). The service owns the Detector call so the pipeline stays small.
Nothing here executes a tool or issues a permit.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from secure_agent.common.schemas import (
    EditFileToolCall,
    RunTestsToolCall,
    ToolCall,
    parse_tool_call,
)
from secure_agent.security.supervision import codes
from secure_agent.security.supervision.code_judge import CodeJudge
from secure_agent.security.supervision.context_builder import TaskContextStore
from secure_agent.security.supervision.graph_view import summarize_graph
from secure_agent.security.supervision.line_judge import LineJudge
from secure_agent.security.supervision.llm import SchemaLLMClient
from secure_agent.security.supervision.models import (
    CodeReview,
    Detector,
    DetectorMode,
    DetectorReport,
    FileForReview,
    FinalDecision,
    LineReviewResult,
    verify_report,
)
from secure_agent.security.supervision.rules import decide_outbound
from secure_agent.tasks.registry import TaskRegistry


class SupervisorService:
    def __init__(
        self,
        *,
        registry: TaskRegistry,
        llm_client: SchemaLLMClient,
        detector: Detector,
        graph_provider: Callable[[], Any] | None = None,
        context: TaskContextStore | None = None,
    ) -> None:
        self._registry = registry
        self._detector = detector
        self._graph_provider = graph_provider
        self.context = context if context is not None else TaskContextStore()
        self._line_judge = LineJudge(llm_client)
        self._code_judge = CodeJudge(llm_client)

    def set_graph_provider(self, provider: Callable[[], Any] | None) -> None:
        self._graph_provider = provider

    @property
    def has_graph_provider(self) -> bool:
        return self._graph_provider is not None

    # ---- inbound: READ result, test output -------------------------------------

    def review_inbound(self, *, task_id: str, source_ref: str, text: str) -> LineReviewResult:
        try:
            task = self._registry.get(task_id)
        except Exception:
            return LineJudge._blocked(codes.CODE_INVALID_INPUT)
        report = self._detect(text, "text", source_ref)
        return self._line_judge.review(
            task=task, source_ref=source_ref, text=text, report=report,
        )

    # ---- outbound: EDIT, TEST --------------------------------------------------

    def review_outbound(self, call: ToolCall) -> FinalDecision:
        call = parse_tool_call(call)
        try:
            task = self._registry.get(call.task_id)
        except Exception:
            return FinalDecision(
                action="DENY", reason_code=codes.CODE_INVALID_INPUT,
                reason="Güvenilir görev kaydı bulunamadı.",
            )

        files: list[FileForReview]
        test_profile: str | None = None
        if isinstance(call, EditFileToolCall):
            operation = "edit"
            path = call.arguments.path
            content = call.arguments.content
            files = [FileForReview(
                path=path, content=content,
                old_content=self.context.last_seen(call.task_id, path),
                report=self._detect(content, "code", path),
            )]
            targets = [path]
        elif isinstance(call, RunTestsToolCall):
            operation = "test"
            test_profile = call.arguments.profile_id
            if self.context.overflowed(call.task_id):
                return FinalDecision(
                    action="HUMAN", reason_code=codes.CODE_INPUT_TOO_LARGE,
                    reason="Ajanın bu görevde düzenlediği dosya sayısı denetim sınırını aşıyor.",
                )
            files = [
                FileForReview(path=path, content=content,
                              report=self._detect(content, "code", path))
                for path, content in sorted(self.context.edited_files(call.task_id).items())
            ]
            targets = []
        else:
            return FinalDecision(
                action="DENY", reason_code=codes.CODE_INVALID_INPUT,
                reason="Bu araç giden kod denetimine tabi değil.",
            )

        graph = None
        if self._graph_provider is not None:
            try:
                graph = summarize_graph(call.task_id, self._graph_provider(),
                                        target_paths=targets)
            except Exception:
                graph = None
        try:
            review = self._code_judge.review(
                task=task, operation=operation, files=files,
                test_profile=test_profile, graph=graph,
            )
        except Exception:
            review = CodeReview(
                verdict=None, reason_code=codes.SUPERVISOR_ERROR,
                reason="Denetleyici beklenmeyen bir hata verdi.",
                files=[f.path for f in files],
            )
        return decide_outbound(review, files, graph)

    # ---- helpers ---------------------------------------------------------------

    def _detect(self, text: str, mode: DetectorMode, source_ref: str) -> DetectorReport | None:
        """A failing, slow or inconsistent Detector yields None, never a clean pass."""
        try:
            return verify_report(
                self._detector.detect(text, mode=mode, source_ref=source_ref),
                text, mode=mode,
            )
        except Exception:
            return None
