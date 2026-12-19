"""Line Judge + Text Sanitizer: decide per marked line KEEP or CUT.

Flow for one inbound text (a READ result or test output, already masked):
  1. The Detector report must describe exactly this text, or the text is blocked.
  2. No marked line: the text passes unchanged, no LLM call.
  3. Lines the Detector labels "attack" are cut without asking the LLM.
  4. Lines labelled "suspicious" go to the LLM in batches. It only answers
     KEEP/CUT per line number; it never rewrites text. Anything missing, invalid
     or failed is CUT (fail-closed).
  5. The backend builds the clean text. A cut line becomes a placeholder so the
     line count and later line numbers stay the same.
"""

from __future__ import annotations

from pydantic import ValidationError

from secure_agent.common.schemas import Task
from secure_agent.security.supervision import codes
from secure_agent.security.supervision.llm import (
    MAX_JUDGE_INPUT_BYTES,
    SchemaLLMClient,
    dump_payload,
    parse_json_model,
    response_schema_for,
)
from secure_agent.security.supervision.models import (
    DetectorReport,
    LineDecision,
    LineReviewResult,
    LLMLineReview,
    split_lines,
    split_lines_keepends,
    verify_report,
)
from secure_agent.security.supervision.prompts import LINE_SYSTEM_PROMPT

CUT_PLACEHOLDER = "[Supervisor: bu satır güvenlik nedeniyle kaldırıldı]"
MAX_LINE_CHARS = 2_000        # a longer candidate line is cut, not truncated
CHUNK_SIZE = 30               # candidate lines per LLM call
CONTEXT_LINES = 2


class LineJudge:
    def __init__(self, llm: SchemaLLMClient, *, chunk_size: int = CHUNK_SIZE,
                 context_lines: int = CONTEXT_LINES) -> None:
        if type(chunk_size) is not int or chunk_size < 1:
            raise ValueError("chunk_size must be a positive integer.")
        self._llm = llm
        self._chunk_size = chunk_size
        self._context = context_lines
        self._schema = response_schema_for(LLMLineReview)

    def review(self, *, task: Task, source_ref: str, text: str,
               report: object | None) -> LineReviewResult:
        """Never raises for bad input; unusable reports block the text."""
        if report is None:
            return self._blocked(codes.DETECTOR_UNAVAILABLE)
        try:
            checked: DetectorReport = verify_report(report, text, mode="text")
        except (ValueError, ValidationError):
            return self._blocked(codes.DETECTOR_UNAVAILABLE)

        marked = sorted({m.line_no for m in checked.marked})
        if not marked:
            return LineReviewResult(
                blocked=False, reason_code=codes.LINES_CLEAN, clean_text=text,
                marked_lines=[], cut_lines=[], decisions=[],
            )

        lines = split_lines(text)
        decisions: dict[int, LineDecision] = {}
        candidates: list[int] = []
        for mark in sorted(checked.marked, key=lambda m: m.line_no):
            if mark.label == "attack":
                decisions[mark.line_no] = LineDecision(
                    line_no=mark.line_no, verdict="CUT", source="detector",
                    reason="Tespit aracı bu satırı saldırı olarak işaretledi.",
                )
            else:
                candidates.append(mark.line_no)

        llm_calls = 0
        for start in range(0, len(candidates), self._chunk_size):
            chunk = candidates[start:start + self._chunk_size]
            llm_calls += 1
            decisions.update(self._judge_chunk(task, source_ref, lines, chunk))

        cut = sorted(n for n, d in decisions.items() if d.verdict == "CUT")
        clean = self._sanitize(text, cut)
        failsafe = any(d.source == "failsafe" for d in decisions.values())
        if failsafe:
            code = codes.LINE_LLM_ERROR
        elif cut:
            code = codes.LINES_CUT
        else:
            code = codes.LINES_KEPT
        return LineReviewResult(
            blocked=False, reason_code=code, clean_text=clean,
            marked_lines=marked, cut_lines=cut,
            decisions=[decisions[n] for n in sorted(decisions)],
            llm_calls=llm_calls,
        )

    # ---- internals -------------------------------------------------------------

    @staticmethod
    def _blocked(code: str) -> LineReviewResult:
        return LineReviewResult(
            blocked=True, reason_code=code, clean_text="", marked_lines=[],
            cut_lines=[], decisions=[],
        )

    @staticmethod
    def _failsafe(chunk: list[int], reason: str) -> dict[int, LineDecision]:
        return {
            n: LineDecision(line_no=n, verdict="CUT", source="failsafe", reason=reason)
            for n in chunk
        }

    def _judge_chunk(self, task: Task, source_ref: str, lines: list[str],
                     chunk: list[int]) -> dict[int, LineDecision]:
        if any(len(lines[n - 1]) > MAX_LINE_CHARS for n in chunk):
            return self._failsafe(chunk, "Satır denetim boyut sınırını aşıyor.")
        chunk_set = set(chunk)
        context_numbers: set[int] = set()
        for n in chunk:
            for k in range(max(1, n - self._context), min(len(lines), n + self._context) + 1):
                if k not in chunk_set:
                    context_numbers.add(k)
        payload = {
            "trusted_task": task.user_goal,
            "untrusted_source": source_ref,
            "untrusted_candidate_lines": [
                {"line_no": n, "text": lines[n - 1]} for n in chunk
            ],
            "untrusted_context_lines": [
                {"line_no": k, "text": lines[k - 1][:MAX_LINE_CHARS]}
                for k in sorted(context_numbers)
            ],
        }
        try:
            user_prompt = dump_payload(payload)
        except (ValueError, UnicodeError):
            return self._failsafe(chunk, "Girdi serileştirilemedi.")
        if len(user_prompt.encode("utf-8")) > MAX_JUDGE_INPUT_BYTES:
            return self._failsafe(chunk, "Girdi denetim boyut sınırını aşıyor.")

        try:
            raw = self._llm.complete(
                system_prompt=LINE_SYSTEM_PROMPT, user_prompt=user_prompt,
                response_schema=self._schema,
            )
        except Exception:
            # Provider text may hold credentials or content: never copy it.
            return self._failsafe(chunk, "LLM değerlendirmesi alınamadı.")
        try:
            review = parse_json_model(raw, LLMLineReview)
        except (ValueError, RecursionError):
            return self._failsafe(chunk, "LLM yanıtı şemaya uymuyor.")

        numbers = [item.line_no for item in review.lines]
        if len(set(numbers)) != len(numbers) or not set(numbers) <= chunk_set:
            return self._failsafe(chunk, "LLM yanıtı geçersiz satır numarası içeriyor.")
        answered = {item.line_no: item for item in review.lines}
        result: dict[int, LineDecision] = {}
        for n in chunk:
            item = answered.get(n)
            if item is None:
                result[n] = LineDecision(
                    line_no=n, verdict="CUT", source="failsafe",
                    reason="LLM bu satır için karar vermedi.",
                )
            else:
                result[n] = LineDecision(
                    line_no=n, verdict=item.verdict, source="llm", reason=item.reason,
                )
        return result

    @staticmethod
    def _sanitize(text: str, cut: list[int]) -> str:
        if not cut:
            return text
        lines, separators = split_lines_keepends(text)
        for n in cut:
            lines[n - 1] = CUT_PLACEHOLDER
        return "".join(line + sep for line, sep in zip(lines, separators))
