"""Code Judge: SAFE / UNSAFE / UNSURE for code that is about to be written or run.

The model sees the task, the complete new content (with line numbers), a diff
when the old content is known, the Detector's marked lines and the graph summary.
If everything does not fit the size limit, the input shrinks step by step:
full content -> diff + windows around marked lines -> windows only. If it still
does not fit, no verdict is produced (the caller asks a human).
Inconsistent answers (UNSAFE without valid evidence) become UNSURE.
"""

from __future__ import annotations

import difflib
from typing import Literal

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
    CodeReview,
    EvidenceLine,
    FileForReview,
    GraphSummary,
    LLMCodeReview,
    split_lines,
)
from secure_agent.security.supervision.prompts import CODE_SYSTEM_PROMPT

WINDOW = 3  # lines of context around a marked line in shrunken input

_VERDICT_CODE = {
    "SAFE": codes.CODE_SAFE,
    "UNSAFE": codes.CODE_UNSAFE,
    "UNSURE": codes.CODE_UNSURE,
}


def _numbered(lines: list[str], keep: set[int] | None) -> str:
    """'12: text' lines; with keep, only those numbers, gaps shown as '...'."""
    out: list[str] = []
    previous = 0
    for number, line in enumerate(lines, start=1):
        if keep is not None and number not in keep:
            continue
        if keep is not None and number != previous + 1 and out:
            out.append("...")
        out.append(f"{number}: {line}")
        previous = number
    return "\n".join(out)


def _windows(total: int, marked: list[int]) -> set[int]:
    keep: set[int] = set()
    for number in marked:
        keep.update(range(max(1, number - WINDOW), min(total, number + WINDOW) + 1))
    return keep


def _diff(old: str | None, new: str) -> str | None:
    if old is None:
        return None
    return "\n".join(difflib.unified_diff(
        split_lines(old), split_lines(new), "eski", "yeni", n=WINDOW, lineterm="",
    ))


class CodeJudge:
    def __init__(self, llm: SchemaLLMClient, *,
                 max_input_bytes: int = MAX_JUDGE_INPUT_BYTES) -> None:
        self._llm = llm
        self._max_input_bytes = max_input_bytes
        self._schema = response_schema_for(LLMCodeReview)

    def review(self, *, task: Task, operation: Literal["edit", "test"],
               files: list[FileForReview], test_profile: str | None,
               graph: GraphSummary | None) -> CodeReview:
        paths = [f.path for f in files]
        user_prompt = self._build_prompt(task, operation, files, test_profile, graph)
        if user_prompt is None:
            return CodeReview(
                verdict=None, reason_code=codes.CODE_INPUT_TOO_LARGE,
                reason="Girdi denetim boyut sınırını aşıyor.", files=paths,
            )
        try:
            raw = self._llm.complete(
                system_prompt=CODE_SYSTEM_PROMPT, user_prompt=user_prompt,
                response_schema=self._schema,
            )
        except Exception:
            return CodeReview(
                verdict=None, reason_code=codes.CODE_LLM_ERROR,
                reason="LLM değerlendirmesi alınamadı.", files=paths,
            )
        try:
            parsed = parse_json_model(raw, LLMCodeReview)
        except (ValueError, RecursionError):
            return CodeReview(
                verdict=None, reason_code=codes.CODE_INVALID_RESPONSE,
                reason="LLM yanıtı karar şemasına uymuyor.", files=paths,
            )

        line_counts = {f.path: len(split_lines(f.content)) for f in files}
        evidence = [
            e for e in parsed.evidence
            if e.path in line_counts and e.line_no <= line_counts[e.path]
        ]
        if parsed.verdict == "UNSAFE" and not evidence:
            return CodeReview(
                verdict="UNSURE", reason_code=codes.CODE_INVALID_RESPONSE,
                reason="UNSAFE kararı geçerli kanıt satırı içermiyor: " + parsed.reason,
                risk_category=parsed.risk_category, files=paths,
            )
        return CodeReview(
            verdict=parsed.verdict, reason_code=_VERDICT_CODE[parsed.verdict],
            reason=parsed.reason, risk_category=parsed.risk_category,
            evidence=[EvidenceLine(path=e.path, line_no=e.line_no) for e in evidence],
            files=paths,
        )

    # ---- input building --------------------------------------------------------

    def _build_prompt(self, task: Task, operation: str, files: list[FileForReview],
                      test_profile: str | None, graph: GraphSummary | None) -> str | None:
        for level in ("full", "diff", "marks"):
            if level == "diff" and not any(f.old_content is not None for f in files):
                continue  # identical to "marks" without old content
            payload = {
                "trusted_task": task.user_goal,
                "operation": operation,
                "test_profile": test_profile,
                "untrusted_files": [self._file_entry(f, level) for f in files],
                "graph": None if graph is None else {
                    "available": graph.available,
                    "hostile_sources": graph.hostile_sources,
                    "flags": graph.flags,
                },
            }
            try:
                text = dump_payload(payload)
            except (ValueError, UnicodeError):
                return None
            if len(text.encode("utf-8")) <= self._max_input_bytes:
                return text
        return None

    @staticmethod
    def _file_entry(file: FileForReview, level: str) -> dict:
        lines = split_lines(file.content)
        marks = None
        marked_numbers: list[int] = []
        if file.report is not None:
            marks = [{"line_no": m.line_no, "label": m.label} for m in file.report.marked]
            marked_numbers = [m.line_no for m in file.report.marked]
        entry: dict = {
            "path": file.path,
            "detector_marked_lines": marks,
            "old_content_known": file.old_content is not None,
            "content_partial": level != "full",
        }
        diff = _diff(file.old_content, file.content)
        if level == "full":
            entry["numbered_content"] = _numbered(lines, None)
            if diff is not None:
                entry["diff"] = diff
        else:
            keep = _windows(len(lines), marked_numbers)
            entry["numbered_content"] = _numbered(lines, keep) if keep else ""
            if level == "diff" and diff is not None:
                entry["diff"] = diff
        return entry
