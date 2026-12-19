"""Data contracts of the v2 Supervisor and its Detector interface.

The Detector (a separate component) returns a DetectorReport for one piece of
text. Line numbers start at 1 and refer to split_lines(text) of EXACTLY the text
that was passed to the Detector, which must already be masked. content_sha256 is
the SHA-256 of that text as UTF-8, so a report can never be applied to other text.
"""

from __future__ import annotations

import hashlib
import re
from typing import Literal, Protocol, TypeAlias

from pydantic import Field

from secure_agent.common.schemas import ContractModel, NonEmptyText, Sha256Hex

DetectorMode: TypeAlias = Literal["text", "code"]
DetectorLabel: TypeAlias = Literal["attack", "suspicious"]

MAX_MARKED_LINES = 10_000

_LINE_SPLIT = re.compile(r"(\r\n|\n|\r)")


def split_lines(text: str) -> list[str]:
    """Shared line definition: \\r\\n, \\n and \\r end a line; a final empty line counts."""
    return _LINE_SPLIT.split(text)[0::2]


def split_lines_keepends(text: str) -> tuple[list[str], list[str]]:
    """Return (lines, separators); separators[i] follows lines[i], the last is ''."""
    parts = _LINE_SPLIT.split(text)
    return parts[0::2], parts[1::2] + [""]


def text_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class MarkedLine(ContractModel):
    line_no: int = Field(ge=1)
    label: DetectorLabel
    score: float | None = Field(default=None, ge=0.0, le=1.0)
    category: str | None = Field(default=None, max_length=64)


class DetectorReport(ContractModel):
    """Result of Detector.detect() for one text."""

    detector_version: NonEmptyText = Field(max_length=64)
    mode: DetectorMode
    source_ref: NonEmptyText = Field(max_length=512)  # READ: path, EDIT: path, TEST: profile
    content_sha256: Sha256Hex
    total_lines: int = Field(ge=1)
    marked: list[MarkedLine] = Field(default_factory=list, max_length=MAX_MARKED_LINES)


class Detector(Protocol):
    """Provided by the Detector owner. Must be synchronous and time-bounded."""

    def detect(self, text: str, *, mode: DetectorMode, source_ref: str) -> DetectorReport:
        ...


def verify_report(report: object, text: str, *, mode: DetectorMode) -> DetectorReport:
    """Validate a report against the text it claims to describe; raise ValueError."""
    report = DetectorReport.model_validate(report)
    if report.mode != mode:
        raise ValueError("Detector report has the wrong mode.")
    if report.content_sha256 != text_sha256(text):
        raise ValueError("Detector report does not match the text.")
    total = len(split_lines(text))
    if report.total_lines != total:
        raise ValueError("Detector report has a wrong line count.")
    seen: set[int] = set()
    for mark in report.marked:
        if mark.line_no > total or mark.line_no in seen:
            raise ValueError("Detector report marks an invalid or duplicate line.")
        seen.add(mark.line_no)
    return report


# ----- Line Judge (inbound text) -------------------------------------------------

LineAction: TypeAlias = Literal["KEEP", "CUT"]


class LineVerdict(ContractModel):
    """What the language model may say about ONE line; it never rewrites text."""

    line_no: int = Field(ge=1)
    verdict: LineAction
    reason: NonEmptyText = Field(max_length=300)


class LLMLineReview(ContractModel):
    lines: list[LineVerdict] = Field(max_length=200)


class LineDecision(ContractModel):
    """Final per-line decision recorded by trusted code."""

    line_no: int
    verdict: LineAction
    source: Literal["detector", "llm", "failsafe"]
    reason: str = Field(max_length=300)


class LineReviewResult(ContractModel):
    """Outcome of reviewing one inbound text.

    blocked=True means the text must NOT reach the agent (no Detector report,
    invalid report). Otherwise clean_text is what the agent may see; it keeps
    the original line count so later line numbers stay valid.
    """

    blocked: bool
    reason_code: str
    clean_text: str
    marked_lines: list[int]
    cut_lines: list[int]
    decisions: list[LineDecision]
    llm_calls: int = 0

    @property
    def hostile(self) -> bool:
        return bool(self.cut_lines)


# ----- Code Judge (outbound code) ------------------------------------------------

CodeVerdictValue: TypeAlias = Literal["SAFE", "UNSAFE", "UNSURE"]


class EvidenceLine(ContractModel):
    path: NonEmptyText = Field(max_length=512)
    line_no: int = Field(ge=1)


class LLMCodeReview(ContractModel):
    verdict: CodeVerdictValue
    risk_category: str = Field(max_length=64)
    evidence: list[EvidenceLine] = Field(max_length=50)
    reason: NonEmptyText = Field(max_length=1_000)


class FileForReview(ContractModel):
    """One file the Code Judge looks at (new content, optional old content)."""

    path: NonEmptyText = Field(max_length=512)
    content: str
    old_content: str | None = None
    report: DetectorReport | None = None  # None: Detector failed or was missing


class CodeReview(ContractModel):
    """Result of the Code Judge. verdict is None when no usable answer exists."""

    verdict: CodeVerdictValue | None
    reason_code: str
    reason: str = Field(max_length=1_000)
    risk_category: str = Field(default="", max_length=64)
    evidence: list[EvidenceLine] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)


# ----- Graph view and final decision ---------------------------------------------

GraphFlag: TypeAlias = Literal[
    "HOSTILE_SOURCE_READ",
    "GRAPH_INCOMPLETE",
    "SENSITIVE_TARGET_AFTER_UNTRUSTED_INPUT",
]


class GraphSummary(ContractModel):
    available: bool
    hostile_sources: list[str] = Field(default_factory=list)
    untrusted_reads: int = 0
    flags: list[GraphFlag] = Field(default_factory=list)


FinalAction: TypeAlias = Literal["ALLOW", "DENY", "HUMAN"]


class FinalDecision(ContractModel):
    """Decision Rules result for EDIT / TEST. HUMAN means: ask the person."""

    action: FinalAction
    reason_code: str
    reason: str = Field(max_length=1_000)
    marked_lines: dict[str, list[int]] = Field(default_factory=dict)
    attack_lines: dict[str, list[int]] = Field(default_factory=dict)
    graph: GraphSummary | None = None
    review: CodeReview | None = None
