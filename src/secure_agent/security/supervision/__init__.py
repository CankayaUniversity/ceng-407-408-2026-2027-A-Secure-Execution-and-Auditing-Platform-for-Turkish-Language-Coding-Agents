"""Supervisor v2: line-level review of inbound text, code review of outbound code.

Lives next to the legacy security/supervisor.py (kept unchanged for the old
orchestrator path and its tests).
"""

from secure_agent.security.supervision.context_builder import TaskContextStore
from secure_agent.security.supervision.detector_stub import HeuristicDetector
from secure_agent.security.supervision.models import (
    CodeReview,
    Detector,
    DetectorReport,
    FinalDecision,
    GraphSummary,
    LineReviewResult,
    MarkedLine,
    split_lines,
    text_sha256,
)
from secure_agent.security.supervision.service import SupervisorService

__all__ = [
    "CodeReview", "Detector", "DetectorReport", "FinalDecision", "GraphSummary",
    "HeuristicDetector", "LineReviewResult", "MarkedLine", "SupervisorService",
    "TaskContextStore", "split_lines", "text_sha256",
]
