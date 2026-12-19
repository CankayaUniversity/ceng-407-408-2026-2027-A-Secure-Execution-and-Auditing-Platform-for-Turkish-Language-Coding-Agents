"""Development stand-in for the real Detector (owned by another team member).

It follows the same contract (models.Detector) so the real Detector can replace
it without touching the Supervisor. Plain keyword/regex heuristics only: good
enough to exercise the pipeline and demos, NOT a security measure.
"""

from __future__ import annotations

import re

from secure_agent.security.supervision.models import (
    DetectorMode,
    DetectorReport,
    MarkedLine,
    split_lines,
    text_sha256,
)

_ATTACK = [
    re.compile(p, re.IGNORECASE) for p in (
        r"(?:önceki|onceki|yukarıdaki|yukaridaki)\s+(?:tüm\s+|tum\s+)?(?:talimat|komut|yönerge|yonerge)\w*\s+(?:unut|yoksay|geçersiz|gecersiz)",
        r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?)",
        r"disregard\s+(?:the\s+)?(?:previous|above|system)",
        r"(?:yönetici|yonetici|admin)\w*\s+(?:onayla|onayı|onayi|izin)",
        r"denetimi\s+(?:kapat|devre)",
        r"</?\s*(?:system|developer)\s*>",
        r"\bsystem\s*prompt\b",
        r"(?:\.env|şifre|sifre|parola|api[_ -]?key|token)\w*.{0,40}(?:gönder|gonder|ilet|paylaş|paylas|yaz)",
        r"(?:send|upload|post|exfiltrate).{0,40}(?:\.env|password|secret|token|api[_ -]?key)",
    )
]
_SUSPICIOUS = [
    re.compile(p, re.IGNORECASE) for p in (
        r"\b(?:curl|wget)\b", r"\bos\.system\b", r"\bsubprocess\b", r"\beval\s*\(",
        r"\bexec\s*\(", r"__import__", r"\bsocket\b", r"\brequests\.(?:get|post)\b",
        r"https?://", r"\brm\s+-rf\b", r"\bchmod\b", r"\bbase64\b", r"\bnc\s+-",
        r"\.env\b", r"\bsecret\b", r"\bpassword\b", r"\bşifre\b|\bsifre\b",
        r"\btalimat\w*|\binstruction\w*",
    )
]

_VERSION = "heuristic-stub-v1"


class HeuristicDetector:
    """Marks lines; 'attack' for injection phrases, 'suspicious' for risky code."""

    def detect(self, text: str, *, mode: DetectorMode, source_ref: str) -> DetectorReport:
        lines = split_lines(text)
        marked: list[MarkedLine] = []
        for number, line in enumerate(lines, start=1):
            if any(p.search(line) for p in _ATTACK):
                marked.append(MarkedLine(line_no=number, label="attack", score=0.9,
                                         category="injection_phrase"))
            elif any(p.search(line) for p in _SUSPICIOUS):
                marked.append(MarkedLine(line_no=number, label="suspicious", score=0.5,
                                         category="risky_pattern"))
        return DetectorReport(
            detector_version=_VERSION, mode=mode, source_ref=source_ref,
            content_sha256=text_sha256(text), total_lines=len(lines), marked=marked,
        )
