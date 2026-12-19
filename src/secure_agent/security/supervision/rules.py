"""Decision Rules for EDIT / TEST: pure function, no LLM, no I/O.

Order matters (first match wins):
  1. UNSAFE verdict                         -> DENY (403)
  2. Detector missing for any file          -> HUMAN
  3. no verdict (LLM error / bad / too big) -> HUMAN
  4. UNSURE verdict                         -> HUMAN
  5. Detector marked an "attack" line       -> HUMAN
  6. graph unavailable                      -> HUMAN
  7. graph says hostile / incomplete / sensitive -> HUMAN
  8. SAFE and everything clean              -> ALLOW
A human who does not answer in time means 403 (handled by the review broker).
"""

from __future__ import annotations

from secure_agent.security.supervision import codes
from secure_agent.security.supervision.models import (
    CodeReview,
    FileForReview,
    FinalDecision,
    GraphSummary,
)


def decide_outbound(review: CodeReview, files: list[FileForReview],
                    graph: GraphSummary | None) -> FinalDecision:
    marked: dict[str, list[int]] = {}
    attack: dict[str, list[int]] = {}
    for file in files:
        if file.report is None:
            continue
        numbers = sorted(m.line_no for m in file.report.marked)
        if numbers:
            marked[file.path] = numbers
        attacks = sorted(m.line_no for m in file.report.marked if m.label == "attack")
        if attacks:
            attack[file.path] = attacks

    def result(action, code, reason):
        return FinalDecision(
            action=action, reason_code=code, reason=reason[:1_000],
            marked_lines=marked, attack_lines=attack, graph=graph, review=review,
        )

    if review.verdict == "UNSAFE":
        return result("DENY", codes.CODE_UNSAFE, review.reason)
    if any(file.report is None for file in files):
        return result("HUMAN", codes.DETECTOR_UNAVAILABLE,
                      "Tespit aracı bu içerik için sonuç vermedi.")
    if review.verdict is None:
        return result("HUMAN", review.reason_code, review.reason)
    if review.verdict == "UNSURE":
        return result("HUMAN", review.reason_code, review.reason)
    if attack:
        return result("HUMAN", codes.RULE_DETECTOR_ATTACK_MARK,
                      "Tespit aracı saldırı olarak işaretlenmiş satır buldu.")
    if graph is None or not graph.available:
        return result("HUMAN", codes.RULE_GRAPH_UNAVAILABLE,
                      "Kaynak geçmişi (graph) okunamadı.")
    if "HOSTILE_SOURCE_READ" in graph.flags:
        return result("HUMAN", codes.RULE_HOSTILE_SOURCE_READ,
                      "Bu görevde içinden satır kesilen bir kaynak okundu.")
    if "GRAPH_INCOMPLETE" in graph.flags:
        return result("HUMAN", codes.RULE_GRAPH_INCOMPLETE,
                      "Kaynak geçmişi (graph) eksik.")
    if "SENSITIVE_TARGET_AFTER_UNTRUSTED_INPUT" in graph.flags:
        return result("HUMAN", codes.RULE_SENSITIVE_AFTER_UNTRUSTED,
                      "Güvenilmeyen kaynak okunduktan sonra hassas bir hedefe yazılıyor.")
    return result("ALLOW", codes.CODE_SAFE, review.reason)
