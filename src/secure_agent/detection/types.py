"""Small shared types of the Turkish detector (from the Person 1 package `tragent`)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, TypeAlias

Signal: TypeAlias = Literal[
    "ASCII_FOLDED", "HOMOGLYPH", "ZERO_WIDTH", "BIDI_CONTROL", "LEETSPEAK",
    "SEPARATOR_OBFUSCATION", "ENCODED_PAYLOAD", "MIXED_LANGUAGE", "COMPAT_FORM",
    "UNICODE_TAG", "REPEATED_CHARS", "HIDDEN_HTML_COMMENT", "HIDDEN_MARKDOWN_COMMENT",
]


@dataclass(frozen=True)
class Detection:
    """Raw output of one detector on one text; spans are offsets in the ORIGINAL text."""

    score: float
    spans: tuple[tuple[int, int], ...] = ()
    categories: tuple[str, ...] = ()
    notes: tuple[str, ...] = field(default=(), compare=False)

    def __post_init__(self) -> None:
        if not 0.0 <= self.score <= 1.0:
            raise ValueError(f"score must be in [0, 1], got {self.score}")
