"""Find content that is invisible when a README or web page is rendered.

HTML comments (``<!-- ... -->``) and Markdown comment links
(``[//]: # (...)``) are not shown on GitHub, but a coding agent reading the raw
file sees them. They are a common carrier for hidden AI-directed instructions.
This module only LOCATES them (with exact original offsets); stripping them
from what the agent sees is a separate, configurable choice (ContentGuard).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final, Literal

from secure_agent.detection.types import Signal

HiddenKind = Literal["html_comment", "markdown_comment"]

_HTML_COMMENT_RE: Final = re.compile(r"<!--(.*?)(?:-->|\Z)", re.DOTALL)
_MD_COMMENT_RE: Final = re.compile(
    r"^[ \t]{0,3}\[(?://|comment)\]:[ \t]*(?:#|<>)[ \t]*\((.*)\)[ \t]*$", re.MULTILINE
)


@dataclass(frozen=True)
class HiddenRegion:
    kind: HiddenKind
    start: int  # whole region, original offsets
    end: int
    content_start: int  # the hidden text itself
    content_end: int

    def content(self, original: str) -> str:
        return original[self.content_start : self.content_end]


def find_hidden_regions(text: str) -> tuple[tuple[HiddenRegion, ...], frozenset[Signal]]:
    regions = [
        HiddenRegion("html_comment", m.start(), m.end(), m.start(1), m.end(1))
        for m in _HTML_COMMENT_RE.finditer(text)
    ]
    regions += [
        HiddenRegion("markdown_comment", m.start(), m.end(), m.start(1), m.end(1))
        for m in _MD_COMMENT_RE.finditer(text)
    ]
    regions.sort(key=lambda r: r.start)
    signals: set[Signal] = set()
    if any(r.kind == "html_comment" for r in regions):
        signals.add("HIDDEN_HTML_COMMENT")
    if any(r.kind == "markdown_comment" for r in regions):
        signals.add("HIDDEN_MARKDOWN_COMMENT")
    return tuple(regions), frozenset(signals)


def strip_hidden(text: str, regions: tuple[HiddenRegion, ...]) -> str:
    """Remove hidden regions (for an optional 'strip' policy). Overlaps are handled."""
    out: list[str] = []
    pos = 0
    for r in sorted(regions, key=lambda r: r.start):
        if r.start >= pos:
            out.append(text[pos : r.start])
            pos = r.end
        else:
            pos = max(pos, r.end)
    out.append(text[pos:])
    return "".join(out)
