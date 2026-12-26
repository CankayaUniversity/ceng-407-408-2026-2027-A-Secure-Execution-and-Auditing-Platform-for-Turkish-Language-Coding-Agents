"""Text views with an exact offset map back to the original text.

Every character of a view knows which half-open range ``[start, end)`` of the
ORIGINAL text it came from. Steps that delete characters simply drop them;
steps that replace or expand characters map every output character to the
source range. Mapping a view span back is then exact and cheap::

    view.to_original(a, b) == (starts[a], ends[b - 1])
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TextView:
    text: str
    starts: tuple[int, ...]
    ends: tuple[int, ...]

    @classmethod
    def identity(cls, text: str) -> TextView:
        n = len(text)
        return cls(text, tuple(range(n)), tuple(range(1, n + 1)))

    def __post_init__(self) -> None:
        if not (len(self.text) == len(self.starts) == len(self.ends)):
            raise ValueError("offset arrays must have one entry per character")

    def to_original(self, start: int, end: int) -> tuple[int, int]:
        """Map a non-empty view span ``[start, end)`` to an original span."""
        if not 0 <= start < end <= len(self.text):
            raise ValueError(f"invalid view span [{start}, {end}) for length {len(self.text)}")
        return self.starts[start], max(self.ends[start:end])


class ViewBuilder:
    """Build a new view from a parent view, one output piece at a time."""

    def __init__(self, parent: TextView) -> None:
        self._parent = parent
        self._chars: list[str] = []
        self._starts: list[int] = []
        self._ends: list[int] = []

    def emit(self, out: str, src_start: int, src_end: int) -> None:
        """Append ``out``; every char of it maps to parent chars ``[src_start, src_end)``."""
        if not out:
            return
        if not 0 <= src_start < src_end <= len(self._parent.text):
            raise ValueError("emit needs a non-empty source range inside the parent view")
        o_start = self._parent.starts[src_start]
        o_end = max(self._parent.ends[src_start:src_end])
        for ch in out:
            self._chars.append(ch)
            self._starts.append(o_start)
            self._ends.append(o_end)

    def copy(self, src_start: int, src_end: int) -> None:
        """Copy parent chars unchanged, keeping their individual offsets."""
        self._chars.extend(self._parent.text[src_start:src_end])
        self._starts.extend(self._parent.starts[src_start:src_end])
        self._ends.extend(self._parent.ends[src_start:src_end])

    def build(self) -> TextView:
        return TextView("".join(self._chars), tuple(self._starts), tuple(self._ends))
