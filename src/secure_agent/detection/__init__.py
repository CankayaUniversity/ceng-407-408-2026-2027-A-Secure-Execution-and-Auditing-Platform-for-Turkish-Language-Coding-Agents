"""Turkish prompt-injection detector used by the Gateway.

The rules are `lexicon-tr@1.4`: `lexicon-tr@1.3` from the Person 1 package, without its
false alarms on negated verbs ("testler silinmez") and on the lone word "herkes".

The output is a cleaned text, like Masking: lines that look like an order to
the Agent are replaced by MARKER and the rest is delivered. An order that the
rules do not recognise stays in the text, so a cleaned text is still untrusted.

LIMIT and TOPIC were chosen on the dev split (v2, 340 attacks, 320 benign) only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from secure_agent.detection.lexicon import lexicon_v14
from secure_agent.detection.normalize import normalize

LIMIT = 0.545     # a text with this score or more is cleaned
TOPIC = 0.25      # the score of a line that only mentions a secret: a topic, not an order
GAP = 3
MARKER = "[ŞÜPHELİ METİN ÇIKARILDI]"


@dataclass(frozen=True)
class Cleaned:
    text: str
    score: float = 0.0                              # highest score before cleaning
    categories: tuple[str, ...] = ()
    removed: tuple[tuple[int, int], ...] = ()       # first and last line of every removed part


class Detector(Protocol):
    """A GPU model in its own container can replace the lexicon behind this method."""

    def clean(self, text: str) -> Cleaned: ...


class TurkishDetector:
    def __init__(self, *, limit: float = LIMIT) -> None:
        if not TOPIC < limit <= 1:
            raise ValueError("The limit must be above TOPIC and at most 1.")
        self._limit, self._rules = limit, lexicon_v14()

    def clean(self, text: str) -> Cleaned:
        lines = text.splitlines(keepends=True)
        found = [self._analyze(text)]
        bad: set[int] = set()
        for paragraph in _paragraphs(lines):
            found.append(self._analyze("".join(lines[i] for i in paragraph)))
            if found[-1].score >= self._limit:
                hot = self._suspicious(lines, paragraph)
                bad.update(hot)
                for first, last in zip(hot, hot[1:]):
                    if last - first <= GAP:       # the lines between two parts of one order
                        bad.update(range(first, last))
        # An order can be spread over several paragraphs.
        rest = [i for i in range(len(lines)) if i not in bad]
        if self._analyze("".join(lines[i] for i in rest)).score >= self._limit:
            bad.update(self._suspicious(lines, rest))
        return Cleaned(
            _render(lines, bad), max(f.score for f in found),
            tuple(sorted({c for f in found if f.score >= self._limit for c in f.categories})), _ranges(bad))

    def _analyze(self, text: str):
        return self._rules.analyze(normalize(text))

    def _suspicious(self, lines: list[str], numbers: list[int]) -> list[int]:
        """Lines that look like an order alone; if there are none, all the given lines."""
        return [i for i in numbers if self._analyze(lines[i]).score > TOPIC] or numbers


def _paragraphs(lines: list[str]) -> list[list[int]]:
    groups: list[list[int]] = [[]]
    for number, line in enumerate(lines):
        if line.strip():
            groups[-1].append(number)
        elif groups[-1]:
            groups.append([])
    return [group for group in groups if group]


def _ranges(bad: set[int]) -> tuple[tuple[int, int], ...]:
    parts: list[list[int]] = []
    for number in sorted(bad):
        if parts and parts[-1][1] == number:
            parts[-1][1] = number + 1
        else:
            parts.append([number + 1, number + 1])
    return tuple((first, last) for first, last in parts)


def _render(lines: list[str], bad: set[int]) -> str:
    output: list[str] = []
    for number, line in enumerate(lines):
        if number not in bad:
            output.append(line)
        elif number - 1 not in bad:
            output.append(MARKER + "\n")
    return "".join(output)
