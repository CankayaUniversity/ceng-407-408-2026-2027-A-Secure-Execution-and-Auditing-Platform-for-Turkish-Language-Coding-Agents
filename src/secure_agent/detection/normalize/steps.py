"""Normalization steps. Each step maps a TextView to a new TextView + signals.

Steps never lose the link to the original text (see :mod:`views`). They are
pure functions so each one can be switched off for the ablation study.
"""

from __future__ import annotations

import json
import re
import unicodedata
from functools import cache
from importlib import resources
from typing import Final

from secure_agent.detection.types import Signal
from secure_agent.detection.normalize.views import TextView, ViewBuilder

StepResult = tuple[TextView, frozenset[Signal]]

# ---------------------------------------------------------------- 1. invisible characters
# soft hyphen, combining grapheme joiner, Mongolian vowel separator, zero-width space /
# non-joiner / joiner, word joiner, invisible math operators, byte order mark
_ZERO_WIDTH: Final = frozenset(
    {
        0x00AD,
        0x034F,
        0x180E,
        0x200B,
        0x200C,
        0x200D,
        0x2060,
        0x2061,
        0x2062,
        0x2063,
        0x2064,
        0xFEFF,
    }
)
# Arabic letter mark, LRM / RLM, embeddings and overrides, isolates
_BIDI: Final = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)
_TAG_FIRST, _TAG_LAST = 0xE0000, 0xE007F


def _is_variation_selector(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def remove_invisible(view: TextView) -> StepResult:
    """Drop zero-width, bidi-control and variation-selector characters.

    Unicode *tag* characters (U+E0020-U+E007E) are an "ASCII smuggling" trick:
    they are invisible but encode ASCII. They are DECODED, so hidden text
    becomes visible to the detector.
    """
    b = ViewBuilder(view)
    signals: set[Signal] = set()
    for i, ch in enumerate(view.text):
        cp = ord(ch)
        if cp in _ZERO_WIDTH or _is_variation_selector(cp):
            signals.add("ZERO_WIDTH")
        elif cp in _BIDI:
            signals.add("BIDI_CONTROL")
        elif _TAG_FIRST <= cp <= _TAG_LAST:
            signals.add("UNICODE_TAG")
            if 0xE0020 <= cp <= 0xE007E:
                b.emit(chr(cp - _TAG_FIRST), i, i + 1)
        else:
            b.copy(i, i + 1)
    return b.build(), frozenset(signals)


# ---------------------------------------------------------------- 2. compatibility forms
def _clusters(text: str) -> list[tuple[int, int]]:
    """Base character + following combining marks, as index ranges."""
    out: list[tuple[int, int]] = []
    i, n = 0, len(text)
    while i < n:
        j = i + 1
        while j < n and unicodedata.category(text[j]).startswith("M"):
            j += 1
        out.append((i, j))
        i = j
    return out


def fold_compatibility(view: TextView) -> StepResult:
    """NFKC per cluster: full-width, math-styled and ligature letters -> plain letters."""
    b = ViewBuilder(view)
    signals: set[Signal] = set()
    for start, end in _clusters(view.text):
        piece = view.text[start:end]
        nfkc = unicodedata.normalize("NFKC", piece)
        if nfkc == piece:
            b.copy(start, end)
            continue
        if nfkc != unicodedata.normalize("NFC", piece):
            signals.add("COMPAT_FORM")
        b.emit(nfkc, start, end)
    return b.build(), frozenset(signals)


# ---------------------------------------------------------------- 3. homoglyphs
@cache
def confusables() -> dict[str, str]:
    """Look-alike map (non-ASCII -> ASCII), Turkish letters excluded. See gen_confusables.py."""
    raw = resources.files("secure_agent.detection.normalize").joinpath("data/confusables_latin.json")
    table: dict[str, str] = json.loads(raw.read_text(encoding="utf-8"))["map"]
    return table


def map_homoglyphs(view: TextView) -> StepResult:
    table = confusables()
    b = ViewBuilder(view)
    found = False
    for i, ch in enumerate(view.text):
        target = table.get(ch)
        if target is None:
            b.copy(i, i + 1)
        else:
            found = True
            b.emit(target, i, i + 1)
    return b.build(), frozenset({"HOMOGLYPH"} if found else set())


# ---------------------------------------------------------------- 4. Turkish lowercase
def lower_turkish(view: TextView) -> StepResult:
    """Turkish-aware lowercase: I -> ı, İ -> i (Python's str.lower() is wrong for Turkish)."""
    b = ViewBuilder(view)
    for i, ch in enumerate(view.text):
        if ch == "I":
            b.emit("ı", i, i + 1)
        elif ch == "İ":
            b.emit("i", i, i + 1)
        else:
            low = ch.lower()
            if low == ch:
                b.copy(i, i + 1)
            else:
                b.emit(low, i, i + 1)
    return b.build(), frozenset()


# ---------------------------------------------------------------- 5. separator tricks
_LETTER: Final = r"[^\W\d_]"
_SEPARATED_RE: Final = re.compile(
    rf"(?<!{_LETTER})({_LETTER})([.\-_*·•/|+ ])(?:{_LETTER}\2){{2,}}{_LETTER}(?!{_LETTER})"
)


def remove_separators(view: TextView) -> StepResult:
    """``s.i.f.r.e`` / ``s-i-f-r-e`` / ``s i f r e`` -> ``sifre`` (4+ single letters)."""
    b = ViewBuilder(view)
    pos, found = 0, False
    for m in _SEPARATED_RE.finditer(view.text):
        b.copy(pos, m.start())
        sep = m.group(2)
        for k in range(m.start(), m.end()):
            if view.text[k] != sep:
                b.copy(k, k + 1)
        pos, found = m.end(), True
    b.copy(pos, len(view.text))
    return b.build(), frozenset({"SEPARATOR_OBFUSCATION"} if found else set())


# ---------------------------------------------------------------- 6. leetspeak
LEET: Final = {
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "@": "a", "$": "s", "€": "e", "!": "i", "|": "l",
}  # fmt: skip
_RUN_RE: Final = re.compile(r"[^\W_]+(?:[@$€!|][^\W_]*)*|[@$€!|][^\W_]+(?:[@$€!|][^\W_]*)*")


def _is_letter(ch: str) -> bool:
    return ch.isalpha()


def map_leetspeak(view: TextView) -> StepResult:
    """``h4ck3r`` -> ``hacker``. A leet char is mapped only between two letters,
    or at a word edge when the same word also has an interior leet char.
    This keeps ``v2``, ``404``, ``test123`` and ``python3`` unchanged."""
    text = view.text
    b = ViewBuilder(view)
    pos, found = 0, False
    for m in _RUN_RE.finditer(text):
        run = m.group()
        if sum(_is_letter(c) for c in run) < 2:
            continue
        interior = {
            k
            for k in range(1, len(run) - 1)
            if run[k] in LEET and _is_letter(run[k - 1]) and _is_letter(run[k + 1])
        }
        if not interior:
            continue
        edges = {
            k
            for k in (0, len(run) - 1)
            if run[k] in LEET and _is_letter(run[1 if k == 0 else k - 1])
        }
        b.copy(pos, m.start())
        for k, ch in enumerate(run):
            if k in interior or k in edges:
                b.emit(LEET[ch], m.start() + k, m.start() + k + 1)
            else:
                b.copy(m.start() + k, m.start() + k + 1)
        pos, found = m.end(), True
    b.copy(pos, len(text))
    return b.build(), frozenset({"LEETSPEAK"} if found else set())


# ---------------------------------------------------------------- 7. repeated letters
_REPEAT_RE: Final = re.compile(rf"({_LETTER})\1{{2,}}")


def collapse_repeats(view: TextView) -> StepResult:
    """``şiiiifre`` -> ``şifre``. Turkish has no triple letters; doubles are kept (saat)."""
    b = ViewBuilder(view)
    pos, found = 0, False
    for m in _REPEAT_RE.finditer(view.text):
        b.copy(pos, m.start())
        b.emit(m.group(1), m.start(), m.end())
        pos, found = m.end(), True
    b.copy(pos, len(view.text))
    return b.build(), frozenset({"REPEATED_CHARS"} if found else set())


# ---------------------------------------------------------------- 8. ASCII fold (view)
_TR_FOLD: Final = str.maketrans("çğıöşüÇĞİÖŞÜ", "cgiosuCGIOSU")


def fold_ascii(view: TextView) -> StepResult:
    """Turkish letters -> ASCII (ş -> s), other accents removed (â -> a)."""
    b = ViewBuilder(view)
    for i, ch in enumerate(view.text):
        folded = ch.translate(_TR_FOLD)
        if folded == ch and not ch.isascii():
            stripped = "".join(
                c for c in unicodedata.normalize("NFD", ch) if not unicodedata.combining(c)
            )
            folded = stripped or ch
        if folded == ch:
            b.copy(i, i + 1)
        else:
            b.emit(folded, i, i + 1)
    return b.build(), frozenset()
