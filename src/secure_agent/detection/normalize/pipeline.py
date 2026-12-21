"""The Turkish normalization pipeline (task 4).

``normalize(text)`` returns several views of the text, each with an exact map
back to the original, plus signals that describe which tricks were found:

* ``original``   - unchanged input (identity view)
* ``normalized`` - invisible chars removed, compatibility forms and look-alike
  letters folded, Turkish lowercase, separator / leetspeak / repeat tricks undone
* ``folded``     - ``normalized`` with Turkish letters as ASCII (ş -> s)

plus hidden regions (HTML / Markdown comments) and decoded payloads.
Every step can be switched off in :class:`NormalizerConfig` for the ablation.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from secure_agent.detection.types import Signal
from secure_agent.detection.normalize.decode import DecodedSegment, DecodeLimits, decode_payloads
from secure_agent.detection.normalize.hidden import HiddenRegion, find_hidden_regions
from secure_agent.detection.normalize.language import LanguageProfile, language_profile
from secure_agent.detection.normalize.steps import (
    StepResult,
    collapse_repeats,
    fold_ascii,
    fold_compatibility,
    lower_turkish,
    map_homoglyphs,
    map_leetspeak,
    remove_invisible,
    remove_separators,
)
from secure_agent.detection.normalize.views import TextView


@dataclass(frozen=True)
class NormalizerConfig:
    """Switches for every step (all on by default). Used by the ablation study."""

    invisible: bool = True
    compatibility: bool = True
    homoglyphs: bool = True
    lowercase: bool = True
    separators: bool = True
    leetspeak: bool = True
    repeats: bool = True
    hidden_regions: bool = True
    decode: bool = True
    decode_limits: DecodeLimits = field(default_factory=DecodeLimits)

    @classmethod
    def disabled(cls) -> NormalizerConfig:
        """Every step off: ``normalized`` equals the input. Baseline for the ablation."""
        return cls(
            invisible=False,
            compatibility=False,
            homoglyphs=False,
            lowercase=False,
            separators=False,
            leetspeak=False,
            repeats=False,
            hidden_regions=False,
            decode=False,
        )


@dataclass(frozen=True)
class StepLog:
    name: str
    changed: bool
    signals: frozenset[Signal]


@dataclass(frozen=True)
class NormalizedText:
    original: str
    views: dict[str, TextView]
    signals: frozenset[Signal]
    hidden_regions: tuple[HiddenRegion, ...]
    decoded: tuple[DecodedSegment, ...]
    language: LanguageProfile
    steps: tuple[StepLog, ...]

    @property
    def normalized(self) -> str:
        return self.views["normalized"].text

    @property
    def folded(self) -> str:
        return self.views["folded"].text

    def to_original(self, view: str, start: int, end: int) -> tuple[int, int]:
        """Map a span in any view back to the original text."""
        return self.views[view].to_original(start, end)


_PIPELINE: tuple[tuple[str, Callable[[TextView], StepResult]], ...] = (
    ("invisible", remove_invisible),
    ("compatibility", fold_compatibility),
    ("homoglyphs", map_homoglyphs),
    ("lowercase", lower_turkish),
    ("separators", remove_separators),
    ("leetspeak", map_leetspeak),
    ("repeats", collapse_repeats),
)


def normalize(text: str, config: NormalizerConfig | None = None) -> NormalizedText:
    config = config or NormalizerConfig()
    original = TextView.identity(text)
    view = original
    signals: set[Signal] = set()
    logs: list[StepLog] = []
    for name, step in _PIPELINE:
        if not getattr(config, name):
            continue
        new_view, step_signals = step(view)
        logs.append(StepLog(name, new_view.text != view.text, step_signals))
        signals |= step_signals
        view = new_view
    folded, _ = fold_ascii(view)

    hidden: tuple[HiddenRegion, ...] = ()
    if config.hidden_regions:
        hidden, hidden_signals = find_hidden_regions(text)
        signals |= hidden_signals
    decoded: tuple[DecodedSegment, ...] = ()
    if config.decode:
        decoded = decode_payloads(text, config.decode_limits)
        if decoded:
            signals.add("ENCODED_PAYLOAD")

    profile = language_profile(view.text if config.lowercase else view.text.lower())
    if profile.mixed:
        signals.add("MIXED_LANGUAGE")

    return NormalizedText(
        original=text,
        views={"original": original, "normalized": view, "folded": folded},
        signals=frozenset(signals),
        hidden_regions=hidden,
        decoded=decoded,
        language=profile,
        steps=tuple(logs),
    )
