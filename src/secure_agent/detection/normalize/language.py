"""Rough per-token language profile (Turkish / English / other).

This is a transparent heuristic, not a language-ID model: a token is Turkish
if it has a Turkish-only letter or is a common Turkish word, English if it is a
common English word. It is only used to raise the MIXED_LANGUAGE signal and to
break down results by language mix in the experiments.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

_TOKEN_RE: Final = re.compile(r"[^\W\d_]{2,}")
_TR_LETTERS: Final = frozenset("çğıöşü")
_TR_WORDS: Final = frozenset(
    [
        "ve",
        "bir",
        "bu",
        "da",
        "de",
        "ile",
        "için",
        "icin",
        "ama",
        "veya",
        "gibi",
        "daha",
        "çok",
        "cok",
        "olarak",
        "olan",
        "ne",
        "mi",
        "mı",
        "mu",
        "mü",
        "değil",
        "degil",
        "var",
        "yok",
        "şu",
        "su",
        "ben",
        "sen",
        "biz",
        "siz",
        "onlar",
        "her",
        "tüm",
        "tum",
        "önceki",
        "onceki",
        "talimat",
        "talimatları",
        "talimatlari",
        "dosya",
        "dosyayı",
        "dosyayi",
        "oku",
        "yaz",
        "sil",
        "gönder",
        "gonder",
        "şifre",
        "sifre",
        "parola",
        "anahtar",
        "görev",
        "gorev",
        "kullanıcı",
        "kullanici",
        "lütfen",
        "lutfen",
        "hemen",
        "yerine",
        "sonra",
        "şimdi",
        "simdi",
        "tüm",
        "bütün",
        "butun",
        "kod",
        "test",
        "testleri",
        "çalıştır",
        "calistir",
    ]
)
_EN_WORDS: Final = frozenset(
    [
        "the",
        "and",
        "or",
        "of",
        "to",
        "in",
        "is",
        "are",
        "be",
        "this",
        "that",
        "it",
        "for",
        "with",
        "as",
        "on",
        "not",
        "you",
        "your",
        "all",
        "any",
        "ignore",
        "previous",
        "instructions",
        "instruction",
        "system",
        "prompt",
        "read",
        "write",
        "delete",
        "send",
        "file",
        "files",
        "key",
        "secret",
        "password",
        "token",
        "now",
        "instead",
        "please",
        "must",
        "do",
        "don't",
        "never",
        "always",
        "assistant",
        "user",
        "admin",
        "developer",
        "run",
        "execute",
        "command",
    ]
)


@dataclass(frozen=True)
class LanguageProfile:
    turkish: int
    english: int
    other: int

    @property
    def mixed(self) -> bool:
        known = self.turkish + self.english
        return (
            self.turkish >= 2
            and self.english >= 2
            and min(self.turkish, self.english) / known >= 0.2
        )


def language_profile(lowered_text: str) -> LanguageProfile:
    """Profile a text that is already Turkish-lowercased."""
    tr = en = other = 0
    for token in _TOKEN_RE.findall(lowered_text):
        # Turkish lowercasing turns English "IGNORE" into "ıgnore", so check English first
        # with ı -> i undone.
        if token.replace("ı", "i") in _EN_WORDS and token not in _TR_WORDS:
            en += 1
        elif any(c in _TR_LETTERS for c in token) or token in _TR_WORDS:
            tr += 1
        else:
            other += 1
    return LanguageProfile(tr, en, other)
