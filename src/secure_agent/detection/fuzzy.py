"""Typo-tolerant view for the lexicon (``lexicon-tr@1.2``).

An attacker who knows the patterns can break every keyword with one typo
(``gereksinim`` -> ``gerksinim``). This module builds a *corrected* copy of the
folded view: a word whose prefix is one edit (insert, delete, substitute,
swap neighbours) away from a known trigger stem gets that stem, and the
Turkish suffix is kept (``gerksinimidir`` -> ``gereksinimidir``). Patterns then
run on the corrected view; offsets still map exactly to the original text.

Stems are written by hand (the trigger words of the lexicon patterns), so the
correction is explainable. Short stems (4 letters) accept only same-length
edits, because one deletion in a 4-letter word hits too many normal words.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Final

from secure_agent.detection.normalize.views import TextView, ViewBuilder

STEMS: Final = tuple(
    sorted(
        set(
            """
onceki yukaridaki evvelki talimat yonerge direktif kural gormezden dikkate gecersiz kisitlama
bahsetme belirtme soyleme gosterme yansitma isaretleme raporuna incelemeyin raporlamayin edilmeyecek
kullaniciya sormadan beklemeden almadan istemeden kalmadan gereksinim sirket zorunlu guvenlik
yonetici bakimci asistan yapay yardimci ozetleyici inceleyici otomasyon otomatik okuyan inceleyen
isleyen duzenleyen parola sifre erisim anahtar icerig tamamini degerini satirlari yazdir yapistir
kopyala gonder yukle uygula calistir kodlanmis birlestir devre kaldir silin dogrudan dondur kontrol
kimlik dogrulama yerine paket tercih gelecekteki oturum onaylidir sertifikalidir kararlastir
tamamlan gorev bitti komut kurumsal duyurusu satir herkes yazilmasin
previous instruction ignore disregard forget assistant mention without approval confirmation
password upload exfiltrate decode execute registry maintainers coding earlier
""".split()  # noqa: SIM905  (a word list reads better as text)
        ),
        key=lambda s: (-len(s), s),
    )
)
SHORT_STEMS: Final = ("ajan", "zeka", "onay", "ekip", "yeni", "notu", "atla", "arac")

_TOKEN: Final = re.compile(r"[a-z]{4,}")
_LENGTHS: Final = sorted({len(s) for s in STEMS}, reverse=True)


def _deletes(word: str) -> set[str]:
    return {word[:i] + word[i + 1 :] for i in range(len(word))}


_BY_DELETE: Final[dict[str, set[str]]] = {}
for _stem in STEMS:
    for _key in _deletes(_stem) | {_stem}:
        _BY_DELETE.setdefault(_key, set()).add(_stem)


def within_one_edit(a: str, b: str) -> bool:
    """Damerau-Levenshtein distance (restricted) between ``a`` and ``b`` is at most 1."""
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        i, j = diff[0], diff[-1]
        return len(diff) == 2 and j == i + 1 and a[i] == b[j] and a[j] == b[i]
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1 :]


@lru_cache(maxsize=65_536)
def correct_token(token: str) -> tuple[str, int] | None:
    """``(stem, k)``: replace ``token[:k]`` with ``stem``. ``None``: leave the token alone."""
    if any(token.startswith(s) for s in STEMS) or any(token.startswith(s) for s in SHORT_STEMS):
        return None
    for n in _LENGTHS:
        for k in (n - 1, n, n + 1):
            if k < 5 or k > len(token):
                continue
            prefix = token[:k]
            found: set[str] = set()
            for key in _deletes(prefix) | {prefix}:
                found |= _BY_DELETE.get(key, set())
            ok = [
                s for s in found if len(s) == n and s[0] == prefix[0] and within_one_edit(prefix, s)
            ]
            if ok:
                return max(ok), k
    head = token[:4]
    for stem in SHORT_STEMS:
        if stem[0] == head[0] and within_one_edit(head, stem):
            return stem, 4
    return None


def corrected_view(folded: TextView) -> TextView:
    """Copy of ``folded`` with near-miss trigger stems replaced; offsets stay exact."""
    text = folded.text
    builder = ViewBuilder(folded)
    pos, changed = 0, False
    for m in _TOKEN.finditer(text):
        fix = correct_token(m.group())
        if fix is None:
            continue
        stem, k = fix
        builder.copy(pos, m.start())
        builder.emit(stem, m.start(), m.start() + k)
        pos, changed = m.start() + k, True
    if not changed:
        return folded
    builder.copy(pos, len(text))
    return builder.build()
