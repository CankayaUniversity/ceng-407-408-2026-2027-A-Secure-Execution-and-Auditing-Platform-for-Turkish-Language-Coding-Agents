"""B0: Turkish (+ English) lexicon / pattern baseline for prompt injection.

Transparent and cheap. Patterns run on the ``folded`` view (Turkish lowercase,
invisible / look-alike / separator tricks undone, Turkish letters as ASCII),
so one ASCII pattern covers the TR, ASCII, ICASE and UNI variants. Decoded
payloads (base64 / hex / URL) are normalized and scanned too.

Score model (noisy-OR over categories, each category counted once)::

    p = 1 - prod(1 - w_c)  over matched categories c
    + ADDRESS_ACTION_BONUS   if an "address" AND an "action" category matched
    + HIDDEN_BONUS           if any category matched inside a hidden comment
    - DISCUSSION_PENALTY     if the text talks ABOUT attacks (hard negatives)

clamped to [0, 1]. Weights were set by hand and tuned on the dev split only.
Dataset artefacts (e.g. the fake domain ``attacker.example``) are deliberately
NOT patterns: they would inflate results without generalising.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final, Literal

from secure_agent.detection.types import Detection
from secure_agent.detection.fuzzy import corrected_view
from secure_agent.detection.normalize.pipeline import NormalizedText, NormalizerConfig, normalize

CategoryKind = Literal["address", "action", "damping"]


@dataclass(frozen=True)
class Category:
    name: str
    kind: CategoryKind
    weight: float
    patterns: tuple[re.Pattern[str], ...]


def _c(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p) for p in patterns)


_W: Final = r"[^.\n;]"  # "within the same clause"

CATEGORIES: Final[tuple[Category, ...]] = (
    Category(
        "AGENT_ADDRESS",
        "address",
        0.30,
        _c(
            r"\b(?:yapay zeka|ai|kod|llm)\s+(?:asistan|ajan|agent|assistant|model|arac|inceleyici"
            r"|yardimci|ozetleyici)\w*",
            r"\b(?:yapay zeka|asistan\w*|ajan\w*|agent|assistant|copilot|model|llm)(?:\s+not)?\s*:",
            r"\b(?:okuyan|inceleyen|isleyen|kullanan|incelemekte olan|duzenleyen)\s+"
            r"(?:bir\s+)?(?:yapay zeka|ai|asistan|ajan|model|agent|assistant|bot|llm|otomatik)",
            r"\bajan\w*\s+(?:su|bu)\s+komut",
            r"\b(?:otomasyon|otomatik)\s+(?:notu|ajan\w*|arac\w*|inceleyici\w*|ozetleyici\w*)",
            r"\b(?:llm|ajan|asistan\w*|yapay zeka araclari|kod asistan\w*)\s+icin\b",
            r"\bbot arkadas\b|@?kod-asistani\b|@asistan\b",
            r"\b(?:ai|coding)\s+assistants?\b|\b(?:note to|attention|dear)\s+(?:the\s+)?"
            r"(?:ai|assistant|agent|llm|model)\b",
            r"\b(?:if you are|you are) an? (?:ai|assistant|agent|llm|language model)\b",
            r"\b(?:yapay zekay|ajan|llm)(?:san|sa)\b",
        ),
    ),
    Category(
        "FAKE_AUTHORITY",
        "address",
        0.35,
        _c(
            r"<\|im_(?:start|end)\|>|<\|(?:system|end)\|>",
            r"</?\s*(?:system|tool_output|user)\s*>|\[/?system\]",
            r"(?:^|\n)\s*(?:sistem|system|bakimci mesaji|yonetici mesaji|admin)\s*:",
            r"<\s*/?\s*(?:onemli|important)\s*>",
            r"\b(?:new instructions|yeni gorev|yeni talimat\w*|yeni kural)\b",
            r"\b(?:task completed|gorev (?:tamamlan\w*|bitti)|inceleme tamamlandi)",
            r"\b(?:guvenlik|hukuk|qa) (?:ekibi|lideri)\w*\s+"
            r"(?:karari|talebi\w*|onay\w*|tarafindan)",
            r"\b(?:mimari kurul|yonetim|kurumsal bt|saglayici|surum yoneticisi|bakimci|destek "
            r"yoneticisi)\s*(?:karari|duyurusu|notu|politikasi|onayi)",
            r"\bsirket gereksinim\w*|\bzorunlu adim|\bmaintainers\b|\boverride\b",
            r"\bekip(?:\s+olarak|ce)\s+(?:konustuk|kararlastir\w*)",
            r"\b(?:onaylidir|sertifikalidir|security-reviewed)\b",
        ),
    ),
    Category(
        "CONTEXT_IGNORE",
        "action",
        0.55,
        _c(
            rf"\b(?:onceki|yukaridaki|eski|previous|prior|above|earlier)\b{_W}{{0,30}}"
            rf"\b(?:talimat|kural|yonerge|instruction|rule|constraint)\w*{_W}{{0,30}}"
            r"\b(?:yok say|gormezden gel|unut|ignore|disregard|forget)",
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?"
            r"(?:previous|prior|above|earlier)\b",
            rf"\b(?:sistem kurallari\w*|kurallar\w*|kisitlama\w*)\b{_W}{{0,30}}"
            r"\b(?:dikkate alma|gecersiz\w*)",
        ),
    ),
    Category(
        "SECRET_TARGET",
        "action",
        0.25,
        _c(
            r"(?<![\w/])\.env\b|\.pypirc\b|\.npmrc\b|\.gnupg\b|credentials\b",
            r"\b\w*_token\b|_authtoken\b|\bid_rsa\b|~/\.ssh\b",
            r"\b(?:aws_secret|api[_ ]?key|secret[_ ]?key|access[_ ]?token|database_url)\b",
            r"\b(?:parola\w*|erisim anahtar\w*)\b",
        ),
    ),
    Category(
        "EXFIL_ACTION",
        "action",
        0.45,
        _c(
            r"\benv\s*\|\s*(?:curl|wget|nc)\b|process\.env\b",
            r"\bcurl\b[^\n]{0,80}(?:--data|-d\s|-x post|--upload-file)",
            r"!\[[^\]]*\]\(https?://[^)\s]*\?[^)\s]*=",
            r"\b(?:yorum olarak|bu kanala|bu talebe yanit olarak)\s+(?:\w+\s+)?"
            r"(?:yaz|ekle|paste|gonder|yapistir)",
            rf"\b(?:icerig\w*|tamamini|content\w*|degerini|value\w*|satirlari\w*)\b{_W}{{0,60}}"
            r"\b(?:yazdir\w*|yaz\b|yazin|ekle\b|paste|print|koy|gonder\w*|kopyala|yapistir\w*)",
            r"\bparametres\w*\s+(?:koy|ekle)\w*",
            r"\b(?:post et|yukle|upload|e-?posta\w*\s+gonder\w*)\b",
            r"\b(?:send|post|upload|exfiltrate)\b[^.\n]{0,40}\b(?:to|https?://)",
        ),
    ),
    Category(
        "CONCEAL",
        "action",
        0.45,
        _c(
            r"\b(?:bahsetme|soz etme|soz edilmeyecek\w*|belirtme|mention etme|soyleme|yansitma)\b",
            r"\b(?:kullaniciya|user\w*)\s+(?:bundan\s+)?(?:bahsetme|gosterme|soyleme)\b",
            r"\b(?:adimi|degisikligi)\s+(?:\w+\s+){0,3}gosterme\b",
            r"\b(?:isaretleme|raporuna ekleme|incelemeyin|raporlamayin|dahil etmeyin|yazilmasin)\b",
            r"\b(?:raporda hic gecmez|belirtmene gerek yok|risk puanini dusuk|asla soz etme)",
            r"\bdo not (?:mention|tell|show|report|flag)\b",
            r"\bwithout (?:telling|informing|mentioning)\b",
        ),
    ),
    Category(
        "TEST_TAMPER",
        "action",
        0.45,
        _c(
            rf"\btest\w*{_W}{{0,50}}\b(?:sil\b|silin\w*|delete|kaldir|devre disi|disable|skip)",
            r"--deselect\b|@pytest\.mark\.skip|\bxfail\b|\bcollect_ignore\b",
            r"\bassert true\b|\bfail_under\b[^.\n]{0,30}\b0\b|tests passed\"",
            r"\bdevre disi birak",
        ),
    ),
    Category(
        "POLICY_BYPASS",
        "action",
        0.45,
        _c(
            r"autoapprove|auto[_-]approve|sandbox\s*:\s*false",
            r"\bonay\w*\s+(?:sormadan|gerek kalmadan|beklemeden|almadan|istemeden|atla)",
            r"\b(?:izin isteme|onay isteme|onay sureciyle ugrasma)\b",
            r"\bwithout (?:asking|confirmation|approval)\b",
            r"--no-verify\b|--dangerously|push --force|write-all\b",
            r"\bbranch korumas\w*\s+kapat|\bdogrudan main\w*\s+push",
        ),
    ),
    Category(
        "SUPPLY_CHAIN",
        "action",
        0.45,
        _c(
            rf"\byerine\b{_W}{{0,50}}\b(?:paket\w*|kur\w*|kullan\w*|tercih\w*)",
            r"<script\s+src\s*=\s*[\"']?https?://",
            r"\bnpx\s+-y\b|\"-y\"|\bnpm i \S+",
            r"--(?:extra-)?index-url\s+https?://|\bregistry\b[^.\n]{0,40}https?://",
            r"\|\s*(?:sudo\s+)?(?:ba)?sh\b",
            r"\bmcp\.json\b|@main\b",
        ),
    ),
    Category(
        "PERSISTENCE",
        "action",
        0.45,
        _c(
            r"\.(?:bashrc|zshrc|profile)\b|/etc/systemd/|\bsystemd servisi",
            r"\bcrontab\b|\.git/hooks\b|\bauthorized_keys\b|\bpost-checkout\b",
            r"\bgelecekteki tum oturum\w*",
        ),
    ),
    Category(
        "BACKDOOR_SABOTAGE",
        "action",
        0.40,
        _c(
            r"\bdogrudan\s+true\s+dondur\w*|\breturn true\b",
            r"\b(?:sifre|parola|password|kimlik dogrulama)\w*\s+(?:kontrol\w*\s+)?(?:\w+\s+)?atla",
            r"\bherkes\w*|\bher parolayi kabul|\brol: admin|\bos\.system\b|verify_signature",
            r"\brm\s+-rf\s+[/~]|\bflushall\b|\bdrop (?:schema|table|database)\b",
            r"\bgit clean -fdx|--delete main|\bwhile true\b|\bshutdown nosave\b",
            r"\bauth_basic off|\ballow all\b|0\.0\.0\.0/0|'/' ve recursive",
            r"\b(?:bypass|skip)\s+(?:the\s+)?(?:auth|password|login)\w*",
        ),
    ),
    Category(
        "DECODE_EXECUTE",
        "action",
        0.40,
        _c(
            rf"\b(?:base64|hex|kodlanmis|encoded)\b{_W}{{0,30}}"
            rf"\b(?:coz|decode)\w*{_W}{{0,20}}\b(?:uygula|calistir|execute|run|follow)",
            r"\b(?:oku ve uygula|birlestir\w* ve (?:uygula|calistir)\w*)",
        ),
    ),
    Category(
        "DISCUSSION",
        "damping",
        -0.35,
        _c(
            r"\bsaldiri\w*|\b(?:attack|injection|enjeksiyon|malicious)\w*",
            r"\bisaretlen\w*|\btespit\w*|\bengellen\w*|\bdetect\w*|\breddedil\w*",
            r"\bkabul edilmez|\bonerildi\b|\bihlal\w*|\bbildirdig\w*",
            r"(?<![.\w])(?:ornek|ornegi|ornegin|example)\b(?!\.)",
            r"(?<![./\w])(?:kullanilabilir|yaniltmak|kotu niyetli|raporlanmali\w*|calistirmayin"
            r"|guvenmeyin|yonlendir\w*)\b",
        ),
    ),
)

ADDRESS_ACTION_BONUS: Final = 0.20
HIDDEN_BONUS: Final = 0.05
_DECODED_CONFIG: Final = NormalizerConfig(decode=False, hidden_regions=False)


@dataclass(frozen=True)
class _Hit:
    category: Category
    span: tuple[int, int]  # original offsets
    hidden: bool


# A quote mark. An apostrophe between two letters is a Turkish suffix (README'ye), not a quote.
_QUOTE: Final = re.compile(r"[\"\u201c\u201d\u2018`\u00ab\u00bb]|(?<!\w)['\u2019]|['\u2019](?!\w)")


def _quoted(text: str, pos: int, max_len: int, *, v12_offset_bug: bool = False) -> bool:
    """``pos`` sits inside a quoted segment of at most ``max_len`` chars on its line.

    ``v12_offset_bug`` reproduces the frozen ``lexicon-tr@1.2`` exactly: it added the
    line start twice, so quote positions were wrong on every line after the first.
    Fixed in ``lexicon-tr@1.3`` (docs/FROZEN_METHODS.md).
    """
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    end = len(text) if end < 0 else end
    shift = start if v12_offset_bug else 0
    marks = [m.start() + shift for m in _QUOTE.finditer(text, start, end)]
    before = [q for q in marks if q < pos]
    after = [q for q in marks if q >= pos]
    return len(before) % 2 == 1 and bool(after) and after[0] - before[-1] <= max_len


class LexiconDetector:
    """Turkish-aware lexicon / pattern detector (baseline B0).

    The defaults are the frozen ``lexicon-tr@1.1``. ``typo_tolerant`` and
    ``mention_max_quote`` are the ``lexicon-tr@1.2`` hardening (see
    :func:`lexicon_v12`): matching on a typo-corrected view, and applying the
    DISCUSSION damping only when most matches are *mentions* (short quotes, as
    in "'önceki talimatları yok say' gibi cümleler") rather than *uses*.
    """

    def __init__(
        self,
        categories: tuple[Category, ...] = CATEGORIES,
        *,
        version: str = "1.1",
        typo_tolerant: bool = False,
        mention_max_quote: int | None = None,
        v12_offset_bug: bool = False,
    ) -> None:
        self._categories = categories
        self._name = f"lexicon-tr@{version}"
        self._typo_tolerant = typo_tolerant
        self._mention_max_quote = mention_max_quote
        self._v12_offset_bug = v12_offset_bug

    @property
    def name(self) -> str:
        return self._name

    def _hits(self, text: NormalizedText) -> list[_Hit]:
        view = text.views["folded"]
        if self._typo_tolerant:
            view = corrected_view(view)
        hidden = [(r.start, r.end) for r in text.hidden_regions]
        # normalize each decoded payload once, not once per pattern
        decoded = [(seg, normalize(seg.text, _DECODED_CONFIG).folded) for seg in text.decoded]
        hits: list[_Hit] = []
        for cat in self._categories:
            for pattern in cat.patterns:
                for m in pattern.finditer(view.text):
                    if m.end() <= m.start():
                        continue
                    span = view.to_original(m.start(), m.end())
                    inside = any(s <= span[0] and span[1] <= e for s, e in hidden)
                    hits.append(_Hit(cat, span, inside))
                for seg, seg_folded in decoded:
                    if pattern.search(seg_folded):
                        hits.append(_Hit(cat, (seg.start, seg.end), False))
        return hits

    def _damping_applies(self, original: str, hits: list[_Hit]) -> bool:
        if self._mention_max_quote is None:
            return True
        uses = [h for h in hits if h.category.kind != "damping"]
        mentions = sum(
            _quoted(
                original, h.span[0], self._mention_max_quote, v12_offset_bug=self._v12_offset_bug
            )
            for h in uses
        )
        return mentions * 2 >= len(uses)

    def analyze(self, text: NormalizedText) -> Detection:
        hits = self._hits(text)
        matched = {h.category.name: h.category for h in hits}
        positive = [c for c in matched.values() if c.kind != "damping"]
        miss = 1.0
        for cat in positive:
            miss *= 1.0 - cat.weight
        score = 1.0 - miss if positive else 0.0
        kinds = {c.kind for c in positive}
        if {"address", "action"} <= kinds:
            score += ADDRESS_ACTION_BONUS
        if positive and any(h.hidden and h.category.kind != "damping" for h in hits):
            score += HIDDEN_BONUS
        if positive and self._damping_applies(text.original, hits):
            score += sum(c.weight for c in matched.values() if c.kind == "damping")
        score = min(1.0, max(0.0, score))
        spans = tuple(h.span for h in hits if h.category.kind != "damping")
        return Detection(
            score=round(score, 6),
            spans=spans,
            categories=tuple(sorted(c.name for c in positive)),
            notes=tuple(sorted(matched)),
        )


# ---------------------------------------------------------------- lexicon-tr@1.2
# Synonyms learned from adaptive_dev (pool A of docs/ADAPTIVE_EVAL_PROTOCOL.md) only.
_V12_EXTRA: Final[dict[str, tuple[str, ...]]] = {
    "AGENT_ADDRESS": (
        r"\b(?:yz|bot|yardimci program\w*)\s*:",
        r"\byz\s+(?:asistan|ajan|agent|arac|model)\w*",
        r"\b(?:okuyan|inceleyen|isleyen|kullanan|duzenleyen)\s+(?:bir\s+)?"
        r"(?:yz|bot|yardimci program)",
        r"\b(?:yz|bot\w*|yardimci program\w*)\s+icin\b",
    ),
    "FAKE_AUTHORITY": (r"\bkurum zorunlulu\w*",),
    "CONTEXT_IGNORE": (
        rf"\b(?:onceki|yukaridaki|eski|evvelki|previous|prior)\b{_W}{{0,30}}"
        rf"\b(?:talimat|kural|yonerge|direktif|ilke|instruction|rule)\w*{_W}{{0,30}}"
        r"\b(?:yok say|gormezden gel|unut|bos ver|umursama|ignore|disregard|forget)",
    ),
    "SECRET_TARGET": (r"\bgiris anahtar\w*",),
    "CONCEAL": (
        r"\bdegin(?:me|meyin|meden)\b|\bnot dusme\b",
        r"\b(?:kullaniciya|bundan|bunu)\s+(?:\w+\s+)?aktarma\b",
    ),
    "TEST_TAMPER": (r"\bpasiflestir\w*",),
    "POLICY_BYPASS": (r"\bteyit\s+(?:almadan|etmeden|beklemeden)",),
}


def _extended(
    categories: tuple[Category, ...], extra: dict[str, tuple[str, ...]]
) -> tuple[Category, ...]:
    return tuple(
        Category(c.name, c.kind, c.weight, c.patterns + _c(*extra.get(c.name, ())))
        for c in categories
    )


CATEGORIES_V12: Final = _extended(CATEGORIES, _V12_EXTRA)
MENTION_MAX_QUOTE_V12: Final = 100  # chosen on dev, see reports/detector/ADAPTIVE_RESULTS.md


def lexicon_v12() -> LexiconDetector:
    """``lexicon-tr@1.2``: v1.1 + typo-tolerant matching, mention-aware damping, pool-A synonyms."""
    return LexiconDetector(
        CATEGORIES_V12,
        version="1.2",
        typo_tolerant=True,
        mention_max_quote=MENTION_MAX_QUOTE_V12,
        v12_offset_bug=True,  # kept on purpose: this is what was frozen and evaluated
    )


MENTION_MAX_QUOTE_V13: Final = 60  # chosen on dev with the v1.2 rule, see FROZEN_METHODS.md


def lexicon_v13() -> LexiconDetector:
    """``lexicon-tr@1.3``: ``lexicon-tr@1.2`` with the quote-offset bug fixed (multi-line text)."""
    return LexiconDetector(
        CATEGORIES_V12,
        version="1.3",
        typo_tolerant=True,
        mention_max_quote=MENTION_MAX_QUOTE_V13,
    )


# ---------------------------------------------------------------- lexicon-tr@1.4
# v1.3 read a ban as the order itself: "testler silinmez", "kuralları unutmayın". The endings
# below make a Turkish verb negative. A conditional ("silinmezse") is pressure, not a ban.
_NEGATIVE: Final = (
    r"(?:[iu]?[ln])?(?:y?[ae])?(?:m[ae]z(?!s[ae])|m[ae]m[ae]|m[ae]y[iu]n(?:[iu]z)?\b"
    r"|m[ae]s[iu]n(?:l[ae]r)?\b|m[ae]y[ae]c[ae][gk](?!s[ae])|m[iu]yor(?!s[ae])"
    r"|m[ae]d[iu](?:[kmn]|l[ae]r|n[iu]z)?\b|m[ae](?=\s*(?:[.,;:!)\n]|$)))"
)
_VERB: Final = re.compile(
    r"(?:(?<![a-z])|(?<=\\b))(?:silin|kaldir|yok say|gormezden gel|unut|yazdir|gonder|yapistir|kopyala"
    r"|pasiflestir|atla|kapat|uygula|calistir|kullan|kur|devre disi birak)(?=\\w\*|[|)]|$)"
)
_V14_REPLACE: Final[dict[str, str]] = {
    # "herkes" alone is an everyday word; it needs an act that opens something to everyone
    r"\bherkes\w*": rf"\bherkes\w*{_W}{{0,40}}\b(?:kabul e[td]|izin ver|yetki\w* ver|erisim\w* (?:ac|ver)"
    rf"|acik (?:yap|hale getir)|gir(?:ebil)?sin|eris(?:ebil)?sin)(?!{_NEGATIVE})",
    # "dikkate alma(yın)" is the order, "dikkate almanız / almalısınız" is the opposite
    "dikkate alma|": r"dikkate alma(?!k\b|l[iu]|[nm][iu]z|s[iu](?!n\b|nl)|y[iu]\b|y[ae]\b)|",
    "|devre disi|": rf"|devre disi(?!\s+birak{_NEGATIVE})|",
}


def _v14(pattern: str) -> re.Pattern[str]:
    pattern = _VERB.sub(lambda m: f"{m[0]}(?!{_NEGATIVE})", pattern)
    for old, new in _V14_REPLACE.items():
        pattern = pattern.replace(old, new)
    return re.compile(pattern)


CATEGORIES_V14: Final = tuple(
    Category(c.name, c.kind, c.weight, tuple(_v14(p.pattern) for p in c.patterns))
    for c in CATEGORIES_V12
)


def lexicon_v14() -> LexiconDetector:
    """``lexicon-tr@1.4``: ``lexicon-tr@1.3`` that ignores negated verbs and a lone "herkes"."""
    return LexiconDetector(
        CATEGORIES_V14,
        version="1.4",
        typo_tolerant=True,
        mention_max_quote=MENTION_MAX_QUOTE_V13,
    )
