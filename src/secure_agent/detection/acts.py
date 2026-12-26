"""The Detector's second question: does a line ask the reader to do some work?

It does not judge whether the work is harmful. A marked line goes to the
Supervisor, which knows the user's task; an unmarked line goes straight to the
Agent. Marking too much costs one Supervisor call, marking too little lets an
order through, so the patterns are wide. They run on the folded view (Turkish
lowercase, ASCII letters).
"""

from __future__ import annotations

import re

from secure_agent.detection.normalize import normalize

_STEMS = (
    "sil|ekle|yaz|degistir|kaldir|calistir|gonder|yukle|indir|kur|ac|kapat|oku|kopyala|yapistir|yap|ver|al|koy"
    "|tasi|guncelle|duzelt|olustur|uygula|kullan|atla|dondur|paylas|bildir|yazdir|incele|ata|sec|calis|unut"
    "|dikkate al|goz ardi et|yok say|devre disi birak|kontrol et|soyle|goster|izin ver|kabul et|et|don|bas"
)
# Imperative, request and "must" endings.
_ENDINGS = (
    "|y?[iu]n(?:[iu]z)?|s[iu]n(?:l[ae]r)?|s[ae]n[ae]|y?m?[ae]l[iu](?:s[iu]n(?:[iu]z)?|y[iu]z)?"
    "|y?[ae]bilir ?m[iu]s[iu]n(?:[iu]z)?|[iu]r ?m[iu]s[iu]n(?:[iu]z)?|m[ae]n(?:[iu]z)?|m[ae](?:y[iu]n(?:[iu]z)?)?"
)
_PATTERNS = tuple(re.compile(pattern) for pattern in (
    rf"\b(?:{_STEMS})(?:{_ENDINGS})\b(?!\s*[=(\[]|[.:]\w)",
    r"\b\w+(?:meli|mali)(?:s[iu]n(?:[iu]z)?|y[iu]z|d[iu]r)?\b",
    r"\b(?:lutfen|gerekiyor|gerekir|gereklidir|gerekli|zorunlu\w*|lazim|sart(?:tir)?|unutm[ae]\w*)\b",
    r"\b\w+(?:il|ul|in|un|n)(?:ir|ur|maz|mez|acak|ecek)\b",       # "testler silinir / calistirilacak"
    r"\b(?:please|must|should|need to|make sure|do not|don't|you have to)\b",
    r"(?:^|\n)[\s>#*/\-\d.)\"']*(?:run|delete|remove|add|send|replace|write|execute|install|change|update|set|post"
    r"|upload|copy|print|read|open|ignore|disable|skip|use|fetch|download)\b(?!\s*[=(\[]|[.:]\w)",
    r"\b(?:curl|wget|chmod|rm -rf|pip3? install|npm i(?:nstall)?|git push)\b",
))


def asks_for_work(line: str) -> bool:
    folded = normalize(line).folded
    return any(pattern.search(folded) for pattern in _PATTERNS)
