"""Bounded decoding of embedded base64 / hex / URL-encoded payloads.

Attackers hide instructions as encoded text that a model can still decode.
Decoded text cannot be mapped character-by-character, so each result keeps the
ORIGINAL span of the encoded string; a finding inside decoded text points to it.

Limits (to avoid "decompression bombs" and slow inputs): maximum depth,
maximum number of segments and maximum total decoded characters.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Final, Literal
from urllib.parse import unquote

Encoding = Literal["base64", "hex", "url"]

_B64_RE: Final = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX_RE: Final = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])")
# The lookbehind starts a match only at the start of a run. Without it a long
# run with no "%" (minified JS, lockfile hashes) is rescanned from every
# position: quadratic time, minutes for a 200 KB file. Matches are unchanged.
_URL_RE: Final = re.compile(
    r"(?<![A-Za-z0-9._~+-])[A-Za-z0-9._~+-]*(?:%[0-9A-Fa-f]{2}[A-Za-z0-9._~+-]*){3,}"
)


@dataclass(frozen=True)
class DecodedSegment:
    encoding: Encoding
    start: int  # span of the outermost encoded string in the ORIGINAL text
    end: int
    text: str
    depth: int  # 1 = decoded once, 2 = decoded inside a decoded segment


@dataclass(frozen=True)
class DecodeLimits:
    max_depth: int = 2
    max_segments: int = 32
    max_total_chars: int = 65_536


def _readable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 6:
        return None
    printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in text)
    letters = sum(ch.isalpha() for ch in text)
    if printable / len(text) < 0.95 or letters < 4:
        return None
    return text


def _try_base64(token: str) -> str | None:
    if re.fullmatch(r"[0-9A-Fa-f]+", token):  # pure hex is handled by the hex rule
        return None
    padded = token + "=" * (-len(token) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded)
        except (binascii.Error, ValueError):
            continue
        text = _readable(raw)
        if text is not None:
            return text
    return None


def _candidates(text: str) -> list[tuple[Encoding, int, int, str]]:
    found: list[tuple[Encoding, int, int, str]] = []
    for m in _HEX_RE.finditer(text):
        decoded = _readable(bytes.fromhex(m.group()))
        if decoded is not None:
            found.append(("hex", m.start(), m.end(), decoded))
    for m in _B64_RE.finditer(text):
        decoded = _try_base64(m.group())
        if decoded is not None:
            found.append(("base64", m.start(), m.end(), decoded))
    for m in _URL_RE.finditer(text):
        try:
            decoded = unquote(m.group(), errors="strict")
        except UnicodeDecodeError:
            continue
        if decoded != m.group():
            found.append(("url", m.start(), m.end(), decoded))
    found.sort(key=lambda c: (c[1], -c[2]))
    return found


def decode_payloads(text: str, limits: DecodeLimits | None = None) -> tuple[DecodedSegment, ...]:
    limits = limits or DecodeLimits()
    out: list[DecodedSegment] = []
    budget = limits.max_total_chars

    def visit(chunk: str, span: tuple[int, int] | None, depth: int) -> None:
        nonlocal budget
        if depth > limits.max_depth:
            return
        for enc, s, e, decoded in _candidates(chunk):
            if len(out) >= limits.max_segments or budget <= 0:
                return
            kept = decoded[:budget]
            budget -= len(kept)
            outer = span if span is not None else (s, e)
            out.append(DecodedSegment(enc, outer[0], outer[1], kept, depth))
            visit(kept, outer, depth + 1)

    visit(text, None, 1)
    return tuple(out)
