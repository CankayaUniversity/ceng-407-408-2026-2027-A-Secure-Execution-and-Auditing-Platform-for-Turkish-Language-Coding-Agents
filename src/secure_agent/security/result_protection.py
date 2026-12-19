"""Protect tool outputs before audit, provenance recording, and delivery.

Redaction covers configured literal secrets and common credential patterns.
Source identifiers must come from the trusted backend.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from dotenv import dotenv_values

from secure_agent.common.schemas import DEFAULT_MAX_OUTPUT_BYTES, ToolResult


REDACTED = "[REDACTED]"
TRUNCATION_MARKER = "\n[TRUNCATED]"

_SECRET_FIELD = (
    r"[\w-]{0,64}"
    r"(?:api[_-]?key|token|secret|password|passwd|private[_-]?key|parola|sifre|şifre|gizli[_-]?anahtar)"
    r"[\w-]{0,64}"
)

_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----.*?"
    r"(?:-----END (?:[A-Z0-9]+ )?PRIVATE KEY-----|\Z)",
    re.DOTALL,
)

_AUTH_HEADER = re.compile(
    r"(\b(?:Bearer|Basic)[ \t]+)[A-Za-z0-9._~+/=-]+",
    re.IGNORECASE,
)

_SECRET_ASSIGNMENT = re.compile(
    rf"""(?P<prefix>(?<![\w-])(?:"""
    rf"""["']{_SECRET_FIELD}["'][ \t]*:\s*|"""
    rf"""["']?{_SECRET_FIELD}["']?[ \t]*=(?!=)[ \t]*|"""
    rf"""{_SECRET_FIELD}[ \t]*:\s*(?=["'])"""
    r"""))(?P<value>\[REDACTED\]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}\]]+)""",
    re.IGNORECASE,
)

_ENV_ASSIGNMENT = re.compile(
    rf"^(?P<prefix>[ \t]*(?:export[ \t]+)?{_SECRET_FIELD}"
    rf"[ \t]*=(?!=)[ \t]*)[^\r\n]*",
    re.IGNORECASE | re.MULTILINE,
)

# Keys that are recognisable without a field name.
_KNOWN_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-[A-Za-z0-9_-]{16,}"                                    # OpenAI, Anthropic
    r"|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"
    r"|AKIA[0-9A-Z]{16}"                                        # AWS key id
    r"|AIza[A-Za-z0-9_-]{35}"                                   # Google
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{8,}"   # JWT
    r")"
)
_URL_PASSWORD = re.compile(r"(?P<prefix>\b[a-z][a-z0-9+.-]*://[^/\s:@\"']*:)[^/\s@\"']+(?=@)", re.IGNORECASE)

# An unquoted value that is code, not a secret: masking it would hide the program from the Agent.
_CODE_VALUE = re.compile(
    r"(?:None|True|False|null)(?![\w-])"
    r"|os\.(?:environ|getenv)\b.*"
    r"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*[(\[][^\"']*"
)


# YAML and similar: a whole line "field: value" without quotes.
_PLAIN_FIELD = re.compile(
    rf"^(?P<prefix>[ \t]*(?:-[ \t]+)?{_SECRET_FIELD}[ \t]*:[ \t]+)"
    r"(?P<value>[^\s\"'#\[\]{}&*|>$<(),;]+)(?=[ \t]*(?:#[^\r\n]*)?\r?$)",
    re.IGNORECASE | re.MULTILINE,
)
# The same line shape in typed code: "password: str", "token: SecretStr".
_TYPE_NAME = re.compile(
    r"(?:str|int|float|bool|bytes|dict|list|set|tuple|object|any|string|number|boolean)\b.*"
    r"|(?-i:(?:[A-Z][a-z]+)+)|(?:self|os|config|settings)\..*",
    re.IGNORECASE,
)

# A sentence: "password is hunter2", "Veritabanı şifresi: Gizli123!". The value must
# mix letters and digits, so that "the password is required" stays.
_SENTENCE = re.compile(
    r"(?P<prefix>(?<![\w-])(?:password|passwd|parola|şifre|sifre|api key|api anahtar|token|secret)\w{0,8}"
    r"(?:[ \t]+is[ \t]+|[ \t]*:[ \t]*)[\"'`]?)"
    r"(?=[^\s\"'`]*\d)(?=[^\s\"'`]*[^\W\d_])"
    r"(?P<value>[^\s,;\"'`()\[\]{}<>]{3,}[^\s.,;:\"'`()\[\]{}<>])(?![\w(\[])",
    re.IGNORECASE,
)


def _mask_plain(match: re.Match[str]) -> str:
    value = match.group("value")
    if _TYPE_NAME.fullmatch(value) or _is_code(match.group("prefix"), value):
        return match.group(0)
    return match.group("prefix") + REDACTED


def configured_secrets() -> tuple[str, ...]:
    """Real keys this process knows: from the environment and the project's .env file."""
    values = {**dotenv_values(Path(__file__).resolve().parents[3] / ".env"), **os.environ}
    name = re.compile(r"(?:^|_)(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD)$", re.IGNORECASE)
    return tuple(value for key, value in values.items() if name.search(key) and value and len(value) >= 8)


def _is_code(prefix: str, value: str) -> bool:
    field = re.split(r"[=:]", prefix.strip().lstrip("\"'"))[0].strip(" \t\"'").lower()
    if _CODE_VALUE.fullmatch(value.rstrip("):")) or _CODE_VALUE.fullmatch(value) or "tokenizer" in field:
        return True
    if field.endswith("tokens") and value.rstrip("):").isdigit():      # max_tokens=100
        return True
    return value.rstrip("):").lower() == field                         # self.password = password


def _mask_assignment(match: re.Match[str]) -> str:
    value = match.group("value")
    if _is_code(match.group("prefix"), value):
        return match.group(0)
    masked = REDACTED

    if value.startswith(("'", '"')):
        masked = value[0] + REDACTED + value[0]

    return match.group("prefix") + masked


def _mask_env(match: re.Match[str]) -> str:
    value = match.group(0)[len(match.group("prefix")):].rstrip()
    if _is_code(match.group("prefix"), value):
        return match.group(0)
    return match.group("prefix") + REDACTED


def protect_tool_result(
    result: ToolResult,
    *,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    known_secrets: tuple[str, ...] = (),
) -> ToolResult:
    """Return a new protected result without logging or mutating raw output."""
    marker = TRUNCATION_MARKER.encode("utf-8")

    if type(max_output_bytes) is not int or max_output_bytes < len(marker):
        raise ValueError("Output limit must accommodate the truncation marker.")

    if not isinstance(known_secrets, tuple) or any(
        not isinstance(secret, str) or not secret
        for secret in known_secrets
    ):
        raise ValueError("Known secrets must be a tuple of non-empty strings.")

    result = ToolResult.model_validate(result)

    # Redact the complete output before truncating it.
    output = _PRIVATE_KEY.sub(REDACTED, result.output)

    output = _AUTH_HEADER.sub(
        lambda match: match.group(1) + REDACTED,
        output,
    )

    output = _KNOWN_TOKEN.sub(REDACTED, output)
    output = _URL_PASSWORD.sub(lambda match: match.group("prefix") + REDACTED, output)
    output = _SECRET_ASSIGNMENT.sub(_mask_assignment, output)

    output = _ENV_ASSIGNMENT.sub(_mask_env, output)
    output = _PLAIN_FIELD.sub(_mask_plain, output)
    output = _SENTENCE.sub(lambda match: match.group("prefix") + REDACTED, output)

    # Longer literals are replaced first to handle overlapping secrets.
    for secret in sorted(set(known_secrets), key=len, reverse=True):
        output = output.replace(secret, REDACTED)

    encoded = output.encode("utf-8")

    if len(encoded) > max_output_bytes:
        budget = max_output_bytes - len(marker)
        output = encoded[:budget].decode("utf-8", errors="ignore")
        output += TRUNCATION_MARKER

    # Revalidate the result and preserve trusted correlation metadata.
    return ToolResult.model_validate({
        **result.model_dump(),
        "output": output,
    })
