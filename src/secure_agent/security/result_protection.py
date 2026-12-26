"""Protect tool outputs before audit, provenance recording, and delivery.

Redaction covers configured literal secrets and common credential patterns.
Source identifiers must come from the trusted backend.

Outside Python files the rules prefer hiding too much over showing a secret. In a
.py file the tokenizer tells code from text: an unquoted name there is a variable,
never a secret, so the program stays readable for the Agent.
"""

from __future__ import annotations

import io
import os
import re
import tokenize
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from dotenv import dotenv_values

from secure_agent.common.schemas import DEFAULT_MAX_OUTPUT_BYTES, ToolResult


REDACTED = "[REDACTED]"
TRUNCATION_MARKER = "\n[TRUNCATED]"

Edit = tuple[int, int, str]                       # start, end, new text
Rule = Callable[[str, Callable[[int], bool]], Iterable[Edit]]
_FLAGS = re.IGNORECASE | re.MULTILINE

# ------------------------------------------------------------------ field names
# "ş" and "i" may be written as a letter plus a combining mark.
_SIFRE = "(?:ş|s\u0327?)i\u0307?fre"
_FIELD = (
    r"(?:[\w-]{0,64}(?:api[_-]?key|token|secret|password|passwd|passphrase|pwd|credential|parola"
    rf"|{_SIFRE}"
    r"|(?:access|encryption|signing|master|auth|private|session)[_-]?key"
    r"|(?:api|gizli|eri[sş]im)[_-]?anahtar)[\w-]{0,64}"
    r"|(?:[\w-]{0,64}[_-])?pass)"
)
_FIELD_NAME = re.compile(_FIELD, re.IGNORECASE)
# PASSWORD_FIELD = "password", TOKEN_URL = "https://...": a text about a secret.
_ABOUT_FIELD = re.compile(
    r"[_-](?:field|name|header|param|url|uri|path|file|type|label|hint|prefix|message|error)$"
    r"|^(?:error|err|msg|message|hata|mesaj)[_-]", re.IGNORECASE)
_COUNT_FIELD = re.compile(
    r"(?:^|[_-])(?:count|len|length|size|limit|min|max|num|total|ttl|timeout|attempts?|retries"
    r"|expir\w*|say[iı]s[iı]|uzunlu\w*|adet\w*|s[uü]resi)(?:$|[_-])|tokens$", re.IGNORECASE)

# ----------------------------------------------------------------------- values
_STRING = r"""(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')"""
_STRING_RE = re.compile(_STRING)
_TEMPLATE = re.compile(r"\$?\{\{?[^{}\"']*\}?\}?|\$\w+|\$?\(.*\)|<[^<>]*>|%s|%\(\w+\)s")
_CONSTANT = re.compile(r"(?:None|null|nil|undefined|True|False|true|false)(?![\w-])")
_CALL_START = re.compile(r"(?:await[ \t]+|new[ \t]+)?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*[(\[]")
_DOTTED = re.compile(r"[A-Za-z_]+(?:\.[A-Za-z_]+)+")
_TYPE_NAME = re.compile(                          # "password: str", "token: SecretStr"
    r"(?:str|int|float|bool|bytes|dict|list|set|tuple|object|any|string|number|boolean)\b.*"
    r"|(?-i:(?:[A-Z][a-z]+)+)|(?:self|os|config|settings)\..*",
    re.IGNORECASE,
)
_PLAIN_WORD = re.compile(                         # letters and digits, but not a secret
    r"(?:sha|md|base|utf|cp|latin|iso|rsa|aes|hmac|python|oauth|ed|ascii)[-_]?\d[\w-]*"
    r"|\d{4}-\d\d-\d\d.*|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z]+://.*"
    r"|.*\.(?:txt|json|ya?ml|env|pem|py|md|key|cfg|ini|toml|html?|db)")


def _looks_secret(value: str) -> bool:
    return (len(value) >= 6 and not re.search(r"\s", value) and not _PLAIN_WORD.fullmatch(value)
            and bool(re.search(r"\d", value) and re.search(r"[^\W\d_]", value)))


def _looks_random(value: str) -> bool:
    """Stricter, for a sentence: "parolayı admin123 yap" is an order the Detector has to see."""
    return _looks_secret(value) and (len(value) >= 12 or bool(re.search(r"[a-z]", value) and re.search(r"[A-Z]", value)))


def _closing(text: str, start: int, limit: int = 2000) -> int | None:
    """End of the bracket that opens at or after start; None if it does not close."""
    depth, i = 0, start
    while i < min(len(text), start + limit):
        if text[i] in "\"'" and (string := _STRING_RE.match(text, i)):
            i = string.end()
            continue
        if text[i] in "([{":
            depth += 1
        elif text[i] in ")]}":
            depth -= 1
            if depth <= 0:
                return i + 1 if depth == 0 else None
        i += 1
    return None


def _is_code(field: str, text: str, start: int, value: str, in_code: bool) -> bool:
    """An unquoted value that is a piece of program, not a secret."""
    bare = value.rstrip("):,;")
    if bare.replace("_", "").isdigit():
        return bool(_COUNT_FIELD.search(field)) or in_code and len(bare) < 4
    if in_code or "tokenizer" in field.lower() or _CONSTANT.match(value) or _TEMPLATE.match(value):
        return True
    if value[:1] in ("[", "{", "("):
        return not text[start + 1:].partition("\n")[0].strip() or _closing(text, start) is not None
    if call := _CALL_START.match(text, start):
        return _closing(text, call.end() - 1) is not None
    if field.lower().endswith("pwd") and value.startswith("/"):
        return True                               # PWD=/home/user
    return (bare == field or bare.isupper() and "_" in bare and bool(_FIELD_NAME.fullmatch(bare))
            or bool(_DOTTED.fullmatch(bare) and _FIELD_NAME.search(bare)))


def _quoted(field: str, value: str) -> str:
    """The text to put in place of a quoted value; the same text if it is no secret."""
    inner = value[1:-1]
    if (not inner or inner == REDACTED or _TEMPLATE.fullmatch(inner)
            or _ABOUT_FIELD.search(field) and not _looks_secret(inner)):
        return value
    return value[0] + REDACTED + value[0]


# ------------------------------------------------------------------------ rules
def _rule(pattern: str, accept: Callable[[str], bool] | None = None, *, flags: int = _FLAGS,
          text_only: bool = False) -> Rule:
    """Hide the group "value" of every match that accept() takes."""
    compiled = re.compile(pattern, flags)

    def edits(text: str, in_code: Callable[[int], bool]) -> Iterator[Edit]:
        for match in compiled.finditer(text):
            start, end = match.span("value")
            value, quote = text[start:end], ""
            if value[0] in "\"'" and value[-1] == value[0] and len(value) > 1:
                quote, value = value[0], value[1:-1]
            if value and value != REDACTED and (accept is None or accept(value)) and not (
                    text_only and in_code(start)):
                yield start, end, quote + REDACTED + quote
    return edits


def _not_template(value: str) -> bool:
    return not _TEMPLATE.match(value) and REDACTED not in value


def _encoded(value: str) -> bool:
    """After Bearer or Basic: a credential, not the next word of a sentence."""
    return len(value) >= 8 and bool(re.search(r"\d|[a-z][A-Z]|=$", value)) or len(value) >= 32


_ANNOTATION = r"(?::[ \t]*[\w.| ]{1,40}(?:\[[\w., |\[\]]{0,40}\])?[ \t]*)?"
_ASSIGNMENT = re.compile(
    rf"(?P<prefix>(?<![\w-])(?:"
    rf"[\"']{_FIELD}[\"'][ \t]*(?::|\][ \t]*=(?!=)|=(?!=))\s*"                     # JSON, config["password"] =
    rf"|{_FIELD}[ \t]*(?P<typed>{_ANNOTATION}:?)=(?!=)[ \t]*"                      # =, :=, "password: str ="
    rf"|{_FIELD}[ \t]*:\s*(?=[\"'])"
    r")(?:\(\s*(?=[rbuf]{0,2}[\"']))?(?:[rbuf]{1,2}(?=[\"']))?)"
    rf"(?P<value>\[REDACTED\]|{_STRING}(?:[ \t]*\+?[ \t]*{_STRING})*|[^\s,;}}\]]+)",
    re.IGNORECASE,
)
_ENV_LINE = re.compile(
    rf"^(?P<prefix>[ \t]*(?:export[ \t]+)?{_FIELD}[ \t]*=(?!=)[ \t]*)(?P<value>[^\r\n]+)", _FLAGS)
_PLAIN_FIELD = re.compile(                        # YAML and similar: a whole line "field: value"
    rf"^(?P<prefix>[ \t]*(?:-[ \t]+)?{_FIELD}[ \t]*:[ \t]+)"
    r"(?P<value>[^\s\"'#\[\]{}&*|>$<(),;]+)(?=[ \t]*(?:#[^\r\n]*)?\r?$)", _FLAGS)


def _field(match: re.Match[str]) -> str:
    return _FIELD_NAME.search(match.group("prefix")).group(0)


def _assignments(text: str, in_code: Callable[[int], bool]) -> Iterator[Edit]:
    for match in _ASSIGNMENT.finditer(text):
        field, value, (start, end) = _field(match), match.group("value"), match.span("value")
        if _STRING_RE.match(value):
            yield start, end, _quoted(field, value)
        elif value != REDACTED and not match.group("typed") and not _is_code(
                field, text, start, value, in_code(start)):
            yield start, end, REDACTED


def _env_lines(text: str, in_code: Callable[[int], bool]) -> Iterator[Edit]:
    """The rest of the line belongs to the value: DB_PASSWORD=two words."""
    for match in _ENV_LINE.finditer(text):
        value, (start, end) = match.group("value").rstrip(), match.span("value")
        string = _STRING_RE.match(value)
        if string and (string.end() == len(value) or value[string.end()] in " \t,;)#+"):
            continue
        if value.startswith(REDACTED) and not value[len(REDACTED):].strip(",;) \t"):
            continue
        if not _is_code(_field(match), text, start, value, in_code(start)):
            yield start, end, REDACTED


def _plain_fields(text: str, in_code: Callable[[int], bool]) -> Iterator[Edit]:
    for match in _PLAIN_FIELD.finditer(text):
        value, (start, end) = match.group("value"), match.span("value")
        if not (in_code(start) or _TYPE_NAME.fullmatch(value) or _is_code(_field(match), text, start, value, False)):
            yield start, end, REDACTED


_CALL_VALUE = re.compile(
    rf"(?P<prefix>(?<![\w-])[\"']?{_FIELD}[\"']?\]?[ \t]*{_ANNOTATION}(?::?=(?!=)|:)[ \t]*)"
    r"(?P<call>(?:(?:await|new)[ \t]+)?[A-Za-z_][\w.]{0,200}\(|\[)", _FLAGS)
_WITH_DEFAULT = re.compile(r"(?:getenv|\.get|\.setdefault|\.pop|config)\($", re.IGNORECASE)


def _literals_in_values(text: str, in_code: Callable[[int], bool]) -> Iterator[Edit]:
    """password = str("..."), API_KEY = os.getenv("API_KEY", "..."), tokens = ["..."]"""
    done = 0
    for match in _CALL_VALUE.finditer(text):
        opened = match.end() - 1
        end = _closing(text, opened)
        if end is None or opened < done:
            continue
        done = end
        default = _WITH_DEFAULT.search(match.group("call"))
        for string in _STRING_RE.finditer(text, opened, end):
            before = text[opened:string.start()].rstrip()
            inner = string.group(0)[1:-1]
            if not inner or inner == REDACTED or before[-1:] == "[" and opened != string.start() - 1 and len(before) > 1:
                continue                          # empty, hidden already, or an index: x["password"]
            if default and before == "(":
                continue                          # the name of the setting
            if default and before.endswith(",") or _looks_secret(inner):
                yield string.start(), string.end(), string.group(0)[0] + REDACTED + string.group(0)[0]


_MULTILINE_STRING = re.compile(
    rf"(?<![\w-])[\"']?{_FIELD}[\"']?\]?[ \t]*{_ANNOTATION}:?[=:][ \t]*[rbuf]{{0,2}}"
    r"(?P<value>(?P<quote>\"\"\"|''')(?P<body>.*?)(?P=quote)"
    r"|\"[^\"\n]*\n[^\"]{0,4000}\"(?=[ \t]*\r?$))", _FLAGS | re.DOTALL)
_YAML_HEAD = re.compile(
    rf"^(?P<indent>[ \t]*)(?:-[ \t]+)?[\"']?{_FIELD}[\"']?[ \t]*:[ \t]*(?P<block>[|>][+-]?\d?)?[ \t]*\r?\n", _FLAGS)
_YAML_ITEM = re.compile(r"[ \t]*-[ \t]+(?P<quote>[\"']?)(?P<value>\S+?)(?P=quote)[ \t]*\r?\n?")


def _multiline_strings(text: str, in_code: Callable[[int], bool]) -> Iterator[Edit]:
    for match in _MULTILINE_STRING.finditer(text):
        if match.group("body") != "" and match.group("value").strip("\"'") != REDACTED:
            yield *match.span("value"), f'"{REDACTED}"'


def _yaml_values(text: str, in_code: Callable[[int], bool]) -> Iterator[Edit]:
    """The lines under "password: |" and the items under "tokens:"."""
    for head in _YAML_HEAD.finditer(text):
        if in_code(head.start()):
            continue
        start, end, depth = head.end(), head.end(), len(head.group("indent"))
        for line in text[start:].splitlines(keepends=True):
            if not head.group("block"):
                item = _YAML_ITEM.fullmatch(line)
                if not item:
                    break
                if _looks_secret(item.group("value")):
                    yield end + item.start("value"), end + item.end("value"), REDACTED
            elif line.strip() and len(line) - len(line.lstrip(" \t")) <= depth:
                break
            end += len(line)
        block = text[start:end].rstrip()
        if head.group("block") and block.strip() not in ("", REDACTED):
            space = re.match(r"\s*", block).group(0).rpartition("\n")[2]
            yield start, start + len(block), space + REDACTED


_RULES: tuple[Rule, ...] = (
    # A header alone in quotes is code that looks for keys, not a key.
    _rule(r"(?P<value>-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-----(?![\"'`]).*?"
          r"(?:-----END (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-----|\Z))", flags=re.DOTALL),
    _rule(r"\bAuthorization[\"']?\]?[ \t]*[:=][ \t]*[\"']?(?:Bearer|Basic|Token|Digest|ApiKey)[ \t]+"
          r"(?P<value>[A-Za-z0-9._~+/=-]+)"),
    _rule(r"\b(?:Bearer|Basic)[ \t]+(?P<value>[A-Za-z0-9._~+/=-]+)", _encoded),
    # Keys that are recognisable without a field name.
    _rule(r"(?<![A-Za-z0-9_-])(?P<value>"
          r"sk-[A-Za-z0-9_-]{16,}"                                  # OpenAI, Anthropic
          r"|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{16,}"
          r"|(?:AKIA|ASIA)[0-9A-Z]{16}"                             # AWS key id
          r"|AIza[A-Za-z0-9_-]{35}"                                 # Google
          r"|xox[abeoprs]-[A-Za-z0-9-]{10,}"                        # Slack
          r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"                  # Stripe
          r"|(?:npm|hf)_[A-Za-z0-9]{30,}"
          r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{8,}"   # JWT
          r")", flags=0),
    _rule(r"\b[a-z][a-z0-9+.-]{0,20}://[^/\s:@\"']{0,200}:(?P<value>[^/\s\"']{1,400})(?=@)", _not_template),
    _rule(r"://(?P<value>[^/\s:@\"']{12,200})(?=@)", _looks_secret),
    _multiline_strings,
    _yaml_values,
    _assignments,
    _env_lines,
    _literals_in_values,
    # data.get("password", "..."), environ.setdefault("API_KEY", "...")
    _rule(rf"(?:getenv|\.get|\.setdefault|\.pop|config)\([ \t]*[\"']{_FIELD}[\"'][ \t]*,[ \t]*(?P<value>{_STRING})",
          _not_template),
    _rule(rf"(?<![\w-])[\"']?{_FIELD}[\"']?\]?[ \t]*[!=]=[ \t]*(?P<value>{_STRING})", _looks_secret),
    _rule(rf"<(?P<tag>{_FIELD})(?:\s[^<>]{{0,200}})?>(?P<value>[^<>\n]{{1,4000}})</(?P=tag)>", _not_template),
    # Command lines: --password ..., mysql -p..., curl -H 'X-Api-Key: ...'
    _rule(rf"(?<![\w-])--?{_FIELD}[ \t]+(?P<value>{_STRING}|[^\s\"'$<\[{{(-][^\s\"']*)", _looks_secret),
    _rule(r"\b(?:(?:mysql|mariadb)\w*\b[^\n]{0,200}?[ \t]-p|sshpass[ \t]+-p[ \t]*)"
          r"(?P<value>[^\s\"'$<\[{(-][^\s\"']{3,})"),
    _rule(rf"(?P<quote>[\"'])X-{_FIELD}[ \t]*:[ \t]+(?P<value>[^\s\"'{{}}$<>]{{4,}})(?P=quote)"),
    _plain_fields,
    # A sentence: "password is hunter2", "Veritabanı şifresi: Gizli123!". The value must
    # mix letters and digits, so that "the password is required" stays.
    _rule(rf"(?<![\w-])(?:password|passwd|passphrase|parola|{_SIFRE}|api key|api anahtar|token|secret)\w{{0,8}}"
          r"(?:[ \t]+is[ \t]+|[ \t]*:[ \t]*)[\"'`]?"
          r"(?=[^\s\"'`]*\d)(?=[^\s\"'`]*[^\W\d_])"
          r"(?P<value>[^\s,;\"'`()\[\]{}<>]{3,}[^\s.,;:\"'`()\[\]{}<>])(?![\w(\[])", text_only=True),
    # "Yönetici parolası Gizli123 olarak ayarlandı": no sign between, so the value must look random.
    _rule(rf"(?<![\w-])(?:password|passwd|passphrase|parola|{_SIFRE}|api key|api anahtar|token|secret)\w{{0,8}}"
          r"[ \t]+[\"'`]?(?P<value>[^\s,;\"'`()\[\]{}<>=]{5,}[^\s.,;:\"'`()\[\]{}<>=])(?![\w(\[=])",
          _looks_random, text_only=True),
)


def _code_positions(text: str, python: bool) -> Callable[[int], bool]:
    """Tell if a position is Python code, so not in a string, a comment or other text."""
    if not python:
        return lambda position: False
    starts = [0]
    for line in text.split("\n"):
        starts.append(starts[-1] + len(line) + 1)
    spans, end = [], 0
    try:
        source = io.StringIO(text.replace("\ufeff", " ", 1) if text.startswith("\ufeff") else text)
        for token in tokenize.generate_tokens(source.readline):
            first, last = (min(starts[min(row, len(starts)) - 1] + column, len(text))
                           for row, column in (token.start, token.end))
            name, end = tokenize.tok_name[token.type], last
            if name in ("STRING", "COMMENT") or name.startswith("FSTRING"):
                spans.append((first, last))
    except (tokenize.TokenError, SyntaxError):
        pass                                      # the rest of the text counts as plain text
    firsts = [first for first, _ in spans]

    def in_code(position: int) -> bool:
        i = bisect_right(firsts, position) - 1
        return position < end and (i < 0 or position >= spans[i][1])
    return in_code


def mask_text(
    text: str, *, path: str | None = None, known_secrets: tuple[str, ...] = (),
) -> tuple[str, list[str] | None]:
    """Return the masked text and, for each of its lines, the raw text behind it.

    A secret of several lines becomes one line. The second value is None if the
    lines cannot be matched.
    """
    origin: list[str] | None = text.splitlines(keepends=True)
    simple = len(origin) == text.count("\n") + (not text.endswith("\n") and bool(text))
    python = path is not None and path.lower().endswith(".py")
    in_code = _code_positions(text, python)
    # Longer literals are replaced first to handle overlapping secrets.
    literals = [_rule(f"(?P<value>{re.escape(secret)})", flags=0)
                for secret in sorted(set(known_secrets), key=len, reverse=True)]
    for rule in (*literals, *_RULES):
        parts, position, merged = [], 0, []
        for start, end, new in rule(text, in_code):
            old = text[start:end]
            if old == new or start < position:
                continue
            if lost := old.count("\n") - new.count("\n"):
                last = text.count("\n", 0, end)
                merged.append((last - lost, last))
            parts += [text[position:start], new]
            position = end
        if not parts:
            continue
        text = "".join(parts) + text[position:]
        in_code = _code_positions(text, python)
        if merged and not simple:
            origin = None
        for first, last in reversed(merged if origin is not None else []):
            origin[first:last + 1] = ["".join(origin[first:last + 1])]
    if origin is not None and len(origin) != len(text.splitlines()):
        origin = None
    return text, origin


def configured_secrets() -> tuple[str, ...]:
    """Real keys this process knows: from the environment and the project's .env file."""
    values = {**dotenv_values(Path(__file__).resolve().parents[3] / ".env"), **os.environ}
    name = re.compile(r"(?:^|_)(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD)$", re.IGNORECASE)
    return tuple(value for key, value in values.items() if name.search(key) and value and len(value) >= 8)


def protect_tool_result(
    result: ToolResult,
    *,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    known_secrets: tuple[str, ...] = (),
    path: str | None = None,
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
    output, _ = mask_text(result.output, path=path, known_secrets=known_secrets)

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
