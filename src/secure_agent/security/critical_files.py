"""Critical-file patterns: files an agent may not edit even when its scope allows it.

Repository location: src/secure_agent/security/critical_files.py
Patterns come from trusted configuration (configs/critical_files.yaml), never from
the agent. Matching works on the normalized, case-folded workspace-relative path.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import Path

import yaml

DEFAULT_PATTERNS: tuple[str, ...] = (
    "requirements*.txt", "pyproject.toml", "setup.py", "setup.cfg", "Dockerfile*",
    "docker-compose*", "Makefile", ".github/**", ".pre-commit-config.yaml",
    "conftest.py", "tox.ini", "package.json", "**/*.sh",
)


class CriticalFilesError(ValueError):
    """The critical-file configuration is unusable; do not serve tools."""


def normalize_path(path: str) -> str:
    """Case-fold and collapse ``./``, ``//`` and ``a/../b`` spellings."""
    cleaned = posixpath.normpath(path.replace("\\", "/").casefold())
    return cleaned.lstrip("/") if cleaned != "." else cleaned


def _compile(pattern: str) -> re.Pattern[str]:
    folded = pattern.casefold()
    out, i = [], 0
    while i < len(folded):
        if folded.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif folded.startswith("**", i):
            out.append(".*")
            i += 2
        elif folded[i] == "*":
            out.append("[^/]*")
            i += 1
        elif folded[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(folded[i]))
            i += 1
    body = "".join(out)
    if "/" not in folded:
        body = "(?:.*/)?" + body          # a bare name matches at any depth
    return re.compile(body + r"\Z")


class CriticalFiles:
    """Immutable matcher built once at startup."""

    def __init__(self, patterns: tuple[str, ...] = DEFAULT_PATTERNS) -> None:
        if not patterns or any(not isinstance(p, str) or not p.strip() for p in patterns):
            raise CriticalFilesError("Critical-file patterns must be non-empty strings.")
        self._patterns = tuple(_compile(p) for p in patterns)
        self.source = tuple(patterns)

    @classmethod
    def from_file(cls, path: str | Path) -> "CriticalFiles":
        try:
            data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
            patterns = data["critical_files"]
            if not isinstance(patterns, list):
                raise TypeError("critical_files must be a list")
        except Exception as error:
            raise CriticalFilesError("Cannot load the critical-file configuration.") from error
        return cls(tuple(patterns))

    def matches(self, path: str) -> bool:
        normalized = normalize_path(path)
        return any(pattern.match(normalized) for pattern in self._patterns)
