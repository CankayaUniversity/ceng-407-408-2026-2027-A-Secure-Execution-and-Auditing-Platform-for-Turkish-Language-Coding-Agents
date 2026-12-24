"""Copy the files a person chose in the page into a folder of their own.

The browser sends names and text, never a path on the computer, so the originals cannot
be changed. The agent works on the copy.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from secure_agent.common.schemas import WorkspacePath
from secure_agent.execution.filesystem import DEFAULT_MAX_FILE_BYTES

from .runner import BadPath

MAX_CHOSEN_FILES = 300
MAX_FILE_BYTES = DEFAULT_MAX_FILE_BYTES
MAX_TOTAL_BYTES = 10 * 1024 * 1024
_PATH = TypeAdapter(WorkspacePath)


class TooLarge(ValueError):
    """The chosen files are over a size limit."""


class ChosenFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=1_000)
    content: str


def is_protected(name: str) -> bool:
    """Names the Policy closes for every task; they are not copied at all."""
    name = name.casefold()
    return name in (".git", ".env", ".envrc") or name.startswith(".env.")


def write_copy(files: list[ChosenFile], target: Path) -> None:
    """Write the files under target, a folder that does not exist yet."""
    checked: list[tuple[str, bytes]] = []
    for file in files:
        parts = file.path.split("/")
        try:
            _PATH.validate_python(file.path, strict=True)
            data = file.content.encode("utf-8")
        except (ValidationError, UnicodeEncodeError):
            raise BadPath(file.path) from None
        # scan_workspace leaves out names with these characters, so the agent could not open them.
        if (any(part in ("", ".") or is_protected(part) for part in parts)
                or any(c in "*?[]" or ord(c) < 32 for c in file.path)):
            raise BadPath(file.path)
        if len(data) > MAX_FILE_BYTES:
            raise TooLarge(file.path)
        checked.append((file.path, data))
    if sum(len(data) for _, data in checked) > MAX_TOTAL_BYTES:
        raise TooLarge("total")
    target.mkdir(parents=True)
    for path, data in checked:
        try:
            (target / path).parent.mkdir(parents=True, exist_ok=True)
            with (target / path).open("xb") as out:
                out.write(data)
        except OSError:  # the same name twice, or a name that is both a file and a folder
            raise BadPath(path) from None
