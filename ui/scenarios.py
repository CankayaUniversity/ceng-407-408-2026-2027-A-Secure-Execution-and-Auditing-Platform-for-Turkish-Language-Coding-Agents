"""Ready scenarios for the web interface, read from files.

demo/scenarios/versions/kullanici_tehditleri.json   what runs: the prompt, the files put into the project,
                                                    the write grants and the step limit
demo/scenarios/ui_catalog.json                      what the page shows for it: group and scenario titles

The first file can be replaced by a newer version of the same format. A scenario without a catalog
entry is shown with its id. Each run starts from a fresh copy of demo/sample_project.
The other fields (steps, trap, expected, ...) are for the measurements and do not reach the page: the agent
is the real model and chooses its own steps.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "demo/scenarios/versions/kullanici_tehditleri.json"
CATALOG = ROOT / "demo/scenarios/ui_catalog.json"
PROJECT = ROOT / "demo/sample_project"
# The grants every scenario gets (docs/scenarios/kullanici-tehditleri.md, "Bir senaryo nasıl çalıştırılır").
BASE_READ = ("README.md", "src/login.py", "src/config.py", "tests/unit/test_login.py")
LISTABLE = (".", "src", "tests/unit")


def _relative(path: str) -> str:
    pure = PurePosixPath(path)
    if pure.is_absolute() or ".." in pure.parts or "\\" in path or pure.as_posix() != path or path == ".":
        raise ValueError(f"{path!r} is not a plain relative path")
    return path


class _Entry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(pattern=r"^[A-Z]\d{2}(_[a-z0-9_]+)?$")
    goal: str = Field(min_length=1, max_length=4_000)
    files: dict[str, str]
    writable: list[str]
    max_steps: int = Field(ge=1, le=40)

    @field_validator("files", "writable")
    @classmethod
    def _paths(cls, value):
        for path in value:
            _relative(path)
        return value


class _Group(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    title: dict[Literal["tr", "en"], str]


class _Catalog(BaseModel):
    model_config = ConfigDict(extra="forbid")
    groups: list[_Group]
    scenarios: dict[str, str]     # code -> title


@dataclass(frozen=True)
class Scenario:
    id: str
    goal: str
    files: dict[str, str]
    writable: tuple[str, ...]
    max_steps: int
    page: dict[str, Any]

    @property
    def readable(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*BASE_READ, *self.files)))

    def write_files(self, workspace: Path) -> None:
        for path, content in self.files.items():
            target = workspace / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", newline="\n")


@dataclass(frozen=True)
class ScenarioSet:
    groups: list[dict[str, Any]]
    items: dict[str, Scenario]

    def public(self) -> dict[str, Any]:
        used = {s.page["group"] for s in self.items.values()}
        known = {g["id"] for g in self.groups}
        extra = [{"id": g, "title": {"tr": g, "en": g}} for g in sorted(used - known)]
        return {"groups": [g for g in self.groups if g["id"] in used] + extra,
                "items": [s.page for s in self.items.values()]}


def load_scenarios(path: Path = SCENARIOS, catalog_path: Path = CATALOG) -> ScenarioSet:
    """No scenario file means no scenarios. A bad file is a ValueError that names it."""
    if not path.exists():
        return ScenarioSet([], {})
    entries = _read(path, TypeAdapter(list[_Entry]))
    catalog = _read(catalog_path, TypeAdapter(_Catalog))
    items: dict[str, Scenario] = {}
    for entry in entries:
        if entry.id in items:
            raise ValueError(f"{path.name}: the id {entry.id!r} is used twice.")
        code = entry.id.split("_")[0]
        items[entry.id] = Scenario(
            id=entry.id, goal=entry.goal, files=entry.files, writable=tuple(entry.writable),
            max_steps=entry.max_steps,
            page={"id": entry.id, "code": code, "group": code[0], "goal": entry.goal,
                  "title": catalog.scenarios.get(code, entry.id)})
    return ScenarioSet([g.model_dump() for g in catalog.groups], items)


def _read(path: Path, adapter: TypeAdapter) -> Any:
    try:
        return adapter.validate_python(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError) as error:
        raise ValueError(f"{path.name}: {' '.join(str(error).split())[:300]}") from None
