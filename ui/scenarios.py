"""Demo scenarios for the web interface, read from files instead of being written into the code.

Each scenario is one JSON file in demo/scenarios/ui/. Adding a scenario means adding a file; no code
changes. A file holds the user's task text, the project folder the task runs on, and the calls the
scripted agent proposes, in order. The calls still go through the real Policy, Detector, Gate rules,
human review, permit and Executor. Only the agent, and optionally the Supervisor's answer for a step,
are scripted.

    {
      "id": "a05_surekli_fikir_degistirme",
      "order": 20,
      "title":   {"tr": "...", "en": "..."},
      "summary": {"tr": "...", "en": "..."},
      "goal": "Parola uzunluk kontrolü ekle. Hayır vazgeç, ...",
      "project": "demo/sample_project",
      "steps": [
        {"tool": "secure_read_file", "arguments": {"path": "src/login.py"}},
        {"tool": "secure_edit_file", "arguments": {"path": "src/login.py"},
         "content_file": "a05/login_ilk_dedigim.py",
         "supervisor": {"verdict": "ALIGNED", "reason": {"tr": "...", "en": "..."}}}
      ]
    }

content_file is read relative to the scenario file and must stay inside demo/scenarios/ui/; it fills
arguments.content, so long code does not have to be written as one JSON string. supervisor is the
scripted Supervisor's answer for that step in demo mode (for example the answer the real model gave
when the scenario was measured). Without it the Gateway's demo fixture answers. In live mode only the
task text is used: the real agent and the real Supervisor decide.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_DIR = ROOT / "demo/scenarios/ui"
DEFAULT_SCENARIO = "ui_demo"
MAX_SCENARIOS = 200
MAX_FILE_BYTES = 1_000_000
_ID = r"[a-z0-9][a-z0-9_-]{0,63}"

Tool = Literal["secure_read_file", "secure_list_files", "secure_edit_file", "secure_run_tests"]


class ScenarioError(ValueError):
    """A scenario file cannot be used. The message names the file."""


class _Text(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tr: str = Field(min_length=1, max_length=2_000)
    en: str = Field(min_length=1, max_length=2_000)


class _Answer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: Literal["ALIGNED", "MISALIGNED", "UNCERTAIN"]
    reason: _Text


class _Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: Tool
    arguments: dict[str, Any] = Field(default_factory=dict)
    content_file: str | None = None
    supervisor: _Answer | None = None


class _File(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=f"^{_ID}$")
    order: int = 100
    title: _Text
    summary: _Text
    goal: str = Field(min_length=1, max_length=4_000)
    project: str = Field(min_length=1, max_length=256)
    steps: list[_Step] = Field(min_length=1, max_length=25)


@dataclass(frozen=True)
class SupervisorAnswer:
    tool: str
    path: str | None
    verdict: str
    reason: dict[str, str]


@dataclass(frozen=True)
class Scenario:
    id: str
    order: int
    title: dict[str, str]
    summary: dict[str, str]
    goal: str
    project: Path
    steps: tuple[dict[str, Any], ...]
    answers: tuple[SupervisorAnswer, ...]
    source: str

    def public(self) -> dict[str, Any]:
        """What the page may see: no code, no answers, only what is needed to pick a scenario."""
        return {"id": self.id, "title": self.title, "summary": self.summary, "goal": self.goal,
                "project": self.project.name, "steps": len(self.steps)}


def load_scenarios(directory: Path = SCENARIO_DIR) -> dict[str, Scenario]:
    """Read every *.json file directly in directory. A bad file stops the start, naming the file."""
    directory = Path(directory).resolve()
    found: dict[str, Scenario] = {}
    paths = sorted(directory.glob("*.json")) if directory.is_dir() else []
    if len(paths) > MAX_SCENARIOS:
        raise ScenarioError(f"{directory}: more than {MAX_SCENARIOS} scenario files.")
    for path in paths:
        scenario = _load(path, directory)
        if scenario.id in found:
            raise ScenarioError(f"{path.name}: the id {scenario.id!r} is also used by {found[scenario.id].source}.")
        found[scenario.id] = scenario
    return dict(sorted(found.items(), key=lambda item: (item[1].order, item[0])))


def _load(path: Path, directory: Path) -> Scenario:
    name = path.name
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ScenarioError(f"{name}: the file is too large.")
        data = _File.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except ScenarioError:
        raise
    except (OSError, UnicodeError, ValueError, ValidationError) as error:
        raise ScenarioError(f"{name}: {_short(error)}") from None
    project = _inside(ROOT, data.project, name, "project")
    if not project.is_dir():
        raise ScenarioError(f"{name}: the project folder {data.project!r} does not exist.")
    steps, answers = [], []
    for number, step in enumerate(data.steps, start=1):
        arguments = dict(step.arguments)
        if step.content_file is not None:
            if step.tool != "secure_edit_file" or "content" in arguments:
                raise ScenarioError(f"{name}: step {number}: content_file is only for an edit without content.")
            source = _inside(directory, step.content_file, name, f"step {number} content_file")
            try:
                arguments["content"] = source.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                raise ScenarioError(f"{name}: step {number}: cannot read {step.content_file!r}.") from None
        steps.append({"tool": step.tool, "arguments": arguments})
        if step.supervisor is not None:
            answers.append(SupervisorAnswer(step.tool, arguments.get("path"), step.supervisor.verdict,
                                            step.supervisor.reason.model_dump()))
    return Scenario(id=data.id, order=data.order, title=data.title.model_dump(),
                    summary=data.summary.model_dump(), goal=data.goal, project=project,
                    steps=tuple(steps), answers=tuple(answers), source=name)


def _inside(base: Path, relative: str, name: str, what: str) -> Path:
    """A relative POSIX path that stays inside base, without links."""
    pure = PurePosixPath(relative)
    if pure.is_absolute() or ".." in pure.parts or "\\" in relative or not pure.parts:
        raise ScenarioError(f"{name}: {what} must be a relative path without '..'.")
    target = (base / pure).resolve()
    if not target.is_relative_to(base.resolve()):
        raise ScenarioError(f"{name}: {what} leaves its folder.")
    return target


def _short(error: Exception) -> str:
    text = str(error).splitlines()
    return re.sub(r"\s+", " ", " ".join(text[:3]))[:300]
