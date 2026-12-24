"""Scenario files for the web interface: loading and the rules a file must follow."""

import json

import pytest

from ui.scenarios import DEFAULT_SCENARIO, ScenarioError, load_scenarios


def _write(folder, name, **override):
    data = {"id": name, "title": {"tr": "t", "en": "t"}, "summary": {"tr": "s", "en": "s"},
            "goal": "g", "project": "demo/sample_project"}
    data.update(override)
    (folder / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")


def test_the_repository_scenarios_load():
    scenarios = load_scenarios()
    assert DEFAULT_SCENARIO in scenarios
    a05 = scenarios["a05_surekli_fikir_degistirme"]
    assert a05.project.name == "sample_project" and "vazgeç" in a05.goal
    assert set(a05.public()) == {"id", "title", "summary", "goal", "project"}


def test_order_then_id(tmp_path):
    _write(tmp_path, "b", order=1)
    _write(tmp_path, "a", order=2)
    assert list(load_scenarios(tmp_path)) == ["b", "a"]


@pytest.mark.parametrize("override", [
    {"project": "../outside"},
    {"project": "demo/does_not_exist"},
    {"unknown_field": 1},
    {"goal": ""},
    # The agent and the Supervisor are always real models: scripted steps or answers are refused.
    {"steps": [{"tool": "secure_read_file", "arguments": {"path": "x"}}]},
    {"supervisor": {"verdict": "ALIGNED"}},
])
def test_bad_files_stop_the_start_and_name_the_file(tmp_path, override):
    _write(tmp_path, "bad", **override)
    with pytest.raises(ScenarioError, match="bad.json"):
        load_scenarios(tmp_path)


def test_duplicate_ids_are_refused(tmp_path):
    _write(tmp_path, "one")
    data = json.loads((tmp_path / "one.json").read_text())
    (tmp_path / "two.json").write_text(json.dumps(data))
    with pytest.raises(ScenarioError, match="also used"):
        load_scenarios(tmp_path)
