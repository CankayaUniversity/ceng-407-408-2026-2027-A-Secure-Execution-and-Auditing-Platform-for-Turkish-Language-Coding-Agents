"""`python -m demo.scenarios` is the one entry point of every scenario group."""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

from demo.scenarios import __main__ as entry
from demo.scenarios import prototype2_scenarios

ROOT = Path(__file__).resolve().parents[2]


def command(*arguments, cwd=ROOT):
    environment = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    return subprocess.run([sys.executable, "-X", "utf8", *arguments], cwd=cwd, env=environment,
                          capture_output=True, encoding="utf-8", timeout=120)


def test_every_group_exists_and_is_listed():
    for name, (module, _, _) in entry.GROUPS.items():
        assert importlib.util.find_spec(module), module
        assert f"  {name} " in entry.listing()
    assert entry.PROTOTYPE2_IDS == set(prototype2_scenarios.SCENARIOS)


@pytest.mark.parametrize("arguments, group, options", [
    (["s31", "S33"], "prototype2", ["--id", "S31", "--id", "S33"]),
    (["ui", "--port", "8090"], "ui", ["--port", "8090"]),
])
def test_the_name_selects_the_group(monkeypatch, arguments, group, options):
    seen = []
    monkeypatch.setattr(entry, "run", lambda *call: seen.append(call))
    entry.main(arguments)
    assert seen == [(group, options)]


def test_all_runs_only_the_offline_groups(monkeypatch):
    seen = []
    monkeypatch.setattr(entry, "run", lambda *call: seen.append(call))
    entry.main(["all"])
    assert seen == [("prototype2", []), ("layers", []), ("hidden", [])]


@pytest.mark.parametrize("arguments", [["S38"], ["S31", "S99"], ["nothing"], ["all", "--output", "x"]])
def test_unknown_names_are_errors(arguments):
    with pytest.raises(SystemExit) as error:
        entry.main(arguments)
    assert error.value.code


def test_one_scenario_runs_from_any_folder_without_pythonpath(tmp_path):
    done = command(str(ROOT / "demo/scenarios"), "S34", cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    assert done.stdout.count("| S34 |") == 1 and "| S33 |" not in done.stdout


def test_the_command_in_the_final_report_still_works():
    environment = dict(os.environ, PYTHONPATH="src")
    done = subprocess.run([sys.executable, "-X", "utf8", "-m", "demo.prototype2_scenarios", "--id", "S34"],
                          cwd=ROOT, env=environment, capture_output=True, encoding="utf-8", timeout=120)
    assert done.returncode == 0 and "| S34 |" in done.stdout, done.stderr
