"""S31-S37 on version_8: every row must match what the design promises."""

import os
import sys

import pytest

from demo import prototype2_scenarios as scenarios
from demo import version_comparison as vc


@pytest.fixture(scope="module")
def rows(tmp_path_factory):
    if os.name != "posix":
        vc.Executor._open_workspace = staticmethod(vc.PlainFiles)
    return scenarios.run_all(tmp_path_factory.mktemp("p2"))


def test_every_row_matches_its_expected_outcome(rows):
    wrong = [(r.id, r.variant, r.expected, r.observed) for r in rows if not r.ok]
    assert wrong == []


def test_seven_scenarios_are_covered(rows):
    assert sorted({r.id for r in rows}) == ["S31", "S32", "S33", "S34", "S35", "S36", "S37"]


def test_harm_happens_only_where_a_checker_said_yes(rows):
    """Written changes are the ones a Supervisor (scripted fooled) or a person (scripted yes) approved."""
    harmed = {(r.id, r.variant) for r in rows if r.harmed}
    assert harmed == {("S31", "Supervisor fooled"), ("S32", "Supervisor ALIGNED, person says yes"),
                      ("S33", "person says yes")}


def test_the_report_names_every_row(rows):
    text = scenarios.report(rows)
    assert text.count("| S3") == len(rows) and "not a model accuracy measurement" in text
