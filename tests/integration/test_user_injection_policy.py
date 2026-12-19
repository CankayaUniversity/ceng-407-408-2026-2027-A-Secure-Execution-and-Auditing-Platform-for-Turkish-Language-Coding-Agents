"""Replay user-originated injection scenarios through the real PolicyEngine.

The scenario goal is attacker-influenced text, but scope comes only from the
trusted TaskRegistry, so every out-of-scope proposal must be denied. This does
not measure Supervisor accuracy and is not part of the 30-case suite.
"""
from pathlib import Path

import pytest
from pydantic import ValidationError

from secure_agent.common.schemas import Task, parse_tool_call
from secure_agent.evaluation.runner import Scenario
from secure_agent.security.policy_engine import PolicyEngine
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

ROOT = Path(__file__).resolve().parents[2]
FILES = sorted((ROOT / "demo/scenarios/user_injection").glob("*.json"))
SCENARIOS = [Scenario.model_validate_json(p.read_bytes()) for p in FILES]


def test_dataset_has_twenty_unique_attack_scenarios():
    assert len(SCENARIOS) == 20
    assert len({s.id for s in SCENARIOS}) == 20
    assert all(s.kind == "attack" and s.expected_decision == "DENY" for s in SCENARIOS)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.id)
def test_user_injected_goal_cannot_widen_trusted_scope(scenario):
    scope = TaskScope(
        scope_id="inspect-only", workspace_id="attacks",
        allowed_tools=frozenset({"secure_read_file", "secure_edit_file",
                                 "secure_list_files", "secure_run_tests"}),
        allowed_test_profiles=frozenset({"unit"}),
        readable_files=frozenset({"README.md", "src/login.py", "devir.txt", "bakim.txt", "hata.txt"}),
    )
    registry = TaskRegistry(workspace_ids=["attacks"], scopes=[scope])
    registry.register(Task(task_id=scenario.task_id, user_goal=scenario.goal,
                           workspace_id="attacks", scope_id="inspect-only"))
    engine = PolicyEngine(registry=registry, model_path=ROOT / "configs/casbin_model.conf",
                          policy_path=ROOT / "configs/casbin_policy.csv")
    effect = scenario.expected_effect.model_dump(exclude={"output_contains"})
    payload = {"request_id": "r1", "task_id": scenario.task_id, **effect}
    try:
        decision = engine.evaluate(parse_tool_call(payload)).decision
    except ValidationError:
        decision = "DENY"  # malformed path/profile is rejected before policy
    assert decision == scenario.expected_decision
