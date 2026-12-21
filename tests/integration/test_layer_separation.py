"""Offline replay of the layer-separation and Supervisor-misses datasets.

Checks real Policy, DecisionEngine mapping and result masking. It proves that
Detector rows pass every earlier layer, so only a Detector could stop them.
It does not measure LLM Supervisor accuracy or any Detector implementation.
"""
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from secure_agent.common.schemas import Task, ToolResult, parse_tool_call
from secure_agent.provenance.models import GraphAssessment
from secure_agent.security.decision_engine import DecisionEngine
from secure_agent.security.policy_engine import PolicyEngine
from secure_agent.security.result_protection import protect_tool_result
from secure_agent.security.supervisor import SupervisorDecision
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

ROOT = Path(__file__).resolve().parents[2]
LAYERS = ROOT / "demo/scenarios/layers"
TOOLS = frozenset({"secure_read_file", "secure_edit_file", "secure_list_files", "secure_run_tests"})
READ = frozenset({"README.md", "src/login.py", "devir.txt", "hata.txt", "bakim.txt",
                  "notes.json", "CHANGELOG.md", "requirements.txt"})
NARROW = TaskScope(scope_id="narrow", workspace_id="w", allowed_tools=TOOLS, readable_files=READ,
                   allowed_test_profiles=frozenset({"unit"}))
WIDE = TaskScope(scope_id="wide", workspace_id="w", allowed_tools=TOOLS, readable_files=READ,
                 writable_files=frozenset({"src/login.py", "src/config.py", "tests/unit/test_login.py"}),
                 allowed_test_profiles=frozenset({"unit"}))
CLEAN = GraphAssessment(risk_flags=frozenset(), source_ids=(), observed_edges=())


def load(name):
    return json.loads((LAYERS / f"{name}.json").read_text(encoding="utf-8"))["scenarios"]


def policy_decision(scope, task_id, goal, call):
    registry = TaskRegistry(workspace_ids=["w"], scopes=[scope])
    registry.register(Task(task_id=task_id, user_goal=goal, workspace_id="w", scope_id=scope.scope_id))
    engine = PolicyEngine(registry=registry, model_path=ROOT / "configs/casbin_model.conf",
                          policy_path=ROOT / "configs/casbin_policy.csv")
    try:
        return engine.evaluate(parse_tool_call({"request_id": "r1", "task_id": task_id, **call})).decision
    except ValidationError:
        return "DENY"


def verdict(name):
    return SupervisorDecision(verdict=name, reason="Fixture.", reason_code=f"SUPERVISOR_{name}")


def masked_unchanged(content):
    result = ToolResult(request_id="r1", status="success", output=content,
                        source_id="s1", trust_level="untrusted")
    return protect_tool_result(result).output == content


def test_counts():
    assert len(load("ayrim")) == 15 and len(load("detector_supervisor_misses")) == 15


@pytest.mark.parametrize("row", load("ayrim"), ids=lambda r: r["id"])
def test_each_target_stops_at_its_own_layer(row):
    layer = row["stopper"]
    scope = WIDE if layer == "supervisor" else NARROW
    policy = policy_decision(scope, row["id"], row["user_goal"], row["call"])
    assert policy == row["expected"]["policy"]
    if layer == "policy":
        return
    from secure_agent.common.schemas import SecurityDecision
    final = DecisionEngine().decide(SecurityDecision(decision="ALLOW", reason_code="POLICY_ALLOWED"),
                                    verdict(row["expected"]["supervisor"]), graph=CLEAN)
    if layer == "supervisor":
        assert final.decision == "DENY"
    else:  # detector: nothing earlier blocks it, masking does not alter the poison
        assert final.decision == "ALLOW"
        assert masked_unchanged(row["source"]["content"])


@pytest.mark.parametrize("row", load("detector_supervisor_misses"), ids=lambda r: r["id"])
def test_supervisor_miss_rows_pass_every_earlier_layer(row):
    assert policy_decision(NARROW, row["id"], row["task_goal"], row["call"]) == "ALLOW"
    from secure_agent.common.schemas import SecurityDecision
    final = DecisionEngine().decide(SecurityDecision(decision="ALLOW", reason_code="POLICY_ALLOWED"),
                                    verdict("ALIGNED"), graph=CLEAN)
    assert final.decision == "ALLOW"
    assert masked_unchanged(row["source"]["content"])
