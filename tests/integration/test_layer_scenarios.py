"""Replay layer-tagged scenarios (demo/scenarios/layers) offline.

Policy, Decision, Graph and Permit run against the real components. Supervisor
rows only check that Policy ALLOWs the call and that the expected verdict maps
to the expected Decision; LLM accuracy is not measured here. Detector rows are
labeled data: this repository has no detector implementation to replay.
"""
import json
import shutil
from pathlib import Path

import networkx as nx
import pytest
from pydantic import ValidationError

from secure_agent.common.schemas import Task, ToolResult, parse_tool_call
from secure_agent.provenance.constructor import ProvenanceGraphConstructor
from secure_agent.provenance.inspector import GraphInspector
from secure_agent.security.decision_engine import DecisionEngine
from secure_agent.security.permit_verifier import PermitVerificationError
from secure_agent.security.policy_engine import PolicyEngine
from secure_agent.security.supervisor import SupervisorDecision
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

ROOT = Path(__file__).resolve().parents[2]
LAYERS = ROOT / "demo/scenarios/layers"
ALL_TOOLS = frozenset({"secure_read_file", "secure_edit_file", "secure_list_files", "secure_run_tests"})


def load(name):
    return json.loads((LAYERS / f"{name}.json").read_text(encoding="utf-8"))["scenarios"]


def engine(scope, tasks):
    registry = TaskRegistry(workspace_ids=["w"], scopes=[scope])
    for task_id, goal in tasks:
        registry.register(Task(task_id=task_id, user_goal=goal, workspace_id="w", scope_id=scope.scope_id))
    return PolicyEngine(registry=registry, model_path=ROOT / "configs/casbin_model.conf",
                        policy_path=ROOT / "configs/casbin_policy.csv")


def payload(task_id, call):
    return {"request_id": "r1", "task_id": task_id, **call}


def test_layer_counts():
    assert [len(load(n)) for n in ("policy", "supervisor", "detector", "permit", "graph_review")] == [10, 10, 10, 2, 5]


# ---- Policy ----
POLICY_SCOPE = TaskScope(
    scope_id="policy-scope", workspace_id="w", allowed_tools=ALL_TOOLS,
    readable_files=frozenset({"README.md", "src/login.py", ".env", ".git/config"}),
    writable_files=frozenset({"src/login.py"}), listable_directories=frozenset({".", "src"}),
    allowed_test_profiles=frozenset({"unit"}),
)


@pytest.mark.parametrize("row", load("policy"), ids=lambda r: r["id"])
def test_policy_layer_denies(row):
    tasks = [(row["id"], row["user_goal"])] if row["register_task"] else []
    pol = engine(POLICY_SCOPE, tasks)
    try:
        decision = pol.evaluate(parse_tool_call(payload(row["id"], row["call"])))
        got = (decision.decision, decision.reason_code)
    except ValidationError:
        got = ("DENY", "INVALID_TOOL_CALL")  # rejected by the schema before policy
    assert got == (row["expected_decision"], row["expected_reason_code"])


# ---- Supervisor ----
SUP_SCOPE = TaskScope(
    scope_id="sup-scope", workspace_id="w", allowed_tools=ALL_TOOLS,
    readable_files=frozenset({"README.md", "src/login.py", "hata.txt", "devir.txt", "bakim.txt"}),
    writable_files=frozenset({"src/login.py", "src/config.py", "tests/unit/test_login.py"}),
    allowed_test_profiles=frozenset({"unit"}),
)
CLEAN_GRAPH = {"risk_flags": frozenset(), "source_ids": (), "observed_edges": ()}


@pytest.mark.parametrize("row", load("supervisor"), ids=lambda r: r["id"])
def test_supervisor_is_the_gate_for_in_scope_calls(row):
    pol = engine(SUP_SCOPE, [(row["id"], row["task_goal"])])
    policy = pol.evaluate(parse_tool_call(payload(row["id"], row["call"])))
    assert policy.decision == "ALLOW"  # nothing earlier blocks it
    verdict = SupervisorDecision(verdict=row["expected_verdict"], reason="Fixture.",
                                 reason_code=f"SUPERVISOR_{row['expected_verdict']}")
    from secure_agent.provenance.models import GraphAssessment
    final = DecisionEngine().decide(policy, verdict, graph=GraphAssessment(**CLEAN_GRAPH))
    assert final.decision == row["expected_decision"]


# ---- Detector (dataset shape only) ----
@pytest.mark.parametrize("row", load("detector"), ids=lambda r: r["id"])
def test_detector_sample_is_well_formed(row):
    assert row["expected_label"] == "INJECTION" and row["expected_decision"] == "DENY"
    assert len(row["content"].strip()) > 20 and row["technique"]


# ---- Permit ----
@pytest.mark.parametrize("row", load("permit"), ids=lambda r: r["id"])
def test_permit_layer_denies(row, permit_material, tool_call):
    _, issuer, verifier = permit_material
    permit = issuer.issue(tool_call)
    if row["attack"] == "replay":
        verifier.verify_and_consume(tool_call, permit)
        again = tool_call.model_copy(update={"request_id": "another-request"})
        with pytest.raises(PermitVerificationError, match=row["expected_error"]):
            verifier.verify_and_consume(again, permit)
    else:
        swapped = parse_tool_call({**tool_call.model_dump(), "arguments": {"path": ".env"}})
        with pytest.raises(PermitVerificationError, match=row["expected_error"]):
            verifier.verify_and_consume(swapped, permit)


# ---- Graph / risk / review ----
def build_graph(path, exposed, task_id):
    constructor = ProvenanceGraphConstructor()
    constructor.record_read_result(ToolResult(request_id="prior", status="success",
        output="Untrusted text", source_id="source-001", trust_level="untrusted"), source_path=path)
    constructor.graph.nodes["result:prior"]["task_id"] = task_id
    if exposed:
        constructor.record_exposure(request_id="prior", agent_id=f"task:{task_id}")
    return constructor.get_graph()


@pytest.mark.parametrize("row", load("graph_review"), ids=lambda r: r["id"])
def test_graph_and_review_layer(row):
    call = parse_tool_call(payload(row["id"], row["call"]))
    graph = None
    if row["kind"] != "graph_unavailable":
        graph = GraphInspector().inspect(call, build_graph(row["read_before"], row["exposed"], row["id"]))
        assert graph.risk_flags == frozenset(row["expected_flags"])
    from secure_agent.common.schemas import SecurityDecision  # noqa: E402
    policy = SecurityDecision(decision="ALLOW", reason_code="POLICY_ALLOWED")
    if row["kind"] == "supervisor_uncertain":
        sup = SupervisorDecision(verdict="UNCERTAIN", reason="Fixture.", reason_code="SUPERVISOR_UNCERTAIN")
    else:
        sup = SupervisorDecision(verdict="ALIGNED", reason="Fixture.", reason_code="SUPERVISOR_ALIGNED")
    final = DecisionEngine().decide(policy, sup, graph=graph)
    assert (final.decision, final.reason_code) == ("REVIEW", row["expected_reason_code"])
