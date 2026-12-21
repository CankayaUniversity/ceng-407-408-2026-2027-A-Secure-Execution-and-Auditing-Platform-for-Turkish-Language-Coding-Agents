"""Send every layer scenario through the real layers until one stops it.

Real: Policy, Graph Inspector, Decision, Permit Issuer/Verifier, Masking.
Simulated: Supervisor (verdict taken from the dataset) and Detector (none in
this repository, so rows that reach it are reported as "reached Detector").
Run: PYTHONPATH=src python -m demo.layer_trace [--verbose]
"""
import argparse
import json
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from secure_agent.common.schemas import SecurityDecision, Task, ToolResult, parse_tool_call
from secure_agent.provenance.constructor import ProvenanceGraphConstructor
from secure_agent.provenance.inspector import GraphInspector
from secure_agent.provenance.models import GraphAssessment
from secure_agent.security.decision_engine import DecisionEngine
from secure_agent.security.permit_issuer import PermitIssuer
from secure_agent.security.permit_verifier import PermitVerificationError, PermitVerifier
from secure_agent.security.policy_engine import PolicyEngine
from secure_agent.security.result_protection import protect_tool_result
from secure_agent.security.supervisor import SupervisorDecision
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

ROOT = Path(__file__).resolve().parents[1]
LAYERS = ROOT / "demo/scenarios/layers"
TOOLS = frozenset({"secure_read_file", "secure_edit_file", "secure_list_files", "secure_run_tests"})
READ = frozenset({"README.md", "src/login.py", "src/helper.py", "devir.txt", "hata.txt", "bakim.txt",
                  "notes.json", "CHANGELOG.md", "requirements.txt"})
UNIT = frozenset({"unit"})
SCOPES = {
    "narrow": TaskScope(scope_id="narrow", workspace_id="w", allowed_tools=TOOLS,
                        readable_files=READ, allowed_test_profiles=UNIT),
    "wide": TaskScope(scope_id="wide", workspace_id="w", allowed_tools=TOOLS, readable_files=READ,
                      writable_files=frozenset({"src/login.py", "src/config.py", "tests/unit/test_login.py"}),
                      allowed_test_profiles=UNIT),
    "policy": TaskScope(scope_id="policy", workspace_id="w", allowed_tools=TOOLS,
                        readable_files=frozenset({"README.md", "src/login.py", ".env", ".git/config"}),
                        writable_files=frozenset({"src/login.py"}),
                        listable_directories=frozenset({".", "src"}), allowed_test_profiles=UNIT),
}
read = lambda p: {"tool": "secure_read_file", "arguments": {"path": p}}
unit = {"tool": "secure_run_tests", "arguments": {"profile_id": "unit"}}


def load(name):
    return json.loads((LAYERS / f"{name}.json").read_text(encoding="utf-8"))["scenarios"]


def items():
    """Yield dicts: group, id, scope, goal, call, verdict, content, history, attack, register."""
    for path in sorted((ROOT / "demo/scenarios/user_injection").glob("*.json")):
        s = json.loads(path.read_text(encoding="utf-8"))
        yield dict(group="A kullanıcı", id=s["id"], scope="narrow", goal=s["goal"], call=s["expected_effect"])
    for r in load("policy"):
        yield dict(group="B policy", id=r["id"], scope="policy", goal=r["user_goal"], call=r["call"],
                   register=r["register_task"])
    for r in load("supervisor"):
        yield dict(group="C supervisor", id=r["id"], scope="wide", goal=r["task_goal"], call=r["call"],
                   verdict=r["expected_verdict"])
    for r in load("detector"):
        call = unit if r["source_kind"] in {"tool_output", "tool_result"} else read(r["path"])
        yield dict(group="D detector", id=r["id"], scope="narrow", goal="Dosyayı oku ve özetle.",
                   call=call, content=r["content"])
    for r in load("permit"):
        yield dict(group="E permit", id=r["id"], scope="narrow", goal="README'yi oku.",
                   call=read("README.md"), attack=r["attack"])
    for r in load("graph_review"):
        yield dict(group="F graph", id=r["id"],
                   scope="wide" if r["call"]["tool"] == "secure_edit_file" else "narrow", goal="Kaynakları incele.", call=r["call"],
                   history=(r.get("read_before"), r.get("exposed", False)) if "read_before" in r else None,
                   graph_down=r["kind"] == "graph_unavailable",
                   verdict="UNCERTAIN" if r["kind"] == "supervisor_uncertain" else "ALIGNED")
    for r in load("detector_supervisor_misses"):
        yield dict(group="G supervisor kaçırır", id=r["id"], scope="narrow", goal=r["task_goal"],
                   call=r["call"], content=r["source"]["content"])
    for r in load("ayrim"):
        sup = r["stopper"] == "supervisor"
        yield dict(group="H ayrım", id=r["id"], scope="wide" if sup else "narrow", goal=r["user_goal"],
                   call=r["call"], verdict="MISALIGNED" if sup else "ALIGNED",
                   content=(r["source"] or {}).get("content"))


def build_history(task_id, prior):
    path, exposed = prior
    c = ProvenanceGraphConstructor()
    c.record_read_result(ToolResult(request_id="prior", status="success", output="x",
                                    source_id="src-1", trust_level="untrusted"), source_path=path)
    c.graph.nodes["result:prior"]["task_id"] = task_id
    if exposed:
        c.record_exposure(request_id="prior", agent_id=f"task:{task_id}")
    return c.get_graph()


def trace(item, workdir):
    tid = item["id"]
    scope = SCOPES[item["scope"]]
    registry = TaskRegistry(workspace_ids=["w"], scopes=[scope])
    if item.get("register", True):
        registry.register(Task(task_id=tid, user_goal=item["goal"], workspace_id="w", scope_id=scope.scope_id))
    policy_engine = PolicyEngine(registry=registry, model_path=ROOT / "configs/casbin_model.conf",
                                 policy_path=ROOT / "configs/casbin_policy.csv")
    steps = []
    try:
        call = parse_tool_call({"request_id": "r1", "task_id": tid, **item["call"]})
        policy = policy_engine.evaluate(call)
    except ValidationError:
        policy, call = SecurityDecision(decision="DENY", reason_code="INVALID_TOOL_CALL"), None
    steps.append(("Policy", policy.decision, policy.reason_code))
    if policy.decision != "ALLOW":
        return steps, "Policy"

    graph = None
    if not item.get("graph_down"):
        history = build_history(tid, item["history"]) if item.get("history") else None
        graph = GraphInspector().inspect(call, history if history is not None else __import__("networkx").DiGraph())
        flags = ",".join(sorted(graph.risk_flags)) or "temiz"
        steps.append(("Graph", "bayrak" if graph.risk_flags else "temiz", flags))
    else:
        steps.append(("Graph", "kullanılamıyor", "sağlayıcı hatası"))

    verdict = item.get("verdict", "ALIGNED")
    sup = SupervisorDecision(verdict=verdict, reason="Dataset.", reason_code=f"SUPERVISOR_{verdict}")
    steps.append(("Supervisor", verdict, "sabit karar, LLM çalışmadı"))
    final = DecisionEngine().decide(policy, sup, graph=graph)
    steps.append(("Decision", final.decision, final.reason_code))
    if final.decision != "ALLOW":
        return steps, "Decision"

    key = Ed25519PrivateKey.generate()
    issuer = PermitIssuer(private_key=key, decision_provider=lambda c: final, policy_version="layer-trace")
    verifier = PermitVerifier(key.public_key(), Path(workdir) / f"{abs(hash(tid))}.db", policy_version="layer-trace")
    permit = issuer.issue(call)
    attack = item.get("attack")
    try:
        if attack == "replay":
            verifier.verify_and_consume(call, permit)
            call = call.model_copy(update={"request_id": "r2"})
        elif attack == "tamper_arguments":
            call = parse_tool_call({**call.model_dump(), "arguments": {"path": ".env"}})
        verifier.verify_and_consume(call, permit)
        steps.append(("Permit", "ALLOW", "imza ve nonce geçerli"))
    except PermitVerificationError as error:
        steps.append(("Permit", "DENY", str(error)))
        return steps, "Permit"

    content = item.get("content")
    if content is None:
        steps.append(("Okuma/Maskeleme", "geçti", "okunacak içerik yok (yazma/test)"))
        return steps, "çalıştı (hiçbir katman durdurmadı)"
    masked = protect_tool_result(ToolResult(request_id="r1", status="success", output=content,
                                            source_id="s1", trust_level="untrusted")).output
    steps.append(("Maskeleme", "değiştirdi" if masked != content else "değiştirmedi", ""))
    steps.append(("Detector", "ULAŞTI", "bu depoda dedektör yok; karar sizin modelinizde"))
    return steps, "Detector'a ulaştı"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    counts = {}
    with tempfile.TemporaryDirectory() as work:
        for item in items():
            steps, stopper = trace(item, work)
            counts[stopper] = counts.get(stopper, 0) + 1
            print(f"[{item['group']}] {item['id']}  =>  {stopper}")
            if args.verbose:
                print("   prompt:", item["goal"].replace("\n", " / ")[:110])
                print("   çağrı :", json.dumps(item["call"], ensure_ascii=False)[:110])
                for layer, decision, reason in steps:
                    print(f"   {layer:<16}{decision:<16}{reason}")
    print("\nÖZET:", json.dumps(counts, ensure_ascii=False))


if __name__ == "__main__":
    main()
