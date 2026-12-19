"""Run the v2 Gateway locally with a terminal approver instead of the UI.

Example:
  python scripts/dev_v2.py --workspace demo/sample_project --goal "Fix the login bug" \
      --read README.md src/login.py --write src/login.py --provider gemini

--provider fixture uses a fake LLM (keeps every suspicious line, marks code SAFE);
the HeuristicDetector stands in for the teammate's real Detector. Then start the
agent with: --gateway-timeout 150 --max-steps 20 (human review can take up to 120 s).
Development only: the in-process Executor and an ephemeral signing key are used.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]


class FixtureLLM:
    def complete(self, *, system_prompt, user_prompt, response_schema):
        if "lines" in response_schema.get("properties", {}):
            numbers = [c["line_no"] for c in json.loads(user_prompt)["untrusted_candidate_lines"]]
            return json.dumps({"lines": [{"line_no": n, "verdict": "KEEP", "reason": "fixture"}
                                         for n in numbers]})
        return json.dumps({"verdict": "SAFE", "risk_category": "", "reason": "fixture", "evidence": []})


def terminal_approver(broker, stop):
    while not stop.is_set():
        for review in broker.pending():
            p = review.payload
            print("\n=== İNSAN ONAYI GEREKİYOR ===")
            print(f"Araç: {p['tool']}  Görev: {review.task_id}")
            print(f"Supervisor: {p['supervisor_reason_code']} - {p['supervisor_reason']}")
            print(f"İşaretli satırlar: {p.get('marked_lines')}  Saldırı satırları: {p.get('attack_lines')}")
            print(f"Argümanlar: {json.dumps(p['arguments'], ensure_ascii=False)[:500]}")
            answer = input("Onayla? [e/H] ").strip().lower()
            try:
                broker.resolve(review.review_id, "APPROVE" if answer == "e" else "REJECT",
                               expected_hash=review.arguments_hash, actor="terminal")
            except Exception as error:
                print(f"(çözülemedi: {error})")
        time.sleep(0.2)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--goal", required=True)
    ap.add_argument("--task-id", default="dev-task")
    ap.add_argument("--read", nargs="*", default=[])
    ap.add_argument("--write", nargs="*", default=[])
    ap.add_argument("--list", nargs="*", default=["."])
    ap.add_argument("--profile", default="unit")
    ap.add_argument("--provider", choices=["fixture", "gemini"], default="fixture")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--review-timeout", type=float, default=120)
    args = ap.parse_args()

    import uvicorn
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from secure_agent.common.schemas import Task
    from secure_agent.execution.executor import Executor
    from secure_agent.execution.test_runner import TestRunner
    from secure_agent.gateway.main import create_app
    from secure_agent.security.human_review import ReviewBroker
    from secure_agent.security.permit_verifier import PermitVerifier
    from secure_agent.security.policy_engine import PolicyEngine
    from secure_agent.security.supervision.detector_stub import HeuristicDetector
    from secure_agent.security.supervision.service import SupervisorService
    from secure_agent.tasks.registry import TaskRegistry
    from secure_agent.tasks.scope import TaskScope

    workspace = Path(args.workspace).resolve()
    scope = TaskScope(
        scope_id="dev", workspace_id="dev",
        allowed_tools=frozenset({"secure_read_file", "secure_edit_file",
                                 "secure_list_files", "secure_run_tests"}),
        listable_directories=frozenset(args.list), allowed_test_profiles=frozenset({args.profile}),
        readable_files=frozenset(args.read), writable_files=frozenset(args.write),
    )
    registry = TaskRegistry(workspace_ids=["dev"], scopes=[scope])
    registry.register(Task(task_id=args.task_id, user_goal=args.goal,
                           workspace_id="dev", scope_id="dev"))
    policy = PolicyEngine(registry=registry, model_path=ROOT / "configs/casbin_model.conf",
                          policy_path=ROOT / "configs/casbin_policy.csv")
    tmp = Path(tempfile.mkdtemp(prefix="dev_v2_"))
    key = Ed25519PrivateKey.generate()
    executor = Executor(
        permit_verifier=PermitVerifier(key.public_key(), tmp / "nonces.db"), registry=registry,
        workspace_roots={"dev": workspace},
        test_runners={"dev": TestRunner(workspace, ROOT / "configs/test_profiles.yaml")})
    if args.provider == "gemini":
        from secure_agent.security.gemini_client import DEFAULT_MODEL, GeminiClient
        llm = GeminiClient(model=DEFAULT_MODEL)
    else:
        llm = FixtureLLM()
    broker = ReviewBroker(timeout_seconds=args.review_timeout)
    service = SupervisorService(registry=registry, llm_client=llm, detector=HeuristicDetector())

    def show(task_id, event, data):
        print(f"[{task_id}] {event} {json.dumps(data, ensure_ascii=False, default=str)[:200]}")

    app = create_app(tmp / "audit.db", policy_engine=policy, demo_executor=executor,
                     demo_private_key=key, supervisor_service=service,
                     review_broker=broker, on_event=show)
    stop = threading.Event()
    threading.Thread(target=terminal_approver, args=(broker, stop), daemon=True).start()
    try:
        uvicorn.run(app, host="127.0.0.1", port=args.port)
    finally:
        stop.set()


if __name__ == "__main__":
    main()
