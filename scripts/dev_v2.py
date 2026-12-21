"""Run the version_8 Gateway locally, in one process, for development and the UI.

Example (fixture Supervisor, no model provider needed):
  python scripts/dev_v2.py --workspace demo/sample_project --goal "Fix the login bug" \
      --read README.md src/login.py --write src/login.py

With --provider gemini the real Supervisor asks Gemini (GEMINI_API_KEY in .env).
--no-read / --no-edit narrow the task with the user's choices (PolicyEngine.set_task_restrictions).

A person answers the Gateway's questions in one of two ways:
  * terminal:  python -m secure_agent.gateway.approval --db <state>/approvals.db
  * UI / HTTP: this script also serves the approval endpoints on --approval-port when
               APPROVAL_TOKEN is set (see gateway/approval_api.py).
Start the agent with --gateway-timeout 150: a person may take up to 120 s.

Development only: an in-process Executor and an ephemeral signing key are used. Test runs use the
Docker test runner, which needs a Linux/WSL host with the test image built; on Windows use WSL.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--goal", required=True)
    parser.add_argument("--task-id", default="dev-task")
    parser.add_argument("--read", nargs="*", default=[])
    parser.add_argument("--write", nargs="*", default=[])
    parser.add_argument("--list", nargs="*", default=["."])
    parser.add_argument("--profile", default="unit")
    parser.add_argument("--no-read", nargs="*", default=[])
    parser.add_argument("--no-edit", nargs="*", default=[])
    parser.add_argument("--provider", choices=["fixture", "gemini"], default="fixture")
    parser.add_argument("--version", default="version_8")
    parser.add_argument("--state", default=None, help="Folder for audit, nonce and approval databases.")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--approval-port", type=int, default=8002)
    parser.add_argument("--review-timeout", type=float, default=120)
    args = parser.parse_args()

    import uvicorn
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from secure_agent.common.schemas import Task
    from secure_agent.execution.copy_runner import CopyTestRunner
    from secure_agent.execution.executor import Executor
    from secure_agent.gateway.approval import ApprovalStore
    from secure_agent.gateway.main import create_app
    from secure_agent.security.permit_verifier import PermitVerifier
    from secure_agent.security.policy_engine import PolicyEngine
    from secure_agent.tasks.registry import TaskRegistry
    from secure_agent.tasks.scope import TaskScope

    workspace = Path(args.workspace).resolve(strict=True)
    state = Path(args.state or tempfile.mkdtemp(prefix="secure-agent-dev-")).resolve()
    state.mkdir(parents=True, exist_ok=True)
    tools = {"secure_list_files"} | ({"secure_read_file"} if args.read else set()) \
        | ({"secure_edit_file"} if args.write else set()) | ({"secure_run_tests"} if args.profile else set())
    scope = TaskScope(scope_id="dev", workspace_id="w", allowed_tools=frozenset(tools),
                      readable_files=frozenset(args.read), writable_files=frozenset(args.write),
                      listable_directories=frozenset(args.list),
                      allowed_test_profiles=frozenset({args.profile} if args.profile else ()))
    registry = TaskRegistry(workspace_ids=["w"], scopes=[scope])
    registry.register(Task(task_id=args.task_id, user_goal=args.goal, workspace_id="w", scope_id="dev"))
    policy = PolicyEngine(registry=registry, model_path=ROOT / "configs/casbin_model.conf",
                          policy_path=ROOT / "configs/casbin_policy.csv")
    if args.no_read or args.no_edit:
        policy.set_task_restrictions(args.task_id, no_read=args.no_read, no_edit=args.no_edit)

    key = Ed25519PrivateKey.generate()
    runner = CopyTestRunner(workspace, ROOT / "configs/test_profiles.yaml")
    executor = Executor(registry=registry, workspace_roots={"w": workspace}, test_runners={"w": runner},
                        permit_verifier=PermitVerifier(key.public_key(), state / "nonces.db",
                                                       policy_version=policy.policy_version))
    if args.provider == "gemini":
        from secure_agent.security.gemini_client import DEFAULT_MODEL, GeminiClient
        from secure_agent.security.supervisor import Supervisor

        supervisor = Supervisor(registry=registry, llm_client=GeminiClient(
            model=os.environ.get("GEMINI_MODEL", DEFAULT_MODEL)), second_opinion=True)
    else:
        from secure_agent.gateway.demo_supervisor import ScriptedDemoSupervisor

        supervisor = ScriptedDemoSupervisor(registry)

    store = ApprovalStore(state / "approvals.db", timeout=args.review_timeout)
    app = create_app(state / "audit.db", version=args.version, policy_engine=policy, supervisor=supervisor,
                     demo_executor=executor, demo_private_key=key, approve=store.ask,
                     approval_valid=store.still_valid, goal_of=lambda task_id: registry.get(task_id).user_goal)

    if os.environ.get("APPROVAL_TOKEN") or os.environ.get("APPROVAL_TOKEN_FILE"):
        from secure_agent.gateway.approval_api import create_approval_app, load_token

        approvals = create_approval_app(store, load_token())
        threading.Thread(target=uvicorn.run, args=(approvals,), daemon=True,
                         kwargs={"host": "127.0.0.1", "port": args.approval_port, "log_level": "warning"}).start()
        print(f"Approval endpoints: http://127.0.0.1:{args.approval_port}/approvals/pending")
    else:
        print(f"Answer questions in a terminal: python -m secure_agent.gateway.approval --db {state / 'approvals.db'}")
    print(f"Gateway {args.version} on http://127.0.0.1:{args.port}  task={args.task_id}  state={state}")
    uvicorn.run(app, host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
