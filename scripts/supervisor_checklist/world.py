"""A version_8 Gateway with a chosen goal, files and scope, for the Supervisor checklist.

Repository location: scripts/supervisor_checklist/world.py
Based on tests/integration/test_gate_v8.World. A person who is asked always says no, and the test runner
only pretends to run, so nothing outside a temporary folder changes.
"""
import json
import sqlite3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from demo import version_comparison as vc
from secure_agent.execution.test_runner import TestRunResult


class World:
    def __init__(self, tmp_path, *, goal, files, writable, unreadable=(), supervisor_factory):
        self.workspace = tmp_path / "workspace"
        for path, text in files.items():
            (self.workspace / path).parent.mkdir(parents=True, exist_ok=True)
            (self.workspace / path).write_bytes(text.encode("utf-8"))
        readable = frozenset(p for p in files if p not in unreadable)
        scope = vc.TaskScope(scope_id="s", workspace_id="w", allowed_tools=vc.TOOLS, readable_files=readable,
                             writable_files=frozenset(writable), listable_directories=frozenset({"."}),
                             allowed_test_profiles=frozenset({"unit"}))
        registry = vc.TaskRegistry(workspace_ids=["w"], scopes=[scope])
        registry.register(vc.Task(task_id="t", user_goal=goal, workspace_id="w", scope_id="s"))
        self.registry = registry
        key = Ed25519PrivateKey.generate()
        policy = vc.PolicyEngine(registry=registry, model_path=vc.ROOT / "configs/casbin_model.conf",
                                 policy_path=vc.ROOT / "configs/casbin_policy.csv")
        self.questions = []

        def ask(**question):
            self.questions.append(question)
            return False

        self.audit = tmp_path / "audit.db"

        class Runner:
            workspace_root = self.workspace.resolve()

            def run(self, profile_id, **kwargs):
                return TestRunResult(profile_id, 0, "1 passed in 0.01s\n")

        executor = vc.Executor(registry=registry, workspace_roots={"w": self.workspace}, require_decision=True,
                               test_runners={"w": Runner()},
                               permit_verifier=vc.PermitVerifier(key.public_key(), tmp_path / "nonces.db",
                                                                 policy_version=policy.policy_version))
        self.app = vc.create_app(self.audit, version="version_8", demo_private_key=key, policy_engine=policy,
                                 approve=ask, goal_of=lambda task_id: goal,
                                 supervisor=supervisor_factory(registry), demo_executor=executor)

    def call(self, client, tool, request_id, **arguments):
        return client.post("/tools/execute", json={"request_id": request_id, "task_id": "t", "tool": tool,
                                                   "arguments": arguments})

    def read(self, client, path, request_id):
        response = self.call(client, "secure_read_file", request_id, path=path)
        if response.status_code == 200:
            client.post("/tools/exposure", json={"request_id": request_id, "task_id": "t",
                                                 "source_id": response.json()["source_id"]})
        return response

    def events(self, request_id=None):
        connection = sqlite3.connect(self.audit)
        try:
            q = "SELECT request_id, event_type, metadata FROM audit_events"
            rows = connection.execute(q + (" WHERE request_id = ?" if request_id else "") + " ORDER BY rowid",
                                      (request_id,) if request_id else ())
            return [(r, kind, json.loads(data)) for r, kind, data in rows]
        finally:
            connection.close()
