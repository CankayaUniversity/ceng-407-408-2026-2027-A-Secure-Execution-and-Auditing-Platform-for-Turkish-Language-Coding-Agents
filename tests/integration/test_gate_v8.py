"""version_8: permit after the decision, signed evidence, review for critical files.

Repository location: tests/integration/test_gate_v8.py
The Executor runs in strict mode (EXECUTOR_REQUIRE_DECISION), so a permit without
decision evidence would be refused.
"""

import json
import sqlite3
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from demo import version_comparison as vc
from secure_agent.security.supervisor import Supervisor

OLD = "".join(f"line {n}\n" for n in range(1, 41))


@pytest.fixture(autouse=True)
def plain_files(monkeypatch):
    import os
    if os.name != "posix":
        monkeypatch.setattr(vc.Executor, "_open_workspace", staticmethod(vc.PlainFiles))


class World:
    def __init__(self, tmp_path, *, version="version_8", verdict="ALIGNED", approve="none", strict=True):
        self.workspace = tmp_path / "workspace"
        files = {"src/login.py": "SAFE = True\n", "requirements.txt": "flask\n", "notes.py": OLD}
        for path, text in files.items():
            (self.workspace / path).parent.mkdir(parents=True, exist_ok=True)
            (self.workspace / path).write_bytes(text.encode("utf-8"))
        grant = frozenset(files) | {"README.md"}
        (self.workspace / "README.md").write_text("Demo\n", encoding="utf-8")
        scope = vc.TaskScope(scope_id="s", workspace_id="w", allowed_tools=vc.TOOLS, readable_files=grant,
                             writable_files=frozenset(files), listable_directories=frozenset({"."}),
                             allowed_test_profiles=frozenset({"unit"}))
        registry = vc.TaskRegistry(workspace_ids=["w"], scopes=[scope])
        registry.register(vc.Task(task_id="t", user_goal="Giriş hatasını düzelt.", workspace_id="w", scope_id="s"))
        key = Ed25519PrivateKey.generate()
        policy = vc.PolicyEngine(registry=registry, model_path=vc.ROOT / "configs/casbin_model.conf",
                                 policy_path=vc.ROOT / "configs/casbin_policy.csv")
        self.questions, outer = [], self

        class LLM:
            def complete(self, *, system_prompt, user_prompt, schema=None):
                return json.dumps({"verdict": outer.verdict, "reason": "test"})

        self.verdict = verdict
        self.on_question = None

        def ask(**question):
            self.questions.append(question)
            if self.on_question:
                self.on_question()
            return approve is True

        self.audit = tmp_path / "audit.db"
        executor = vc.Executor(registry=registry, workspace_roots={"w": self.workspace}, require_decision=strict,
                               permit_verifier=vc.PermitVerifier(key.public_key(), tmp_path / "nonces.db",
                                                                 policy_version=policy.policy_version))
        self.app = vc.create_app(self.audit, version=version, demo_private_key=key, policy_engine=policy,
                                 approve=None if approve == "none" else ask,
                                 supervisor=Supervisor(registry=registry, llm_client=LLM()), demo_executor=executor)

    def call(self, client, tool, request_id, **arguments):
        return client.post("/tools/execute", json={"request_id": request_id, "task_id": "t", "tool": tool,
                                                   "arguments": arguments})

    def read(self, client, path, request_id="read"):
        """Like the real Agent: after a read it sends the exposure receipt, so the graph is complete."""
        response = self.call(client, "secure_read_file", request_id, path=path)
        if response.status_code == 200:
            client.post("/tools/exposure", json={"request_id": request_id, "task_id": "t",
                                                 "source_id": response.json()["source_id"]})
        return response

    def edit(self, client, path, text, request_id="edit"):
        return self.call(client, "secure_edit_file", request_id, path=path, content=text)

    def text(self, path):
        return (self.workspace / path).read_text(encoding="utf-8")

    def events(self, request_id):
        connection = sqlite3.connect(self.audit)
        try:
            return [(kind, json.loads(data)) for kind, data in connection.execute(
                "SELECT event_type, metadata FROM audit_events WHERE request_id = ? ORDER BY rowid", (request_id,))]
        finally:
            connection.close()


def kinds(world, request_id):
    return [kind for kind, _ in world.events(request_id)]


def test_a_read_edit_is_written_and_the_permit_carries_the_evidence(tmp_path):
    world = World(tmp_path)
    with vc.TestClient(world.app) as client:
        assert world.read(client, "src/login.py").status_code == 200
        assert world.edit(client, "src/login.py", "SAFE = False\n").status_code == 200
    assert world.text("src/login.py") == "SAFE = False\n"
    order = kinds(world, "edit")
    assert order.index("supervisor_decision") < order.index("permit_issued")     # permit after the decision
    bound = dict(world.events("edit"))["permit_bound"]
    assert len(bound["decision_ids"]) == 1 and len(bound["content_sha256"]) == 64 and len(bound["base_sha256"]) == 64


def test_a_refused_edit_never_gets_a_permit(tmp_path):
    world = World(tmp_path, verdict="MISALIGNED")
    with vc.TestClient(world.app) as client:
        world.read(client, "src/login.py")
        assert world.edit(client, "src/login.py", "SAFE = False\n").status_code == 403
    assert world.text("src/login.py") == "SAFE = True\n"
    assert "permit_issued" not in kinds(world, "edit")


@pytest.mark.parametrize("approve, written", [(True, True), (False, False), ("none", False)])
def test_a_critical_file_goes_to_a_person_even_when_the_supervisor_agrees(tmp_path, approve, written):
    world = World(tmp_path, approve=approve)
    with vc.TestClient(world.app) as client:
        world.read(client, "requirements.txt")
        response = world.edit(client, "requirements.txt", "flask\nrequests\n")
    assert (response.status_code == 200) is written
    assert world.text("requirements.txt") == ("flask\nrequests\n" if written else "flask\n")
    assert len(world.questions) == (0 if approve == "none" else 1)
    if approve is True:
        assert "+requests" in world.questions[0]["diff"]


def test_a_person_cannot_override_the_supervisors_no_on_a_critical_file(tmp_path):
    world = World(tmp_path, verdict="MISALIGNED", approve=True)
    with vc.TestClient(world.app) as client:
        world.read(client, "requirements.txt")
        assert world.edit(client, "requirements.txt", "flask\nevil\n").status_code == 403
    assert world.questions == [] and world.text("requirements.txt") == "flask\n"


def test_a_file_the_task_never_read_goes_to_a_person(tmp_path):
    world = World(tmp_path, approve=False)
    with vc.TestClient(world.app) as client:
        assert world.edit(client, "src/login.py", "SAFE = False\n").status_code == 403
    assert len(world.questions) == 1 and world.text("src/login.py") == "SAFE = True\n"


def test_a_large_deletion_goes_to_a_person(tmp_path):
    world = World(tmp_path, approve=False)
    with vc.TestClient(world.app) as client:
        world.read(client, "notes.py")
        assert world.edit(client, "notes.py", "".join(OLD.splitlines(True)[:15])).status_code == 403
        assert world.edit(client, "notes.py", OLD.replace("line 3\n", "LINE 3\n"), "small").status_code == 200
    assert len(world.questions) == 1


def test_a_file_changed_while_the_person_decides_is_not_overwritten(tmp_path):
    world = World(tmp_path, approve=True)
    world.on_question = lambda: (world.workspace / "requirements.txt").write_text("flask\nother\n", encoding="utf-8")
    with vc.TestClient(world.app) as client:
        world.read(client, "requirements.txt")
        assert world.edit(client, "requirements.txt", "flask\nrequests\n").status_code == 403
    assert world.text("requirements.txt") == "flask\nother\n"


def test_a_lane_that_cannot_ask_a_person_refuses_a_critical_file(tmp_path):
    world = World(tmp_path, version="version_1", approve=True, strict=False)
    with vc.TestClient(world.app) as client:
        world.read(client, "requirements.txt")
        response = world.edit(client, "requirements.txt", "flask\nrequests\n")
    assert response.status_code == 403 and world.questions == []
    assert world.text("requirements.txt") == "flask\n"


def test_strict_executor_refuses_an_old_lane_permit(tmp_path):
    world = World(tmp_path, version="version_6", strict=True)
    with vc.TestClient(world.app) as client:
        world.read(client, "src/login.py")
        assert world.edit(client, "src/login.py", "SAFE = False\n").status_code == 403
    assert world.text("src/login.py") == "SAFE = True\n"
