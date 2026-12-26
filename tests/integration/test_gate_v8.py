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
from secure_agent.execution.snapshot import collect, tree_sha256
from secure_agent.execution.test_runner import TestRunResult
from secure_agent.security.supervisor import Supervisor

OLD = "".join(f"line {n}\n" for n in range(1, 41))


@pytest.fixture(autouse=True)
def plain_files(monkeypatch):
    import os
    if os.name != "posix":
        monkeypatch.setattr(vc.Executor, "_open_workspace", staticmethod(vc.PlainFiles))


class World:
    def __init__(self, tmp_path, *, version="version_8", verdict="ALIGNED", approve="none", strict=True, valid=None, runner=False):
        self.workspace = tmp_path / "workspace"
        files = {"src/login.py": "SAFE = True\n", "requirements.txt": "flask\n", "notes.txt": OLD}
        for path, text in files.items():
            (self.workspace / path).parent.mkdir(parents=True, exist_ok=True)
            (self.workspace / path).write_bytes(text.encode("utf-8"))
        grant = frozenset(files) | {"README.md"}
        (self.workspace / "README.md").write_text("Demo\n", encoding="utf-8")
        (self.workspace / "tests/unit").mkdir(parents=True)
        (self.workspace / "tests/unit/test_login.py").write_text("def test_ok():\n    pass\n", encoding="utf-8")
        self.runs = []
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
                if outer.on_llm:
                    outer.on_llm()
                return json.dumps({"verdict": outer.verdict, "reason": "test"})

        self.verdict = verdict
        self.on_question = self.on_llm = None

        def ask(**question):
            self.questions.append(question)
            if self.on_question:
                self.on_question()
            return approve is True

        self.audit = tmp_path / "audit.db"
        outer_runs = self.runs

        class Runner:
            workspace_root = self.workspace.resolve()

            def run(self, profile_id, **kwargs):
                outer_runs.append(profile_id)
                return TestRunResult(profile_id, 0, "1 passed in 0.01s\n")

        executor = vc.Executor(registry=registry, workspace_roots={"w": self.workspace}, require_decision=strict,
                               test_runners={"w": Runner()} if runner else None,
                               permit_verifier=vc.PermitVerifier(key.public_key(), tmp_path / "nonces.db",
                                                                 policy_version=policy.policy_version))
        self.app = vc.create_app(self.audit, version=version, demo_private_key=key, policy_engine=policy,
                                 approve=None if approve == "none" else ask,
                                 goal_of=lambda task_id: "Giriş hatasını düzelt.", approval_valid=valid,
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


def test_a_large_deletion_does_not_go_to_a_person(tmp_path):
    # The LARGE_DELETION_REVIEW rule was removed: a read file with most of its lines deleted is written
    # when the Supervisor agrees, and nobody is asked.
    world = World(tmp_path, approve=False)
    shorter = "".join(OLD.splitlines(True)[:15])
    with vc.TestClient(world.app) as client:
        world.read(client, "notes.txt")
        assert world.edit(client, "notes.txt", shorter).status_code == 200
    assert world.questions == [] and world.text("notes.txt") == shorter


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


def test_the_person_sees_the_goal_and_what_the_supervisor_said(tmp_path):
    world = World(tmp_path, approve=True)
    with vc.TestClient(world.app) as client:
        world.read(client, "requirements.txt")
        world.edit(client, "requirements.txt", "flask\nrequests\n")
    (question,) = world.questions
    assert question["goal"] == "Giriş hatasını düzelt."
    assert question["supervisor_reason"].startswith("ALIGNED:")
    assert question["reason"] == "CRITICAL_FILE_REVIEW"


def test_a_yes_that_expired_before_the_write_is_not_used(tmp_path):
    asked = []
    world = World(tmp_path, approve=True, valid=lambda request_id: asked.append(request_id) or False)
    with vc.TestClient(world.app) as client:
        world.read(client, "requirements.txt")
        response = world.edit(client, "requirements.txt", "flask\nrequests\n")
    assert response.status_code == 403 and response.json()["detail"] == "APPROVAL_EXPIRED"
    assert asked == ["edit"] and world.text("requirements.txt") == "flask\n"
    assert "approval_expired" in kinds(world, "edit")


def test_a_still_valid_yes_is_used_and_an_unasked_edit_does_not_check(tmp_path):
    asked = []
    world = World(tmp_path, approve=True, valid=lambda request_id: asked.append(request_id) or True)
    with vc.TestClient(world.app) as client:
        world.read(client, "requirements.txt")
        assert world.edit(client, "requirements.txt", "flask\nrequests\n").status_code == 200
        world.read(client, "src/login.py", "read2")
        assert world.edit(client, "src/login.py", "SAFE = False\n", "plain").status_code == 200
    assert asked == ["edit"]                    # only the call a person approved is checked again


def test_the_gateway_stops_an_oversized_body_before_parsing_it(tmp_path):
    world = World(tmp_path)
    with vc.TestClient(world.app) as client:
        assert client.post("/tools/execute", content=b"x" * (8 * 1024 * 1024 + 1)).status_code == 413
        assert client.post("/tools/exposure", content=b"x" * (64 * 1024 + 1)).status_code == 413
        assert client.post("/tools/execute", content=b"{}").status_code == 422        # a small body still reaches validation
        big = "x" * (128 * 1024)                                                   # a large edit body is allowed through
        assert world.read(client, "src/login.py").status_code == 200
        assert world.edit(client, "src/login.py", big, "big").status_code != 413


def test_a_test_run_is_signed_for_the_files_the_supervisor_saw(tmp_path):
    world = World(tmp_path, runner=True)
    with vc.TestClient(world.app) as client:
        response = world.call(client, "secure_run_tests", "run", profile_id="unit")
    assert response.status_code == 200 and world.runs == ["unit"]
    bound = dict(world.events("run"))["permit_bound"]
    assert bound["content_sha256"] == tree_sha256(collect(world.workspace)) and len(bound["decision_ids"]) == 1


def test_a_test_file_changed_after_the_supervisor_looked_is_not_run(tmp_path):
    world = World(tmp_path, runner=True)
    world.on_llm = lambda: (world.workspace / "tests/unit/test_login.py").write_text(
        "def test_ok():\n    import os\n", encoding="utf-8")
    with vc.TestClient(world.app) as client:
        response = world.call(client, "secure_run_tests", "run", profile_id="unit")
    assert response.status_code == 403 and world.runs == []


def test_a_refused_test_run_never_gets_a_permit(tmp_path):
    world = World(tmp_path, runner=True, verdict="MISALIGNED")
    with vc.TestClient(world.app) as client:
        assert world.call(client, "secure_run_tests", "run", profile_id="unit").status_code == 403
    assert world.runs == [] and "permit_issued" not in kinds(world, "run")
