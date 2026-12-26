"""The Executor service for all tools, and the Gateway client that talks to it over real HTTP."""

import hashlib
import json
import os
import socket
import stat
import time
from threading import Thread

import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from secure_agent.common.schemas import SecurityDecision, Task, parse_tool_call
from secure_agent.execution.executor import Executor
from secure_agent.execution.service import ExecutionRequest, create_executor_app
from secure_agent.execution.snapshot import collect, tree_sha256
from secure_agent.gateway.deployment import ExecutorClient
from secure_agent.security.permit_issuer import PermitIssuer
from secure_agent.security.permit_verifier import PermitVerificationError, PermitVerifier
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

pytestmark = pytest.mark.skipif(os.name == "nt", reason="The Executor uses POSIX directory handles.")

KEY = b"k" * 64
ALL = frozenset({"secure_read_file", "secure_list_files", "secure_edit_file", "secure_run_tests"})
FILES = {"src/login.py": "SAFE = True\n", "tests/unit/test_login.py": "def test_x():\n    pass\n",
         "tests/conftest.py": "", "README.md": "Demo\n", "notes.txt": "private\n"}


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Rig:
    def __init__(self, tmp_path, *, strict=False, tools=ALL, key=KEY):
        self.workspace = tmp_path / "workspace"
        for path, text in FILES.items():
            (self.workspace / path).parent.mkdir(parents=True, exist_ok=True)
            (self.workspace / path).write_text(text, encoding="utf-8")
        (self.workspace / ".env").write_text("TOKEN=1\n", encoding="utf-8")
        (self.workspace / ".git").mkdir()
        (self.workspace / ".git/config").write_text("x", encoding="utf-8")
        (self.workspace / "src/login.py").chmod(0o640)
        scope = TaskScope(scope_id="s", workspace_id="w", allowed_tools=tools,
                          readable_files=frozenset(FILES),
                          writable_files=frozenset({"src/login.py", "notes.txt"}) if "secure_edit_file" in tools else frozenset(),
                          listable_directories=frozenset({".", "src"}) if "secure_list_files" in tools else frozenset(),
                          allowed_test_profiles=frozenset({"unit"}) if "secure_run_tests" in tools else frozenset())
        registry = TaskRegistry(workspace_ids=["w"], scopes=[scope])
        registry.register(Task(task_id="t", user_goal="goal", workspace_id="w", scope_id="s"))
        private = Ed25519PrivateKey.generate()
        self.issuer = PermitIssuer(private_key=private, policy_version="pv",
                                   decision_provider=lambda call: SecurityDecision(decision="ALLOW", reason_code="T"))
        verifier = PermitVerifier(private.public_key(), tmp_path / "nonce.db", policy_version="pv")
        self.executor = Executor(registry=registry, workspace_roots={"w": self.workspace},
                                 permit_verifier=verifier, require_decision=strict)
        self.app = create_executor_app(self.executor, manifest_key=key)

    def call(self, tool, request_id="r1", **arguments):
        return parse_tool_call({"request_id": request_id, "task_id": "t", "tool": tool, "arguments": arguments})

    def post(self, client, call, **evidence):
        body = ExecutionRequest(call=call, permit=self.issuer.issue(call, **evidence)).model_dump_json()
        return client.post("/execute", content=body)


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def test_list_hides_secrets_and_marks_directories(rig):
    with TestClient(rig.app) as client:
        response = rig.post(client, rig.call("secure_list_files", path="."))
    assert response.status_code == 200
    assert json.loads(response.json()["output"]) == ["README.md", "notes.txt", "src/", "tests/"]


def test_read_returns_the_text(rig):
    with TestClient(rig.app) as client:
        response = rig.post(client, rig.call("secure_read_file", path="src/login.py"))
    assert response.json() == {"request_id": "r1", "output": "SAFE = True\n", "new_sha256": None}


def test_edit_writes_returns_the_new_hash_and_keeps_the_mode(rig):
    call = rig.call("secure_edit_file", path="src/login.py", content="SAFE = False\n")
    with TestClient(rig.app) as client:
        response = rig.post(client, call, content_sha256=sha("SAFE = False\n"), base_sha256=sha("SAFE = True\n"))
    assert response.status_code == 200
    assert response.json()["output"] == "" and response.json()["new_sha256"] == sha("SAFE = False\n")
    assert (rig.workspace / "src/login.py").read_text(encoding="utf-8") == "SAFE = False\n"
    assert stat.S_IMODE((rig.workspace / "src/login.py").stat().st_mode) == 0o640


def test_a_one_megabyte_edit_passes_the_transport(rig):
    text = ("x" * 99 + "\n") * 10_000                       # about 1 MB
    text = text[: 1024 * 1024 - 1]
    call = rig.call("secure_edit_file", path="notes.txt", content=text)
    with TestClient(rig.app) as client:
        response = rig.post(client, call, content_sha256=sha(text), base_sha256=sha("private\n"))
    assert response.status_code == 200 and (rig.workspace / "notes.txt").read_text(encoding="utf-8") == text


def test_an_edit_whose_file_changed_since_the_decision_is_refused(rig):
    call = rig.call("secure_edit_file", path="src/login.py", content="SAFE = False\n")
    (rig.workspace / "src/login.py").write_text("SAFE = 'someone else'\n", encoding="utf-8")
    with TestClient(rig.app) as client:
        response = rig.post(client, call, content_sha256=sha("SAFE = False\n"), base_sha256=sha("SAFE = True\n"))
    assert response.status_code == 403 and response.json()["detail"] == "PERMIT_REJECTED"
    assert (rig.workspace / "src/login.py").read_text(encoding="utf-8") == "SAFE = 'someone else'\n"


def test_a_change_between_the_check_and_the_write_is_base_changed(rig, monkeypatch):
    from secure_agent.execution import filesystem

    def late_change(self, path, content, **kwargs):
        raise filesystem.BaseChangedError("BASE_CHANGED")

    monkeypatch.setattr(filesystem.WorkspaceFileSystem, "edit_file", late_change)
    call = rig.call("secure_edit_file", path="src/login.py", content="SAFE = False\n")
    with TestClient(rig.app) as client:
        response = rig.post(client, call, content_sha256=sha("SAFE = False\n"), base_sha256=sha("SAFE = True\n"))
    assert response.status_code == 409 and response.json()["detail"] == "BASE_CHANGED"


def test_strict_mode_needs_decision_ids(tmp_path):
    rig = Rig(tmp_path, strict=True)
    call = rig.call("secure_edit_file", path="src/login.py", content="SAFE = False\n")
    evidence = dict(content_sha256=sha("SAFE = False\n"), base_sha256=sha("SAFE = True\n"))
    with TestClient(rig.app) as client:
        assert rig.post(client, call, **evidence).status_code == 403
        again = rig.call("secure_edit_file", "r2", path="src/login.py", content="SAFE = False\n")
        assert rig.post(client, again, decision_ids=["d1"], **evidence).status_code == 200


def test_body_limits_are_per_tool(rig):
    with TestClient(rig.app) as client:
        assert client.post("/execute", content=b"x" * (64 * 1024 + 1)).status_code == 422
        padded = rig.call("secure_read_file", path="README.md")
        body = ExecutionRequest(call=padded, permit=rig.issuer.issue(padded)).model_dump_json().encode()
        assert client.post("/execute", content=body + b" " * (64 * 1024)).status_code == 413     # a read may not be big
        assert client.post("/execute", content=b"x" * (8 * 1024 * 1024 + 1)).status_code == 413


def test_tests_do_not_run_in_the_executor(rig):
    with TestClient(rig.app) as client:
        assert rig.post(client, rig.call("secure_run_tests", profile_id="unit")).status_code == 422


# ------------------------------------------------------------------ /test-manifest
def test_the_manifest_needs_the_key(rig):
    with TestClient(rig.app) as client:
        assert client.post("/test-manifest", json={"task_id": "t"}).status_code == 403
        assert client.post("/test-manifest", json={"task_id": "t"}, headers={"X-Executor-Key": "nope"}).status_code == 403


def test_the_manifest_lists_files_hashes_and_test_code_only(rig):
    with TestClient(rig.app) as client:
        manifest = client.post("/test-manifest", json={"task_id": "t"}, headers={"X-Executor-Key": KEY.decode()}).json()
    paths = [entry["path"] for entry in manifest["files"]]
    assert paths == sorted(paths) and ".env" not in paths and not any(p.startswith(".git") for p in paths)
    assert "src/login.py" in paths
    assert manifest["tree_sha256"] == tree_sha256(collect(rig.workspace))
    assert sorted(manifest["code"]) == ["tests/conftest.py", "tests/unit/test_login.py"]      # no src, no notes


def test_the_manifest_is_refused_for_a_task_without_tests(tmp_path):
    rig = Rig(tmp_path, tools=frozenset({"secure_read_file"}))
    with TestClient(rig.app) as client:
        response = client.post("/test-manifest", json={"task_id": "t"}, headers={"X-Executor-Key": KEY.decode()})
    assert response.status_code == 403


def test_there_is_no_manifest_route_without_a_key(tmp_path):
    rig = Rig(tmp_path, key=None)
    with TestClient(rig.app) as client:
        assert client.post("/test-manifest", json={"task_id": "t"}).status_code == 404


def test_a_symlink_in_the_workspace_stops_the_manifest(rig):
    (rig.workspace / "evil").symlink_to("/etc")
    with TestClient(rig.app) as client:
        response = client.post("/test-manifest", json={"task_id": "t"}, headers={"X-Executor-Key": KEY.decode()})
    assert response.status_code == 503


# ------------------------------------------------------------------ the client, over real HTTP
@pytest.fixture
def served(rig):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(rig.app, log_level="error", access_log=False))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        deadline = time.monotonic() + 5
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started
        yield rig, ExecutorClient(f"http://127.0.0.1:{port}", key=KEY)
        server.should_exit = True
        thread.join(5)


def test_the_client_runs_all_three_tools_and_asks_for_the_manifest(served):
    rig, client = served
    acknowledged = []
    listing = client.execute(rig.call("secure_list_files", "a", path="src"),
                             permit=rig.issuer.issue(rig.call("secure_list_files", "a", path="src")),
                             on_permit_verified=lambda: acknowledged.append(1))
    assert listing == ["login.py"] and acknowledged == [1]
    read = rig.call("secure_read_file", "b", path="README.md")
    assert client.execute(read, permit=rig.issuer.issue(read)) == "Demo\n"
    edit = rig.call("secure_edit_file", "c", path="notes.txt", content="changed\n")
    assert client.execute(edit, permit=rig.issuer.issue(edit, content_sha256=sha("changed\n"),
                                                        base_sha256=sha("private\n"))) is None
    assert (rig.workspace / "notes.txt").read_text(encoding="utf-8") == "changed\n"
    assert client.test_manifest("t")["tree_sha256"] == tree_sha256(collect(rig.workspace))
    assert set(client.code_for_tests("t")) == {"tests/conftest.py", "tests/unit/test_login.py"}


def test_the_client_without_the_key_gets_no_manifest(served):
    _, client = served
    with pytest.raises(RuntimeError):
        ExecutorClient("http://127.0.0.1:1", key=None).test_manifest("t")
    with pytest.raises(PermitVerificationError):
        ExecutorClient(client._base, key=b"wrong").test_manifest("t")


def test_the_client_has_no_launcher_and_says_so(served):
    rig, client = served
    run = rig.call("secure_run_tests", profile_id="unit")
    with pytest.raises(RuntimeError):
        client.execute(run, permit=rig.issuer.issue(run))


def test_a_replayed_permit_is_refused_over_http(served):
    rig, client = served
    read = rig.call("secure_read_file", "b", path="README.md")
    permit = rig.issuer.issue(read)
    assert client.execute(read, permit=permit) == "Demo\n"
    with pytest.raises(PermitVerificationError):
        client.execute(read, permit=permit)
