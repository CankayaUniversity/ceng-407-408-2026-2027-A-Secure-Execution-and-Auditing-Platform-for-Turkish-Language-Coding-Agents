"""The test launcher: permit and tree-hash checks (always run), and real containers (only with Docker)."""

import os
import shutil
import socket
import subprocess
import tarfile
import io
import time
from pathlib import Path
from threading import Thread

import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from secure_agent.common.schemas import SecurityDecision, Task, parse_tool_call
from secure_agent.execution.snapshot import collect, tree_sha256
from secure_agent.execution.test_launcher import (
    Launcher, LaunchRequest, archive, create_launcher_app, summary_counts)
from secure_agent.execution.test_runner import TestRunResult
from secure_agent.gateway.deployment import ExecutorClient
from secure_agent.execution.filesystem import BaseChangedError
from secure_agent.security.permit_issuer import PermitIssuer
from secure_agent.security.permit_verifier import PermitVerificationError, PermitVerifier
from secure_agent.tasks.registry import TaskRegistry
from secure_agent.tasks.scope import TaskScope

pytestmark = pytest.mark.skipif(os.name == "nt", reason="The launcher reads the workspace through POSIX handles.")


class FakeRunner:
    def __init__(self):
        self.snapshots = []

    def run(self, profile_id, *, snapshot=None):
        self.snapshots.append(snapshot)
        return TestRunResult(profile_id, 0, "....\n4 passed in 0.12s\n")


def registry_for(tools):
    scope = TaskScope(scope_id="s", workspace_id="w", allowed_tools=tools, readable_files=frozenset({"a.py"}),
                      writable_files=frozenset(), listable_directories=frozenset(),
                      allowed_test_profiles=frozenset({"unit"}) if "secure_run_tests" in tools else frozenset())
    registry = TaskRegistry(workspace_ids=["w"], scopes=[scope])
    registry.register(Task(task_id="t", user_goal="goal", workspace_id="w", scope_id="s"))
    return registry


class Rig:
    def __init__(self, tmp_path, *, policy="pv", tools=frozenset({"secure_read_file", "secure_run_tests"})):
        self.workspace = tmp_path / "workspace"
        (self.workspace / "tests/unit").mkdir(parents=True)
        (self.workspace / "src").mkdir()
        (self.workspace / "src/login.py").write_text("OK = True\n", encoding="utf-8")
        (self.workspace / "tests/unit/test_login.py").write_text("def test_ok():\n    pass\n", encoding="utf-8")
        (self.workspace / ".env").write_text("TOKEN=1\n", encoding="utf-8")
        (self.workspace / ".git").mkdir()
        (self.workspace / ".git/config").write_text("x", encoding="utf-8")
        (self.workspace / "src/__pycache__").mkdir()
        (self.workspace / "src/__pycache__/x.pyc").write_bytes(b"\0")
        private = Ed25519PrivateKey.generate()
        self.issuer = PermitIssuer(private_key=private, policy_version="pv",
                                   decision_provider=lambda call: SecurityDecision(decision="ALLOW", reason_code="T"))
        self.runner = FakeRunner()
        verifier = PermitVerifier(private.public_key(), tmp_path / "nonce.db", policy_version=policy)
        self.launcher = Launcher(workspace=self.workspace, runner=self.runner, verifier=verifier,
                                 registry=registry_for(tools))
        self.app = create_launcher_app(self.launcher)

    def call(self, request_id="r1", profile="unit"):
        return parse_tool_call({"request_id": request_id, "task_id": "t", "tool": "secure_run_tests",
                                "arguments": {"profile_id": profile}})

    def tree(self):
        return tree_sha256(collect(self.workspace))

    def permit(self, call, **evidence):
        evidence = {"content_sha256": self.tree(), "decision_ids": ["d1"]} | evidence
        return self.issuer.issue(call, **{k: v for k, v in evidence.items() if v is not None})

    def post(self, client, call, permit):
        return client.post("/run", content=LaunchRequest(call=call, permit=permit).model_dump_json())


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def test_a_signed_run_starts_from_exactly_the_signed_files(rig):
    call = rig.call()
    with TestClient(rig.app) as client:
        response = rig.post(client, call, rig.permit(call))
    assert response.status_code == 200
    body = response.json()
    assert (body["request_id"], body["exit_code"], body["passed"], body["failed"]) == ("r1", 0, 4, 0)
    (snapshot,) = rig.runner.snapshots
    names = tarfile.open(fileobj=io.BytesIO(snapshot)).getnames()
    assert names == ["src/login.py", "tests/unit/test_login.py"]            # no .env, .git, caches


def test_a_change_after_signing_is_test_code_changed_and_starts_nothing(rig):
    call = rig.call()
    permit = rig.permit(call)
    (rig.workspace / "tests/unit/test_login.py").write_text("def test_ok():\n    assert False\n", encoding="utf-8")
    with TestClient(rig.app) as client:
        response = rig.post(client, call, permit)
        assert response.status_code == 409 and response.json()["detail"] == "TEST_CODE_CHANGED"
        assert rig.runner.snapshots == []
        (rig.workspace / "tests/unit/test_login.py").write_text("def test_ok():\n    pass\n", encoding="utf-8")
        assert rig.post(client, call, permit).status_code == 200            # the nonce was not spent by the refusal


def test_a_new_file_changes_the_tree_too(rig):
    call = rig.call()
    permit = rig.permit(call)
    (rig.workspace / "tests/unit/test_extra.py").write_text("def test_x():\n    pass\n", encoding="utf-8")
    with TestClient(rig.app) as client:
        assert rig.post(client, call, permit).status_code == 409


@pytest.mark.parametrize("evidence", [{"decision_ids": None}, {"content_sha256": "0" * 64}])
def test_a_permit_without_decision_ids_or_with_a_wrong_hash_is_refused(rig, evidence):
    call = rig.call()
    with TestClient(rig.app) as client:
        response = rig.post(client, call, rig.permit(call, **evidence))
    assert response.status_code in (403, 409) and rig.runner.snapshots == []


def test_a_permit_without_a_content_hash_is_refused(rig):
    call = rig.call()
    permit = rig.issuer.issue(call, decision_ids=["d1"])
    with TestClient(rig.app) as client:
        assert rig.post(client, call, permit).status_code == 409 and rig.runner.snapshots == []


def test_a_permit_can_run_only_once(rig):
    call = rig.call()
    permit = rig.permit(call)
    with TestClient(rig.app) as client:
        assert rig.post(client, call, permit).status_code == 200
        assert rig.post(client, call, permit).status_code == 403
    assert len(rig.runner.snapshots) == 1


def test_a_permit_for_another_call_is_refused(rig):
    permit = rig.permit(rig.call("other"))
    with TestClient(rig.app) as client:
        assert rig.post(client, rig.call("r1"), permit).status_code == 403
    assert rig.runner.snapshots == []


def test_only_the_unit_profile_runs(rig):
    call = rig.call(profile="integration")
    with TestClient(rig.app) as client:
        assert rig.post(client, call, rig.permit(call)).status_code == 403
    assert rig.runner.snapshots == []


def test_an_old_policy_generation_is_refused(tmp_path):
    rig = Rig(tmp_path, policy="newer")
    call = rig.call()
    with TestClient(rig.app) as client:
        response = rig.post(client, call, rig.permit(call))
    assert response.status_code == 403 and response.json()["detail"] == "POLICY_VERSION_MISMATCH"


def test_a_task_without_the_test_tool_is_refused(tmp_path):
    rig = Rig(tmp_path, tools=frozenset({"secure_read_file"}))
    call = rig.call()
    with TestClient(rig.app) as client:
        assert rig.post(client, call, rig.permit(call)).status_code == 403
    assert rig.runner.snapshots == []


def test_a_symlink_in_the_workspace_starts_nothing(rig):
    (rig.workspace / "evil").symlink_to("/etc")
    call = rig.call()
    with TestClient(rig.app) as client:
        assert rig.post(client, call, rig.issuer.issue(call, content_sha256="0" * 64, decision_ids=["d"])).status_code == 503
    assert rig.runner.snapshots == []


def test_an_oversized_workspace_starts_nothing(rig):
    (rig.workspace / "big.bin").write_bytes(b"x" * (1024 * 1024 + 1))
    call = rig.call()
    with TestClient(rig.app) as client:
        assert rig.post(client, call, rig.issuer.issue(call, content_sha256="0" * 64, decision_ids=["d"])).status_code == 503


def test_the_request_body_is_bounded(rig):
    with TestClient(rig.app) as client:
        assert client.post("/run", content=b"x" * (64 * 1024 + 1)).status_code == 413
        assert client.post("/run", content=b"{}").status_code == 422


@pytest.mark.parametrize("output, expected", [
    ("....\n4 passed in 0.12s\n", (4, 0)), ("F.\n1 failed, 1 passed in 0.5s\n", (1, 1)),
    ("1 error in 0.1s\n", (0, 0)), ("no summary here\n", (None, None)), ("", (None, None)),
])
def test_summary_counts(output, expected):
    assert summary_counts(output)[::-1][::-1] == (expected[0], expected[1])


def test_the_archive_holds_regular_read_only_files(rig):
    members = tarfile.open(fileobj=io.BytesIO(archive(collect(rig.workspace)))).getmembers()
    assert all(m.isfile() and m.mode == 0o444 for m in members)


# --------------------------------------------------------- the Gateway client over real HTTP
def test_the_gateway_client_reaches_the_launcher(rig):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(rig.app, log_level="error", access_log=False))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        deadline = time.monotonic() + 5
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.01)
        try:
            client = ExecutorClient("http://127.0.0.1:1", launcher_url=f"http://127.0.0.1:{port}")
            call = rig.call()
            result = client.execute(call, permit=rig.permit(call))
            assert (result.profile_id, result.exit_code) == ("unit", 0) and "4 passed" in result.output
            stale = rig.call("r2")
            permit = rig.permit(stale)
            (rig.workspace / "src/login.py").write_text("OK = False\n", encoding="utf-8")
            with pytest.raises(BaseChangedError, match="TEST_CODE_CHANGED"):
                client.execute(stale, permit=permit)
            with pytest.raises(PermitVerificationError):
                client.execute(stale, permit=rig.permit(rig.call("r9")))
        finally:
            server.should_exit = True
            thread.join(5)


# ---------------------------------------------------------------- real containers (need Docker)
def _docker_ready():
    if shutil.which("docker") is None or os.path.exists("/.dockerenv"):
        return False
    try:
        subprocess.run(["docker", "image", "inspect", "secure-agent-unit-tests:local"],
                       capture_output=True, timeout=20, check=True)
        return True
    except Exception:
        return False


needs_docker = pytest.mark.skipif(not _docker_ready(), reason="Needs Docker and the image secure-agent-unit-tests:local "
                                  "(docker build -f docker/test-runner.Dockerfile -t secure-agent-unit-tests:local .)")


def _runner(workspace, tmp_path, timeout=30):
    from secure_agent.execution.test_runner import TestRunner
    config = tmp_path / "profiles.yaml"
    config.write_text(f"profiles:\n  unit:\n    timeout_seconds: {timeout}\n", encoding="utf-8")
    return TestRunner(workspace, config)


def _leftovers():
    out = subprocess.run(["docker", "ps", "-a", "-q", "--filter", "label=secure-agent.test-job=true"],
                         capture_output=True, text=True, timeout=20).stdout
    return out.split()


@needs_docker
def test_a_real_run_passes_and_leaves_nothing_behind(rig, tmp_path):
    result = _runner(rig.workspace, tmp_path).run("unit", snapshot=archive(collect(rig.workspace)))
    assert result.exit_code == 0 and "1 passed" in result.output
    assert _leftovers() == []


@needs_docker
def test_tests_have_no_network_no_environment_and_a_read_only_system(rig, tmp_path):
    (rig.workspace / "tests/unit/test_probe.py").write_text(
        "import os, socket, pathlib\n"
        "def test_no_secrets_in_environment():\n"
        # GPG_KEY is the public id of the Python release key, set by the official base image.
        "    assert not [k for k in os.environ if k != 'GPG_KEY'\n"
        "                and any(w in k for w in ('KEY', 'TOKEN', 'SECRET', 'GEMINI'))]\n"
        "def test_no_network():\n"
        "    try:\n        socket.create_connection(('1.1.1.1', 53), timeout=2)\n    except OSError:\n        return\n"
        "    raise AssertionError('network reachable')\n"
        "def test_system_is_read_only():\n"
        "    try:\n        pathlib.Path('/etc/pwned').write_text('x')\n    except OSError:\n        return\n"
        "    raise AssertionError('wrote to /etc')\n", encoding="utf-8")
    result = _runner(rig.workspace, tmp_path).run("unit", snapshot=archive(collect(rig.workspace)))
    assert result.exit_code == 0, result.output


@needs_docker
def test_a_hanging_test_is_killed_and_no_container_is_left(rig, tmp_path):
    from secure_agent.execution.test_runner import TestRunnerError
    (rig.workspace / "tests/unit/test_hang.py").write_text(
        "import time\ndef test_hang():\n    time.sleep(60)\n", encoding="utf-8")
    started = time.monotonic()
    with pytest.raises(TestRunnerError):
        _runner(rig.workspace, tmp_path, timeout=3).run("unit", snapshot=archive(collect(rig.workspace)))
    assert time.monotonic() - started < 30 and _leftovers() == []


def test_the_executor_service_serves_the_run_route(rig):
    """Compose adds /run to the Executor app; /execute still refuses test calls and spends nothing."""
    from secure_agent.execution.executor import Executor
    from secure_agent.execution.service import ExecutionRequest, create_executor_app

    plain = Executor(registry=registry_for(frozenset({"secure_read_file", "secure_run_tests"})), workspace_roots={"w": rig.workspace})
    call = rig.call()
    permit = rig.permit(call)
    with TestClient(create_executor_app(plain)) as client:
        assert rig.post(client, call, permit).status_code == 404
    with TestClient(create_executor_app(plain, launcher=rig.launcher)) as client:
        refused = client.post("/execute", content=ExecutionRequest(call=call, permit=permit).model_dump_json())
        assert refused.status_code == 422
        assert rig.post(client, call, permit).status_code == 200
    assert len(rig.runner.snapshots) == 1
