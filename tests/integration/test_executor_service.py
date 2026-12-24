"""Check the internal permit boundary and the Gateway HTTP dispatch."""

import os
import socket
import time
from pathlib import Path
from threading import Thread

import pytest
import uvicorn
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient

from secure_agent.common.schemas import parse_tool_call
from secure_agent.execution.service import ExecutionRequest, create_compose_executor
from secure_agent.gateway.deployment import create_compose_gateway
from secure_agent.gateway.task_keys import task_key


ROOT = Path(__file__).resolve().parents[2]
TASK_SECRET = b"s" * 32
KEY_HEADER = {"X-Task-Key": task_key(TASK_SECRET, "task-demo-001")}
pytestmark = pytest.mark.skipif(
    os.name == "nt",
    reason="The executor HTTP demo uses POSIX filesystem primitives.",
)


@pytest.fixture
def signed_demo(tmp_path, monkeypatch, permit_material):
    key, issuer, _ = permit_material
    from secure_agent.security.policy_version import provision_demo_manifests
    from secure_agent.security.permit_issuer import PermitIssuer
    from secure_agent.common.schemas import SecurityDecision
    issuer_dir, verifier_dir = tmp_path / "issuer", tmp_path / "verifier"
    issuer_dir.mkdir()
    verifier_dir.mkdir()
    provision_demo_manifests(issuer_dir, verifier_dir, config_dir=ROOT / "configs")
    manifest_path = issuer_dir / "policy-manifest.json"
    from secure_agent.security.policy_version import PolicyManifest
    manifest = PolicyManifest.model_validate_json(manifest_path.read_bytes())
    issuer = PermitIssuer(private_key=key, policy_version=manifest.policy_version,
                          decision_provider=lambda call: SecurityDecision(decision="ALLOW", reason_code="TEST"))
    monkeypatch.setenv("POLICY_MANIFEST_FILE", str(manifest_path))
    monkeypatch.setenv("EXECUTOR_POLICY_MANIFEST_FILE", str(verifier_dir / "policy-manifest.json"))
    private_path = tmp_path / "private.pem"
    private_path.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
    )
    private_path.chmod(0o600)
    public_path = tmp_path / "public.pem"
    public_path.write_bytes(key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo,
    ))
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "README.md").write_text(
        "# Demo\nAPI_KEY=executor-synthetic-secret\n", encoding="utf-8",
    )
    monkeypatch.setenv("DEMO_PRIVATE_KEY_FILE", str(private_path))
    secret_path = tmp_path / "task_secret"
    secret_path.write_bytes(TASK_SECRET)
    monkeypatch.setenv("TASK_SECRET_FILE", str(secret_path))
    monkeypatch.setenv("DEMO_CONFIG_DIR", str(ROOT / "configs"))
    monkeypatch.setenv("EXECUTOR_PUBLIC_KEY_FILE", str(public_path))
    monkeypatch.setenv("EXECUTOR_WORKSPACE", str(workspace))
    monkeypatch.setenv("EXECUTOR_NONCE_DB", str(tmp_path / "executor-nonce.db"))
    monkeypatch.setenv("AUDIT_DB_PATH", str(tmp_path / "audit.db"))
    # The Gateway always asks Gemini; here a stand-in model agrees with the README read.
    from secure_agent.security import gemini_client

    class FakeGemini:
        def __init__(self, **kwargs):
            pass

        def complete(self, **kwargs):
            return '{"verdict": "ALIGNED", "reason": "README okuma görevin parçası."}'

        def close(self):
            pass

    monkeypatch.setattr(gemini_client, "GeminiClient", FakeGemini)
    call = parse_tool_call({
        "request_id": "readme-request",
        "task_id": "task-demo-001",
        "tool": "secure_read_file",
        "arguments": {"path": "README.md"},
    })
    return call, issuer


def test_executor_rejects_missing_and_replayed_permits(signed_demo):
    call, issuer = signed_demo
    unsigned = ExecutionRequest(call=call).model_dump_json()
    signed = ExecutionRequest(call=call, permit=issuer.issue(call)).model_dump_json()
    with TestClient(create_compose_executor()) as client:
        assert client.post("/execute", content=unsigned).status_code == 403
        assert client.post("/execute", content=signed).status_code == 200
    with TestClient(create_compose_executor()) as restarted:
        assert restarted.post("/execute", content=signed).status_code == 403


def test_old_activation_rejected_before_remote_read_or_nonce(tmp_path, signed_demo):
    from secure_agent.security.policy_version import provision_demo_manifests
    call, issuer = signed_demo
    signed = ExecutionRequest(call=call, permit=issuer.issue(call)).model_dump_json()
    provision_demo_manifests(tmp_path / "issuer", tmp_path / "verifier",
                             config_dir=ROOT / "configs", rotate=True)
    import sqlite3
    from unittest.mock import patch
    with TestClient(create_compose_executor()) as client:
        with patch("secure_agent.execution.filesystem.WorkspaceFileSystem.read_file",
                   side_effect=AssertionError("Old policy reached filesystem")):
            response = client.post("/execute", content=signed)
        assert response.status_code == 403
        assert response.json()["detail"] == "POLICY_VERSION_MISMATCH"
    with sqlite3.connect(tmp_path / "executor-nonce.db") as db:
        assert db.execute("SELECT count(*) FROM used_nonces").fetchone()[0] == 0


def test_assessment_cannot_be_relabelled_after_activation_change(signed_demo, monkeypatch):
    from secure_agent.security.policy_version import new_manifest
    from unittest.mock import Mock
    call, _ = signed_demo
    app = create_compose_gateway()
    with TestClient(app) as gateway:
        orchestrator = app.state.orchestrator
        evaluate = orchestrator.evaluate
        execution = Mock()
        app.state.demo_executor = execution

        def change_after_assessment(candidate):
            result = evaluate(candidate)
            # Fault injection only: production policy has no hot-reload API.
            orchestrator.policy._manifest = new_manifest(orchestrator.policy._manifest.fingerprint)
            return result

        monkeypatch.setattr(orchestrator, "evaluate", change_after_assessment)
        response = gateway.post("/tools/execute", json=call.model_dump(mode="json"), headers=KEY_HEADER)
        assert response.status_code == 403
        execution.execute.assert_not_called()


def test_gateway_audits_remote_policy_mismatch(tmp_path, signed_demo, monkeypatch):
    """A stale Gateway cannot execute against a newly activated consumer."""
    from secure_agent.security.policy_version import provision_demo_manifests
    from secure_agent.audit.repository import AuditRepository
    call, _ = signed_demo
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        monkeypatch.setenv("EXECUTOR_URL", f"http://127.0.0.1:{port}")
        stale_gateway = create_compose_gateway()
        # Simulate mismatched rollout; a real rollout must stop both services.
        provision_demo_manifests(tmp_path / "issuer", tmp_path / "verifier",
                                 config_dir=ROOT / "configs", rotate=True)
        server = uvicorn.Server(uvicorn.Config(create_compose_executor(),
                                log_level="error", access_log=False))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started
            with TestClient(stale_gateway) as gateway:
                response = gateway.post("/tools/execute", json=call.model_dump(mode="json"), headers=KEY_HEADER)
            assert response.status_code == 403
            events = AuditRepository(tmp_path / "audit.db").get_by_request_id(call.request_id)
            rejected = [event for event in events if event.event_type == "permit_verification"]
            assert len(rejected) == 1
            assert rejected[0].metadata["reason_code"] == "POLICY_VERSION_MISMATCH"
            assert rejected[0].metadata["outcome"] == "rejected"
            assert not any(event.event_type == "tool_result" for event in events)
        finally:
            server.should_exit = True
            thread.join(timeout=5)
        assert not thread.is_alive()


def test_gateway_protects_result_from_http_executor(signed_demo, monkeypatch, caplog):
    call, _ = signed_demo
    executor = create_compose_executor()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        monkeypatch.setenv("EXECUTOR_URL", f"http://127.0.0.1:{port}")
        server = uvicorn.Server(uvicorn.Config(
            executor, log_level="error", access_log=False,
        ))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started, "Executor HTTP service did not start."
            with TestClient(create_compose_gateway()) as gateway:
                response = gateway.post("/tools/execute", json=call.model_dump(mode="json"), headers=KEY_HEADER)
            assert response.status_code == 200
            result = response.json()
            assert result["status"] == "success"
            assert result["request_id"] == call.request_id
            assert "API_KEY=[REDACTED]" in result["output"]
            assert "executor-synthetic-secret" not in response.text
            assert "executor-synthetic-secret" not in caplog.text
        finally:
            server.should_exit = True
            thread.join(timeout=5)
        assert not thread.is_alive()
