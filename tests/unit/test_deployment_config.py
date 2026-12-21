"""Provider selection must be explicit and preserve fail-closed startup."""

from unittest.mock import Mock

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from secure_agent.gateway import deployment
from secure_agent.security import gemini_client


def configure_factory(monkeypatch):
    captured = {}
    monkeypatch.setattr(deployment, "PolicyEngine", lambda **kwargs: object())
    monkeypatch.setattr(deployment, "CriticalFiles", type("C", (), {"from_file": staticmethod(lambda path: object())}))
    monkeypatch.setattr(deployment, "load_ed25519_private_key", lambda path: object())
    monkeypatch.setattr(deployment, "load_secret", lambda path: b"s" * 32)

    def create_app(**kwargs):
        captured.update(kwargs)
        return FastAPI()

    monkeypatch.setattr(deployment, "create_app", create_app)
    return captured


def test_fixture_startup_does_not_construct_a_network_provider(monkeypatch):
    captured = configure_factory(monkeypatch)
    monkeypatch.delenv("SUPERVISOR_PROVIDER", raising=False)
    client = Mock(side_effect=AssertionError("Unexpected live provider"))
    monkeypatch.setattr(gemini_client, "GeminiClient", client)
    with TestClient(deployment.create_compose_gateway()):
        assert isinstance(captured["supervisor"], deployment.ReadmeDemoSupervisor)
    client.assert_not_called()


def test_gemini_uses_registered_task_and_closes_on_shutdown(monkeypatch):
    captured = configure_factory(monkeypatch)
    monkeypatch.setenv("SUPERVISOR_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-test")
    monkeypatch.setenv("GEMINI_ENV_FILE", "/run/secrets/test.env")
    client = Mock()
    client.complete.return_value = '{"verdict":"ALIGNED","reason":"Relevant read."}'
    factory = Mock(return_value=client)
    monkeypatch.setattr(gemini_client, "GeminiClient", factory)
    with TestClient(deployment.create_compose_gateway()):
        result = captured["supervisor"].evaluate(task_id="task-demo-001", tool_call={
            "request_id": "provider-check", "task_id": "task-demo-001",
            "tool": "secure_read_file", "arguments": {"path": "README.md"},
        })
        assert result.verdict == "ALIGNED"
        client.close.assert_not_called()
    factory.assert_called_once_with(model="gemini-test", env_file="/run/secrets/test.env")
    client.close.assert_called_once_with()


def test_missing_gemini_key_fails_startup(tmp_path, monkeypatch):
    configure_factory(monkeypatch)
    monkeypatch.setenv("SUPERVISOR_PROVIDER", "gemini")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_ENV_FILE", str(tmp_path / "missing.env"))
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        deployment.create_compose_gateway()


def test_unknown_provider_cannot_fall_back_to_fixture(monkeypatch):
    monkeypatch.setenv("SUPERVISOR_PROVIDER", "unknown")
    with pytest.raises(ValueError, match="SUPERVISOR_PROVIDER"):
        deployment.create_compose_gateway()


# ------------------------------------------------------------------ compose wiring (WP4/WP5)
def _compose():
    from pathlib import Path
    import yaml
    return yaml.safe_load((Path(__file__).resolve().parents[2] / "docker-compose.yml").read_text(encoding="utf-8"))


def _mounts(service):
    return [v for v in service.get("volumes", [])]


def test_only_the_test_launcher_reaches_docker_and_only_through_the_proxy():
    services = _compose()["services"]
    for name, service in services.items():
        has_socket = any("docker.sock" in str(v) for v in _mounts(service))
        assert has_socket == (name == "docker-proxy"), name
    assert services["docker-proxy"]["environment"]["EXEC"] == "0"
    assert services["docker-proxy"]["environment"]["VOLUMES"] == "0"
    assert services["test-launcher"]["environment"]["DOCKER_HOST"].startswith("tcp://docker-proxy")
    assert "agent_gateway" not in services["test-launcher"]["networks"]


def test_the_workspace_is_written_by_the_executor_alone():
    services = _compose()["services"]
    mounts = {name: [m for m in _mounts(s) if "executor_workspace" in str(m)] for name, s in services.items()}
    assert mounts["executor"] == ["executor_workspace:/workspace"]
    assert mounts["test-launcher"] == ["executor_workspace:/workspace:ro"]
    assert not mounts["agent"] and not mounts["gateway"]
    assert services["executor"]["environment"]["EXECUTOR_REQUIRE_DECISION"] == "1"


def test_the_networks_keep_the_agent_away_from_the_launcher_and_docker():
    compose = _compose()
    networks = {name: set(service.get("networks", [])) for name, service in compose["services"].items()}
    assert "launcher_internal" in networks["gateway"] and "launcher_internal" not in networks["agent"]
    assert "executor_internal" not in networks["agent"] and "docker_control" not in networks["gateway"]
    for name in ("launcher_internal", "docker_control", "executor_internal"):
        assert compose["networks"][name]["internal"] is True


def test_task_files_are_mounted_read_only_where_they_are_read():
    services = _compose()["services"]
    switch = services["gateway"]["environment"]["TASKS_FILE"]
    # keygen writes the policy manifest, which covers the task file.
    for name in ("keygen", "gateway", "executor", "test-launcher"):
        assert services[name]["environment"]["TASKS_FILE"] == switch, name
        assert any(str(m).endswith(":/app/configs/tasks.yaml:ro") for m in _mounts(services[name])), name


def test_the_lane_can_be_selected_from_the_host_and_is_off_by_default():
    assert _compose()["services"]["gateway"]["environment"]["GATEWAY_VERSION"] == "${GATEWAY_VERSION:-}"


def test_images_agree_on_the_owner_of_shared_volumes():
    """An empty volume takes the owner of the first image directory it is mounted on."""
    from pathlib import Path
    docker = Path(__file__).resolve().parents[2] / "docker"
    launcher = (docker / "test-launcher.Dockerfile").read_text(encoding="utf-8")
    executor = (docker / "executor.Dockerfile").read_text(encoding="utf-8")
    assert "chown 10001:10001 /app/verifier" in launcher and "chown 10001:10001 /app/verifier" in executor
    assert "chown 10002:10002 /workspace" in launcher and "--uid 10002" in executor


def test_the_behaviour_gate_root_is_read_only():
    gate = _compose()["services"]["gateway"]
    assert gate["read_only"] is True
    assert any(str(m).startswith("audit_data:/app/data") for m in _mounts(gate))


def test_the_launcher_passes_the_test_runtime_through():
    launcher = _compose()["services"]["test-launcher"]
    assert launcher["environment"]["TEST_CONTAINER_RUNTIME"] == "${TEST_CONTAINER_RUNTIME:-}"


def test_the_test_image_is_built_outside_compose():
    """secure-agent-unit-tests:local comes from `docker build`, not from a Compose service."""
    services = _compose()["services"]
    assert "test-image" not in services
    assert "test-image" not in (services["test-launcher"].get("depends_on") or {})
