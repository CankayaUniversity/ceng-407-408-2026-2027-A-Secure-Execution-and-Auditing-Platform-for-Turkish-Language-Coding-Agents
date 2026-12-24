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


def test_the_fixture_supervisor_can_no_longer_be_chosen(monkeypatch):
    configure_factory(monkeypatch)
    monkeypatch.setenv("SUPERVISOR_PROVIDER", "fixture")
    client = Mock(side_effect=AssertionError("must stop before building a client"))
    monkeypatch.setattr(gemini_client, "GeminiClient", client)
    with pytest.raises(ValueError, match="SUPERVISOR_PROVIDER must be gemini"):
        deployment.create_compose_gateway()
    client.assert_not_called()


@pytest.mark.parametrize("version", ["", "version_8"])
def test_gemini_is_the_supervisor_by_default_in_every_lane(monkeypatch, version):
    captured = configure_factory(monkeypatch)
    monkeypatch.delenv("SUPERVISOR_PROVIDER", raising=False)
    monkeypatch.setenv("GATEWAY_VERSION", version)
    monkeypatch.setattr(gemini_client, "GeminiClient", Mock(return_value=Mock()))
    with TestClient(deployment.create_compose_gateway()):
        supervisor = captured["supervisor"]
        assert isinstance(supervisor, deployment.Supervisor)
        assert supervisor._second_opinion is (version == "version_8")


def test_gemini_uses_registered_task_and_closes_on_shutdown(monkeypatch):
    captured = configure_factory(monkeypatch)
    monkeypatch.delenv("SUPERVISOR_PROVIDER", raising=False)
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
    monkeypatch.delenv("SUPERVISOR_PROVIDER", raising=False)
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


def test_only_the_executor_holds_the_docker_socket():
    services = _compose()["services"]
    assert "test-launcher" not in services and "docker-proxy" not in services
    for name, service in services.items():
        has_socket = any("docker.sock" in str(v) for v in _mounts(service))
        assert has_socket == (name == "executor"), name


def test_the_workspace_is_written_by_the_executor_alone():
    services = _compose()["services"]
    mounts = {name: [m for m in _mounts(s) if "executor_workspace" in str(m)] for name, s in services.items()}
    assert mounts["executor"] == ["executor_workspace:/workspace"]
    assert not mounts["agent"] and not mounts["gateway"]
    assert services["executor"]["environment"]["EXECUTOR_REQUIRE_DECISION"] == "1"


def test_the_networks_keep_the_agent_away_from_the_executor():
    compose = _compose()
    networks = {name: set(service.get("networks", [])) for name, service in compose["services"].items()}
    assert "executor_internal" in networks["gateway"] and "executor_internal" not in networks["agent"]
    assert networks["executor"] == {"executor_internal"}
    assert compose["networks"]["executor_internal"]["internal"] is True
    assert compose["services"]["gateway"]["environment"]["TEST_LAUNCHER_URL"] == "http://executor:8001"


def test_task_files_are_mounted_read_only_where_they_are_read():
    services = _compose()["services"]
    switch = services["gateway"]["environment"]["TASKS_FILE"]
    # keygen writes the policy manifest, which covers the task file.
    for name in ("keygen", "gateway", "executor"):
        assert services[name]["environment"]["TASKS_FILE"] == switch, name
        assert any(str(m).endswith(":/app/configs/tasks.yaml:ro") for m in _mounts(services[name])), name


def test_only_the_gateway_and_the_agent_get_the_model_key():
    compose = _compose()
    assert compose["secrets"]["gemini_configuration"]["file"] == "${GEMINI_ENV_FILE:-.env}"
    for name, service in compose["services"].items():
        assert bool(service.get("secrets")) == (name in ("gateway", "agent")), name
    assert compose["services"]["gateway"]["environment"]["GEMINI_ENV_FILE"] == "/run/secrets/gemini.env"
    agent = compose["services"]["agent"]
    assert agent["environment"]["LLM_ENV_FILE"] == "/run/secrets/llm.env"
    assert "mock" not in agent["command"]                 # the agent always asks a real model


def test_the_lane_can_be_selected_from_the_host_and_is_off_by_default():
    assert _compose()["services"]["gateway"]["environment"]["GATEWAY_VERSION"] == "${GATEWAY_VERSION:-}"


def test_images_agree_on_the_owner_of_shared_volumes():
    """An empty volume takes the owner of the first image directory it is mounted on."""
    from pathlib import Path
    executor = (Path(__file__).resolve().parents[2] / "docker/executor.Dockerfile").read_text(encoding="utf-8")
    assert "chown 10001:10001 /app/verifier" in executor and "--uid 10002" in executor


def test_the_behaviour_gate_root_is_read_only():
    gate = _compose()["services"]["gateway"]
    assert gate["read_only"] is True
    assert any(str(m).startswith("audit_data:/app/data") for m in _mounts(gate))


def test_the_executor_passes_the_test_runtime_through():
    executor = _compose()["services"]["executor"]
    assert executor["environment"]["TEST_CONTAINER_RUNTIME"] == "${TEST_CONTAINER_RUNTIME:-}"


def test_the_test_image_is_built_outside_compose():
    """secure-agent-unit-tests:local comes from `docker build`, not from a Compose service."""
    services = _compose()["services"]
    assert "test-image" not in services
    assert "test-image" not in (services["executor"].get("depends_on") or {})
