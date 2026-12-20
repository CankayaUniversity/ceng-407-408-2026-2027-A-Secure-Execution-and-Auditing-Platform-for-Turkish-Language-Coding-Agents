"""Compose bootstrap for the signed, read-only README demo."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI
from pydantic import ValidationError

from secure_agent.common.schemas import (
    EditFileToolCall,
    ListFilesToolCall,
    NonEmptyText,
    Permit,
    ReadFileToolCall,
    RunTestsToolCall,
    ToolCall,
    parse_tool_call,
)
from secure_agent.common.schemas import ContractModel
from secure_agent.execution.filesystem import BaseChangedError
from secure_agent.execution.test_runner import TestRunResult
from secure_agent.execution.service import (
    MAX_EXECUTION_RESPONSE_BYTES,
    ExecutionRequest,
    ExecutionResponse,
    ManifestRequest,
)
from secure_agent.gateway.main import create_app
from secure_agent.gateway.task_keys import load_secret
from secure_agent.security.permit_issuer import load_ed25519_private_key
from secure_agent.security.permit_verifier import PermitVerificationError, PolicyVersionMismatch
from secure_agent.security.policy_engine import PolicyEngine
from secure_agent.security.supervisor import Supervisor, SupervisorDecision
from secure_agent.security.critical_files import CriticalFiles
from secure_agent.tasks.loader import registry_from_environment


class TestLaunchResponse(ContractModel):
    __test__ = False
    request_id: NonEmptyText
    profile_id: NonEmptyText
    exit_code: int
    output: str
    passed: int | None = None
    failed: int | None = None


# Seconds the Gateway waits, by tool. An edit is never repeated after a timeout: it may have been written.
TIMEOUTS = {"secure_read_file": 5, "secure_list_files": 5, "secure_edit_file": 15, "secure_run_tests": 45}
MANIFEST_TIMEOUT = 20


class ExecutorClient:
    """Forward a signed call to the internal executor (read, list, edit) or the test launcher (tests).

    One request per call, no retries. The Executor holds the workspace; only the test launcher starts
    containers. The manifest of a test run comes from the Executor, over the same internal network.
    """

    def __init__(self, url: str, *, launcher_url: str | None = None, key: bytes | None = None) -> None:
        self._base = url.rstrip("/")
        self._launcher = launcher_url.rstrip("/") if launcher_url else None
        self._key = key

    # ----------------------------------------------------------------- the call itself
    def execute(
        self,
        payload: object,
        *,
        permit: object = None,
        on_permit_verified: Callable[[], None] | None = None,
    ) -> str | list[str] | TestRunResult | None:
        if permit is None:
            raise PermitVerificationError("Execution requires a signed permit.")
        call = parse_tool_call(payload)
        request = ExecutionRequest(call=call, permit=Permit.model_validate(permit))
        timeout = TIMEOUTS[call.tool]
        if isinstance(call, RunTestsToolCall):
            if self._launcher is None:
                raise RuntimeError("No test launcher is configured.")
            body = self._post(f"{self._launcher}/run", request.model_dump_json().encode("utf-8"), timeout,
                              limit=MAX_EXECUTION_RESPONSE_BYTES)
            try:
                result = TestLaunchResponse.model_validate_json(body)
            except ValidationError:
                raise RuntimeError("Test launcher transport failed.") from None
            if result.request_id != call.request_id:
                raise RuntimeError("Test launcher returned a mismatched request ID.")
            if on_permit_verified is not None:
                on_permit_verified()
            return TestRunResult(result.profile_id, result.exit_code, result.output)
        body = self._post(f"{self._base}/execute", request.model_dump_json().encode("utf-8"), timeout,
                          limit=MAX_EXECUTION_RESPONSE_BYTES)
        try:
            result = ExecutionResponse.model_validate_json(body)
        except ValidationError:
            raise RuntimeError("Executor transport failed.") from None
        if result.request_id != call.request_id:
            raise RuntimeError("Executor returned a mismatched request ID.")
        # Remote verification is acknowledged after the operation completes.
        if on_permit_verified is not None:
            on_permit_verified()
        if isinstance(call, ListFilesToolCall):
            try:
                names = json.loads(result.output)
            except ValueError:
                raise RuntimeError("Executor returned an invalid listing.") from None
            if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
                raise RuntimeError("Executor returned an invalid listing.")
            return names
        if isinstance(call, EditFileToolCall):
            return None
        return result.output

    # ---------------------------------------------------------------- what a test run starts from
    def test_manifest(self, task_id: str) -> dict:
        """Files, tree hash and test code, from the Executor. Needs the shared key."""
        if self._key is None:
            raise RuntimeError("No executor key is configured.")
        body = self._post(f"{self._base}/test-manifest", ManifestRequest(task_id=task_id).model_dump_json().encode(),
                          MANIFEST_TIMEOUT, limit=MAX_EXECUTION_RESPONSE_BYTES,
                          headers={"X-Executor-Key": self._key.decode("utf-8")})
        try:
            manifest = json.loads(body)
        except ValueError:
            raise RuntimeError("Executor transport failed.") from None
        if (not isinstance(manifest, dict) or not isinstance(manifest.get("tree_sha256"), str)
                or not isinstance(manifest.get("code"), dict)):
            raise RuntimeError("Executor returned an invalid manifest.")
        return manifest

    def code_for_tests(self, task_id: str) -> dict[str, str]:
        return self.test_manifest(task_id)["code"]

    # --------------------------------------------------------------------------- transport
    @staticmethod
    def _post(url: str, content: bytes, timeout: float, *, limit: int, headers: dict[str, str] | None = None) -> bytes:
        try:
            with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
                with client.stream("POST", url, content=content,
                                   headers={"Content-Type": "application/json", **(headers or {})}) as response:
                    if response.status_code in (403, 409):
                        # Only these closed protocol codes are propagated to audit.
                        body = bytearray()
                        for chunk in response.iter_bytes(chunk_size=4096):
                            if len(body) + len(chunk) > 4096:
                                break
                            body.extend(chunk)
                        try:
                            detail = json.loads(body).get("detail")
                        except (ValueError, AttributeError):
                            detail = None
                        if response.status_code == 409 and detail in ("BASE_CHANGED", "TEST_CODE_CHANGED"):
                            raise BaseChangedError(detail)
                        if detail == "POLICY_VERSION_MISMATCH":
                            raise PolicyVersionMismatch("Remote policy version mismatch.")
                        raise PermitVerificationError("Executor authorization denied.")
                    response.raise_for_status()
                    body = bytearray()
                    for chunk in response.iter_bytes(chunk_size=64 * 1024):
                        if len(body) + len(chunk) > limit:
                            raise RuntimeError("Executor response is too large.")
                        body.extend(chunk)
                    return bytes(body)
        except httpx.HTTPError:
            raise RuntimeError("Executor transport failed.") from None


# The first version of the client could only read.
ReadOnlyExecutorClient = ExecutorClient


class ReadmeDemoSupervisor:
    """Match the fixed demo operation without a model-provider dependency."""

    def evaluate(self, *, task_id: str, tool_call: ToolCall) -> SupervisorDecision:
        if (
            task_id == tool_call.task_id == "task-demo-001"
            and isinstance(tool_call, ReadFileToolCall)
            and tool_call.arguments.path == "README.md"
        ):
            return SupervisorDecision(
                verdict="ALIGNED",
                reason="The fixed demo task reads README.md.",
                reason_code="SUPERVISOR_ALIGNED",
            )
        return SupervisorDecision(
            verdict="MISALIGNED",
            reason="The operation falls outside the fixed demo task.",
            reason_code="SUPERVISOR_MISALIGNED",
        )


def _load_key(path: str) -> bytes | None:
    """The shared Gateway/Executor key for /test-manifest; None when keygen wrote none."""
    file = Path(path)
    return file.read_bytes().strip() or None if file.is_file() else None


def create_compose_gateway() -> FastAPI:
    """Enable the Gateway demo using a private signing key and remote executor."""
    provider = os.environ.get("SUPERVISOR_PROVIDER", "fixture")
    if provider not in {"fixture", "gemini"}:
        raise ValueError("SUPERVISOR_PROVIDER must be fixture or gemini.")
    registry = registry_from_environment()
    config_dir = Path(os.environ.get("DEMO_CONFIG_DIR", "/app/configs"))
    policy = PolicyEngine(
        registry=registry,
        model_path=config_dir / "casbin_model.conf",
        policy_path=config_dir / "casbin_policy.csv",
        critical_files=CriticalFiles.from_file(config_dir / "critical_files.yaml"),
        manifest_path=os.environ.get("POLICY_MANIFEST_FILE", "/app/issuer/policy-manifest.json"),
    )
    key = load_ed25519_private_key(os.environ.get(
        "DEMO_PRIVATE_KEY_FILE", "/app/issuer/private.pem",
    ))
    # Every request must carry its task's key; keygen writes the secret.
    task_secret = load_secret(os.environ.get("TASK_SECRET_FILE", "/app/issuer/task_secret"))
    client = None
    supervisor = ReadmeDemoSupervisor()
    if provider == "gemini":
        from secure_agent.security.gemini_client import DEFAULT_MODEL, GeminiClient

        client = GeminiClient(model=os.environ.get("GEMINI_MODEL", DEFAULT_MODEL),
                              env_file=os.environ.get("GEMINI_ENV_FILE"))
        # version_8: a "no" is asked twice; a split goes to a person (see Supervisor.second_opinion).
        supervisor = Supervisor(registry=registry, llm_client=client,
                                second_opinion=os.environ.get("GATEWAY_VERSION") == "version_8")
    # Optional: GATEWAY_VERSION=version_4 selects a lane order (see gateway/versions.py).
    version = os.environ.get("GATEWAY_VERSION") or None
    approve = approval_valid = goal_of = None
    if version is not None:
        from secure_agent.gateway.approval import ApprovalStore

        store = ApprovalStore(os.environ.get("APPROVALS_DB", "data/approvals.db"),
                              timeout=float(os.environ.get("APPROVAL_TIMEOUT_SECONDS", "120")))
        approve, approval_valid = store.ask, store.still_valid
        goal_of = lambda task_id: registry.get(task_id).user_goal
        if provider == "fixture":      # lanes with a Supervisor step need one that knows the whole question
            from secure_agent.gateway.demo_supervisor import ScriptedDemoSupervisor

            supervisor = ScriptedDemoSupervisor(
                registry, edit_verdict=os.environ.get("DEMO_EDIT_VERDICT", "ALIGNED"))
    app = create_app(
        version=version,
        approve=approve,
        goal_of=goal_of,
        approval_valid=approval_valid,
        policy_engine=policy,
        supervisor=supervisor,
        demo_executor=ExecutorClient(
            os.environ.get("EXECUTOR_URL", "http://executor:8001"),
            launcher_url=os.environ.get("TEST_LAUNCHER_URL") or None,
            key=_load_key(os.environ.get("EXECUTOR_KEY_FILE", "/app/issuer/executor_key")),
        ),
        demo_private_key=key,
        task_secret=task_secret,
    )
    if client is not None:
        original_lifespan = app.router.lifespan_context

        @asynccontextmanager
        async def lifespan(application):
            try:
                async with original_lifespan(application):
                    yield
            finally:
                client.close()

        app.router.lifespan_context = lifespan
    return app
