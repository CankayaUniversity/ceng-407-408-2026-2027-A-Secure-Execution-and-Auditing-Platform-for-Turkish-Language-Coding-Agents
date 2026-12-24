"""Internal HTTP entry point for the permit-gated README executor."""

from __future__ import annotations

import hmac
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi import FastAPI, HTTPException, Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from secure_agent.common.schemas import (
    ContractModel,
    EditFileToolCall,
    NonEmptyText,
    Permit,
    ToolCall,
)
from secure_agent.execution.executor import ExecutionDenied, Executor
from secure_agent.execution.filesystem import BaseChangedError
from secure_agent.execution.snapshot import SnapshotError
from secure_agent.execution.test_launcher import Launcher, add_run_route
from secure_agent.execution.test_runner import TestRunner
from secure_agent.security.permit_verifier import PermitVerifier
from secure_agent.security.permit_verifier import PolicyVersionMismatch
from secure_agent.tasks.loader import registry_from_environment
from secure_agent.tasks.registry import RegistryError


MAX_EXECUTION_REQUEST_BYTES = 64 * 1024          # read, list, test
# An edit may carry a 1 MiB file; JSON can expand it up to six times.
MAX_EDIT_REQUEST_BYTES = 8 * 1024 * 1024
MAX_MANIFEST_REQUEST_BYTES = 4 * 1024
# A 1 MiB file can expand to six bytes per byte when escaped as JSON.
MAX_EXECUTION_RESPONSE_BYTES = 7 * 1024 * 1024


class ExecutionRequest(ContractModel):
    call: ToolCall
    permit: Permit | None = None


class ExecutionResponse(ContractModel):
    """read: the text. list: a JSON array of names. edit: "" and the hash of the new text."""

    request_id: NonEmptyText
    output: str
    new_sha256: str | None = None


class ManifestRequest(ContractModel):
    task_id: NonEmptyText


async def _read_body(request: Request, limit: int) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(413, "Executor request is too large.")
        body.extend(chunk)
    return bytes(body)


def create_executor_app(executor: Executor, *, manifest_key: bytes | None = None,
                        launcher: Launcher | None = None) -> FastAPI:
    """Dispatch every tool through Executor.execute, including its permit check.

    manifest_key switches on POST /test-manifest, which the Gateway calls with that key in the
    X-Executor-Key header. Without a key the route does not exist. launcher switches on POST /run, the only
    route that starts a test container (test_launcher.py). Errors that leave this service
    are only: Execution failed., BASE_CHANGED, PERMIT_REJECTED, POLICY_VERSION_MISMATCH.
    """
    app = FastAPI(title="Internal Executor", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/execute", response_model=ExecutionResponse)
    async def execute(request: Request) -> ExecutionResponse:
        body = await _read_body(request, MAX_EDIT_REQUEST_BYTES)
        try:
            payload = ExecutionRequest.model_validate_json(body)
        except ValidationError:
            raise HTTPException(422, "Invalid executor request.") from None
        if len(body) > MAX_EXECUTION_REQUEST_BYTES and not isinstance(payload.call, EditFileToolCall):
            raise HTTPException(413, "Executor request is too large.")
        if payload.call.tool == "secure_run_tests" and not executor.runs_tests:
            # Tests go to POST /run, which checks the permit itself. Nothing is consumed here.
            raise HTTPException(422, "Invalid executor request.")

        info: dict[str, str] = {}
        try:
            output = await run_in_threadpool(
                lambda: executor.execute(payload.call, permit=payload.permit, result_info=info),
            )
        except PolicyVersionMismatch:
            raise HTTPException(403, "POLICY_VERSION_MISMATCH") from None
        except BaseChangedError:
            raise HTTPException(409, "BASE_CHANGED") from None
        except (PermissionError, RegistryError):
            raise HTTPException(403, "PERMIT_REJECTED") from None
        except (OSError, ValueError, RuntimeError):
            raise HTTPException(503, "Execution failed.") from None
        if output is None and "new_sha256" in info:           # an edit
            return ExecutionResponse(request_id=payload.call.request_id, output="",
                                     new_sha256=info["new_sha256"])
        if isinstance(output, list) and all(isinstance(name, str) for name in output):
            output = json.dumps(output, ensure_ascii=False)   # a listing
        if not isinstance(output, str):
            raise HTTPException(503, "Execution failed.")
        return ExecutionResponse(request_id=payload.call.request_id, output=output)

    if launcher is not None:
        add_run_route(app, launcher)

    if manifest_key is not None:
        @app.post("/test-manifest")
        async def test_manifest(request: Request) -> dict[str, object]:
            if not hmac.compare_digest(request.headers.get("X-Executor-Key", "").encode("utf-8"), manifest_key):
                raise HTTPException(403, "PERMIT_REJECTED")
            try:
                asked = ManifestRequest.model_validate_json(await _read_body(request, MAX_MANIFEST_REQUEST_BYTES))
            except ValidationError:
                raise HTTPException(422, "Invalid executor request.") from None
            try:
                return await run_in_threadpool(executor.test_manifest, asked.task_id)
            except (ExecutionDenied, RegistryError):
                raise HTTPException(403, "PERMIT_REJECTED") from None
            except (SnapshotError, OSError, ValueError):
                raise HTTPException(503, "Execution failed.") from None

    return app


def create_compose_executor() -> FastAPI:
    """Build the internal service with a public key and persistent nonce ledger."""
    public_key = Path(os.environ.get(
        "EXECUTOR_PUBLIC_KEY_FILE", "/app/verifier/public.pem",
    ))
    workspace = Path(os.environ.get("EXECUTOR_WORKSPACE", "/workspace"))
    nonce_db = Path(os.environ.get("EXECUTOR_NONCE_DB", "/app/state/nonce.db"))
    from secure_agent.security.critical_files import CriticalFiles
    from secure_agent.security.policy_engine import PolicyEngine
    registry = registry_from_environment()
    config_dir = Path(os.environ.get("DEMO_CONFIG_DIR", "/app/configs"))
    policy = PolicyEngine(
        registry=registry, model_path=config_dir / "casbin_model.conf",
        policy_path=config_dir / "casbin_policy.csv",
        critical_files=CriticalFiles.from_file(config_dir / "critical_files.yaml"),
        manifest_path=os.environ.get("EXECUTOR_POLICY_MANIFEST_FILE", "/app/verifier/policy-manifest.json"),
    )
    verifier = PermitVerifier(load_pem_public_key(public_key.read_bytes()), nonce_db,
                              policy_version=policy.policy_version)
    executor = Executor(
        registry=registry,
        workspace_roots={"demo": workspace},
        permit_verifier=verifier,
        require_decision=os.environ.get("EXECUTOR_REQUIRE_DECISION") == "1",
    )
    key_file = Path(os.environ.get("EXECUTOR_KEY_FILE", "/app/verifier/executor_key"))
    manifest_key = key_file.read_bytes().strip() if key_file.is_file() else None
    runner = TestRunner(workspace, os.environ.get("TEST_PROFILES_FILE", str(config_dir / "test_profiles.yaml")))
    launcher = Launcher(workspace=workspace, runner=runner, verifier=verifier, registry=registry)
    return create_executor_app(executor, manifest_key=manifest_key or None, launcher=launcher)
