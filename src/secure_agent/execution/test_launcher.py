"""The only service that starts test containers.

The Executor and the Gateway never see the Docker socket; this service does, and only through a socket
proxy that allows container create/start/inspect/kill/remove and image inspect. It takes two things from the
Gateway: a RunTests call (profile "unit", nothing else) and the permit for it. Everything else (image, mounts,
command, limits) is fixed in code. It checks the permit with its own verifier and its own nonce ledger, and
compares the files it would run with the tree hash the permit signed before a container is created.

    POST /run   {call, permit}  ->  {request_id, profile_id, exit_code, output, passed, failed}

Errors that leave this service: Execution failed., TEST_CODE_CHANGED, PERMIT_REJECTED, POLICY_VERSION_MISMATCH.
"""

from __future__ import annotations

import io
import os
import re
import tarfile
from pathlib import Path
from threading import Lock

from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi import FastAPI, HTTPException, Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from secure_agent.common.schemas import ContractModel, NonEmptyText, Permit, RunTestsToolCall
from secure_agent.execution.snapshot import SnapshotError, SnapshotFile, collect, tree_sha256
from secure_agent.execution.test_runner import TestRunner, TestRunnerError, UnknownTestProfile
from secure_agent.security.permit_verifier import PermitVerifier, PolicyVersionMismatch
from secure_agent.tasks.registry import RegistryError, TaskRegistry

MAX_LAUNCH_REQUEST_BYTES = 64 * 1024
PROFILE = "unit"


class TestCodeChanged(RuntimeError):
    """The files that would run are not the files the permit was signed for."""

    __test__ = False


class LaunchRequest(ContractModel):
    call: RunTestsToolCall
    permit: Permit


class LaunchResponse(ContractModel):
    request_id: NonEmptyText
    profile_id: NonEmptyText
    exit_code: int
    output: str
    passed: int | None = None
    failed: int | None = None


def archive(files: list[SnapshotFile]) -> bytes:
    """The files as a tar stream for the container: regular files only, read-only modes."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for item in files:
            member = tarfile.TarInfo(item.path)
            member.size, member.mode = len(item.data), 0o444
            tar.addfile(member, io.BytesIO(item.data))
    return buffer.getvalue()


def summary_counts(output: str) -> tuple[int | None, int | None]:
    """Passed and failed counts from pytest's last summary line, None when there is none."""
    for line in reversed(output.strip().splitlines()[-5:]):
        if re.search(r"\b(passed|failed|error|errors)\b", line) and re.search(r"\bin [\d.]+s\b", line):
            passed = re.search(r"(\d+) passed", line)
            failed = re.search(r"(\d+) failed", line)
            return (int(passed.group(1)) if passed else 0, int(failed.group(1)) if failed else 0)
    return None, None


class Launcher:
    def __init__(self, *, workspace: str | Path, runner: TestRunner, verifier: PermitVerifier,
                 registry: TaskRegistry | None = None) -> None:
        self._workspace, self._runner, self._verifier, self._registry = Path(workspace), runner, verifier, registry
        self._one_at_a_time = Lock()          # one container at a time: one CPU, 256 MB each

    def run(self, call: RunTestsToolCall, permit: Permit) -> LaunchResponse:
        if call.arguments.profile_id != PROFILE:
            raise UnknownTestProfile("Unknown or unauthorized test profile.")
        if self._registry is not None:
            scope = self._registry.get_scope(call.task_id)
            if call.tool not in scope.allowed_tools or PROFILE not in scope.allowed_test_profiles:
                raise PermissionError("Test profile is not authorized.")
        with self._one_at_a_time:
            files = collect(self._workspace)
            tree = tree_sha256(files)
            if permit.content_sha256 != tree:       # checked before the nonce is spent and before any container
                raise TestCodeChanged("TEST_CODE_CHANGED")
            self._verifier.verify_and_consume(call, permit, content_sha256=tree, require_decision=True)
            result = self._runner.run(PROFILE, snapshot=archive(files))
        passed, failed = summary_counts(result.output)
        return LaunchResponse(request_id=call.request_id, profile_id=result.profile_id,
                              exit_code=result.exit_code, output=result.output, passed=passed, failed=failed)


def create_launcher_app(launcher: Launcher) -> FastAPI:
    app = FastAPI(title="Internal Test Launcher", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/run", response_model=LaunchResponse)
    async def run(request: Request) -> LaunchResponse:
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_LAUNCH_REQUEST_BYTES:
                raise HTTPException(413, "Launcher request is too large.")
            body.extend(chunk)
        try:
            payload = LaunchRequest.model_validate_json(body)
        except ValidationError:
            raise HTTPException(422, "Invalid launcher request.") from None
        try:
            return await run_in_threadpool(launcher.run, payload.call, payload.permit)
        except PolicyVersionMismatch:
            raise HTTPException(403, "POLICY_VERSION_MISMATCH") from None
        except TestCodeChanged:
            raise HTTPException(409, "TEST_CODE_CHANGED") from None
        except (PermissionError, RegistryError, UnknownTestProfile):
            raise HTTPException(403, "PERMIT_REJECTED") from None
        except (SnapshotError, TestRunnerError, OSError, ValueError, RuntimeError):
            raise HTTPException(503, "Execution failed.") from None

    return app


def create_compose_launcher() -> FastAPI:
    """Compose entry point: public key, policy manifest and nonce ledger of its own."""
    from secure_agent.security.critical_files import CriticalFiles
    from secure_agent.security.policy_engine import PolicyEngine
    from secure_agent.tasks.loader import registry_from_environment

    public_key = Path(os.environ.get("LAUNCHER_PUBLIC_KEY_FILE", "/app/verifier/public.pem"))
    workspace = Path(os.environ.get("LAUNCHER_WORKSPACE", "/workspace"))
    nonce_db = Path(os.environ.get("LAUNCHER_NONCE_DB", "/app/state/nonce.db"))
    config_dir = Path(os.environ.get("DEMO_CONFIG_DIR", "/app/configs"))
    registry = registry_from_environment()
    policy = PolicyEngine(
        registry=registry, model_path=config_dir / "casbin_model.conf", policy_path=config_dir / "casbin_policy.csv",
        critical_files=CriticalFiles.from_file(config_dir / "critical_files.yaml"),
        manifest_path=os.environ.get("LAUNCHER_POLICY_MANIFEST_FILE", "/app/verifier/policy-manifest.json"),
    )
    verifier = PermitVerifier(load_pem_public_key(public_key.read_bytes()), nonce_db,
                              policy_version=policy.policy_version)
    runner = TestRunner(workspace, os.environ.get("TEST_PROFILES_FILE", str(config_dir / "test_profiles.yaml")))
    return create_launcher_app(Launcher(workspace=workspace, runner=runner, verifier=verifier, registry=registry))
