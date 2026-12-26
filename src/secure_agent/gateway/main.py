"""Application entry point for the Gateway HTTP API."""

from __future__ import annotations

import os
from collections.abc import Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import FastAPI

from secure_agent.audit.logger import AuditLogger
from secure_agent.audit.repository import AuditRepository
from secure_agent.gateway.answer_check import TaskJournal
from secure_agent.gateway.routes import router
from secure_agent.gateway.orchestrator import SecurityOrchestrator
from secure_agent.security.supervisor import Supervisor


if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from secure_agent.detection import Detector
    from secure_agent.gateway.deployment import ReadOnlyExecutorClient, ReadmeDemoSupervisor
    from secure_agent.security.policy_engine import PolicyEngine
    from secure_agent.execution.executor import Executor


MAX_EDIT_BODY_BYTES = 8 * 1024 * 1024      # a 1 MiB file can grow six times as JSON, plus the rest of the call
MAX_OTHER_BODY_BYTES = 64 * 1024


class BodyLimit:
    """Stop a request body that is too big before it is parsed. Same limits as the Executor service."""

    def __init__(self, app) -> None:
        self._app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return await self._app(scope, receive, send)
        limit = MAX_EDIT_BODY_BYTES if scope["path"] == "/tools/execute" else MAX_OTHER_BODY_BYTES
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > limit:
            return await self._refuse(send)
        seen = 0

        async def counted():
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    raise _TooLarge()
            return message

        try:
            await self._app(scope, counted, send)
        except _TooLarge:
            await self._refuse(send)

    @staticmethod
    async def _refuse(send) -> None:
        body = b'{"detail":"Request is too large."}'
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


class _TooLarge(Exception):
    pass


def create_app(
    database_path: str | Path | None = None, *,
    policy_engine: PolicyEngine | None = None,
    demo_executor: Executor | ReadOnlyExecutorClient | None = None,
    supervisor: Supervisor | ReadmeDemoSupervisor | None = None,
    demo_private_key: Ed25519PrivateKey | None = None,
    task_secret: bytes | None = None,
    version: str | None = None,
    detector: Detector | None = None,
    approve: Callable[..., bool] | None = None,
    stage: Callable[[str], Executor] | None = None,
    goal_of: Callable[[str], str] | None = None,
    approval_valid: Callable[[str], bool] | None = None,
) -> FastAPI:
    """Create a Gateway with file-backed audit storage.

    With task_secret, every request must carry its task's key (gateway/task_keys.py).
    version selects a lane order from gateway/versions.py. Without it, the
    original SecurityOrchestrator path runs unchanged.
    """
    if demo_executor is not None and policy_engine is None:
        raise ValueError("Demo execution requires a trusted policy engine.")
    if demo_executor is not None and demo_private_key is None:
        raise ValueError("Demo execution requires a trusted signing key.")
    if version is not None and demo_executor is None:
        raise ValueError("An architecture version requires an executor.")
    path = Path(database_path or os.getenv("AUDIT_DB_PATH", "data/audit.db"))

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        path.parent.mkdir(parents=True, exist_ok=True)
        app.state.audit_logger = AuditLogger(AuditRepository(path))
        app.state.demo_executor = demo_executor
        app.state.demo_private_key = demo_private_key
        app.state.task_secret = task_secret
        app.state.journal = TaskJournal()
        app.state.provenance_recorder = None
        app.state.versioned = None
        graph_provider = None
        if policy_engine is not None:
            from secure_agent.provenance.repository import ProvenanceRepository
            from secure_agent.provenance.recorder import ProvenanceRecorder
            from secure_agent.provenance.inspector import GraphInspector

            graph_path = path.with_name(path.stem + "-provenance.db")
            recorder = ProvenanceRecorder(ProvenanceRepository(graph_path), app.state.audit_logger)
            app.state.provenance_recorder = recorder
            inspector = GraphInspector()
            graph_provider = lambda call: inspector.inspect(call, recorder.snapshot())
        app.state.orchestrator = (
            SecurityOrchestrator(policy_engine, supervisor, app.state.audit_logger, graph_provider)
            if policy_engine is not None else None
        )
        if version is not None:
            from secure_agent.detection import TurkishDetector
            from secure_agent.gateway.versions import VersionedGateway

            app.state.versioned = VersionedGateway(
                version, policy=policy_engine, supervisor=supervisor,
                audit_logger=app.state.audit_logger, recorder=app.state.provenance_recorder,
                private_key=demo_private_key, executor=demo_executor,
                detector=detector or TurkishDetector(), approve=approve, stage=stage,
                goal_of=goal_of, approval_valid=approval_valid,
            )
        yield

    app = FastAPI(
        title="Secure Coding Agent Gateway",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.include_router(router)
    app.add_middleware(BodyLimit)
    return app


app = create_app()
