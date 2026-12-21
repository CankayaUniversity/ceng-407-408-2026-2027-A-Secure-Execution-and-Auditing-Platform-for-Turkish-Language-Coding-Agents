"""HTTP endpoints for a person (the UI) to answer the Gateway's questions.

The Gateway asks through ApprovalStore.ask() and waits; this small app shows the
waiting questions and records the person's answer in the same SQLite store. It is
a separate app on its own port, so it can stay off the Agent's network, and every
request needs the approval token, which the Agent never gets (it only has its task
key). No token configured means the app does not start (fail-closed).

    APPROVAL_TOKEN=... python -m secure_agent.gateway.approval_api --db data/approvals.db --port 8002

    GET  /approvals/pending            waiting questions, oldest first
    GET  /approvals/{request_id}       one question with its status
    POST /approvals/{request_id}       {"decision": "approve" | "refuse", "approver": "Alper"}

Only the first answer counts and an answer after the deadline counts for nothing
(ApprovalStore.answer). Texts are returned through visible(), so hidden or
direction-changing characters cannot make a diff look harmless.
"""

from __future__ import annotations

import argparse
import hmac
import os
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from secure_agent.gateway.approval import ApprovalStore, visible

MIN_TOKEN_LENGTH = 16
_FIELDS = ("request_id", "task", "target", "reason", "diff", "goal", "supervisor_reason", "flagged")


class Answer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "refuse"]
    approver: str | None = Field(default=None, min_length=1, max_length=100)


def load_token(token: str | None = None, token_file: str | Path | None = None) -> str:
    """The approval token from an argument, APPROVAL_TOKEN or APPROVAL_TOKEN_FILE; never logged."""
    value = token or os.environ.get("APPROVAL_TOKEN")
    path = token_file or os.environ.get("APPROVAL_TOKEN_FILE")
    if not value and path:
        value = Path(path).read_text(encoding="utf-8")
    value = (value or "").strip()
    if len(value) < MIN_TOKEN_LENGTH:
        raise ValueError(f"An approval token of at least {MIN_TOKEN_LENGTH} characters is required.")
    return value


def create_approval_app(store: ApprovalStore, token: str) -> FastAPI:
    if not isinstance(token, str) or len(token.strip()) < MIN_TOKEN_LENGTH:
        raise ValueError(f"An approval token of at least {MIN_TOKEN_LENGTH} characters is required.")
    expected = token.strip().encode("utf-8")

    def authorized(x_approval_token: str | None = Header(default=None)) -> None:
        if x_approval_token is None or not hmac.compare_digest(x_approval_token.encode("utf-8"), expected):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="APPROVAL_TOKEN_REQUIRED")

    app = FastAPI(title="Secure Coding Agent Approvals", version="0.1.0", dependencies=[Depends(authorized)])

    def shown(row) -> dict[str, str]:
        return {name: visible(str(value or "")) for name, value in zip(_FIELDS, row)}

    @app.get("/approvals/pending")
    def pending() -> list[dict[str, str]]:
        return [shown(row) for row in store.pending_details()]

    @app.get("/approvals/{request_id}")
    def one(request_id: str) -> dict[str, object]:
        record = store.record(request_id)
        if record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="APPROVAL_NOT_FOUND")
        return {**{name: visible(str(record.get(name) or "")) for name in _FIELDS},
                "status": record["status"], "approver": record.get("approver"),
                "expires_at": record.get("expires_at"), "answered_at": record.get("answered_at")}

    @app.post("/approvals/{request_id}")
    def answer(request_id: str, body: Answer) -> dict[str, str]:
        if store.status(request_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="APPROVAL_NOT_FOUND")
        result = "approved" if body.decision == "approve" else "refused"
        if not store.answer(request_id, result, body.approver or "ui"):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="APPROVAL_CLOSED")
        return {"request_id": request_id, "status": result}

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve the approval endpoints for the UI.")
    parser.add_argument("--db", type=Path, default=Path(os.environ.get("APPROVALS_DB", "data/approvals.db")))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8002)
    parser.add_argument("--token-file", default=None)
    arguments = parser.parse_args()
    import uvicorn

    app = create_approval_app(ApprovalStore(arguments.db), load_token(token_file=arguments.token_file))
    uvicorn.run(app, host=arguments.host, port=arguments.port)


if __name__ == "__main__":
    main()
