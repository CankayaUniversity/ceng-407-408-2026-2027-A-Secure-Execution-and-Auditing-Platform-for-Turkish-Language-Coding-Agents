"""Local web server for the bilingual interface.

It binds to 127.0.0.1 only. The terminal prints a link with a random token; the token
becomes an HttpOnly cookie. Without it, another web page, or code started by a test
run, could answer a human review.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from demo.scenarios.demo_agent import ScriptedAgent, ScriptedSupervisor
from secure_agent.audit.reader import AuditReader
from secure_agent.audit.logger import AuditLogger
from secure_agent.audit.repository import AuditRepository
from secure_agent.audit.viewer import create_viewer
from secure_agent.provenance.recorder import ProvenanceRecorder
from secure_agent.provenance.repository import ProvenanceRepository
from secure_agent.detection import TurkishDetector

from .chosen_files import (
    MAX_CHOSEN_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES, ChosenFile, TooLarge, write_copy,
)
from .runner import (
    ALWAYS_LOCKED, DEFAULT_NO_EDIT, DEFAULT_NO_READ, LANE, ROOT, BadPath, Run, Services,
    TaskRunner, is_risky,
)

STATIC = Path(__file__).with_name("static")
DEMO_PROJECT = ROOT / "demo/scenarios/ui_project"
ENV_FILE = ROOT / ".env"
GEMINI_OPENAI_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
TIMEOUT_RETRIES = 2
COOKIE = "guvenli_ajan"
REVIEW_TIMEOUTS = (30, 60, 120, 300)
_RUN_ID = re.compile(r"[0-9a-f]{32}")

# (lang) -> (agent, supervisor factory); the factory gets the run's TaskRegistry.
ModelFactory = Callable[[str], tuple[Any, Any]]


class StartRun(BaseModel):
    model_config = ConfigDict(extra="forbid")
    goal: str = Field(min_length=1, max_length=4_000)
    lang: Literal["tr", "en"] = "tr"
    no_edit: list[str] = Field(default_factory=list, max_length=200)
    no_read: list[str] = Field(default_factory=list, max_length=200)
    allow_tests: bool = True
    review_timeout: int = 120
    files: list[ChosenFile] = Field(default_factory=list, max_length=MAX_CHOSEN_FILES)
    files_name: str = Field(default="", max_length=200)


class ResolveReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["APPROVE", "REJECT"]
    arguments_hash: str = ""
    confirmed: bool = False


def _demo_models(lang: str) -> tuple[Any, Any]:
    return ScriptedAgent(), lambda registry: ScriptedSupervisor(registry, lang)


class RunStore:
    """Finished runs as JSON files; the running one stays in memory."""

    def __init__(self, directory: Path) -> None:
        self._directory = directory
        directory.mkdir(parents=True, exist_ok=True)

    def save(self, run: Run) -> None:
        path = self._directory / f"{run.run_id}.json"
        temporary = path.with_suffix(".tmp")
        data = dict(run.to_dict(), review=None, elapsed=run.duration)
        temporary.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        temporary.replace(path)

    def load(self, run_id: str) -> dict[str, Any] | None:
        if not _RUN_ID.fullmatch(run_id):
            return None
        try:
            return json.loads((self._directory / f"{run_id}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def all(self) -> list[dict[str, Any]]:
        return [data for path in self._directory.glob("*.json")
                if (data := self.load(path.stem)) is not None]


def create_ui(
    data_dir: str | Path, *, workspace: str | Path | None = None,
    models: ModelFactory | None = None, token: str | None = None,
) -> FastAPI:
    """models=None is demo mode: scripted models and a fresh copy of the demo project.

    In live mode a task runs on a copy of the files chosen in the page. Without chosen
    files it runs in workspace itself; without a workspace it needs chosen files.
    """
    demo = models is None
    if demo and workspace is not None:
        raise ValueError("A real workspace needs real models.")
    models = models or (lambda lang: _demo_models(lang))
    source = DEMO_PROJECT if demo else Path(workspace).resolve(strict=True) if workspace else None
    data = Path(data_dir).resolve()
    data.mkdir(parents=True, exist_ok=True)
    if source is not None and data.is_relative_to(source):
        raise ValueError("Keep the UI data directory outside the workspace.")
    token = token or secrets.token_urlsafe(24)

    audit_path = data / "audit.db"
    repository = AuditRepository(audit_path)
    recorder = ProvenanceRecorder(ProvenanceRepository(data / "audit-provenance.db"),
                                  AuditLogger(repository))
    key = Ed25519PrivateKey.generate()
    services = Services(repository, recorder, data / "nonces.db", key, data / "approvals.db")
    store = RunStore(data / "runs")
    reader = AuditReader(audit_path)
    runners: dict[str, TaskRunner] = {}
    start_lock = threading.Lock()

    app = FastAPI(title="Secure Agent UI", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.token = token
    app.state.runners = runners

    @app.middleware("http")
    async def guard(request: Request, call_next):
        supplied = request.query_params.get("token") if request.url.path == "/" else None
        if supplied is not None and hmac.compare_digest(supplied.encode(), token.encode()):
            response = RedirectResponse("/", status_code=303)
            response.set_cookie(COOKIE, token, httponly=True, samesite="strict")
        elif not hmac.compare_digest(request.cookies.get(COOKIE, "").encode(), token.encode()):
            if request.url.path == "/":
                response = HTMLResponse(
                    "<!doctype html><meta charset=utf-8><title>Güvenli Ajan</title>"
                    "<p>Terminalde yazan bağlantıyı açın.<p lang=en>Open the link shown in the terminal.",
                    status_code=401)
            else:
                response = JSONResponse({"code": "unauthorized"}, status_code=401)
        elif request.method not in ("GET", "HEAD") and not _same_origin(request):
            response = JSONResponse({"code": "bad_origin"}, status_code=403)
        else:
            response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        return response

    # Added last, so it runs first.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/audit")
    def audit_page():
        return FileResponse(STATIC / "audit.html")

    @app.get("/api/ui/audit/integrity")
    def audit_integrity():
        try:
            return {"status": reader.integrity()["status"]}
        except (sqlite3.Error, ValueError, TypeError, KeyError, OSError):
            raise HTTPException(503, {"code": "audit_unavailable"}) from None

    @app.get("/api/ui/config")
    def config():
        return {"mode": "demo" if demo else "live", "lane": LANE,
                "workspace": source and {"name": source.name, "path": _short(source)},
                "file_limits": {"count": MAX_CHOSEN_FILES, "file_bytes": MAX_FILE_BYTES,
                                "total_bytes": MAX_TOTAL_BYTES},
                "always_locked": ALWAYS_LOCKED, "default_no_edit": DEFAULT_NO_EDIT,
                "default_no_read": DEFAULT_NO_READ, "review_timeouts": REVIEW_TIMEOUTS}

    @app.get("/api/ui/runs")
    def runs():
        items = {item["run_id"]: item for item in store.all()}
        items.update({run_id: r.run.to_dict() for run_id, r in runners.items()})
        return [{k: item[k] for k in ("run_id", "goal", "status", "created_at", "workspace_name")}
                for item in sorted(items.values(), key=lambda i: i["created_at"], reverse=True)]

    @app.post("/api/ui/runs", status_code=201)
    def start(body: StartRun):
        if not body.goal.strip():
            raise HTTPException(422, {"code": "empty_goal"})
        if body.review_timeout not in REVIEW_TIMEOUTS:
            raise HTTPException(422, {"code": "bad_timeout"})
        if body.files and demo:
            raise HTTPException(422, {"code": "files_need_live"})
        if not body.files and source is None:
            raise HTTPException(422, {"code": "no_files"})
        with start_lock:
            if any(r.active for r in runners.values()):
                raise HTTPException(409, {"code": "busy"})
            target, name = source, source.name if source else ""
            copy = data / "files" / uuid4().hex if body.files else None
            if copy is not None:
                target, name = copy, body.files_name.strip() or body.files[0].path
                try:
                    write_copy(body.files, copy)
                except BadPath as error:
                    shutil.rmtree(copy, ignore_errors=True)
                    raise HTTPException(422, {"code": "bad_path", "value": str(error)}) from None
                except TooLarge:
                    raise HTTPException(422, {"code": "files_too_large"}) from None
            elif demo:
                target = data / "workspace" / source.name
                shutil.rmtree(target.parent, ignore_errors=True)
                shutil.copytree(source, target, ignore=shutil.ignore_patterns(
                    "__pycache__", ".pytest_cache"))
            try:
                agent, supervisor = models(body.lang)
                runner = TaskRunner(
                    goal=body.goal.strip(), workspace=target, workspace_name=name,
                    services=services, agent=agent, supervisor=supervisor,
                    detector=TurkishDetector(), mode="demo" if demo else "live", lang=body.lang,
                    no_edit=body.no_edit, no_read=body.no_read, allow_tests=body.allow_tests,
                    review_timeout=body.review_timeout,
                    copy_path=_short(copy) if copy else None, on_finish=store.save)
            except BadPath as error:
                if copy is not None:
                    shutil.rmtree(copy, ignore_errors=True)
                raise HTTPException(422, {"code": "bad_path", "value": str(error)}) from None
            runners[runner.run.run_id] = runner
            runner.start()
        return {"run_id": runner.run.run_id}

    def snapshot(run_id: str) -> dict[str, Any]:
        runner = runners.get(run_id)
        result = runner.snapshot() if runner else store.load(run_id)
        if result is None:
            raise HTTPException(404, {"code": "not_found"})
        return result

    @app.get("/api/ui/runs/{run_id}")
    def run_detail(run_id: str):
        return snapshot(run_id)

    @app.post("/api/ui/runs/{run_id}/stop", status_code=202)
    def stop(run_id: str):
        runner = runners.get(run_id)
        if runner is None or not runner.active:
            raise HTTPException(409, {"code": "not_running"})
        runner.stop()
        return {"status": "stopping"}

    @app.post("/api/ui/reviews/{review_id}")
    def resolve(review_id: str, body: ResolveReview):
        for runner in runners.values():
            current = runner.approval.current
            if current is None or current["request_id"] != review_id:
                continue
            approve = body.decision == "APPROVE"
            if approve and is_risky(current, runner.hostile) \
                    and not body.confirmed:
                raise HTTPException(409, {"code": "confirm_required"})
            if not runner.approval.answer(review_id, approve, "web-ui"):
                raise HTTPException(409, {"code": "review_closed"})
            return {"status": body.decision}
        raise HTTPException(404, {"code": "not_found"})

    @app.get("/api/ui/runs/{run_id}/audit")
    def audit(run_id: str):
        steps = snapshot(run_id)["steps"]
        try:
            requests = [{"n": s["n"], "kind": s["kind"], "target": s["target"],
                         "events": (reader.request(s["request_id"]) or {"events": []})["events"]}
                        for s in steps]
            return {"integrity": reader.integrity()["status"], "requests": requests}
        except (sqlite3.Error, ValueError, TypeError, KeyError, OSError):
            raise HTTPException(503, {"code": "audit_unavailable"}) from None

    app.mount("/assets", StaticFiles(directory=STATIC), name="ui-static")
    # The existing read-only inspector keeps its own /static and /api/audit paths.
    app.mount("/", create_viewer(audit_path))
    return app


def _same_origin(request: Request) -> bool:
    origin = request.headers.get("origin")
    return (request.headers.get("x-requested-with") == "guvenli-ajan"
            and (origin is None or origin == f"{request.url.scheme}://{request.headers.get('host')}"))


def _short(path: Path) -> str:
    try:
        return "~/" + path.relative_to(Path.home()).as_posix()
    except ValueError:
        return str(path)


def live_models() -> ModelFactory:
    """Read both model configurations once, then drop the keys from the environment.

    Test runs are child processes and would inherit them. Values come from the environment
    or the project's .env file. With only GEMINI_API_KEY the agent uses Gemini too, through
    its OpenAI-compatible address.
    """
    from dotenv import dotenv_values

    from agent.llm_client import LLMClient, LLMConfig, LLMTimeout
    from secure_agent.security.gemini_client import DEFAULT_MODEL, GeminiClient

    from secure_agent.security.supervisor import Supervisor

    settings = {**dotenv_values(ENV_FILE), **{k: v for k, v in os.environ.items() if v.strip()}}
    gemini_key = (settings.get("GEMINI_API_KEY") or "").strip()
    if not gemini_key:
        raise ValueError(f"Live mode needs GEMINI_API_KEY. Copy .env.example to {ENV_FILE} "
                         "and write the key there.")
    gemini_model = settings.get("GEMINI_MODEL") or DEFAULT_MODEL
    base_url, key = settings.get("LLM_BASE_URL"), settings.get("LLM_API_KEY")
    try:
        timeout = float(settings.get("LLM_TIMEOUT_SECONDS") or 30)
    except ValueError:
        raise ValueError("LLM_TIMEOUT_SECONDS must be a number.") from None
    config = LLMConfig(
        base_url=base_url or GEMINI_OPENAI_URL,
        model=settings.get("LLM_MODEL") or ("" if base_url else gemini_model),
        # The Gemini key is never sent to another address.
        api_key=(key or None) if base_url else gemini_key, timeout_seconds=timeout)
    os.environ["GEMINI_API_KEY"] = gemini_key
    client = GeminiClient(model=gemini_model)
    for name in ("GEMINI_API_KEY", "LLM_API_KEY"):
        os.environ.pop(name, None)

    class Agent(LLMClient):
        final_text: str | None = None

        def __init__(self) -> None:
            super().__init__(config, on_final_text=self._keep)

        def _keep(self, text: str) -> None:
            self.final_text = text[:8_000]

        def _send(self, payload):
            # Gemini sometimes leaves one request unanswered while the next one takes seconds.
            # Asking the model has no side effect, so it is safe to ask again.
            for _ in range(TIMEOUT_RETRIES):
                try:
                    return super()._send(payload)
                except LLMTimeout:
                    print(f"Agent model: no answer in {config.timeout_seconds:g} s, asking again.",
                          file=sys.stderr, flush=True)
            return super()._send(payload)

    def supervisor(registry):
        return Supervisor(registry=registry, llm_client=client, second_opinion=True)

    return lambda lang: (Agent(), supervisor)
