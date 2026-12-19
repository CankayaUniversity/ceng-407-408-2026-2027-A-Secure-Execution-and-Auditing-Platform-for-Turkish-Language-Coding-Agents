"""Serve the read-only audit inspector locally, separately from the Gateway."""

import argparse
import sqlite3
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from secure_agent.audit.reader import AuditReader

ASSETS = Path(__file__).with_name("static")


def create_viewer(audit_path="data/audit.db", graph_path=None, anchor_path=None):
    app = FastAPI(title="Audit Inspector", docs_url=None, redoc_url=None, openapi_url=None)
    reader = AuditReader(audit_path, graph_path, anchor_path)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]"])

    @app.middleware("http")
    async def response_headers(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'none'"
        )
        return response

    def read(operation):
        try:
            return operation()
        except (sqlite3.Error, ValueError, TypeError, KeyError, OSError) as error:
            raise HTTPException(503, "Audit records could not be read. Check the database path and the records.") from error

    @app.get("/")
    def index():
        return FileResponse(ASSETS / "index.html")

    @app.get("/api/audit/tasks")
    def tasks():
        return {"items": read(reader.tasks)}

    @app.get("/api/audit/requests")
    def requests(task_id: str | None = None, limit: int = Query(50, ge=1, le=100),
                 offset: int = Query(0, ge=0)):
        return read(lambda: reader.requests(task_id=task_id, limit=limit, offset=offset))

    @app.get("/api/audit/request")
    def request_detail(request_id: str = Query(min_length=1, max_length=512)):
        result = read(lambda: reader.request(request_id))
        if result is None:
            raise HTTPException(404, "Request not found.")
        return result

    app.mount("/static", StaticFiles(directory=ASSETS), name="audit-static")
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-db", type=Path, default=Path("data/audit.db"))
    parser.add_argument("--graph-db", type=Path)
    parser.add_argument("--anchor", type=Path, help="External anchor file (to detect deletion of the newest records).")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not args.audit_db.is_file():
        parser.error("Audit database not found. Choose an existing file or create the demo data first.")
    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")
    import uvicorn
    uvicorn.run(create_viewer(args.audit_db, args.graph_db, args.anchor), host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
