"""HTTP routes for the read-only logs dashboard (logic in agent_honeypot.logs).

Served by `honeypot logs`: only GET routes over runs/, no sessions, no docker,
no model calls.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from agent_honeypot import logs

STATIC = Path(__file__).resolve().parent / "static"
NO_CACHE = {"Cache-Control": "no-cache"}

router = APIRouter()
index = logs.RunIndex()


@router.get("/logs")
async def page() -> FileResponse:
    return FileResponse(STATIC / "logs.html", headers=NO_CACHE)


@router.get("/api/logs/overview")
async def overview() -> dict[str, Any]:
    return index.overview()


@router.get("/api/logs/alerts")
async def alerts(limit: int = 200) -> dict[str, Any]:
    return {"alerts": index.alerts(max(1, min(limit, 1000)))}


@router.get("/api/logs/runs/{run_id}")
async def run(run_id: str, offset: int = 0, internals: bool = False) -> dict[str, Any]:
    try:
        summary = index.summary(run_id)
        return {"summary": summary, **logs.timeline(run_id, max(0, offset), internals, index.root)}
    except FileNotFoundError as error:
        raise HTTPException(404, str(error))


def standalone_app() -> FastAPI:
    """Only the dashboard, for running next to synced logs (e.g. the log sink)."""

    class Static(StaticFiles):
        async def get_response(self, path: str, scope: Any) -> Any:
            response = await super().get_response(path, scope)
            response.headers.update(NO_CACHE)
            return response

    app = FastAPI(title="agent-honeypot logs", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", Static(directory=STATIC), name="static")
    app.include_router(router)

    @app.get("/")
    async def root() -> RedirectResponse:
        return RedirectResponse("/logs")

    return app
