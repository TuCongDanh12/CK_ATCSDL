"""DAM Console Web UI (172.28.0.50:8000) — FastAPI + Tailwind CSS + API Gateway to dam-engine."""

from __future__ import annotations

import os
from pathlib import Path

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.templating import Jinja2Templates

DAM_ENGINE_URL = os.getenv("DAM_ENGINE_INTERNAL_URL", "http://172.28.0.40:8080").rstrip("/")
TEMPLATES_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

app = FastAPI(title="Hybrid DAM Console", version="2.0.0")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "dam-console"}


@app.get("/")
def root() -> RedirectResponse:
    return RedirectResponse(url="/stream", status_code=302)


@app.get("/stream", response_class=HTMLResponse)
def page_stream(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request=request, name="stream.html", context={"active_page": "stream"})


@app.get("/alerts", response_class=HTMLResponse)
def page_alerts(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request=request, name="alerts.html", context={"active_page": "alerts"})


@app.get("/integrity", response_class=HTMLResponse)
def page_integrity(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request=request, name="integrity.html", context={"active_page": "integrity"})


@app.get("/api/v1/events/stream")
async def proxy_sse(request: Request) -> StreamingResponse:
    async def event_gen():
        async with httpx.AsyncClient(timeout=None) as client:
            async with client.stream("GET", f"{DAM_ENGINE_URL}/api/v1/events/stream") as resp:
                async for chunk in resp.aiter_bytes():
                    if await request.is_disconnected():
                        break
                    yield chunk

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.api_route("/api/v1/{subpath:path}", methods=["GET", "POST", "PATCH", "PUT", "DELETE"])
async def proxy_api(subpath: str, request: Request) -> Response:
    target = f"{DAM_ENGINE_URL}/api/v1/{subpath}"
    body = await request.body()
    headers = {k: v for k, v in request.headers.items() if k.lower() not in {"host", "content-length"}}
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.request(
            method=request.method,
            url=target,
            params=request.query_params,
            content=body,
            headers=headers,
        )
    excluded = {"content-encoding", "transfer-encoding", "connection"}
    resp_headers = {k: v for k, v in resp.headers.items() if k.lower() not in excluded}
    return Response(content=resp.content, status_code=resp.status_code, headers=resp_headers)
