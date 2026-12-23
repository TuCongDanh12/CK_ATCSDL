"""DAM Engine FastAPI Service (172.28.0.40:8080): Ingestion, Correlator, Rules, Canary & Integrity."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import os
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, func, or_, select, text
from sqlalchemy.orm import Session, sessionmaker

from canary import CanaryMonitor
from collector import tail_postgresql_log
from engine import HybridDamEngine
from integrity import (
    Alert,
    AuditEvent,
    Base,
    load_anchors,
    maybe_write_anchor,
    normalize_utc_iso,
    verify_vault_integrity,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("dam_engine.main")


def _vault_url() -> str:
    host = os.getenv("VAULT_DB_HOST", "172.28.0.30")
    port = os.getenv("VAULT_DB_PORT", "5432")
    name = os.getenv("VAULT_DB_NAME", "dam_vault")
    user = os.getenv("VAULT_DB_USER", "vault_admin")
    pw = os.environ["VAULT_DB_PASSWORD"]
    return f"postgresql+psycopg://{user}:{pw}@{host}:{port}/{name}"


db_engine = create_engine(_vault_url(), pool_pre_ping=True, pool_size=12, max_overflow=20, future=True)
SessionLocal = sessionmaker(bind=db_engine, autoflush=False, autocommit=False, expire_on_commit=False)

PROXY_CONTROL_URL = os.getenv("PROXY_CONTROL_URL", "http://172.28.0.15:8081").rstrip("/")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_vault_with_retry() -> None:
    for attempt in range(1, 25):
        try:
            with db_engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            Base.metadata.create_all(bind=db_engine)
            logger.info("Connected to vault-pg and verified schema.")
            return
        except Exception as exc:
            logger.warning("Waiting for vault-pg (%d/25): %s", attempt, exc)
            time.sleep(2.0)
    raise RuntimeError("Could not connect to vault-pg")


_sse_subscribers: set[asyncio.Queue[str]] = set()
_main_loop: asyncio.AbstractEventLoop | None = None


def _serialize_event(ev: AuditEvent) -> dict[str, Any]:
    return {
        "event_id": ev.event_id,
        "source_channel": ev.source_channel,
        "event_time_utc": normalize_utc_iso(ev.event_time_utc),
        "session_id": ev.session_id,
        "db_user": ev.db_user,
        "database_name": ev.database_name,
        "client_ip": ev.client_ip,
        "application_name": ev.application_name,
        "sqlstate_error": ev.sqlstate_error,
        "audit_class": ev.audit_class,
        "command_type": ev.command_type,
        "object_name": ev.object_name,
        "rows_affected": ev.rows_affected,
        "blocked_by_proxy": ev.blocked_by_proxy,
        "masked_sql": ev.masked_sql,
        "masking_applied": ev.masking_applied,
        "ingested_at_utc": normalize_utc_iso(ev.ingested_at_utc),
        "prev_hmac": ev.prev_hmac,
        "curr_hmac": ev.curr_hmac,
    }


def _broadcast_event(ev: AuditEvent) -> None:
    if _main_loop is None or not _sse_subscribers:
        return
    encoded = json.dumps(_serialize_event(ev), ensure_ascii=False)

    def _put() -> None:
        for q in list(_sse_subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(encoded)
            except asyncio.QueueFull:
                pass

    _main_loop.call_soon_threadsafe(_put)


canary_monitor = CanaryMonitor(SessionLocal)
dam_core = HybridDamEngine(
    SessionLocal,
    on_persisted_event=_broadcast_event,
    on_canary_seen=canary_monitor.mark_pgaudit_seen,
)


async def _periodic_anchor_task(interval_seconds: int) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            with SessionLocal() as db:
                maybe_write_anchor(db, force=True)
        except Exception as exc:
            logger.warning("Periodic anchor checkpoint failed: %s", exc)


async def _sync_proxy_patterns() -> None:
    patterns = dam_core.config.get("blocked_ddl_patterns", [])
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            await client.post(f"{PROXY_CONTROL_URL}/config", json={"blocked_ddl_patterns": patterns})
    except Exception as exc:
        logger.debug("Could not sync blocked_ddl_patterns to dam-proxy: %s", exc)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _main_loop
    _main_loop = asyncio.get_running_loop()
    init_vault_with_retry()
    await _sync_proxy_patterns()

    anchor_interval = max(30, int(os.getenv("ANCHOR_INTERVAL_SECONDS", "300")))
    tasks = [
        asyncio.create_task(tail_postgresql_log(dam_core.submit_event)),
        asyncio.create_task(canary_monitor.run_forever()),
        asyncio.create_task(_periodic_anchor_task(anchor_interval)),
    ]
    try:
        yield
    finally:
        for t in tasks:
            t.cancel()
            try:
                await t
            except asyncio.CancelledError:
                pass


app = FastAPI(title="Hybrid DAM Engine", version="2.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ProxyEventItem(BaseModel):
    source_channel: str = "WIRE_PROXY"
    event_time_utc: str
    session_id: str | None = None
    db_user: str | None = None
    database_name: str | None = None
    client_ip: str | None = None
    application_name: str | None = None
    sqlstate_error: str | None = None
    audit_class: str | None = None
    command_type: str | None = None
    object_name: str | None = None
    rows_affected: int | None = 0
    blocked_by_proxy: bool = False
    raw_sql: str = ""
    masked_sql: str | None = None
    masking_applied: bool = False


class AlertPatchRequest(BaseModel):
    status: Literal["NEW", "ACKNOWLEDGED", "FALSE_POSITIVE", "RESOLVED"]
    note: str | None = None


class BlockingToggleRequest(BaseModel):
    enabled: bool


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "dam-engine"}


@app.post("/api/v1/ingest/proxy")
async def ingest_proxy(payload: dict[str, Any]) -> dict[str, Any]:
    events = payload.get("events") if "events" in payload else [payload]
    accepted = 0
    for raw in events:
        item = ProxyEventItem(**raw)
        ev_dict = item.model_dump()
        if not ev_dict.get("masked_sql"):
            ev_dict["masked_sql"] = ev_dict.get("raw_sql", "")
        await dam_core.submit_event(ev_dict)
        accepted += 1
    return {"accepted": accepted}


@app.get("/api/v1/events")
def list_events(
    source_channel: str | None = Query(default=None),
    db_user: str | None = Query(default=None),
    audit_class: str | None = Query(default=None),
    application_name: str | None = Query(default=None),
    search: str | None = Query(default=None),
    blocked_only: bool = Query(default=False),
    masked_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = []
    if source_channel:
        filters.append(AuditEvent.source_channel == source_channel.upper())
    if db_user:
        filters.append(AuditEvent.db_user == db_user)
    if audit_class:
        filters.append(AuditEvent.audit_class == audit_class.upper())
    if application_name:
        filters.append(AuditEvent.application_name.ilike(f"%{application_name}%"))
    if blocked_only:
        filters.append(AuditEvent.blocked_by_proxy.is_(True))
    if masked_only:
        filters.append(AuditEvent.masking_applied.is_(True))
    if search:
        filters.append(
            or_(
                AuditEvent.masked_sql.ilike(f"%{search}%"),
                AuditEvent.object_name.ilike(f"%{search}%"),
            )
        )

    total = db.execute(select(func.count(AuditEvent.event_id)).where(*filters)).scalar_one()
    rows = (
        db.execute(
            select(AuditEvent).where(*filters).order_by(AuditEvent.event_id.desc()).limit(limit).offset(offset)
        )
        .scalars()
        .all()
    )
    return {"total": total, "items": [_serialize_event(r) for r in rows]}


@app.get("/api/v1/events/stream")
async def stream_events(request: Request) -> StreamingResponse:
    q: asyncio.Queue[str] = asyncio.Queue(maxsize=200)
    _sse_subscribers.add(q)

    async def gen():
        try:
            yield 'event: connected\ndata: {"status":"listening"}\n\n'
            while True:
                if await request.is_disconnected():
                    break
                try:
                    data = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield f"event: audit_event\ndata: {data}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            _sse_subscribers.discard(q)

    return StreamingResponse(gen(), media_type="text/event-stream")


def _serialize_alert(a: Alert) -> dict[str, Any]:
    return {
        "id": a.id,
        "event_id": a.event_id,
        "rule_id": a.rule_id,
        "rule_name": a.rule_name,
        "severity": a.severity,
        "compliance": a.compliance,
        "mitre_attack": a.mitre_attack,
        "description": a.description,
        "evidence": a.evidence,
        "status": a.status,
        "note": a.note,
        "detection_latency_ms": a.detection_latency_ms,
        "created_at": normalize_utc_iso(a.created_at),
    }


@app.get("/api/v1/alerts")
def list_alerts(
    rule_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=150, ge=1, le=1000),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = []
    if rule_id:
        filters.append(Alert.rule_id == rule_id.upper())
    if severity:
        filters.append(Alert.severity == severity.upper())
    if status:
        filters.append(Alert.status == status.upper())
    total = db.execute(select(func.count(Alert.id)).where(*filters)).scalar_one()
    rows = db.execute(select(Alert).where(*filters).order_by(Alert.id.desc()).limit(limit)).scalars().all()
    return {"total": total, "items": [_serialize_alert(a) for a in rows]}


@app.get("/api/v1/alerts/stats")
def alert_stats(db: Session = Depends(get_db)) -> dict[str, Any]:
    by_sev = dict(db.execute(select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity)).all())
    by_stat = dict(db.execute(select(Alert.status, func.count(Alert.id)).group_by(Alert.status)).all())
    latencies = [
        float(x)
        for x in db.execute(
            select(Alert.detection_latency_ms).where(Alert.detection_latency_ms.is_not(None))
        )
        .scalars()
        .all()
    ]
    latencies.sort()
    avg_lat = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    p95_lat = round(latencies[int(0.95 * (len(latencies) - 1))], 2) if latencies else 0.0
    total = sum(by_sev.values())
    fp_cnt = by_stat.get("FALSE_POSITIVE", 0)
    fp_rate = round((fp_cnt / total) * 100.0, 2) if total else 0.0

    return {
        "total": total,
        "by_severity": {
            "CRITICAL": by_sev.get("CRITICAL", 0),
            "HIGH": by_sev.get("HIGH", 0),
            "MEDIUM": by_sev.get("MEDIUM", 0),
            "LOW": by_sev.get("LOW", 0),
        },
        "by_status": {
            "NEW": by_stat.get("NEW", 0),
            "ACKNOWLEDGED": by_stat.get("ACKNOWLEDGED", 0),
            "FALSE_POSITIVE": fp_cnt,
            "RESOLVED": by_stat.get("RESOLVED", 0),
        },
        "avg_latency_ms": avg_lat,
        "p95_latency_ms": p95_lat,
        "fp_rate_percent": fp_rate,
    }


@app.patch("/api/v1/alerts/{alert_id}")
def patch_alert(alert_id: int, payload: AlertPatchRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    alert.status = payload.status
    if payload.note is not None:
        alert.note = payload.note
    db.commit()
    db.refresh(alert)
    return _serialize_alert(alert)


@app.get("/api/v1/alerts/export")
def export_alerts_csv(db: Session = Depends(get_db)) -> Response:
    rows = db.execute(select(Alert).order_by(Alert.id.asc())).scalars().all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["id", "event_id", "rule_id", "rule_name", "severity", "compliance", "mitre_attack", "status", "note", "detection_latency_ms", "description", "created_at"]
    )
    for a in rows:
        writer.writerow(
            [
                a.id,
                a.event_id,
                a.rule_id,
                a.rule_name,
                a.severity,
                a.compliance or "",
                a.mitre_attack or "",
                a.status,
                a.note or "",
                a.detection_latency_ms if a.detection_latency_ms is not None else "",
                a.description or "",
                normalize_utc_iso(a.created_at),
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="alerts_export.csv"'},
    )


@app.get("/api/v1/integrity/verify")
def integrity_verify(
    create_r08: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return verify_vault_integrity(db, create_r08_alert=create_r08)


@app.get("/api/v1/integrity/anchors")
def integrity_anchors() -> dict[str, Any]:
    anchors = load_anchors()
    return {"total": len(anchors), "items": list(reversed(anchors))}


@app.post("/api/v1/integrity/anchor")
def integrity_anchor_now(db: Session = Depends(get_db)) -> dict[str, Any]:
    row = maybe_write_anchor(db, force=True)
    if row is None:
        return {"created": False, "message": "No new unanchored events"}
    return {
        "created": True,
        "anchor": {
            "anchor_id": row.anchor_id,
            "event_id": row.event_id,
            "curr_hmac": row.curr_hmac,
            "anchor_hmac": row.anchor_hmac,
            "timestamp_utc": normalize_utc_iso(row.timestamp_utc),
        },
    }


@app.get("/api/v1/status")
async def system_status(db: Session = Depends(get_db)) -> dict[str, Any]:
    proxy_info: dict[str, Any] = {"status": "OFFLINE", "inline_blocking": False, "blocked_count": 0}
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            resp = await client.get(f"{PROXY_CONTROL_URL}/status")
            if resp.status_code == 200:
                proxy_info = resp.json()
    except Exception:
        pass

    vault_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        vault_ok = False

    new_alerts = db.execute(select(func.count(Alert.id)).where(Alert.status == "NEW")).scalar_one()

    return {
        "pgaudit_heartbeat": {
            "status": canary_monitor.status,
            "last_seen_utc": canary_monitor.last_pgaudit_seen_utc.isoformat(),
            "history": canary_monitor.get_recent_history(db, limit=5),
        },
        "wire_proxy": proxy_info,
        "vault_pg": "ONLINE" if vault_ok else "OFFLINE",
        "new_alerts_count": new_alerts,
    }


@app.post("/api/v1/proxy/blocking")
async def set_proxy_blocking(payload: BlockingToggleRequest) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.post(f"{PROXY_CONTROL_URL}/blocking", json={"enabled": payload.enabled})
            resp.raise_for_status()
            return resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to toggle dam-proxy blocking: {exc}") from exc


@app.get("/api/v1/rules")
def get_rules() -> dict[str, Any]:
    return dam_core.config


@app.post("/api/v1/rules/reload")
async def reload_rules() -> dict[str, Any]:
    cfg = dam_core.load_config()
    await _sync_proxy_patterns()
    return {"reloaded": True, "config": cfg}
