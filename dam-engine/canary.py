"""Heartbeat Canary monitor: detects silent pgaudit/logging disabling (R07)."""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any

import psycopg
from sqlalchemy import select
from sqlalchemy.orm import Session

from integrity import Alert, CanaryHeartbeat

logger = logging.getLogger("dam_engine.canary")


class CanaryMonitor:
    def __init__(self, session_factory: Any) -> None:
        self.session_factory = session_factory
        self.interval_seconds = max(3, int(os.getenv("CANARY_INTERVAL_SECONDS", "10")))
        self.gap_threshold_seconds = max(10, int(os.getenv("CANARY_GAP_THRESHOLD_SECONDS", "25")))
        self.last_pgaudit_seen_utc: datetime = datetime.now(timezone.utc)
        self.status: str = "ONLINE"
        self._last_r07_alert_utc: datetime | None = None

    def mark_pgaudit_seen(self, seen_at: datetime | None = None) -> None:
        now = seen_at or datetime.now(timezone.utc)
        self.last_pgaudit_seen_utc = now
        if self.status != "ONLINE":
            logger.info("Canary PGAUDIT heartbeat recovered -> ONLINE")
        self.status = "ONLINE"

        with self.session_factory() as db:
            latest = db.execute(
                select(CanaryHeartbeat).order_by(CanaryHeartbeat.id.desc()).limit(1)
            ).scalar_one_or_none()
            if latest and not latest.seen_in_pgaudit:
                latest.seen_in_pgaudit = True
                latest.pgaudit_seen_at = now
                latest.status = "ONLINE"
                db.commit()

    def _send_canary_query(self) -> None:
        with psycopg.connect(
            host=os.getenv("TARGET_DB_HOST", "172.28.0.20"),
            port=int(os.getenv("TARGET_DB_PORT", "5432")),
            dbname=os.getenv("TARGET_DB_NAME", "minibank"),
            user=os.getenv("TARGET_CANARY_USER", "dam_canary"),
            password=os.environ["TARGET_CANARY_PASSWORD"],
            application_name="dam_canary",
            connect_timeout=3,
            autocommit=True,
        ) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 AS dam_canary_heartbeat;")
                cur.fetchone()

    def _check_gap_and_record(self, sent_at: datetime) -> None:
        gap = (sent_at - self.last_pgaudit_seen_utc).total_seconds()
        is_tampered = gap > self.gap_threshold_seconds
        self.status = "TAMPERED" if is_tampered else "ONLINE"

        with self.session_factory() as db:
            db.add(
                CanaryHeartbeat(
                    sent_at=sent_at,
                    seen_in_pgaudit=False,
                    pgaudit_seen_at=None,
                    status=self.status,
                )
            )
            if is_tampered:
                cooldown_ok = (
                    self._last_r07_alert_utc is None
                    or (sent_at - self._last_r07_alert_utc) > timedelta(seconds=60)
                )
                if cooldown_ok:
                    self._last_r07_alert_utc = sent_at
                    db.add(
                        Alert(
                            event_id=None,
                            rule_id="R07",
                            rule_name="Audit Tampering / Heartbeat Lost",
                            severity="CRITICAL",
                            compliance="PCI-DSS 10.2.1.6, 10.3.2",
                            mitre_attack="T1562.001",
                            description=f"Heartbeat Canary lost PGAUDIT confirmation for {gap:.1f}s (threshold {self.gap_threshold_seconds}s). pgaudit may be disabled.",
                            evidence={
                                "gap_seconds": round(gap, 2),
                                "threshold_seconds": self.gap_threshold_seconds,
                                "last_pgaudit_seen_utc": self.last_pgaudit_seen_utc.isoformat(),
                            },
                            status="NEW",
                            detection_latency_ms=round(gap * 1000, 1),
                        )
                    )
            db.commit()

    async def run_forever(self) -> None:
        # Grace period on initial startup
        await asyncio.sleep(3.0)
        self.last_pgaudit_seen_utc = datetime.now(timezone.utc)
        while True:
            sent_at = datetime.now(timezone.utc)
            try:
                await asyncio.to_thread(self._send_canary_query)
            except Exception as exc:
                logger.warning("Canary query execution failed: %s", exc)
            try:
                await asyncio.to_thread(self._check_gap_and_record, sent_at)
            except Exception as exc:
                logger.warning("Canary status persistence failed: %s", exc)
            await asyncio.sleep(self.interval_seconds)

    def get_recent_history(self, db: Session, limit: int = 5) -> list[dict[str, Any]]:
        rows = (
            db.execute(select(CanaryHeartbeat).order_by(CanaryHeartbeat.id.desc()).limit(limit))
            .scalars()
            .all()
        )
        return [
            {
                "id": r.id,
                "sent_at": r.sent_at.isoformat(),
                "seen_in_pgaudit": r.seen_in_pgaudit,
                "pgaudit_seen_at": r.pgaudit_seen_at.isoformat() if r.pgaudit_seen_at else None,
                "status": r.status,
            }
            for r in rows
        ]
