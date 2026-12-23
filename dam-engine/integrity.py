"""HMAC-SHA256 Log Vault integrity chain, External Anchor, and R08 detection."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

logger = logging.getLogger("dam_engine.integrity")

GENESIS_HMAC = "GENESIS"
EVENT_LOCK_KEY = 727001
ANCHOR_LOCK_KEY = 727002


class Base(DeclarativeBase):
    """Declarative base for Vault DB tables."""


class AuditEvent(Base):
    __tablename__ = "audit_events"

    event_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    source_channel: Mapped[str] = mapped_column(String(24), nullable=False)  # PGAUDIT | WIRE_PROXY | CORRELATED
    event_time_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    session_id: Mapped[str | None] = mapped_column(String(96))
    db_user: Mapped[str | None] = mapped_column(String(100))
    database_name: Mapped[str | None] = mapped_column(String(100))
    client_ip: Mapped[str | None] = mapped_column(String(64))
    application_name: Mapped[str | None] = mapped_column(String(128))
    sqlstate_error: Mapped[str | None] = mapped_column(String(16))
    audit_class: Mapped[str | None] = mapped_column(String(32))
    command_type: Mapped[str | None] = mapped_column(String(64))
    object_name: Mapped[str | None] = mapped_column(String(255))
    rows_affected: Mapped[int | None] = mapped_column(Integer, nullable=True)
    blocked_by_proxy: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    masked_sql: Mapped[str] = mapped_column(Text, nullable=False)
    masking_applied: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    ingested_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        default=lambda: datetime.now(timezone.utc),
    )
    prev_hmac: Mapped[str] = mapped_column(String(64), nullable=False)
    curr_hmac: Mapped[str] = mapped_column(String(64), nullable=False)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("audit_events.event_id", ondelete="SET NULL"), nullable=True
    )
    rule_id: Mapped[str] = mapped_column(String(24), nullable=False)
    rule_name: Mapped[str] = mapped_column(String(150), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    compliance: Mapped[str | None] = mapped_column(String(120))
    mitre_attack: Mapped[str | None] = mapped_column(String(80))
    description: Mapped[str | None] = mapped_column(Text)
    evidence: Mapped[dict | None] = mapped_column(JSONB)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="NEW", server_default="NEW")
    note: Mapped[str | None] = mapped_column(Text)
    detection_latency_ms: Mapped[float | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        default=lambda: datetime.now(timezone.utc),
    )


class IntegrityAnchor(Base):
    __tablename__ = "integrity_anchors"

    anchor_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    curr_hmac: Mapped[str] = mapped_column(String(64), nullable=False)
    anchor_hmac: Mapped[str] = mapped_column(String(64), nullable=False)
    timestamp_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class CanaryHeartbeat(Base):
    __tablename__ = "canary_heartbeats"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    seen_in_pgaudit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    pgaudit_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False)  # ONLINE | TAMPERED


def get_hmac_secret() -> str:
    secret = os.environ.get("HMAC_SECRET_KEY", "").strip()
    if not secret:
        raise RuntimeError("HMAC_SECRET_KEY environment variable must be set and non-empty")
    return secret


def get_anchor_file_path() -> Path:
    return Path(os.environ.get("ANCHOR_FILE_PATH", "/anchor/anchors.jsonl"))


def get_anchor_interval_events() -> int:
    return max(1, int(os.environ.get("ANCHOR_INTERVAL_EVENTS", "100")))


def normalize_utc_iso(dt: datetime | str) -> str:
    if isinstance(dt, str):
        cleaned = dt.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        parsed = datetime.fromisoformat(cleaned)
    else:
        parsed = dt
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")


def build_canonical_payload(
    event_id: int,
    event_time_utc: datetime | str,
    source_channel: str,
    db_user: str | None,
    client_ip: str | None,
    application_name: str | None,
    command_type: str | None,
    object_name: str | None,
    rows_affected: int | None,
    blocked_by_proxy: bool,
    masked_sql: str,
    prev_hmac: str,
) -> str:
    payload = {
        "event_id": event_id,
        "event_time_utc": normalize_utc_iso(event_time_utc),
        "source_channel": source_channel,
        "db_user": db_user or "",
        "client_ip": client_ip or "",
        "application_name": application_name or "",
        "command_type": command_type or "",
        "object_name": object_name or "",
        "rows_affected": rows_affected,
        "blocked_by_proxy": bool(blocked_by_proxy),
        "masked_sql": masked_sql,
        "prev_hmac": prev_hmac,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hmac(secret: str, message: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def canonical_anchor_payload(anchor_id: int, event_id: int, curr_hmac: str, timestamp_utc: datetime | str) -> str:
    return json.dumps(
        {
            "anchor_id": anchor_id,
            "event_id": event_id,
            "curr_hmac": curr_hmac,
            "timestamp_utc": normalize_utc_iso(timestamp_utc),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def append_event_to_vault(db: Session, item: dict[str, Any]) -> AuditEvent:
    """Persist one event with serialized HMAC-SHA256 hash chaining."""
    secret = get_hmac_secret()

    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": EVENT_LOCK_KEY})
    last_row = db.execute(
        select(AuditEvent.event_id, AuditEvent.curr_hmac).order_by(AuditEvent.event_id.desc()).limit(1)
    ).first()
    prev_hmac = last_row.curr_hmac if last_row else GENESIS_HMAC

    event_id = db.execute(text("SELECT nextval('audit_events_event_id_seq')")).scalar_one()
    norm_time = datetime.fromisoformat(normalize_utc_iso(item["event_time_utc"]))
    canon = build_canonical_payload(
        event_id=event_id,
        event_time_utc=norm_time,
        source_channel=item["source_channel"],
        db_user=item.get("db_user"),
        client_ip=item.get("client_ip"),
        application_name=item.get("application_name"),
        command_type=item.get("command_type"),
        object_name=item.get("object_name"),
        rows_affected=item.get("rows_affected"),
        blocked_by_proxy=bool(item.get("blocked_by_proxy", False)),
        masked_sql=item["masked_sql"],
        prev_hmac=prev_hmac,
    )
    curr_hmac = compute_hmac(secret, canon)

    row = AuditEvent(
        event_id=event_id,
        source_channel=item["source_channel"],
        event_time_utc=norm_time,
        session_id=item.get("session_id"),
        db_user=item.get("db_user"),
        database_name=item.get("database_name"),
        client_ip=item.get("client_ip"),
        application_name=item.get("application_name"),
        sqlstate_error=item.get("sqlstate_error"),
        audit_class=item.get("audit_class"),
        command_type=item.get("command_type"),
        object_name=item.get("object_name"),
        rows_affected=item.get("rows_affected"),
        blocked_by_proxy=bool(item.get("blocked_by_proxy", False)),
        masked_sql=item["masked_sql"],
        masking_applied=bool(item.get("masking_applied", False)),
        prev_hmac=prev_hmac,
        curr_hmac=curr_hmac,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    maybe_write_anchor(db, force=False)
    return row


def maybe_write_anchor(db: Session, force: bool = False) -> IntegrityAnchor | None:
    """Write checkpoint to /anchor/anchors.jsonl every N events (default 100) or forced."""
    secret = get_hmac_secret()
    interval = get_anchor_interval_events()
    anchor_file = get_anchor_file_path()

    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": ANCHOR_LOCK_KEY})
    latest = db.execute(
        select(AuditEvent.event_id, AuditEvent.curr_hmac).order_by(AuditEvent.event_id.desc()).limit(1)
    ).first()
    if not latest:
        db.commit()
        return None

    last_anchor = db.execute(
        select(IntegrityAnchor).order_by(IntegrityAnchor.anchor_id.desc()).limit(1)
    ).scalar_one_or_none()
    last_anchored_id = last_anchor.event_id if last_anchor else 0
    if latest.event_id <= last_anchored_id:
        db.commit()
        return None
    if not force and (latest.event_id - last_anchored_id) < interval:
        db.commit()
        return None

    anchor_id = db.execute(text("SELECT nextval('integrity_anchors_anchor_id_seq')")).scalar_one()
    ts_iso = normalize_utc_iso(datetime.now(timezone.utc))
    ts_dt = datetime.fromisoformat(ts_iso)
    anchor_hmac = compute_hmac(
        secret,
        canonical_anchor_payload(anchor_id, latest.event_id, latest.curr_hmac, ts_iso),
    )

    anchor_row = IntegrityAnchor(
        anchor_id=anchor_id,
        event_id=latest.event_id,
        curr_hmac=latest.curr_hmac,
        anchor_hmac=anchor_hmac,
        timestamp_utc=ts_dt,
    )
    db.add(anchor_row)
    db.commit()
    db.refresh(anchor_row)

    anchor_file.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "anchor_id": anchor_id,
        "event_id": latest.event_id,
        "curr_hmac": latest.curr_hmac,
        "anchor_hmac": anchor_hmac,
        "timestamp_utc": ts_iso,
    }
    with anchor_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())

    logger.info("Wrote External Anchor #%d at event_id=%d", anchor_id, latest.event_id)
    return anchor_row


def load_anchors() -> list[dict[str, Any]]:
    anchor_file = get_anchor_file_path()
    if not anchor_file.exists():
        return []
    out: list[dict[str, Any]] = []
    with anchor_file.open("r", encoding="utf-8") as fh:
        for idx, line in enumerate(fh, start=1):
            s = line.strip()
            if not s:
                continue
            try:
                out.append(json.loads(s))
            except json.JSONDecodeError:
                out.append({"_corrupt_line": idx, "_raw": s})
    return out


def verify_vault_integrity(db: Session, create_r08_alert: bool = True) -> dict[str, Any]:
    """Verify event_id continuity (ROW_DELETED), HMAC chain (CONTENT_MODIFIED), and External Anchors."""
    secret = get_hmac_secret()
    events = db.execute(select(AuditEvent).order_by(AuditEvent.event_id.asc())).scalars().all()
    anchors = load_anchors()

    tampered_items: list[dict[str, Any]] = []
    hmac_by_id: dict[int, str] = {}
    expected_prev = GENESIS_HMAC
    expected_next_id = 1
    verified_events = 0

    for ev in events:
        hmac_by_id[ev.event_id] = ev.curr_hmac

        # 1. Gap / deletion check
        if ev.event_id > expected_next_id:
            for missing_id in range(expected_next_id, ev.event_id):
                tampered_items.append(
                    {
                        "event_id": missing_id,
                        "reason": "ROW_DELETED",
                        "detail": f"Missing event_id #{missing_id} in audit_events sequence",
                    }
                )
        expected_next_id = ev.event_id + 1

        # 2. HMAC recomputation + chain check
        canon = build_canonical_payload(
            event_id=ev.event_id,
            event_time_utc=ev.event_time_utc,
            source_channel=ev.source_channel,
            db_user=ev.db_user,
            client_ip=ev.client_ip,
            application_name=ev.application_name,
            command_type=ev.command_type,
            object_name=ev.object_name,
            rows_affected=ev.rows_affected,
            blocked_by_proxy=ev.blocked_by_proxy,
            masked_sql=ev.masked_sql,
            prev_hmac=ev.prev_hmac,
        )
        expected_curr = compute_hmac(secret, canon)

        row_ok = True
        if not hmac.compare_digest(ev.curr_hmac, expected_curr):
            row_ok = False
            tampered_items.append(
                {
                    "event_id": ev.event_id,
                    "reason": "CONTENT_MODIFIED",
                    "db_user": ev.db_user,
                    "command_type": ev.command_type,
                    "masked_sql": ev.masked_sql,
                    "stored_hmac": ev.curr_hmac,
                    "expected_hmac": expected_curr,
                }
            )
        elif ev.prev_hmac != expected_prev:
            row_ok = False
            tampered_items.append(
                {
                    "event_id": ev.event_id,
                    "reason": "CHAIN_BROKEN",
                    "stored_prev_hmac": ev.prev_hmac,
                    "expected_prev_hmac": expected_prev,
                }
            )

        if row_ok:
            verified_events += 1

        expected_prev = ev.curr_hmac

    # 3. External Anchor cross-check
    anchor_issues: list[dict[str, Any]] = []
    verified_anchors = 0
    for idx, anchor in enumerate(anchors, start=1):
        if "_corrupt_line" in anchor:
            anchor_issues.append({"anchor_index": idx, "reason": "ANCHOR_CORRUPT"})
            continue
        try:
            canon_a = canonical_anchor_payload(
                int(anchor["anchor_id"]),
                int(anchor["event_id"]),
                anchor["curr_hmac"],
                anchor["timestamp_utc"],
            )
            exp_a_hmac = compute_hmac(secret, canon_a)
        except Exception as exc:
            anchor_issues.append({"anchor_index": idx, "reason": "ANCHOR_MALFORMED", "error": str(exc)})
            continue

        if not hmac.compare_digest(str(anchor.get("anchor_hmac", "")), exp_a_hmac):
            anchor_issues.append({"anchor_id": anchor.get("anchor_id"), "event_id": anchor.get("event_id"), "reason": "ANCHOR_HMAC_INVALID"})
            continue

        eid = int(anchor["event_id"])
        db_hmac = hmac_by_id.get(eid)
        if db_hmac is None:
            anchor_issues.append({"anchor_id": anchor["anchor_id"], "event_id": eid, "reason": "ANCHOR_EVENT_MISSING"})
        elif not hmac.compare_digest(db_hmac, anchor["curr_hmac"]):
            anchor_issues.append(
                {
                    "anchor_id": anchor["anchor_id"],
                    "event_id": eid,
                    "reason": "ANCHOR_MISMATCH",
                    "anchor_hmac_ref": anchor["curr_hmac"],
                    "vault_hmac": db_hmac,
                }
            )
        else:
            verified_anchors += 1

    status = "VALID" if (not tampered_items and not anchor_issues) else "TAMPERED"

    # Trigger R08 CRITICAL alert when tampering is detected
    if status == "TAMPERED" and create_r08_alert:
        summary_reasons = sorted({x["reason"] for x in tampered_items} | {x["reason"] for x in anchor_issues})
        alert = Alert(
            event_id=tampered_items[0]["event_id"] if tampered_items and tampered_items[0]["reason"] != "ROW_DELETED" else None,
            rule_id="R08",
            rule_name="Log Vault Integrity Tampering",
            severity="CRITICAL",
            compliance="PCI-DSS 10.3.1, 10.3.4",
            mitre_attack="T1070",
            description=f"Log Vault tampering detected ({', '.join(summary_reasons)}): {len(tampered_items)} event issue(s), {len(anchor_issues)} anchor issue(s).",
            evidence={
                "tampered_items": tampered_items[:20],
                "anchor_issues": anchor_issues[:20],
            },
            status="NEW",
            detection_latency_ms=1.0,
        )
        db.add(alert)
        db.commit()

    return {
        "status": status,
        "total_events": len(events),
        "verified_events": verified_events,
        "total_anchors": len(anchors),
        "verified_anchors": verified_anchors,
        "tampered_items": tampered_items,
        "anchor_issues": anchor_issues,
        "checked_at_utc": normalize_utc_iso(datetime.now(timezone.utc)),
    }
