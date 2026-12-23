"""2-second Sliding-Window Correlator & Rule Engine (R01-R08) with YAML config."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import yaml
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from integrity import Alert, AuditEvent, append_event_to_vault, normalize_utc_iso

logger = logging.getLogger("dam_engine.engine")

RULES_CONFIG_PATH = Path(os.getenv("RULES_CONFIG_PATH", "/app/rules_config.yaml"))

RE_SQLI_PATTERNS = [
    ("UNION_SELECT", re.compile(r"\bUNION\s+(ALL\s+)?SELECT\b", re.IGNORECASE)),
    (
        "TAUTOLOGY",
        re.compile(
            r"(\bOR\b|\bAND\b)\s+('[^']+'\s*=\s*'[^']+'|\d+\s*=\s*\d+|TRUE\b)",
            re.IGNORECASE,
        ),
    ),
    ("TIME_BASED_SLEEP", re.compile(r"\bpg_sleep\s*\(", re.IGNORECASE)),
    (
        "SCHEMA_ENUMERATION",
        re.compile(r"\binformation_schema\.(tables|columns|schemata)\b", re.IGNORECASE),
    ),
]

RE_PRIV_DDL = re.compile(
    r"(\bGRANT\b|\bREVOKE\b|\bCREATE\s+(ROLE|USER)\b|\bALTER\s+(ROLE|USER)\b.*\b(SUPERUSER|CREATEDB|CREATEROLE)\b|\bDROP\s+(TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\b)",
    re.IGNORECASE | re.DOTALL,
)
RE_AUDIT_DISABLE = re.compile(
    r"(\bALTER\s+SYSTEM\b.*\b(pgaudit|log_destination|logging_collector|log_connections|log_statement)\b"
    r"|\b(SET|RESET)\s+pgaudit\."
    r"|\bDROP\s+EXTENSION\b.*\bpgaudit\b)",
    re.IGNORECASE | re.DOTALL,
)
RE_COPY_TO = re.compile(r"\bCOPY\b.*\bTO\b", re.IGNORECASE | re.DOTALL)
RE_SELECT_STMT = re.compile(r"^\s*SELECT\b", re.IGNORECASE)
RE_HAS_LIMIT_OR_WHERE = re.compile(r"\b(LIMIT\s+(\d+|\$\d+)|WHERE)\b", re.IGNORECASE)


def _sql_fingerprint(masked_sql: str) -> str:
    """Normalize SQL across PGAUDIT and WIRE_PROXY for 2-second correlation."""
    cleaned = masked_sql or ""
    cleaned = re.sub(r"/\*\s*params:.*?\*/", "", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"\s*--\s*ERROR\s*\[.*$", "", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"\s+", " ", cleaned).strip().rstrip(";").lower()
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:24]


class HybridDamEngine:
    """Coordinates 2-second event correlation, Vault persistence, and R01-R08 rules."""

    def __init__(
        self,
        session_factory: Any,
        on_persisted_event: Callable[[AuditEvent], None] | None = None,
        on_canary_seen: Callable[[datetime], None] | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.on_persisted_event = on_persisted_event
        self.on_canary_seen = on_canary_seen
        self.correlator_window = float(os.getenv("CORRELATOR_WINDOW_SECONDS", "2.0"))
        self.config: dict[str, Any] = {}
        self.load_config()

        # Key: (db_user, sql_fp) -> {"event": dict, "timer": asyncio.Task}
        self._pending: dict[tuple[str, str], dict[str, Any]] = {}
        # Deduplicate multi-relation pgaudit.log_relation lines for an already-correlated SQL
        self._recent_correlated: dict[tuple[str, str, str], float] = {}
        self._lock = asyncio.Lock()

    def load_config(self) -> dict[str, Any]:
        with RULES_CONFIG_PATH.open("r", encoding="utf-8") as fh:
            self.config = yaml.safe_load(fh) or {}
        logger.info("Loaded rules_config.yaml (%d rules)", len(self.config.get("rules", {})))
        return self.config

    def _is_ignored(self, event: dict[str, Any]) -> bool:
        app = (event.get("application_name") or "").strip()
        ignored = set(self.config.get("whitelist", {}).get("ignored_apps", []))
        if app in ignored:
            return True
        if "dam_canary_heartbeat" in (event.get("masked_sql") or ""):
            return True
        return False

    async def submit_event(self, event: dict[str, Any]) -> None:
        """Accept an event from PGAUDIT or WIRE_PROXY and correlate within 2s window."""
        app = (event.get("application_name") or "").strip()
        channel = event.get("source_channel", "PGAUDIT")

        # Update Heartbeat Canary tracker if PGAUDIT saw the canary query
        if channel == "PGAUDIT" and (
            app == "dam_canary" or "dam_canary_heartbeat" in (event.get("masked_sql") or "")
        ):
            if self.on_canary_seen:
                self.on_canary_seen(datetime.now(timezone.utc))
            return

        if self._is_ignored(event):
            return

        # Proxy-blocked events never reach PostgreSQL -> persist and alert immediately (<5ms)
        if event.get("blocked_by_proxy"):
            await asyncio.to_thread(self._persist_and_evaluate, event)
            return

        sql_fp = _sql_fingerprint(event.get("masked_sql") or "")
        if event.get("audit_class") == "AUTH_FAIL":
            sql_fp = "AUTH_FAIL"
        key = (event.get("db_user") or "", sql_fp)

        async with self._lock:
            now_mono = asyncio.get_running_loop().time()
            # Prune expired recent-correlated markers (> 2.5s)
            stale_keys = [k for k, ts in self._recent_correlated.items() if now_mono - ts > 2.5]
            for k in stale_keys:
                del self._recent_correlated[k]

            rel_key = (event.get("db_user") or "", event.get("session_id") or "", sql_fp)
            if channel == "PGAUDIT" and rel_key in self._recent_correlated:
                return

            existing = self._pending.get(key)
            if existing and existing["event"]["source_channel"] != channel:
                # Match found across PGAUDIT and WIRE_PROXY within 2s window!
                existing["timer"].cancel()
                other = existing["event"]
                del self._pending[key]
                merged = self._merge_events(other, event)
                self._recent_correlated[(merged.get("db_user") or "", merged.get("session_id") or "", sql_fp)] = now_mono
                await asyncio.to_thread(self._persist_and_evaluate, merged)
                return

            # No counterpart yet -> hold in 2s sliding buffer
            if existing:
                # Same channel repeated within 2s -> flush old one immediately
                existing["timer"].cancel()
                old_ev = existing["event"]
                del self._pending[key]
                asyncio.create_task(asyncio.to_thread(self._persist_and_evaluate, old_ev))

            timer = asyncio.create_task(self._flush_after_delay(key))
            self._pending[key] = {"event": event, "timer": timer}

    async def _flush_after_delay(self, key: tuple[str, str]) -> None:
        try:
            await asyncio.sleep(self.correlator_window)
            async with self._lock:
                entry = self._pending.pop(key, None)
            if entry:
                await asyncio.to_thread(self._persist_and_evaluate, entry["event"])
        except asyncio.CancelledError:
            pass

    @staticmethod
    def _merge_events(ev_a: dict[str, Any], ev_b: dict[str, Any]) -> dict[str, Any]:
        pg = ev_a if ev_a["source_channel"] == "PGAUDIT" else ev_b
        px = ev_a if ev_a["source_channel"] == "WIRE_PROXY" else ev_b

        # Prefer PGAUDIT SQL if it includes /* params: ... */, else proxy SQL
        pg_sql = pg.get("masked_sql") or ""
        px_sql = px.get("masked_sql") or ""
        best_sql = pg_sql if len(pg_sql) >= len(px_sql) else px_sql

        return {
            "source_channel": "CORRELATED",
            "event_time_utc": px.get("event_time_utc") or pg.get("event_time_utc"),
            "session_id": pg.get("session_id") or px.get("session_id"),
            "db_user": pg.get("db_user") or px.get("db_user"),
            "database_name": pg.get("database_name") or px.get("database_name"),
            "client_ip": px.get("client_ip") or pg.get("client_ip"),
            "application_name": pg.get("application_name") or px.get("application_name"),
            "sqlstate_error": px.get("sqlstate_error") or pg.get("sqlstate_error"),
            "audit_class": pg.get("audit_class") or px.get("audit_class"),
            "command_type": pg.get("command_type") or px.get("command_type"),
            "object_name": pg.get("object_name") or px.get("object_name"),
            "rows_affected": px.get("rows_affected"),
            "blocked_by_proxy": bool(px.get("blocked_by_proxy", False)),
            "masked_sql": best_sql,
            "masking_applied": bool(pg.get("masking_applied") or px.get("masking_applied")),
        }

    def _persist_and_evaluate(self, event_data: dict[str, Any]) -> None:
        with self.session_factory() as db:
            ev = append_event_to_vault(db, event_data)
            self._evaluate_rules(db, ev)
        if self.on_persisted_event:
            self.on_persisted_event(ev)

    def _is_whitelisted_app(self, ev: AuditEvent) -> bool:
        identities = self.config.get("whitelist", {}).get("app_identities", [])
        proxy_ip = self.config.get("proxy_ip", "172.28.0.15")
        obj = (ev.object_name or "").lower()
        sql = (ev.masked_sql or "").lower()
        for ident in identities:
            # For PGAUDIT-only inner queries (e.g. inside fn_transfer_funds), client_ip at PG is proxy_ip
            ip_ok = (ev.client_ip == ident.get("client_ip")) or (
                ev.source_channel == "PGAUDIT" and ev.client_ip == proxy_ip
            )
            if (
                ev.db_user == ident.get("db_user")
                and ev.application_name == ident.get("application_name")
                and ip_ok
            ):
                allowed_objs = [o.lower() for o in ident.get("allowed_objects", [])]
                if not allowed_objs:
                    return True
                # Verify object_name (if present) or referenced sensitive tables fall inside allowed_objects
                if obj:
                    return any(re.search(rf"\b{re.escape(o)}\b", obj) for o in allowed_objs)
                return any(re.search(rf"\b{re.escape(o)}\b", sql) for o in allowed_objs)
        return False

    def _touches_sensitive(self, ev: AuditEvent) -> bool:
        tables = self.config.get("whitelist", {}).get("sensitive_tables", ["customers", "accounts", "cards", "transactions"])
        obj = (ev.object_name or "").lower()
        sql = (ev.masked_sql or "").lower()
        return any(
            re.search(rf"\b{re.escape(t)}\b", obj) or re.search(rf"\b{re.escape(t)}\b", sql)
            for t in tables
        )

    def _recent_alert_exists(
        self, db: Session, rule_id: str, cooldown_sec: int = 30, match_key: str | None = None, match_val: Any = None
    ) -> bool:
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=cooldown_sec)
        rows = (
            db.execute(
                select(Alert).where(Alert.rule_id == rule_id, Alert.created_at >= cutoff).order_by(Alert.id.desc()).limit(20)
            )
            .scalars()
            .all()
        )
        if not match_key:
            return len(rows) > 0
        return any((r.evidence or {}).get(match_key) == match_val for r in rows)

    def _emit_alert(
        self,
        db: Session,
        ev: AuditEvent,
        rule_id: str,
        description: str,
        evidence: dict[str, Any],
    ) -> None:
        rule_meta = self.config.get("rules", {}).get(rule_id, {})
        if not rule_meta.get("enabled", True):
            return
        latency_ms = max(0.5, (datetime.now(timezone.utc) - ev.event_time_utc).total_seconds() * 1000.0)
        alert = Alert(
            event_id=ev.event_id,
            rule_id=rule_id,
            rule_name=rule_meta.get("name", rule_id),
            severity=rule_meta.get("severity", "HIGH"),
            compliance=rule_meta.get("compliance"),
            mitre_attack=rule_meta.get("mitre"),
            description=description,
            evidence=evidence,
            status="NEW",
            detection_latency_ms=round(latency_ms, 2),
        )
        db.add(alert)

    def _evaluate_rules(self, db: Session, ev: AuditEvent) -> None:
        sql = ev.masked_sql or ""
        proxy_ip = self.config.get("proxy_ip", "172.28.0.15")
        cmd = (ev.command_type or "").upper()
        aclass = (ev.audit_class or "").upper()
        rules_cfg = self.config.get("rules", {})

        # Ignore transaction control / internal boilerplate for R01/R02/R05
        is_tx_ctrl = cmd in {"BEGIN", "COMMIT", "END", "ROLLBACK", "SET", "SHOW"}

        # --- R01: Direct DB Bypass / Rogue Client ---
        if not is_tx_ctrl and aclass not in {"AUTH_FAIL", "ERROR"} and self._touches_sensitive(ev):
            direct_to_5432 = ev.source_channel == "PGAUDIT" and ev.client_ip not in {proxy_ip, "local", "[local]"}
            rogue_client = not self._is_whitelisted_app(ev)
            if direct_to_5432 or rogue_client:
                self._emit_alert(
                    db,
                    ev,
                    "R01",
                    f"Direct DB bypass or unauthorized client '{ev.application_name or '<none>'}' from {ev.client_ip} (user={ev.db_user}).",
                    {
                        "source_channel": ev.source_channel,
                        "db_user": ev.db_user,
                        "client_ip": ev.client_ip,
                        "application_name": ev.application_name,
                        "object_name": ev.object_name,
                        "masked_sql": sql,
                    },
                )

        # --- R02: Bulk Data Exfiltration ---
        r02_cfg = rules_cfg.get("R02", {})
        rows_thresh = int(r02_cfg.get("rows_threshold", 100))
        if not is_tx_ctrl and self._touches_sensitive(ev):
            if ev.rows_affected is not None and ev.rows_affected > rows_thresh:
                self._emit_alert(
                    db,
                    ev,
                    "R02",
                    f"Bulk data exfiltration: {ev.rows_affected} rows returned (threshold > {rows_thresh}) by '{ev.db_user}'.",
                    {
                        "reason": "ROWS_AFFECTED_EXCEEDED",
                        "rows_affected": ev.rows_affected,
                        "db_user": ev.db_user,
                        "client_ip": ev.client_ip,
                        "masked_sql": sql,
                    },
                )
            elif ev.source_channel == "PGAUDIT" and ev.rows_affected is None and ev.client_ip != proxy_ip:
                if RE_COPY_TO.search(sql):
                    self._emit_alert(
                        db,
                        ev,
                        "R02",
                        f"Bulk export via COPY TO executed directly on DBMS by '{ev.db_user}'.",
                        {"reason": "COPY_TO", "db_user": ev.db_user, "masked_sql": sql},
                    )
                elif (
                    RE_SELECT_STMT.search(sql)
                    and not RE_HAS_LIMIT_OR_WHERE.search(sql)
                    and not re.search(r"^\s*SELECT\s+COUNT\s*\(", sql, re.IGNORECASE)
                    and not re.search(r"\bFOR\s+(KEY\s+)?SHARE\b", sql, re.IGNORECASE)
                ):
                    self._emit_alert(
                        db,
                        ev,
                        "R02",
                        f"Fallback R02: Unbounded SELECT without LIMIT/WHERE on sensitive table by '{ev.db_user}'.",
                        {"reason": "FALLBACK_UNBOUNDED_SELECT", "db_user": ev.db_user, "masked_sql": sql},
                    )
                elif aclass == "READ":
                    cutoff = ev.event_time_utc - timedelta(seconds=60)
                    cnt = db.execute(
                        select(func.count(AuditEvent.event_id)).where(
                            AuditEvent.audit_class == "READ",
                            AuditEvent.db_user == ev.db_user,
                            AuditEvent.event_time_utc >= cutoff,
                        )
                    ).scalar_one()
                    fb_thresh = int(r02_cfg.get("fallback_queries_per_min", 20))
                    if cnt >= fb_thresh and not self._recent_alert_exists(
                        db, "R02", cooldown_sec=60, match_key="burst_user", match_val=ev.db_user
                    ):
                        self._emit_alert(
                            db,
                            ev,
                            "R02",
                            f"Fallback R02: Sensitive READ burst ({cnt} queries/60s) by '{ev.db_user}'.",
                            {"reason": "FALLBACK_READ_BURST", "burst_user": ev.db_user, "count_60s": cnt, "masked_sql": sql},
                        )

        # --- R03: Brute-Force Login ---
        if aclass == "AUTH_FAIL" or ev.sqlstate_error == "28P01":
            r03_cfg = rules_cfg.get("R03", {})
            win = int(r03_cfg.get("window_seconds", 60))
            thresh = int(r03_cfg.get("failures_threshold", 5))
            cutoff = ev.event_time_utc - timedelta(seconds=win)
            fails = db.execute(
                select(func.count(AuditEvent.event_id)).where(
                    AuditEvent.audit_class == "AUTH_FAIL",
                    AuditEvent.client_ip == ev.client_ip,
                    AuditEvent.event_time_utc >= cutoff,
                )
            ).scalar_one()
            if fails >= thresh and not self._recent_alert_exists(
                db, "R03", cooldown_sec=45, match_key="source_ip", match_val=ev.client_ip
            ):
                self._emit_alert(
                    db,
                    ev,
                    "R03",
                    f"Brute-force login detected: {fails} authentication failures (28P01) in {win}s from {ev.client_ip}.",
                    {"source_ip": ev.client_ip, "db_user": ev.db_user, "failures": fails, "masked_sql": sql},
                )

        # --- R04: Privilege Escalation & Destructive DDL/DCL ---
        if not is_tx_ctrl and aclass != "AUTH_FAIL" and RE_PRIV_DDL.search(sql):
            self._emit_alert(
                db,
                ev,
                "R04",
                f"Privilege escalation or destructive DDL/DCL ({cmd}) by '{ev.db_user}'"
                + (" [BLOCKED BY PROXY]" if ev.blocked_by_proxy else ""),
                {
                    "db_user": ev.db_user,
                    "client_ip": ev.client_ip,
                    "blocked_by_proxy": ev.blocked_by_proxy,
                    "command_type": cmd,
                    "masked_sql": sql,
                },
            )

        # --- R05: Off-Hours Access ---
        bh = self.config.get("business_hours_utc", {})
        if bh.get("enabled", True) and ev.db_user in set(bh.get("monitored_users", [])):
            hhmm = ev.event_time_utc.strftime("%H:%M")
            start_h = bh.get("start", "08:00")
            end_h = bh.get("end", "17:30")
            in_hours = (start_h <= hhmm <= end_h) if start_h <= end_h else (hhmm >= start_h or hhmm <= end_h)
            if not in_hours:
                self._emit_alert(
                    db,
                    ev,
                    "R05",
                    f"Off-hours access at {hhmm} UTC (allowed {start_h}-{end_h} UTC) by '{ev.db_user}'.",
                    {"db_user": ev.db_user, "event_hhmm_utc": hhmm, "allowed_window": f"{start_h}-{end_h}", "masked_sql": sql},
                )

        # --- R06: SQL Syntax Anomaly & SQLi Signatures ---
        matched_sqli = [name for name, pat in RE_SQLI_PATTERNS if pat.search(sql)]
        if matched_sqli == ["SCHEMA_ENUMERATION"] and ev.db_user in {"postgres", "dba_ops"}:
            matched_sqli = []
        if matched_sqli:
            self._emit_alert(
                db,
                ev,
                "R06",
                f"SQL Injection pattern ({', '.join(matched_sqli)}) detected from '{ev.db_user}'.",
                {"patterns": matched_sqli, "db_user": ev.db_user, "client_ip": ev.client_ip, "masked_sql": sql},
            )
        elif ev.sqlstate_error == "42601":
            r06_cfg = rules_cfg.get("R06", {})
            win = int(r06_cfg.get("window_seconds", 30))
            thresh = int(r06_cfg.get("syntax_errors_threshold", 3))
            cutoff = ev.event_time_utc - timedelta(seconds=win)
            err_cnt = db.execute(
                select(func.count(AuditEvent.event_id)).where(
                    AuditEvent.sqlstate_error == "42601",
                    AuditEvent.db_user == ev.db_user,
                    AuditEvent.event_time_utc >= cutoff,
                )
            ).scalar_one()
            if err_cnt >= thresh and not self._recent_alert_exists(
                db, "R06", cooldown_sec=30, match_key="syntax_user", match_val=ev.db_user
            ):
                self._emit_alert(
                    db,
                    ev,
                    "R06",
                    f"SQL syntax error burst ({err_cnt} SQLSTATE 42601 errors in {win}s) for '{ev.db_user}'.",
                    {"syntax_user": ev.db_user, "error_count": err_cnt, "masked_sql": sql},
                )

        # --- R07: Audit Tampering via SQL ---
        if not is_tx_ctrl and RE_AUDIT_DISABLE.search(sql):
            self._emit_alert(
                db,
                ev,
                "R07",
                f"DBA attempted to alter/disable DBMS audit configuration ({cmd}) by '{ev.db_user}'.",
                {"db_user": ev.db_user, "client_ip": ev.client_ip, "masked_sql": sql},
            )

        db.commit()
