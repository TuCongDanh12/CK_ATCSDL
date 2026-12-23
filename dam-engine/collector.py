"""PostgreSQL 16 log_line_prefix + pgaudit tailer with inode/size rotation and Masker."""

from __future__ import annotations

import asyncio
import csv
import io
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Awaitable

from masker import mask_sql

logger = logging.getLogger("dam_engine.collector")

LOG_FILE_PATH = Path(os.getenv("LOG_FILE_PATH", "/var/log/postgresql/postgresql.log"))
IGNORED_APPS = {"pg_isready"}

# Prefix format: '%m|%p|%u|%d|%h|%a|%c|%e| '
RE_PREFIX = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+UTC)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|\s*(.*)$"
)
RE_AUTH_CONN_APP = re.compile(r"application_name=([^\s]+)")
RE_SYNTAX_STMT = re.compile(r"^(?:STATEMENT|QUERY):\s*(.*)$", re.DOTALL)


def _to_utc_iso(pg_ts: str) -> str:
    cleaned = pg_ts.strip()
    if cleaned.endswith(" UTC"):
        cleaned = cleaned[:-4] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        return datetime.now(timezone.utc).isoformat()


def _parse_pgaudit(body: str) -> dict[str, str] | None:
    try:
        fields = next(csv.reader(io.StringIO(body)))
    except Exception:
        return None
    if len(fields) < 8:
        return None
    params = ",".join(fields[8:]).strip() if len(fields) > 8 else ""
    return {
        "audit_class": fields[3].strip().upper() or "MISC",
        "command_type": fields[4].strip().upper() or "UNKNOWN",
        "object_name": fields[6].strip(),
        "statement": fields[7],
        "parameters": "" if params in ("", "<none>", "<not logged>") else params,
    }


def _strip_port(host_str: str) -> str:
    val = (host_str or "").strip()
    if not val or val in {"[unknown]", "[local]"}:
        return val or "local"
    if val.startswith("["):
        return val
    # %h can be IP or IP(port)
    if "(" in val:
        val = val.split("(", 1)[0]
    if val.count(":") == 1:
        return val.split(":", 1)[0]
    return val


def parse_pg_record(lines: list[str]) -> dict[str, Any] | None:
    """Parse one complete (possibly multi-line) PostgreSQL log entry."""
    if not lines:
        return None
    first = lines[0].rstrip("\r\n")
    m = RE_PREFIX.match(first)
    if not m:
        return None

    ts_raw, _pid, db_user, db_name, host_raw, app_name, session_id, sqlstate, msg_first = m.groups()
    app_name = app_name.strip()
    if app_name == "[unknown]":
        app_name = ""
    db_user = "" if db_user.strip() == "[unknown]" else db_user.strip()
    db_name = "" if db_name.strip() == "[unknown]" else db_name.strip()

    if app_name in IGNORED_APPS:
        return None

    # Combine continuation lines (multi-line SQL inside pgaudit or STATEMENT:)
    full_body = msg_first
    statement_extra = ""
    for cont in lines[1:]:
        stripped_cont = cont.lstrip("\t")
        if stripped_cont.startswith("STATEMENT:"):
            statement_extra = stripped_cont[len("STATEMENT:"):].strip()
        elif stripped_cont.startswith("DETAIL:") or stripped_cont.startswith("HINT:"):
            continue
        else:
            full_body += "\n" + cont.rstrip("\r\n")

    client_ip = _strip_port(host_raw)
    event_time_utc = _to_utc_iso(ts_raw)

    # Filter pg_isready connection authorized / disconnection lines
    if "application_name=pg_isready" in full_body:
        return None

    # 1. pgaudit AUDIT line
    idx_audit = full_body.find("AUDIT: ")
    if idx_audit != -1:
        parsed = _parse_pgaudit(full_body[idx_audit + len("AUDIT: "):])
        if not parsed:
            return None
        raw_sql = parsed["statement"]
        if parsed["parameters"]:
            raw_sql = f"{raw_sql} /* params: {parsed['parameters']} */"
        masked_sql, masking_applied = mask_sql(raw_sql)
        return {
            "source_channel": "PGAUDIT",
            "event_time_utc": event_time_utc,
            "session_id": session_id.strip(),
            "db_user": db_user,
            "database_name": db_name,
            "client_ip": client_ip,
            "application_name": app_name,
            "sqlstate_error": sqlstate.strip() or "00000",
            "audit_class": parsed["audit_class"],
            "command_type": parsed["command_type"],
            "object_name": parsed["object_name"] or None,
            "rows_affected": None,
            "blocked_by_proxy": False,
            "raw_sql": raw_sql,
            "masked_sql": masked_sql,
            "masking_applied": masking_applied,
        }

    # 2. FATAL authentication failures (28P01)
    if "FATAL:" in full_body and sqlstate.strip() == "28P01":
        raw_sql = full_body.strip()
        masked_sql, masking_applied = mask_sql(raw_sql)
        return {
            "source_channel": "PGAUDIT",
            "event_time_utc": event_time_utc,
            "session_id": session_id.strip(),
            "db_user": db_user,
            "database_name": db_name,
            "client_ip": client_ip,
            "application_name": app_name,
            "sqlstate_error": "28P01",
            "audit_class": "AUTH_FAIL",
            "command_type": "AUTH_FAIL",
            "object_name": db_name,
            "rows_affected": 0,
            "blocked_by_proxy": False,
            "raw_sql": raw_sql,
            "masked_sql": masked_sql,
            "masking_applied": masking_applied,
        }

    # 3. SQL / Syntax errors (e.g. 42601, 42501)
    if "ERROR:" in full_body:
        raw_sql = f"{statement_extra} -- {full_body.strip()}" if statement_extra else full_body.strip()
        masked_sql, masking_applied = mask_sql(raw_sql)
        return {
            "source_channel": "PGAUDIT",
            "event_time_utc": event_time_utc,
            "session_id": session_id.strip(),
            "db_user": db_user,
            "database_name": db_name,
            "client_ip": client_ip,
            "application_name": app_name,
            "sqlstate_error": sqlstate.strip(),
            "audit_class": "ERROR",
            "command_type": "ERROR",
            "object_name": None,
            "rows_affected": 0,
            "blocked_by_proxy": False,
            "raw_sql": raw_sql,
            "masked_sql": masked_sql,
            "masking_applied": masking_applied,
        }

    return None


async def tail_postgresql_log(
    on_event: Callable[[dict[str, Any]], Awaitable[None]],
    poll_interval: float = 0.25,
) -> None:
    """Continuously tail postgresql.log supporting inode & size rotation."""
    fh = None
    current_inode: int | None = None
    offset = 0
    buffered_lines: list[str] = []

    logger.info("Log collector watching %s (read-only)", LOG_FILE_PATH)

    while True:
        try:
            if not LOG_FILE_PATH.exists():
                await asyncio.sleep(1.0)
                continue

            st = LOG_FILE_PATH.stat()
            if fh is None or st.st_ino != current_inode or st.st_size < offset:
                if fh is not None:
                    # Flush any pending buffered entry
                    if buffered_lines:
                        ev = parse_pg_record(buffered_lines)
                        buffered_lines.clear()
                        if ev:
                            await on_event(ev)
                    fh.close()
                fh = LOG_FILE_PATH.open("r", encoding="utf-8", errors="replace")
                current_inode = st.st_ino
                # Start from end on fresh boot only? No, read from 0 so no events missed,
                # or skip initdb lines via application_name='dam_bootstrap_init'.
                offset = 0
                buffered_lines.clear()
                logger.info("Opened %s (inode=%s, size=%d)", LOG_FILE_PATH, current_inode, st.st_size)

            while True:
                line = fh.readline()
                if not line:
                    break
                offset = fh.tell()
                if RE_PREFIX.match(line):
                    if buffered_lines:
                        ev = parse_pg_record(buffered_lines)
                        buffered_lines.clear()
                        if ev:
                            await on_event(ev)
                    buffered_lines.append(line)
                else:
                    if buffered_lines:
                        buffered_lines.append(line)

            # Flush single/completed entry if waiting slightly (don't hold multi-line forever)
            if buffered_lines:
                # Peek if next read still empty; flush entry if it doesn't look like open quote
                text_so_far = "".join(buffered_lines)
                if "AUDIT: " not in text_so_far or text_so_far.rstrip().endswith((",<none>", ",<not logged>")):
                    ev = parse_pg_record(buffered_lines)
                    buffered_lines.clear()
                    if ev:
                        await on_event(ev)
        except asyncio.CancelledError:
            if fh is not None:
                fh.close()
            raise
        except Exception as exc:
            logger.warning("Collector tail error: %s", exc)

        await asyncio.sleep(poll_interval)
