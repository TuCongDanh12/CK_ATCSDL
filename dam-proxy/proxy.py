"""Lightweight async PostgreSQL Wire Protocol v3 Proxy with DataRow counting & Inline Blocking."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import struct
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from masker import mask_sql

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("dam_proxy")

LISTEN_HOST = os.getenv("PROXY_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("PROXY_LISTEN_PORT", "5433"))
CONTROL_PORT = int(os.getenv("PROXY_CONTROL_PORT", "8081"))
TARGET_HOST = os.getenv("TARGET_DB_HOST", "172.28.0.20")
TARGET_PORT = int(os.getenv("TARGET_DB_PORT", "5432"))
DAM_ENGINE_URL = os.getenv("DAM_ENGINE_INTERNAL_URL", "http://172.28.0.40:8080").rstrip("/")

# Global runtime state for Inline Blocking & telemetry
_inline_blocking: bool = os.getenv("INLINE_BLOCKING_DEFAULT", "false").lower() == "true"
_blocked_count: int = 0
_blocked_patterns: list[str] = ["DROP TABLE", "DROP DATABASE", "DROP SCHEMA", "TRUNCATE"]


def _compile_blocked_regex(patterns: list[str]) -> re.Pattern[str]:
    escaped = [r"\s+".join(re.escape(part) for part in p.strip().split()) for p in patterns if p.strip()]
    if not escaped:
        return re.compile(r"(?!x)x")
    return re.compile(
        r"^\s*(?:--[^\n]*\n\s*)*(" + "|".join(rf"\b{e}\b" for e in escaped) + r")",
        re.IGNORECASE | re.MULTILINE,
    )


RE_BLOCKED_DDL = _compile_blocked_regex(_blocked_patterns)

IGNORED_APPS = {"pg_isready"}


def _is_blocked_sql(sql_text: str) -> bool:
    return bool(RE_BLOCKED_DDL.search(sql_text or ""))


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_cstr(buf: bytes, offset: int = 0) -> tuple[str, int]:
    end = buf.find(b"\x00", offset)
    if end == -1:
        return buf[offset:].decode("utf-8", errors="replace"), len(buf)
    return buf[offset:end].decode("utf-8", errors="replace"), end + 1


def _parse_startup_params(payload: bytes) -> dict[str, str]:
    params: dict[str, str] = {}
    pos = 4  # skip 4-byte protocol version
    while pos < len(payload):
        if payload[pos : pos + 1] == b"\x00":
            break
        key, pos = _parse_cstr(payload, pos)
        if pos >= len(payload):
            break
        val, pos = _parse_cstr(payload, pos)
        if key:
            params[key] = val
    return params


def _parse_error_fields(payload: bytes) -> dict[str, str]:
    fields: dict[str, str] = {}
    pos = 0
    while pos < len(payload):
        code = payload[pos : pos + 1]
        if not code or code == b"\x00":
            break
        pos += 1
        val, pos = _parse_cstr(payload, pos)
        fields[code.decode("ascii", errors="replace")] = val
    return fields


def _build_error_response(message: str, sqlstate: str = "42501") -> bytes:
    parts = [
        b"SERROR\x00",
        b"VERROR\x00",
        b"C" + sqlstate.encode("ascii") + b"\x00",
        b"M" + message.encode("utf-8") + b"\x00",
        b"\x00",
    ]
    body = b"".join(parts)
    return b"E" + struct.pack("!I", len(body) + 4) + body


def _build_ready_for_query(status: bytes = b"I") -> bytes:
    return b"Z" + struct.pack("!I", 5) + status


def _parse_command_complete_rows(tag: str) -> int:
    # Tags look like: "SELECT 500", "INSERT 0 1", "UPDATE 2", "DELETE 3", "CREATE TABLE"
    parts = tag.strip().split()
    if parts and parts[-1].isdigit():
        return int(parts[-1])
    return 0


def _guess_command_type(sql_text: str, cmd_tag: str = "") -> str:
    if cmd_tag:
        head = cmd_tag.strip().split()[0].upper()
        if head:
            return head
    tokens = sql_text.strip().lstrip("(").split()
    return tokens[0].upper() if tokens else "UNKNOWN"


class ProxyHttpForwarder:
    """Async queued batch sender to dam-engine /api/v1/ingest/proxy."""

    def __init__(self) -> None:
        self.client = httpx.AsyncClient(timeout=5.0)
        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=5000)

    def enqueue(self, event: dict[str, Any]) -> None:
        if (event.get("application_name") or "") in IGNORED_APPS:
            return
        try:
            self.queue.put_nowait(event)
        except asyncio.QueueFull:
            pass

    async def worker(self) -> None:
        while True:
            first = await self.queue.get()
            batch = [first]
            while len(batch) < 50 and not self.queue.empty():
                batch.append(self.queue.get_nowait())
            try:
                await self.client.post(
                    f"{DAM_ENGINE_URL}/api/v1/ingest/proxy",
                    json={"events": batch},
                )
            except Exception as exc:
                logger.debug("Could not deliver %d WIRE_PROXY events: %s", len(batch), exc)


_forwarder: ProxyHttpForwarder | None = None


def _emit_event(event: dict[str, Any]) -> None:
    if _forwarder is not None:
        _forwarder.enqueue(event)


async def _read_backend_frame(reader: asyncio.StreamReader) -> tuple[bytes, bytes]:
    header = await reader.readexactly(5)
    msg_type = header[:1]
    msg_len = struct.unpack("!I", header[1:5])[0]
    payload = await reader.readexactly(msg_len - 4) if msg_len > 4 else b""
    return msg_type, header + payload


async def _read_frontend_frame(reader: asyncio.StreamReader) -> tuple[bytes, bytes, bytes]:
    header = await reader.readexactly(5)
    msg_type = header[:1]
    msg_len = struct.unpack("!I", header[1:5])[0]
    payload = await reader.readexactly(msg_len - 4) if msg_len > 4 else b""
    return msg_type, payload, header + payload


async def handle_pg_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
) -> None:
    global _blocked_count
    peer = client_writer.get_extra_info("peername")
    client_ip = peer[0] if peer else "unknown"
    client_port = peer[1] if peer and len(peer) > 1 else 0
    session_id = f"pxy-{client_ip}-{client_port}-{int(time.time()*1000)%100000}"

    db_writer: asyncio.StreamWriter | None = None
    try:
        # 1. Handle SSLRequest / GSSENCRequest and StartupMessage
        startup_raw = b""
        while True:
            len_bytes = await client_reader.readexactly(4)
            msg_len = struct.unpack("!I", len_bytes)[0]
            body = await client_reader.readexactly(msg_len - 4)
            if len(body) >= 4:
                code = struct.unpack("!I", body[:4])[0]
                if code in (80877103, 80877104):  # SSLRequest or GSSENCRequest
                    client_writer.write(b"N")
                    await client_writer.drain()
                    continue
            startup_raw = len_bytes + body
            break

        params = _parse_startup_params(startup_raw[4:])
        db_user = params.get("user", "")
        db_name = params.get("database", db_user)
        app_name = params.get("application_name", "")

        db_reader, db_writer = await asyncio.open_connection(TARGET_HOST, TARGET_PORT)
        db_writer.write(startup_raw)
        await db_writer.drain()

        # 2. Active bidirectional forwarding from auth handshake onwards
        authenticated = False
        pending_queries: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        prepared_stmts: dict[str, str] = {}
        portals: dict[str, str] = {}
        last_sql_hint = {"sql": ""}

        async def client_to_db() -> None:
            global _blocked_count
            blocking_pipeline = False
            blocked_sql_buf = ""

            while True:
                msg_type, payload, raw_frame = await _read_frontend_frame(client_reader)
                if msg_type == b"X":  # Terminate
                    db_writer.write(raw_frame)
                    await db_writer.drain()
                    break

                # Before first ReadyForQuery, forward auth frames ('p', etc.) verbatim
                if not authenticated:
                    db_writer.write(raw_frame)
                    await db_writer.drain()
                    continue

                if blocking_pipeline:
                    # Drop buffered Bind/Describe/Execute until Sync ('S')
                    if msg_type == b"S":
                        blocking_pipeline = False
                        _blocked_count += 1
                        client_writer.write(
                            _build_error_response("Blocked by Mini-DAM Proxy security policy", "42501")
                            + _build_ready_for_query(b"I")
                        )
                        await client_writer.drain()
                        masked_sql, masking_applied = mask_sql(blocked_sql_buf)
                        _emit_event(
                            {
                                "source_channel": "WIRE_PROXY",
                                "event_time_utc": _utc_iso(),
                                "session_id": session_id,
                                "db_user": db_user,
                                "database_name": db_name,
                                "client_ip": client_ip,
                                "application_name": app_name,
                                "sqlstate_error": "42501",
                                "audit_class": "DDL",
                                "command_type": _guess_command_type(blocked_sql_buf),
                                "object_name": None,
                                "rows_affected": 0,
                                "blocked_by_proxy": True,
                                "raw_sql": blocked_sql_buf,
                                "masked_sql": masked_sql,
                                "masking_applied": masking_applied,
                            }
                        )
                        blocked_sql_buf = ""
                    continue

                if msg_type == b"Q":  # Simple Query
                    sql_text, _ = _parse_cstr(payload, 0)
                    last_sql_hint["sql"] = sql_text
                    if _inline_blocking and _is_blocked_sql(sql_text):
                        _blocked_count += 1
                        client_writer.write(
                            _build_error_response("Blocked by Mini-DAM Proxy security policy", "42501")
                            + _build_ready_for_query(b"I")
                        )
                        await client_writer.drain()
                        masked_sql, masking_applied = mask_sql(sql_text)
                        _emit_event(
                            {
                                "source_channel": "WIRE_PROXY",
                                "event_time_utc": _utc_iso(),
                                "session_id": session_id,
                                "db_user": db_user,
                                "database_name": db_name,
                                "client_ip": client_ip,
                                "application_name": app_name,
                                "sqlstate_error": "42501",
                                "audit_class": "DDL",
                                "command_type": _guess_command_type(sql_text),
                                "object_name": None,
                                "rows_affected": 0,
                                "blocked_by_proxy": True,
                                "raw_sql": sql_text,
                                "masked_sql": masked_sql,
                                "masking_applied": masking_applied,
                            }
                        )
                        continue
                    await pending_queries.put({"sql": sql_text, "event_time": _utc_iso()})

                elif msg_type == b"P":  # Extended Query: Parse
                    stmt_name, pos = _parse_cstr(payload, 0)
                    sql_text, _ = _parse_cstr(payload, pos)
                    prepared_stmts[stmt_name] = sql_text
                    last_sql_hint["sql"] = sql_text
                    if _inline_blocking and _is_blocked_sql(sql_text):
                        blocking_pipeline = True
                        blocked_sql_buf = sql_text
                        continue

                elif msg_type == b"B":  # Extended Query: Bind
                    portal_name, pos = _parse_cstr(payload, 0)
                    stmt_name, _ = _parse_cstr(payload, pos)
                    portals[portal_name] = prepared_stmts.get(stmt_name, last_sql_hint["sql"])

                elif msg_type == b"E":  # Extended Query: Execute
                    portal_name, _ = _parse_cstr(payload, 0)
                    sql_text = portals.get(portal_name, last_sql_hint["sql"])
                    await pending_queries.put({"sql": sql_text, "event_time": _utc_iso()})

                db_writer.write(raw_frame)
                await db_writer.drain()

        async def db_to_client() -> None:
            nonlocal authenticated
            data_row_count = 0
            while True:
                msg_type, raw_frame = await _read_backend_frame(db_reader)
                client_writer.write(raw_frame)
                await client_writer.drain()

                if not authenticated:
                    if msg_type == b"E":
                        err_fields = _parse_error_fields(raw_frame[5:])
                        sqlstate = err_fields.get("C", "")
                        if sqlstate == "28P01":
                            _emit_event(
                                {
                                    "source_channel": "WIRE_PROXY",
                                    "event_time_utc": _utc_iso(),
                                    "session_id": session_id,
                                    "db_user": db_user,
                                    "database_name": db_name,
                                    "client_ip": client_ip,
                                    "application_name": app_name,
                                    "sqlstate_error": sqlstate,
                                    "audit_class": "AUTH",
                                    "command_type": "AUTH_FAIL",
                                    "object_name": db_name,
                                    "rows_affected": 0,
                                    "blocked_by_proxy": False,
                                    "raw_sql": f"FATAL [28P01]: {err_fields.get('M', 'authentication failed')}",
                                }
                            )
                        break
                    if msg_type == b"Z":
                        authenticated = True
                    continue

                if msg_type == b"D":  # DataRow
                    data_row_count += 1
                elif msg_type == b"C":  # CommandComplete
                    tag, _ = _parse_cstr(raw_frame[5:], 0)
                    q_info = pending_queries.get_nowait() if not pending_queries.empty() else {"sql": last_sql_hint["sql"], "event_time": _utc_iso()}
                    sql_text = q_info["sql"]
                    cmd_type = _guess_command_type(sql_text, tag)
                    rows_affected = data_row_count if data_row_count > 0 else _parse_command_complete_rows(tag)
                    data_row_count = 0
                    masked_sql, masking_applied = mask_sql(sql_text)
                    audit_class = "READ" if cmd_type == "SELECT" else ("DDL" if cmd_type in {"CREATE", "ALTER", "DROP", "TRUNCATE"} else "WRITE")
                    _emit_event(
                        {
                            "source_channel": "WIRE_PROXY",
                            "event_time_utc": q_info["event_time"],
                            "session_id": session_id,
                            "db_user": db_user,
                            "database_name": db_name,
                            "client_ip": client_ip,
                            "application_name": app_name,
                            "sqlstate_error": "00000",
                            "audit_class": audit_class,
                            "command_type": cmd_type,
                            "object_name": None,
                            "rows_affected": rows_affected,
                            "blocked_by_proxy": False,
                            "raw_sql": sql_text,
                            "masked_sql": masked_sql,
                            "masking_applied": masking_applied,
                        }
                    )
                elif msg_type == b"E":  # ErrorResponse
                    err_fields = _parse_error_fields(raw_frame[5:])
                    sqlstate = err_fields.get("C", "")
                    q_info = pending_queries.get_nowait() if not pending_queries.empty() else {"sql": last_sql_hint["sql"], "event_time": _utc_iso()}
                    sql_text = q_info["sql"]
                    data_row_count = 0
                    masked_sql, masking_applied = mask_sql(sql_text)
                    _emit_event(
                        {
                            "source_channel": "WIRE_PROXY",
                            "event_time_utc": q_info["event_time"],
                            "session_id": session_id,
                            "db_user": db_user,
                            "database_name": db_name,
                            "client_ip": client_ip,
                            "application_name": app_name,
                            "sqlstate_error": sqlstate,
                            "audit_class": "ERROR",
                            "command_type": _guess_command_type(sql_text),
                            "object_name": None,
                            "rows_affected": 0,
                            "blocked_by_proxy": False,
                            "raw_sql": f"{sql_text} -- ERROR [{sqlstate}]: {err_fields.get('M', '')}",
                            "masked_sql": f"{masked_sql} -- ERROR [{sqlstate}]: {err_fields.get('M', '')}",
                            "masking_applied": masking_applied,
                        }
                    )
                elif msg_type == b"I":  # EmptyQueryResponse
                    if not pending_queries.empty():
                        pending_queries.get_nowait()
                    data_row_count = 0
                elif msg_type == b"Z":  # ReadyForQuery
                    data_row_count = 0

        t1 = asyncio.create_task(client_to_db())
        t2 = asyncio.create_task(db_to_client())
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        for task in done:
            try:
                await task
            except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
                pass
    except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
        pass
    except Exception as exc:
        logger.warning("Proxy connection error from %s: %s", client_ip, exc)
    finally:
        if db_writer is not None:
            db_writer.close()
        client_writer.close()


async def handle_control_http(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    """Minimal HTTP control plane for Inline Blocking toggle, DDL patterns sync, and status."""
    global _inline_blocking, _blocked_patterns, RE_BLOCKED_DDL
    try:
        head_bytes = await reader.readuntil(b"\r\n\r\n")
        head = head_bytes.decode("utf-8", errors="replace")
        lines = head.splitlines()
        first_line = lines[0] if lines else ""
        parts = first_line.split()
        method = parts[0] if len(parts) > 0 else "GET"
        path = parts[1] if len(parts) > 1 else "/"

        content_len = 0
        for hline in lines[1:]:
            if hline.lower().startswith("content-length:"):
                content_len = int(hline.split(":", 1)[1].strip() or "0")

        body_bytes = await reader.readexactly(content_len) if content_len > 0 else b""
        body = body_bytes.decode("utf-8", errors="replace")

        if method == "POST" and path == "/blocking":
            data = json.loads(body or "{}")
            _inline_blocking = bool(data.get("enabled", False))
            logger.info("Inline Blocking toggled -> %s", _inline_blocking)
        elif method == "POST" and path == "/config":
            data = json.loads(body or "{}")
            if isinstance(data.get("blocked_ddl_patterns"), list):
                _blocked_patterns = [str(p) for p in data["blocked_ddl_patterns"]]
                RE_BLOCKED_DDL = _compile_blocked_regex(_blocked_patterns)
                logger.info("Updated blocked_ddl_patterns -> %s", _blocked_patterns)

        resp_payload = json.dumps(
            {
                "status": "ONLINE",
                "inline_blocking": _inline_blocking,
                "blocked_count": _blocked_count,
                "blocked_ddl_patterns": _blocked_patterns,
                "listen_port": LISTEN_PORT,
            }
        ).encode("utf-8")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(resp_payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + resp_payload
        )
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()


async def main() -> None:
    global _forwarder
    _forwarder = ProxyHttpForwarder()
    worker_task = asyncio.create_task(_forwarder.worker())

    pg_server = await asyncio.start_server(handle_pg_client, LISTEN_HOST, LISTEN_PORT)
    ctrl_server = await asyncio.start_server(handle_control_http, "0.0.0.0", CONTROL_PORT)
    logger.info("dam-proxy Wire Protocol v3 listening on %s:%d -> %s:%d (control :%d)", LISTEN_HOST, LISTEN_PORT, TARGET_HOST, TARGET_PORT, CONTROL_PORT)

    async with pg_server, ctrl_server:
        await asyncio.gather(pg_server.serve_forever(), ctrl_server.serve_forever(), worker_task)


if __name__ == "__main__":
    asyncio.run(main())
