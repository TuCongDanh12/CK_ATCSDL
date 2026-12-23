"""Mini Core Banking Web Application (routes all DB traffic through dam-proxy:5433)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import psycopg
from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

TEMPLATES_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

DB_HOST = os.getenv("BANKING_DB_HOST", "172.28.0.15")  # dam-proxy
DB_PORT = int(os.getenv("BANKING_DB_PORT", "5433"))
DB_NAME = os.getenv("TARGET_DB_NAME", "minibank")
DB_USER = os.getenv("TARGET_APP_USER", "app_svc")
DB_PASS = os.environ["TARGET_APP_PASSWORD"]


def get_conn() -> psycopg.Connection:
    return psycopg.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user=DB_USER,
        password=DB_PASS,
        application_name="banking_web",
        sslmode="disable",
        autocommit=True,
    )


app = FastAPI(title="Mini Core Banking Portal", version="1.0.0")


class TransferRequest(BaseModel):
    from_account_no: str
    to_account_no: str
    amount: float
    note: str = "Web transfer"


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "banking-web"}


@app.get("/", response_class=HTMLResponse)
def index(request: Request, q: str = Query(default=""), msg: str = Query(default="")) -> HTMLResponse:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT "
                "(SELECT count(*) FROM customers), "
                "(SELECT count(*) FROM accounts), "
                "(SELECT count(*) FROM cards), "
                "(SELECT count(*) FROM transactions);"
            )
            stats_row = cur.fetchone()
            overview = {
                "customers": stats_row[0],
                "accounts": stats_row[1],
                "cards": stats_row[2],
                "transactions": stats_row[3],
            }
            if q.strip():
                term = q.strip()
                cur.execute(
                    "SELECT c.id, c.full_name, c.cccd, c.phone, c.email, a.account_no, a.balance, cd.card_number_masked "
                    "FROM customers c "
                    "LEFT JOIN accounts a ON a.customer_id = c.id "
                    "LEFT JOIN cards cd ON cd.customer_id = c.id "
                    "WHERE c.cccd = %s OR c.full_name ILIKE %s "
                    "ORDER BY c.id ASC LIMIT 10;",
                    (term, f"%{term}%"),
                )
            else:
                cur.execute(
                    "SELECT c.id, c.full_name, c.cccd, c.phone, c.email, a.account_no, a.balance, cd.card_number_masked "
                    "FROM customers c "
                    "LEFT JOIN accounts a ON a.customer_id = c.id "
                    "LEFT JOIN cards cd ON cd.customer_id = c.id "
                    "ORDER BY c.id ASC LIMIT 10;"
                )
            customers = [
                {
                    "id": r[0],
                    "full_name": r[1],
                    "cccd": r[2],
                    "phone": r[3],
                    "email": r[4],
                    "account_no": r[5],
                    "balance": float(r[6]) if r[6] is not None else 0.0,
                    "card_masked": r[7] or "—",
                }
                for r in cur.fetchall()
            ]
            cur.execute(
                "SELECT id, from_account_no, to_account_no, amount, note, created_at "
                "FROM transactions ORDER BY id DESC LIMIT 10;"
            )
            txs = [
                {
                    "id": r[0],
                    "from_account": r[1],
                    "to_account": r[2],
                    "amount": float(r[3]),
                    "note": r[4] or "",
                    "created_at": str(r[5])[:19],
                }
                for r in cur.fetchall()
            ]
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"customers": customers, "transactions": txs, "overview": overview, "q": q, "msg": msg},
    )


@app.get("/api/customers")
def api_customers(q: str = Query(default=""), limit: int = Query(default=10, ge=1, le=20)) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            if q.strip():
                term = q.strip()
                cur.execute(
                    "SELECT c.id, c.full_name, c.cccd, c.phone, c.email, a.account_no, a.balance "
                    "FROM customers c LEFT JOIN accounts a ON a.customer_id = c.id "
                    "WHERE c.cccd = %s OR c.full_name ILIKE %s ORDER BY c.id ASC LIMIT %s;",
                    (term, f"%{term}%", limit),
                )
            else:
                cur.execute(
                    "SELECT c.id, c.full_name, c.cccd, c.phone, c.email, a.account_no, a.balance "
                    "FROM customers c LEFT JOIN accounts a ON a.customer_id = c.id "
                    "ORDER BY c.id ASC LIMIT %s;",
                    (limit,),
                )
            rows = [
                {
                    "id": r[0],
                    "full_name": r[1],
                    "cccd": r[2],
                    "phone": r[3],
                    "email": r[4],
                    "account_no": r[5],
                    "balance": float(r[6]) if r[6] is not None else 0.0,
                }
                for r in cur.fetchall()
            ]
    return {"items": rows}


@app.post("/transfer")
def transfer_form(
    from_account_no: str = Form(...),
    to_account_no: str = Form(...),
    amount: float = Form(...),
    note: str = Form("Web transfer"),
) -> RedirectResponse:
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT fn_transfer_funds(%s::varchar, %s::varchar, %s::numeric, %s::text);",
                    (from_account_no.strip(), to_account_no.strip(), amount, note.strip()),
                )
                tx_id = cur.fetchone()[0]
        return RedirectResponse(url=f"/?msg=Transfer+successful+(tx_id={tx_id})", status_code=303)
    except psycopg.Error as exc:
        return RedirectResponse(url=f"/?msg=Transfer+failed:+{str(exc).splitlines()[0]}", status_code=303)


@app.post("/api/transfer")
def api_transfer(payload: TransferRequest) -> dict[str, Any]:
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT fn_transfer_funds(%s::varchar, %s::varchar, %s::numeric, %s::text);",
                    (payload.from_account_no, payload.to_account_no, payload.amount, payload.note),
                )
                tx_id = cur.fetchone()[0]
        return {"status": "ok", "tx_id": tx_id}
    except psycopg.Error as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ==============================================================================
# DEMO ONLY: Intentionally unparameterized route for SQLi testing (TC06)
# ==============================================================================
@app.get("/demo/sqli-search")
def demo_sqli_search(name: str = Query(default="")) -> dict[str, Any]:
    raw_sql = (
        "SELECT id, full_name, cccd, phone, email "
        f"FROM customers WHERE full_name ILIKE '%{name}%' LIMIT 10;"
    )
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(raw_sql)
                rows = [
                    {"col1": r[0], "col2": r[1], "col3": r[2], "col4": r[3], "col5": r[4]}
                    for r in cur.fetchall()
                ]
        return {"demo_flag": "VULNERABLE_SQLI_DEMO", "count": len(rows), "rows": rows}
    except psycopg.Error as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
