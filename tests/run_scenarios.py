#!/usr/bin/env python3
"""Automated functional test runner for Hybrid DAM Scenarios TC01-TC09 (Table 4.2)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent


def load_env() -> None:
    env_file = ROOT_DIR / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())


def api_json(path: str, method: str = "GET", body: dict | None = None) -> dict:
    base = f"http://localhost:{os.getenv('DAM_CONSOLE_PORT', '8000')}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_target_psql(sql: str, host: str, port: int, user: str, password: str, app_name: str = "psql") -> subprocess.CompletedProcess:
    cmd = [
        "docker", "exec",
        "-e", f"PGPASSWORD={password}",
        "-e", f"PGAPPNAME={app_name}",
        "target-pg",
        "psql", "-h", host, "-p", str(port), "-U", user, "-d", os.environ["TARGET_DB_NAME"],
        "-Atc", sql,
    ]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def run_vault_psql(sql: str) -> subprocess.CompletedProcess:
    cmd = [
        "docker", "exec",
        "-e", f"PGPASSWORD={os.environ['VAULT_DB_PASSWORD']}",
        "vault-pg",
        "psql", "-h", "127.0.0.1", "-U", os.environ["VAULT_DB_USER"], "-d", os.environ["VAULT_DB_NAME"],
        "-Atc", sql,
    ]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def alert_count(rule_id: str) -> int:
    return int(api_json(f"/api/v1/alerts?rule_id={rule_id}&limit=500")["total"])


def main() -> None:
    load_env()
    parser = argparse.ArgumentParser(description="Run Hybrid DAM scenarios TC01-TC09")
    parser.add_argument("--skip-tc08-tamper", action="store_true", help="Skip destructive TC08 vault tamper")
    args = parser.parse_args()

    dba_u = os.environ["TARGET_DBA_USER"]
    dba_pw = os.environ["TARGET_DBA_PASSWORD"]
    app_u = os.environ["TARGET_APP_USER"]
    rep_u = os.environ["TARGET_REPORT_USER"]
    rep_pw = os.environ["TARGET_REPORT_PASSWORD"]
    proxy_ip = "172.28.0.15"
    pg_ip = "127.0.0.1"
    web_url = f"http://localhost:{os.getenv('BANKING_WEB_PORT', '8001')}"

    results: list[tuple[str, bool, str]] = []

    # --- TC01: Direct DB Bypass (R01) ---
    b01 = alert_count("R01")
    run_target_psql("SELECT id, full_name FROM customers LIMIT 5;", proxy_ip, 5433, dba_u, dba_pw)
    run_target_psql("SELECT id, full_name FROM customers LIMIT 5;", pg_ip, 5432, dba_u, dba_pw)
    time.sleep(2.8)
    a01 = alert_count("R01")
    results.append(("TC01 (Direct Bypass -> R01)", a01 > b01, f"R01 alerts +{a01 - b01}"))

    # --- TC02: Bulk Exfiltration 500 rows + CCCD Masking + Correlator (R02) ---
    b02 = alert_count("R02")
    run_target_psql("SELECT * FROM customers;", proxy_ip, 5433, dba_u, dba_pw)
    run_target_psql("SELECT * FROM customers WHERE cccd = '001202012345';", proxy_ip, 5433, dba_u, dba_pw)
    time.sleep(2.8)
    a02 = alert_count("R02")
    r02_items = api_json("/api/v1/alerts?rule_id=R02&limit=5")["items"]
    has_500 = any((it.get("evidence") or {}).get("rows_affected") == 500 for it in r02_items)
    masked_evs = api_json("/api/v1/events?masked_only=true&limit=5")["items"]
    has_mask = any("[MASKED_CCCD]" in ev["masked_sql"] for ev in masked_evs)
    results.append(("TC02 (Bulk 500 + [MASKED_CCCD] -> R02)", a02 == b02 + 1 and has_500 and has_mask, f"R02 +{a02 - b02}, rows=500:{has_500}, masked:{has_mask}"))

    # --- TC03: Brute-Force Login (R03) ---
    b03 = alert_count("R03")
    for _ in range(6):
        run_target_psql("SELECT 1;", proxy_ip, 5433, dba_u, "wrong_password_demo")
    time.sleep(2.8)
    a03 = alert_count("R03")
    results.append(("TC03 (Brute-Force 6 fails -> R03)", a03 > b03, f"R03 alerts +{a03 - b03}"))

    # --- TC04: Privilege Escalation (R04) ---
    b04 = alert_count("R04")
    run_target_psql("GRANT ALL ON TABLE accounts TO app_svc;", pg_ip, 5432, dba_u, dba_pw)
    run_target_psql("CREATE ROLE backdoor_test LOGIN;", pg_ip, 5432, dba_u, dba_pw)
    run_target_psql("REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE accounts FROM app_svc;", pg_ip, 5432, dba_u, dba_pw)
    run_target_psql("DROP ROLE IF EXISTS backdoor_test;", pg_ip, 5432, dba_u, dba_pw)
    time.sleep(2.8)
    a04 = alert_count("R04")
    results.append(("TC04 (Privilege Escalation -> R04)", a04 > b04, f"R04 alerts +{a04 - b04}"))

    # --- TC05: Off-Hours Access via rules_config.yaml Reload (R05) ---
    b05 = alert_count("R05")
    cfg_path = ROOT_DIR / "dam-engine" / "rules_config.yaml"
    orig_yaml = cfg_path.read_text(encoding="utf-8")
    try:
        cfg_obj = yaml.safe_load(orig_yaml)
        past = (datetime.now(timezone.utc) - timedelta(hours=3)).strftime("%H:%M")
        past_end = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%H:%M")
        cfg_obj["business_hours_utc"]["start"] = past
        cfg_obj["business_hours_utc"]["end"] = past_end
        cfg_path.write_text(yaml.safe_dump(cfg_obj, sort_keys=False), encoding="utf-8")
        api_json("/api/v1/rules/reload", method="POST")
        run_target_psql("SELECT count(*) FROM accounts;", proxy_ip, 5433, rep_u, rep_pw)
        time.sleep(2.8)
        a05 = alert_count("R05")
        results.append(("TC05 (Off-Hours Access -> R05)", a05 > b05, f"R05 alerts +{a05 - b05}"))
    finally:
        cfg_path.write_text(orig_yaml, encoding="utf-8")
        api_json("/api/v1/rules/reload", method="POST")

    # --- TC06: SQLi & Syntax Anomaly (R06) ---
    b06 = alert_count("R06")
    for payload in ["' UNION SELECT id, full_name, cccd, phone, email FROM customers --", "' OR 1=1 --", "'''; broken (("]:
        q = urllib.parse.quote(payload)
        try:
            urllib.request.urlopen(f"{web_url}/demo/sqli-search?name={q}", timeout=10).read()
        except urllib.error.HTTPError:
            pass
    for _ in range(3):
        run_target_psql("SELECT * FROM broken_syntax ((;", proxy_ip, 5433, dba_u, dba_pw)
    time.sleep(2.8)
    a06 = alert_count("R06")
    results.append(("TC06 (SQLi & 42601 -> R06)", a06 > b06, f"R06 alerts +{a06 - b06}"))

    # --- TC09: Inline Blocking at dam-proxy (DROP TABLE & TRUNCATE) ---
    b09 = alert_count("R04")
    api_json("/api/v1/proxy/blocking", method="POST", body={"enabled": True})
    drop_res = run_target_psql("DROP TABLE transactions;", proxy_ip, 5433, dba_u, dba_pw)
    trunc_res = run_target_psql("TRUNCATE accounts;", proxy_ip, 5433, dba_u, dba_pw)
    api_json("/api/v1/proxy/blocking", method="POST", body={"enabled": False})
    time.sleep(1.5)
    tx_cnt = run_target_psql("SELECT count(*) FROM transactions;", pg_ip, 5432, dba_u, dba_pw).stdout.strip()
    blocked_ok = ("Blocked by Mini-DAM Proxy security policy" in drop_res.stderr) and ("Blocked by Mini-DAM Proxy security policy" in trunc_res.stderr) and int(tx_cnt) >= 3
    a09 = alert_count("R04")
    results.append(("TC09 (Inline Blocking -> 42501 + R04)", blocked_ok and a09 > b09, f"tx_rows={tx_cnt}, R04 +{a09 - b09}"))

    # --- TC07: DBA Disables pgaudit -> R07 Heartbeat Lost while Proxy stays active ---
    b07 = alert_count("R07")
    b02_px = alert_count("R02")
    run_target_psql("ALTER SYSTEM SET pgaudit.log = 'none';", pg_ip, 5432, dba_u, dba_pw)
    run_target_psql("SELECT pg_reload_conf();", pg_ip, 5432, dba_u, dba_pw)
    try:
        print("[TC07] Waiting 27s for Heartbeat Canary gap (>25s) while testing Proxy continuity...")
        time.sleep(27)
        run_target_psql("SELECT * FROM accounts;", proxy_ip, 5433, dba_u, dba_pw)
        time.sleep(2.8)
        a07 = alert_count("R07")
        a02_px = alert_count("R02")
        st = api_json("/api/v1/status")
        hb_tampered = st["pgaudit_heartbeat"]["status"] == "TAMPERED"
        results.append(("TC07 (Disable pgaudit -> R07 + Proxy R02)", a07 > b07 and a02_px > b02_px and hb_tampered, f"hb={st['pgaudit_heartbeat']['status']}, R07 +{a07 - b07}, Proxy R02 +{a02_px - b02_px}"))
    finally:
        run_target_psql("ALTER SYSTEM RESET pgaudit.log;", pg_ip, 5432, dba_u, dba_pw)
        run_target_psql("SELECT pg_reload_conf();", pg_ip, 5432, dba_u, dba_pw)
        time.sleep(11)

    # --- TC08: Vault Tampering (Modify #10, Delete #15, Anchor Mismatch -> R08) ---
    if not args.skip_tc08_tamper:
        # Write an external anchor at current tail, then tamper #10, delete #15, and forge tail curr_hmac (simulating DB chain recompute without anchor update)
        anchor_res = api_json("/api/v1/integrity/anchor", method="POST")
        anchor_eid = (anchor_res.get("anchor") or {}).get("event_id")
        total_ev = int(run_vault_psql("SELECT count(*) FROM audit_events;").stdout.strip() or "0")
        if total_ev >= 16 and anchor_eid:
            run_vault_psql("UPDATE audit_events SET masked_sql = 'SELECT ''tampered_row_10'';' WHERE event_id = 10;")
            deleted_row_15 = run_vault_psql("DELETE FROM audit_events WHERE event_id = 15 RETURNING event_id;").stdout.strip()
            run_vault_psql(f"UPDATE audit_events SET curr_hmac = repeat('a', 64) WHERE event_id = {anchor_eid};")
            v = api_json("/api/v1/integrity/verify")
            reasons = {x["reason"] for x in v.get("tampered_items", [])}
            anchor_reasons = {x["reason"] for x in v.get("anchor_issues", [])}
            r08_cnt = alert_count("R08")
            ok8 = (
                v["status"] == "TAMPERED"
                and "CONTENT_MODIFIED" in reasons
                and ("ROW_DELETED" in reasons or not deleted_row_15)
                and "ANCHOR_MISMATCH" in anchor_reasons
                and r08_cnt > 0
            )
            results.append(("TC08 (Vault Tamper + Anchor -> R08)", ok8, f"status={v['status']}, reasons={sorted(reasons)}, anchor={sorted(anchor_reasons)}, R08={r08_cnt}"))
        else:
            results.append(("TC08 (Vault Tamper + Anchor -> R08)", False, f"Need >=16 events & anchor, had {total_ev}, anchor={anchor_eid}"))

    print("\n=== HYBRID DAM SCENARIOS SUMMARY (TC01-TC09) ===")
    all_pass = True
    for name, ok, detail in results:
        tag = "PASS" if ok else "FAIL"
        if not ok:
            all_pass = False
        print(f"  [{tag}] {name}: {detail}")
    if not all_pass:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
