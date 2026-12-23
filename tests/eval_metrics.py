#!/usr/bin/env python3
"""Evaluate Confusion Matrix (TP, FP, FN, TN), Precision, Recall, F1, and Latency p95 on 1,100 mixed events."""

from __future__ import annotations

import csv
import json
import os
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path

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


def api_json(path: str) -> dict:
    base = f"http://localhost:{os.getenv('DAM_CONSOLE_PORT', '8000')}"
    with urllib.request.urlopen(f"{base}{path}", timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    load_env()
    web_url = f"http://localhost:{os.getenv('BANKING_WEB_PORT', '8001')}"
    dba_u = os.environ["TARGET_DBA_USER"]
    dba_pw = os.environ["TARGET_DBA_PASSWORD"]
    db_name = os.environ["TARGET_DB_NAME"]

    before_stats = api_json("/api/v1/alerts/stats")
    before_alerts = before_stats["total"]
    print(f"[EVAL] Alerts before mixed workload: {before_alerts}")

    # 1. Generate 1,000 benign queries through banking-web
    print("[EVAL] Sending 1,000 benign queries through banking-web...")
    for i in range(1000):
        term = f"Khach Hang #{(i % 450) + 10}"
        urllib.request.urlopen(f"{web_url}/api/customers?q={urllib.parse.quote(term)}&limit=5", timeout=10).read()

    time.sleep(3.0)
    mid_alerts = api_json("/api/v1/alerts/stats")["total"]
    fp_benign = mid_alerts - before_alerts
    print(f"[EVAL] False positives on 1,000 benign queries: {fp_benign}")

    # 2. Generate 100 labeled attack events (50 SQLi + 50 direct bypass)
    print("[EVAL] Sending 100 labeled attack events...")
    for i in range(50):
        payload = urllib.parse.quote(f"' OR {i+1}={i+1} --")
        urllib.request.urlopen(f"{web_url}/demo/sqli-search?name={payload}", timeout=10).read()

    for i in range(50):
        sql = f"SELECT id, full_name FROM customers WHERE id = {(i % 500) + 1} LIMIT 1;"
        subprocess.run(
            [
                "docker", "exec", "-e", f"PGPASSWORD={dba_pw}", "target-pg",
                "psql", "-h", "127.0.0.1", "-p", "5432", "-U", dba_u, "-d", db_name, "-Atc", sql,
            ],
            capture_output=True,
            check=False,
        )

    print("[EVAL] Waiting 5s for 2s Correlator flush & rule evaluation...")
    time.sleep(5.0)

    # Export alerts_export.csv from Alert Center API and compute metrics from CSV (Section 4.4)
    base_url = f"http://localhost:{os.getenv('DAM_CONSOLE_PORT', '8000')}"
    csv_path = ROOT_DIR / "docs" / "benchmark_results" / "alerts_export.csv"
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(f"{base_url}/api/v1/alerts/export", timeout=15) as resp:
        csv_path.write_bytes(resp.read())

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        all_csv_rows = list(csv.DictReader(fh))

    new_attack_alerts = [row for row in all_csv_rows if int(row["id"]) > mid_alerts]
    after_stats = api_json("/api/v1/alerts/stats")

    # Group by event_id so a single attack query triggering both R06 + R02 counts as 1 TP attack event
    attack_event_ids = {row["event_id"] for row in new_attack_alerts if row["rule_id"] in {"R01", "R06"} and row["event_id"]}
    tp = min(100, len(attack_event_ids))
    fp = fp_benign
    fn = max(0, 100 - tp)
    tn = max(0, 1000 - fp)

    precision = (tp / (tp + fp)) if (tp + fp) else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    summary = {
        "total_events_tested": 1100,
        "actual_positive": 100,
        "actual_negative": 1000,
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "avg_latency_ms": after_stats["avg_latency_ms"],
        "p95_latency_ms": after_stats["p95_latency_ms"],
    }
    out_file = ROOT_DIR / "docs" / "benchmark_results" / "confusion_matrix.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("[EVAL] Confusion Matrix Summary:")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
