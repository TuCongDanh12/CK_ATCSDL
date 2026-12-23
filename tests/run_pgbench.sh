#!/usr/bin/env bash
# Benchmark 4 configurations x N runs using pgbench (Section 4.3, Table 4.3):
#   1. Baseline (pgaudit=none, direct target-pg:5432)
#   2. pgaudit write+ddl+role (direct target-pg:5432)
#   3. pgaudit read+write+ddl+role (direct target-pg:5432)
#   4. Hybrid (pgaudit write+ddl+role + all pgbench traffic via dam-proxy:5433)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$ROOT_DIR/docs/benchmark_results"
mkdir -p "$OUT_DIR"

set -a
source "$ROOT_DIR/.env"
set +a

CLIENTS="${PGBENCH_CLIENTS:-10}"
THREADS="${PGBENCH_THREADS:-2}"
DURATION="${PGBENCH_DURATION:-60}"
RUNS="${PGBENCH_RUNS:-5}"
SCALE="${PGBENCH_SCALE:-10}"

echo "[INFO] Initializing pgbench (scale=$SCALE) directly on target-pg..."
docker exec -e PGPASSWORD="$TARGET_DB_ADMIN_PASSWORD" target-pg \
  pgbench -i -s "$SCALE" -U "$TARGET_DB_ADMIN_USER" "$TARGET_DB_NAME" \
  > "$OUT_DIR/hybrid_pgbench_init.log" 2>&1

restore_pg() {
  docker exec -e PGPASSWORD="$TARGET_DB_ADMIN_PASSWORD" target-pg \
    psql -U "$TARGET_DB_ADMIN_USER" -d "$TARGET_DB_NAME" \
    -c "ALTER SYSTEM RESET pgaudit.log;" \
    -c "ALTER SYSTEM RESET log_statement;" \
    -c "SELECT pg_reload_conf();" >/dev/null || true
}
trap restore_pg EXIT

run_config() {
  local cfg_id="$1"
  local pg_host="$2"
  local pg_port="$3"
  local pgaudit_stmt="$4"
  local summary_csv="$OUT_DIR/hybrid_${cfg_id}.csv"
  echo "run,tps,avg_ms,p95_ms,log_mb_per_min" > "$summary_csv"

  docker exec -e PGPASSWORD="$TARGET_DB_ADMIN_PASSWORD" target-pg \
    psql -U "$TARGET_DB_ADMIN_USER" -d "$TARGET_DB_NAME" \
    -c "$pgaudit_stmt" \
    -c "ALTER SYSTEM SET log_statement = 'none';" \
    -c "SELECT pg_reload_conf();" >/dev/null
  sleep 2

  for r in $(seq 1 "$RUNS"); do
    local log_before
    log_before=$(docker exec target-pg stat -c%s /var/log/postgresql/postgresql.log)
    local out_txt="$OUT_DIR/hybrid_${cfg_id}_run${r}.txt"

    # Run pgbench inside target-pg container (targeting either 127.0.0.1:5432 or dam-proxy 172.28.0.15:5433)
    docker exec -e PGPASSWORD="$TARGET_DB_ADMIN_PASSWORD" target-pg bash -lc \
      "rm -f /tmp/pgbench_log.* && cd /tmp && pgbench -c $CLIENTS -j $THREADS -T $DURATION --report-per-command -l --log-prefix=pgbench_log -h $pg_host -p $pg_port -U $TARGET_DB_ADMIN_USER $TARGET_DB_NAME" \
      > "$out_txt"

    local log_after
    log_after=$(docker exec target-pg stat -c%s /var/log/postgresql/postgresql.log)

    # Calculate p95 latency from pgbench_log.* on host python3 (target-pg has no python3)
    local metrics
    metrics=$(docker exec target-pg sh -c 'cat /tmp/pgbench_log.* 2>/dev/null' | python3 -c "
import sys
lats = []
for line in sys.stdin:
    parts = line.strip().split()
    if len(parts) >= 3:
        try:
            lats.append(int(parts[2]) / 1000.0)
        except ValueError:
            pass
lats.sort()
p95 = lats[int(0.95 * (len(lats) - 1))] if lats else 0.0
print(f'{p95:.3f}')
" 2>/dev/null || echo "0.000")

    local tps avg_ms mb_min
    tps=$(grep -E "^tps =" "$out_txt" | awk '{print $3}')
    avg_ms=$(grep -E "^latency average =" "$out_txt" | awk '{print $4}')
    mb_min=$(python3 -c "print(f'{(($log_after - $log_before) / (1024*1024)) * (60.0 / $DURATION):.2f}')")
    echo "$r,$tps,$avg_ms,$metrics,$mb_min" >> "$summary_csv"
    echo "  [$cfg_id run $r/$RUNS] TPS=$tps | avg=${avg_ms}ms | p95=${metrics}ms | log=${mb_min} MB/min"
    sleep 3
  done
}

run_config "01_baseline" "127.0.0.1" "5432" "ALTER SYSTEM SET pgaudit.log = 'none';"
run_config "02_pgaudit_write" "127.0.0.1" "5432" "ALTER SYSTEM SET pgaudit.log = 'write, ddl, role';"
run_config "03_pgaudit_full" "127.0.0.1" "5432" "ALTER SYSTEM SET pgaudit.log = 'read, write, ddl, role';"
run_config "04_hybrid_proxy" "172.28.0.15" "5433" "ALTER SYSTEM SET pgaudit.log = 'write, ddl, role';"

python3 - << 'PY' > "$OUT_DIR/hybrid_pgbench_summary.txt"
import csv, statistics
from pathlib import Path

out_dir = Path("/mnt/c/t01/csdl/web_ck/docs/benchmark_results")
cfgs = ["01_baseline", "02_pgaudit_write", "03_pgaudit_full", "04_hybrid_proxy"]
base_tps = None

for c in cfgs:
    rows = list(csv.DictReader((out_dir / f"hybrid_{c}.csv").open()))
    tps_vals = [float(r["tps"]) for r in rows]
    avg_vals = [float(r["avg_ms"]) for r in rows]
    p95_vals = [float(r["p95_ms"]) for r in rows]
    mb_vals = [float(r["log_mb_per_min"]) for r in rows]
    m_tps = statistics.mean(tps_vals)
    sd_tps = statistics.stdev(tps_vals) if len(tps_vals) > 1 else 0.0
    if base_tps is None:
        base_tps = m_tps
    drop_pct = ((base_tps - m_tps) / base_tps) * 100.0 if base_tps else 0.0
    print(f"{c}: TPS={m_tps:.2f} +/- {sd_tps:.2f} | drop={drop_pct:.2f}% | avg={statistics.mean(avg_vals):.3f}ms | p95={statistics.mean(p95_vals):.3f}ms | log={statistics.mean(mb_vals):.2f} MB/min")
PY
cat "$OUT_DIR/hybrid_pgbench_summary.txt"
