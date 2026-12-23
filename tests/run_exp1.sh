#!/usr/bin/env bash
# Experiment 1 (Table 4.1): Measure log volume per 1,000 transactions across 4 logging modes:
#   1) log_statement = 'all'
#   2) pgaudit (read, write, ddl, role)
#   3) Wire Proxy only (pgaudit = 'none', routed via dam-proxy:5433 -> vault-pg audit_events bytes)
#   4) Hybrid (pgaudit + dam-proxy:5433)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_FILE="$ROOT_DIR/docs/benchmark_results/exp1_log_volume_1000tx.txt"
mkdir -p "$(dirname "$OUT_FILE")"

set -a
source "$ROOT_DIR/.env"
set +a

restore_pg() {
  docker exec -e PGPASSWORD="$TARGET_DB_ADMIN_PASSWORD" target-pg \
    psql -U "$TARGET_DB_ADMIN_USER" -d "$TARGET_DB_NAME" \
    -c "ALTER SYSTEM RESET pgaudit.log;" \
    -c "ALTER SYSTEM RESET log_statement;" \
    -c "SELECT pg_reload_conf();" >/dev/null || true
}
trap restore_pg EXIT

run_1000_tx() {
  local mode="$1"
  local host="$2"
  local port="$3"
  local stmt_pg="$4"
  local stmt_ls="$5"

  docker exec -e PGPASSWORD="$TARGET_DB_ADMIN_PASSWORD" target-pg \
    psql -U "$TARGET_DB_ADMIN_USER" -d "$TARGET_DB_NAME" \
    -c "$stmt_pg" -c "$stmt_ls" -c "SELECT pg_reload_conf();" >/dev/null
  sleep 2

  local pg_before vault_before
  pg_before=$(docker exec target-pg stat -c%s /var/log/postgresql/postgresql.log)
  vault_before=$(docker exec -e PGPASSWORD="$VAULT_DB_PASSWORD" vault-pg \
    psql -U "$VAULT_DB_USER" -d "$VAULT_DB_NAME" -Atc "SELECT pg_total_relation_size('audit_events');")

  # Run 1,000 parameterized banking-style read/transfer transactions
  docker exec -i -e PGPASSWORD="$TARGET_APP_PASSWORD" -e PGAPPNAME="banking_web" target-pg \
    pgbench -n -c 1 -t 1000 -f - -h "$host" -p "$port" -U "$TARGET_APP_USER" "$TARGET_DB_NAME" >/dev/null << 'SQL'
\set cid random(1, 500)
SELECT id, full_name, cccd FROM customers WHERE id = :cid LIMIT 1;
SQL

  sleep 3
  local pg_after vault_after pg_kb vault_kb total_kb
  pg_after=$(docker exec target-pg stat -c%s /var/log/postgresql/postgresql.log)
  vault_after=$(docker exec -e PGPASSWORD="$VAULT_DB_PASSWORD" vault-pg \
    psql -U "$VAULT_DB_USER" -d "$VAULT_DB_NAME" -Atc "SELECT pg_total_relation_size('audit_events');")

  pg_kb=$(python3 -c "print(f'{($pg_after - $pg_before) / 1024.0:.2f}')")
  vault_kb=$(python3 -c "print(f'{($vault_after - $vault_before) / 1024.0:.2f}')")
  total_kb=$(python3 -c "print(f'{(($pg_after - $pg_before) + ($vault_after - $vault_before)) / 1024.0:.2f}')")
  echo "$mode: target_pg_log=${pg_kb} KB | vault_pg_delta=${vault_kb} KB | combined=${total_kb} KB" | tee -a "$OUT_FILE"
}

: > "$OUT_FILE"
echo "=== Experiment 1: Log Volume per 1,000 Transactions ===" | tee -a "$OUT_FILE"
run_1000_tx "1_log_statement_all" "127.0.0.1" "5432" "ALTER SYSTEM SET pgaudit.log = 'none';" "ALTER SYSTEM SET log_statement = 'all';"
run_1000_tx "2_pgaudit_only" "127.0.0.1" "5432" "ALTER SYSTEM SET pgaudit.log = 'read, write, ddl, role';" "ALTER SYSTEM SET log_statement = 'none';"
run_1000_tx "3_wire_proxy_only" "172.28.0.15" "5433" "ALTER SYSTEM SET pgaudit.log = 'none';" "ALTER SYSTEM SET log_statement = 'none';"
run_1000_tx "4_hybrid_pgaudit_proxy" "172.28.0.15" "5433" "ALTER SYSTEM SET pgaudit.log = 'read, write, ddl, role';" "ALTER SYSTEM SET log_statement = 'none';"
