# Hybrid DAM Threat Mapping & Detection Matrix (R01–R08)

| Rule ID | Rule Name | Severity | Test Case | Compliance & MITRE ATT&CK | Detection Logic & Channel |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R01** | Direct DB Bypass / Rogue Client | `HIGH` | `TC01` | `PCI-DSS 10.2.1.1, 10.2.1.2`; `MITRE T1078` | Access to sensitive tables (`customers`, `accounts`, `cards`, `transactions`) bypassing `dam-proxy` (`5432`) or outside `Whitelist_App` (`app_svc`, `172.28.0.10`, `banking_web`) |
| **R02** | Bulk Data Exfiltration | `CRITICAL` | `TC02` | `PCI-DSS 10.2.1.1`; `MITRE T1005, T1530` | `rows_affected > 100` counted from Wire Proxy `DataRow ('D')` packets; fallback on `PGAUDIT`-only bypasses (`COPY TO`, unbounded `SELECT`, or `>20` queries/60s) |
| **R03** | Brute-Force / Credential Stuffing | `HIGH` | `TC03` | `PCI-DSS 10.2.1.5`; `MITRE T1110` | `>= 5` authentication failures (`SQLSTATE 28P01`) from same `client_ip` within `60s` |
| **R04** | Privilege Escalation & Destructive DDL | `CRITICAL` | `TC04`, `TC09` | `PCI-DSS 10.2.1.2, 10.2.1.7`; `MITRE T1098, T1485` | `GRANT`, `REVOKE`, `CREATE/ALTER ROLE`, `DROP TABLE/DATABASE/SCHEMA`, `TRUNCATE` (plus Inline Blocking `42501` at `dam-proxy`) |
| **R05** | Off-Hours Database Access | `MEDIUM` | `TC05` | `PCI-DSS 10.4.1`; `MITRE T1078` | Queries by `dba_ops` or `report_user` outside `business_hours_utc` (`08:00–17:30` UTC) in `rules_config.yaml` |
| **R06** | SQL Syntax Anomaly & SQLi Probe | `HIGH` | `TC06` | `PCI-DSS 10.2.1.4`; `MITRE T1190` | `UNION SELECT`, `pg_sleep`, tautologies (`OR 1=1`), `information_schema` probing, or `>= 3` `SQLSTATE 42601` errors in `30s` |
| **R07** | Audit Tampering / Heartbeat Lost | `CRITICAL` | `TC07` | `PCI-DSS 10.2.1.6, 10.3.2`; `MITRE T1562.001` | `ALTER SYSTEM` / `SET` modifying `pgaudit`/`log_*`, `DROP EXTENSION pgaudit`, or Heartbeat Canary (`10s`) silent in `pgaudit` for `>25s` |
| **R08** | Log Vault Integrity Tampering | `CRITICAL` | `TC08` | `PCI-DSS 10.3.1, 10.3.4`; `MITRE T1070` | Triggered by `/api/v1/integrity/verify` on `ROW_DELETED` (`event_id` gap), `CONTENT_MODIFIED` (HMAC mismatch), or `ANCHOR_MISMATCH` (`/anchor/anchors.jsonl`) |
