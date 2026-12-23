# GEMINI.md — Project Specification & Coding Rules

## 1. Tổng quan đề tài
- **Đề tài:** Nghiên cứu mô hình Database Activity Monitoring (DAM) đơn giản: thu thập log truy cập từ DBMS.
- **Quy mô nhóm:** 4 thành viên.
- **Mục tiêu cốt lõi:**
  1. Thu thập log truy cập **trực tiếp từ tầng DBMS** (PostgreSQL 16 + `pgaudit`), độc lập hoàn toàn với log tầng ứng dụng web (phát hiện được cả truy cập đi vòng qua `psql`/script trực tiếp vào DB).
  2. Đảm bảo **Separation of Duties (SoD)**: Kho lưu trữ log của DAM (`dam_db`) tách biệt hoàn toàn với CSDL mục tiêu (`target_db`). DBA của `target_db` không có quyền đăng nhập hay sửa dữ liệu trên `dam_db`.
  3. Bảo vệ tính toàn vẹn log bằng **HMAC-SHA256 Hash Chain** kết hợp **External Anchor** (ghi checkpoint chữ ký ra file append-only ngoài DB) — không tuyên bố quá mức rằng hash chain đơn thuần chống được attacker chiếm quyền toàn bộ máy chủ DAM.
  4. Giám sát, phát hiện bất thường theo thời gian thực (SQL Injection, truy cập trái phép, leo thang đặc quyền, trích xuất hàng loạt, và kịch bản **DBA cố tình tắt/sửa cấu hình audit**).
  5. Đo hiệu năng overhead của các phương pháp thu thập log bằng `pgbench`.

---

## 2. Kiến trúc hệ thống & Tech Stack

Tất cả dịch vụ chạy qua **Docker Compose** trong mạng nội bộ phân tách rõ quyền truy cập:

| Service | Tech Stack | Port (Host) | Vai trò |
| :--- | :--- | :--- | :--- |
| `target_db` | PostgreSQL 16 + `pgaudit` | `5433` | CSDL mục tiêu chứa dữ liệu nghiệp vụ & bảng nhạy cảm; xuất log CSV/JSON ra volume `pg_logs` |
| `target_app` | Python FastAPI + Jinja2 (hoặc React tối giản) | `8001` | **Web nghiệp vụ tối giản** tạo lưu lượng truy vấn hợp lệ (và 1 endpoint có chủ đích phục vụ demo SQLi) |
| `log_collector` | Python 3.11+ (`watchdog` / tail reader + `httpx`) | *(internal)* | Mount volume `pg_logs` ở chế độ **read-only (`:ro`)**, parse chuẩn xác trường log PostgreSQL/`pgaudit`, đẩy sự kiện sang `dam_engine` + gửi heartbeat |
| `dam_db` | PostgreSQL 16 (instance độc lập) | `5434` | Kho lưu trữ độc lập chứa `audit_events`, `alerts`, `integrity_anchors` (tài khoản & mạng tách riêng khỏi `target_db`) |
| `dam_engine` | Python FastAPI + SQLAlchemy / psycopg3 | `8000` | Tiếp nhận event, tính HMAC-SHA256 Hash Chain, ghi External Anchor, chạy Rule Engine phát hiện tấn công, cung cấp REST API + SSE/WebSocket cho Console |
| `dam_console` | React + Vite + Tailwind CSS (hoặc Next.js) | `3000` | **DAM Console 3 trang**: Live Activity Stream, Alert Center, Log Integrity |

### Nguyên tắc bảo mật bắt buộc (Separation of Duties & Integrity)
- `log_collector` chỉ mount thư mục log của `target_db` với quyền `:ro` (read-only).
- `target_db` không bao giờ kết nối được vào `dam_db` (khác network trong `docker-compose.yml`: `target_net` và `dam_net`).
- **Hash Chain + HMAC:**
  - Mỗi bản ghi `audit_events` có: `seq_id`, `prev_hash`, `event_hash`, `hmac_sig`.
  - `payload_canonical = canonical_json(seq_id, event_time, db_user, client_ip, app_name, command_tag, query_text, pgaudit_class, object_name, prev_hash)`
  - `event_hash = SHA256(payload_canonical)`
  - `hmac_sig = HMAC_SHA256(DAM_HMAC_SECRET, event_hash)` (`DAM_HMAC_SECRET` lấy từ biến môi trường, không lưu trong DB).
- **External Anchor:** Sau mỗi `N` bản ghi (mặc định `N = 20`) hoặc định kỳ `60s`, `dam_engine` ghi 1 dòng JSON checkpoint `{anchor_id, last_seq_id, last_event_hash, anchor_hmac, created_at}` vào file `/anchors/anchor_chain.jsonl` trên volume riêng (`dam_anchors`). Khi kiểm tra toàn vẹn, so khớp cả chuỗi trong `dam_db` lẫn file anchor ngoài DB để phát hiện trường hợp kẻ tấn công sửa đồng bộ cả bảng `audit_events` từ đầu đến cuối.

---

## 3. Cấu trúc thư mục chuẩn

```text
dam-project/
├── GEMINI.md
├── docker-compose.yml
├── .env.example
├── target-db/
│   ├── Dockerfile                 # PostgreSQL 16 + cài sẵn postgresql-16-pgaudit
│   ├── postgresql.conf            # Cấu hình logging_collector, csvlog/jsonlog, pgaudit
│   └── init/
│       ├── 01_schema.sql          # Schema nghiệp vụ (users, customers, orders, salary_records)
│       ├── 02_roles.sql           # Tách role: app_user (ít quyền), analyst_ro, dba_admin
│       └── 03_seed.sql            # Dữ liệu mẫu
├── target-app/                    # Web 1: Web nghiệp vụ tối giản
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── main.py                # CRUD cơ bản + 1 route demo SQLi (được gắn cờ rõ ràng)
│       └── templates/             # Giao diện HTML tối giản để sinh traffic sạch
├── log-collector/                 # Python Collector đọc log trực tiếp từ DBMS
│   ├── Dockerfile
│   ├── requirements.txt
│   └── collector/
│       ├── main.py                # Theo dõi file log mới nhất (hỗ trợ log rotation)
│       ├── parser.py              # Parse chính xác trường PostgreSQL csvlog/jsonlog + pgaudit AUDIT line
│       └── heartbeat.py           # Kiểm tra log gap / im lặng bất thường
├── dam-engine/                    # FastAPI Backend + Rule Engine + Integrity Service
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── main.py
│       ├── db.py                  # Kết nối dam_db
│       ├── models.py              # audit_events, alerts, rule_configs, collector_heartbeats
│       ├── integrity.py           # SHA-256 chain + HMAC + External Anchor verifier
│       ├── rules.py               # Bộ quy tắc phát hiện + threat mapping + xử lý false positive
│       └── routers/
│           ├── ingest.py          # POST /api/v1/ingest, /api/v1/heartbeat
│           ├── events.py          # GET /api/v1/events (lọc, phân trang, SSE stream)
│           ├── alerts.py          # GET/PATCH /api/v1/alerts (ack, mark false_positive)
│           └── integrity.py       # GET /api/v1/integrity/verify, /anchors
├── dam-console/                   # Web 2: DAM Console đúng 3 trang
│   ├── Dockerfile
│   ├── package.json
│   └── src/
│       ├── App.tsx
│       ├── pages/
│       │   ├── LiveActivityStream.tsx   # Trang 1: Stream log DBMS thời gian thực + bộ lọc
│       │   ├── AlertCenter.tsx          # Trang 2: Danh sách cảnh báo, threat-mapping, đánh dấu FP
│       │   └── LogIntegrity.tsx         # Trang 3: Kiểm chứng Hash Chain, HMAC & External Anchor
│       └── components/
├── scripts/
│   ├── normal_traffic.py          # Sinh lưu lượng nghiệp vụ bình thường (để kiểm tra False Positive)
│   ├── attacks/
│   │   ├── 01_sqli_attack.py            # SQL Injection qua target_app & trực tiếp
│   │   ├── 02_direct_bypass.sh          # Dùng psql truy cập bảng nhạy cảm bỏ qua Web App
│   │   ├── 03_privilege_escalation.sql  # ALTER ROLE / GRANT trái phép
│   │   ├── 04_bulk_exfiltration.py      # Đọc/COPY hàng loạt dữ liệu nhạy cảm
│   │   ├── 05_dba_disable_audit.sql     # DBA chạy ALTER SYSTEM / SET pgaudit.log='none'
│   │   └── 06_tamper_dam_log.py         # Sửa lén 1 dòng trong dam_db để kiểm chứng trang Integrity
│   └── benchmark/
│       └── run_pgbench.sh         # Benchmark 3 chế độ: baseline vs log_statement vs pgaudit
└── docs/
    ├── threat_mapping.md          # Bảng ánh xạ Rule -> Kịch bản tấn công -> Trường log -> Mức độ
    └── benchmark_results/         # Lưu output pgbench (TPS, latency) để đưa vào báo cáo
```

---

## 4. Đặc tả kỹ thuật từng phần quan trọng

### 4.1. Cấu hình `target-db` (PostgreSQL 16 + `pgaudit`)
- Bắt buộc xác minh đúng các trường log thực tế của PostgreSQL (`jsonlog` hoặc `csvlog`):
  `timestamp`, `user_name`, `database_name`, `process_id`, `connection_from` (client IP/port), `session_id`, `session_line_num`, `command_tag`, `application_name`, `sql_state_code`, `message`, `query`.
- Bật `shared_preload_libraries = 'pgaudit'`, `pgaudit.log = 'read, write, ddl, role, misc_set'`, `pgaudit.log_parameter = on`, `pgaudit.log_relation = on`, `log_connections = on`, `log_disconnections = on`.
- Lưu ý phân biệt giữa:
  - Dòng `AUDIT: SESSION,...` do `pgaudit` sinh ra (có loại thao tác `READ/WRITE/DDL/ROLE/MISC`, tên object/bảng, câu SQL).
  - Các dòng hệ thống như `ALTER SYSTEM`, `SET pgaudit...`, lỗi xác thực (`FATAL: password authentication failed`).

### 4.2. Schema kho log `dam_db`
Tối thiểu gồm 3 bảng:
1. `audit_events`:
   - `seq_id BIGSERIAL PRIMARY KEY`
   - `event_time TIMESTAMPTZ NOT NULL`
   - `db_user VARCHAR(100)`, `db_name VARCHAR(100)`, `client_ip VARCHAR(64)`, `application_name VARCHAR(128)`, `session_id VARCHAR(64)`
   - `command_tag VARCHAR(64)`, `pgaudit_class VARCHAR(32)`, `object_name VARCHAR(255)`
   - `query_text TEXT NOT NULL`, `raw_log JSONB`
   - `prev_hash CHAR(64) NOT NULL`, `event_hash CHAR(64) NOT NULL`, `hmac_sig CHAR(64) NOT NULL`
   - `ingested_at TIMESTAMPTZ DEFAULT NOW()`
2. `alerts`:
   - `id BIGSERIAL PRIMARY KEY`
   - `event_seq_id BIGINT REFERENCES audit_events(seq_id)` (nullable cho cảnh báo heartbeat/log-gap)
   - `rule_id VARCHAR(50) NOT NULL`, `rule_name VARCHAR(150) NOT NULL`
   - `severity VARCHAR(20) NOT NULL` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
   - `threat_category VARCHAR(100)` (ánh xạ bảng threat-mapping)
   - `description TEXT`, `evidence JSONB`
   - `status VARCHAR(20) DEFAULT 'OPEN'` (`OPEN`, `ACKNOWLEDGED`, `FALSE_POSITIVE`, `RESOLVED`)
   - `created_at TIMESTAMPTZ DEFAULT NOW()`
3. `collector_heartbeats`:
   - `id SERIAL PRIMARY KEY`, `collector_id VARCHAR(64)`, `last_log_file VARCHAR(255)`, `last_offset BIGINT`, `checked_at TIMESTAMPTZ`

### 4.3. Bộ quy tắc phát hiện (`dam-engine/app/rules.py`)
Mỗi rule cần kèm `rule_id`, `severity`, `threat_category`, và có cơ chế whitelist/ngưỡng rõ ràng để kiểm soát **False Positives**:
- **R01 — DBA Audit Tampering (`CRITICAL`):** Phát hiện `ALTER SYSTEM` liên quan tới `log_*`/`pgaudit*`, `SET pgaudit.*`, `RESET pgaudit.*`, `DROP EXTENSION pgaudit`, hoặc `pg_reload_conf()` kèm mất log bất thường.
- **R02 — Privilege Escalation (`CRITICAL`):** Phát hiện `ALTER ROLE ... SUPERUSER`, `GRANT ... TO`, `CREATE ROLE`, thay đổi quyền trên bảng nhạy cảm bởi user ngoài whitelist bảo trì.
- **R03 — SQL Injection Pattern (`HIGH`):** Phát hiện mẫu tấn công SQLi trong `query_text` (ví dụ `UNION SELECT`, tautology `OR 1=1`/`OR '1'='1'`, `pg_sleep`, `information_schema` từ tài khoản `app_user`, hoặc tỷ lệ lỗi cú pháp `42601` tăng đột biến trong cửa sổ thời gian ngắn).
- **R04 — Direct DB Bypass (`HIGH`):** Truy vấn vào bảng nhạy cảm (`customers`, `salary_records`) đến từ `application_name` là `psql`/`DBeaver`/`DataGrip` hoặc IP không thuộc `target_app`.
- **R05 — Bulk Data Exfiltration (`HIGH`):** Câu lệnh `COPY ... TO`, hoặc `SELECT` không có `LIMIT` trên bảng nhạy cảm, hoặc số lượng truy vấn `READ` vượt ngưỡng (VD: > 30 queries/phút cùng 1 `session_id` hoặc `db_user`).
- **R06 — Brute-Force / Unauthorized Login (`MEDIUM` -> `HIGH`):** >= 5 lần `FATAL: password authentication failed` từ cùng `client_ip` trong 60 giây.
- **R07 — Collector Silence / Audit Gap (`CRITICAL`):** Cảnh báo nếu hệ thống có traffic kiểm tra định kỳ (canary query) nhưng `log_collector` không thấy dòng log tương ứng -> chứng tỏ audit bị vô hiệu hóa ở tầng OS/DBMS.

### 4.4. Giao diện DAM Console (đúng 3 trang, gọn và rõ ràng)
1. **Live Activity Stream (`/`)**:
   - Bảng sự kiện truy cập DBMS cập nhật real-time (polling 2s hoặc SSE).
   - Bộ lọc nhanh: `db_user`, `pgaudit_class`, `application_name`, từ khóa SQL, khoảng thời gian.
   - Click vào từng dòng xem drawer chi tiết: raw SQL, metadata DBMS, `event_hash`, `hmac_sig`.
2. **Alert Center (`/alerts`)**:
   - Thẻ thống kê số cảnh báo theo mức độ (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) và số `FALSE_POSITIVE`.
   - Danh sách cảnh báo kèm `rule_id`, `threat_category`, câu SQL vi phạm, nút chuyển trạng thái (`Acknowledge` / `Mark as False Positive` / `Resolve`).
3. **Log Integrity (`/integrity`)**:
   - Nút **Run Integrity Verification** gọi API kiểm tra toàn bộ chuỗi `audit_events` + kiểm tra chữ ký `HMAC-SHA256` + đối chiếu `External Anchor`.
   - Hiển thị rõ trạng thái `VALID` hoặc `TAMPERED`, chỉ ra chính xác `seq_id` đầu tiên bị gãy chuỗi / sai HMAC / lệch anchor cùng bản ghi bị sửa.

---

## 5. Phân công cho nhóm 4 thành viên (không đụng code nhau)
- **Thành viên 1 (Target DBMS & Benchmark):** `target-db/`, `scripts/benchmark/run_pgbench.sh`, xác minh cấu hình `pgaudit`, thu số liệu TPS/latency 3 chế độ.
- **Thành viên 2 (Collector & DAM Engine Core):** `log-collector/`, `dam-engine/app/integrity.py`, `dam-engine/app/db.py`, `dam-engine/app/routers/ingest.py`, `docker-compose.yml`.
- **Thành viên 3 (Rule Engine, Target App & Attack Scripts):** `dam-engine/app/rules.py`, `target-app/`, `scripts/normal_traffic.py`, `scripts/attacks/*`, bảng `docs/threat_mapping.md`.
- **Thành viên 4 (DAM Console & Kiểm thử tích hợp):** `dam-console/` (3 trang), test end-to-end các kịch bản demo + false positives + tamper test.

---

## 6. Quy ước phát triển cho AI Agent
1. **Không sửa cấu trúc thư mục** nếu chưa xin xác nhận.
2. **Ưu tiên chạy được bằng một lệnh:** `docker compose up --build -d` phải khởi chạy sạch toàn bộ 6 service mà không cần thao tác tay vào container.
3. **Không hardcode secret:** Dùng biến môi trường qua `.env` và luôn cập nhật `.env.example`.
4. **Mọi câu lệnh/script đều phải có hướng dẫn xác minh đầu ra** (ví dụ: chạy script tấn công nào sẽ sinh ra đúng `rule_id` nào trên `/alerts`).
5. **Làm theo từng chặng (Milestone):** Sau mỗi chặng, dừng lại chạy lệnh kiểm tra (build Docker, test API, kiểm tra log) và báo kết quả trước khi sang chặng tiếp theo.