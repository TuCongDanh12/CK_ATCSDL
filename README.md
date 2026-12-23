# Hybrid DAM — Hướng Dẫn Cài Đặt, Vận Hành & Kiểm Thử Chi Tiết

Hệ thống **Hybrid Database Activity Monitoring (DAM)** giám sát truy cập PostgreSQL 16 theo mô hình **thu thập kép (Dual-Channel)**: kết hợp đọc log trực tiếp ở tầng DBMS (`pgaudit`) và proxy giao thức mạng PostgreSQL Wire Protocol v3 (`dam-proxy`), tách quyền lưu trữ độc lập (**Separation of Duties**) sang `vault-pg` kèm bảo vệ toàn vẹn bằng **HMAC-SHA256 Hash Chain** và **External Anchor**.

---

## 1. Kiến trúc & Danh sách dịch vụ

Toàn bộ hệ thống chạy trên mạng Docker `dam_net` (`172.28.0.0/24`) qua [docker-compose.yml](docker-compose.yml):

| Container / Service | IP nội bộ | Port Host | Vai trò chính |
| :--- | :--- | :--- | :--- |
| `target-pg` | `172.28.0.20` | `5432` | PostgreSQL 16 + `pgaudit` chứa CSDL nghiệp vụ `minibank` (`customers`, `accounts`, `cards`, `transactions`) và xuất log ra volume `pg_logs`. |
| `dam-proxy` | `172.28.0.15` | `5433` | Wire-Protocol v3 Proxy (`5433` -> `target-pg:5432`), đếm `DataRow ('D')` để lấy `rows_affected`, che dữ liệu nhạy cảm (`[MASKED_CCCD]`, `[MASKED_CARD]`, `[MASKED_PWD]`), và chặn chủ động DDL (`DROP`/`TRUNCATE`) với `SQLSTATE 42501`. |
| `banking-web` | `172.28.0.10` | `8001` | Web Portal ngân hàng (FastAPI), toàn bộ kết nối DB đi qua `dam-proxy:5433` bằng user `app_svc` (`application_name=banking_web`). |
| `vault-pg` | `172.28.0.30` | `5434` | PostgreSQL 16 tách biệt lưu `audit_events` và `alerts` — tách quyền hoàn toàn với DBA của `target-pg`. |
| `dam-engine` | `172.28.0.40` | *(nội bộ `8080`)* | Đọc log `:ro` từ `pg_logs`, hợp nhất 2 kênh trong cửa sổ `2.0s`, chạy Heartbeat Canary (`10s`), đánh giá Rule Engine `R01–R08`, ghi HMAC-SHA256 chain & External Anchor (`/anchor/anchors.jsonl`). |
| `dam-console` | `172.28.0.50` | `8000` | Giao diện DAM Console 3 trang (`/stream`, `/alerts`, `/integrity`) và API gateway tới `dam-engine`. |

---

## 2. Yêu cầu chuẩn bị (Prerequisites)

1. **Docker & Docker Compose v2:**
   ```bash
   docker --version
   docker compose version
   ```
2. **Môi trường chạy script kiểm thử / benchmark:**
   - **Windows:** Nên bật **WSL 2 (Ubuntu)** để chạy các script Bash (`tests/run_exp1.sh`, `tests/run_pgbench.sh`) có dùng `pgbench`, `awk`, `stat`.
   - **Python 3.11+** trên máy host (hoặc trong WSL) nếu chạy script Python kiểm thử kịch bản (`tests/run_scenarios.py` cần gói `PyYAML`):
     ```bash
     pip install pyyaml
     ```
3. **Port cần trống trên máy host:** `5432`, `5433`, `5434`, `8000`, `8001`.
   - Nếu máy host đang cài sẵn dịch vụ PostgreSQL cục bộ chiếm port `5432`, hãy dừng dịch vụ PostgreSQL đó trước khi chạy `docker compose up` để tránh xung đột cổng.

---

## 3. Bước 1 — Tạo file cấu hình `.env`

Không commit file `.env` lên Git. Tạo `.env` từ mẫu [`.env.example`](.env.example):

- **Trên PowerShell (Windows):**
  ```powershell
  Copy-Item .env.example .env
  ```
- **Trên Bash / WSL / Linux:**
  ```bash
  cp .env.example .env
  ```

Mở `.env` và thay các giá trị mặc định `change_me_*` bằng mật khẩu/khóa bí mật của bạn:
- `TARGET_DB_ADMIN_PASSWORD`, `TARGET_APP_PASSWORD`, `TARGET_DBA_PASSWORD`, `TARGET_REPORT_PASSWORD`, `TARGET_CANARY_PASSWORD`: mật khẩu cho các role trên `target-pg` (`postgres`, `app_svc`, `dba_ops`, `report_user`, `dam_canary`).
- `VAULT_DB_PASSWORD`: mật khẩu cho user `vault_admin` trên kho log độc lập `vault-pg`.
- `HMAC_SECRET_KEY`: chuỗi bí mật dài dùng để ký HMAC-SHA256 cho chuỗi sự kiện và External Anchor (chỉ lưu ở `dam-engine`, không lưu trong DB).
- Các tham số vận hành mặc định đã cấu hình sẵn trong `.env.example`:
  - `ANCHOR_INTERVAL_EVENTS=100`, `ANCHOR_INTERVAL_SECONDS=300`
  - `CANARY_INTERVAL_SECONDS=10`, `CANARY_GAP_THRESHOLD_SECONDS=25`
  - `CORRELATOR_WINDOW_SECONDS=2.0`
  - `INLINE_BLOCKING_DEFAULT=false`
  - `DAM_CONSOLE_PORT=8000`, `BANKING_WEB_PORT=8001`

---

## 4. Bước 2 — Build và khởi chạy toàn bộ hệ thống

Chạy từ thư mục gốc dự án (`c:\t01\csdl\web_ck` hoặc `/mnt/c/t01/csdl/web_ck` trong WSL):

```bash
docker compose up --build -d --wait
```

> Lưu ý: Lần build đầu tiên tải image `postgres:16-bookworm`, `python:3.11-slim` và cài `postgresql-16-pgaudit` nên có thể mất 1–3 phút.

Kiểm tra trạng thái toàn bộ 6 container:

```bash
docker compose ps
```

Tất cả 6 service (`target-pg`, `dam-proxy`, `banking-web`, `vault-pg`, `dam-engine`, `dam-console`) phải ở trạng thái `Up ... (healthy)`.

Kiểm tra nhanh health endpoint:

```bash
curl http://localhost:8000/health
curl http://localhost:8001/health
```

Nếu cần theo dõi log thời gian thực của engine và proxy:

```bash
docker compose logs -f dam-engine dam-proxy
```

---

## 5. Bước 3 — Sử dụng hệ thống qua 2 giao diện Web

### 5.1. Mini Core Banking Portal — `http://localhost:8001`
Dùng để tạo lưu lượng nghiệp vụ sạch (không sinh False Positive) và thử nghiệm lỗ hổng SQLi:
- **Trang chủ (`/`):** Xem thống kê bảng (`customers`, `accounts`, `cards`, `transactions`), tìm kiếm khách hàng theo tên hoặc CCCD, xem 10 giao dịch gần nhất.
- **Chuyển tiền (`POST /transfer` hoặc `POST /api/transfer`):** Thực thi `fn_transfer_funds(...)` qua `dam-proxy:5433`.
- **Route demo SQLi (`/demo/sqli-search?name=...`):** Route cố ý ghép chuỗi SQL để phục vụ kiểm thử Rule `R06` (`TC06`), trả về cờ `"demo_flag": "VULNERABLE_SQLI_DEMO"`.

### 5.2. Hybrid DAM Console — `http://localhost:8000`
Gồm 3 trang chính với thanh trạng thái live phía trên (`PGAUDIT`, `PROXY`, `VAULT`, bộ đếm cảnh báo `NEW`):
1. **Activity Stream (`/stream`):**
   - Hiển thị luồng sự kiện hợp nhất 2 giây (`CORRELATED`, `PGAUDIT`, `WIRE_PROXY`).
   - Hỗ trợ lọc theo từ khóa SQL/tên bảng, kênh thu thập, `db_user`, `audit_class` (`READ`, `WRITE`, `DDL`, `ROLE`, `AUTH_FAIL`, `ERROR`), cờ `BLOCKED` và `MASKED`.
   - Click vào bất kỳ dòng nào để mở **Side Drawer** xem toàn bộ câu SQL đã mask, metadata phiên làm việc và cặp `prev_hmac` / `curr_hmac`.
2. **Alert Center (`/alerts`):**
   - Theo dõi cảnh báo theo Rule `R01–R08`, mức độ (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), độ trễ phát hiện (`Avg / p95 ms`), tỷ lệ False Positive (`%`).
   - Nút **Export CSV** tải file qua `/api/v1/alerts/export`.
   - Click vào dòng cảnh báo để mở **Side Drawer**, nhập ghi chú triage và chuyển trạng thái `Acknowledge`, `Mark False Positive`, hoặc `Resolve`.
3. **Log Integrity & Control (`/integrity`):**
   - **1A. Inline Blocking Control:** Bật/tắt chế độ chặn `DROP TABLE / DATABASE / SCHEMA` và `TRUNCATE` ngay tại `dam-proxy:5433`.
   - **1B. Heartbeat Canary Checks:** Xem 5 lần kiểm tra Canary gần nhất (mỗi 10 giây; báo `TAMPERED` + Rule `R07` nếu mất log quá 25 giây).
   - **2. HMAC-SHA256 & External Anchor:** Bấm **Write Anchor Now** để ghi mốc ngay xuống `/anchor/anchors.jsonl` hoặc **Verify HMAC & Anchors** để kiểm chứng toàn bộ chuỗi `audit_events`.
   - **3. Active Rules & Whitelist:** Xem cấu hình `dam-engine/rules_config.yaml` hiện hành và bấm **Reload rules_config.yaml** để cập nhật ngưỡng/giờ hành chính mà không cần restart container.

---

## 6. Bước 4 — Chạy kiểm thử tự động & Demo các kịch bản (`TC01–TC09`)

### 6.1. Chạy toàn bộ bộ kiểm thử tự động (`TC01–TC09`)

> Lưu ý: Kịch bản `TC08` sẽ cố tình sửa/xóa dòng log trong `vault-pg` để chứng minh phát hiện giả mạo (`TAMPERED` + `R08`). Nếu muốn giữ `vault-pg` ở trạng thái `VALID` sau khi test, hãy thêm cờ `--skip-tc08-tamper`.

- **Chạy `TC01–TC07` + `TC09` (không phá chuỗi `vault-pg`):**
  ```bash
  python tests/run_scenarios.py --skip-tc08-tamper
  ```
- **Chạy đầy đủ cả 9 kịch bản `TC01–TC09` (gồm `TC08` tamper vault):**
  ```bash
  python tests/run_scenarios.py
  ```

Kết quả mong đợi sẽ in `[PASS]` cho từng test case từ `TC01` đến `TC09`.

### 6.2. Bảng hướng dẫn demo thủ công từng kịch bản

Các lệnh dưới đây giả định chạy trong **Bash / WSL** đã nạp `.env` (`set -a; source .env; set +a`):

| Kịch bản | Thao tác thực hiện | Kết quả mong đợi trên Console |
| :--- | :--- | :--- |
| **TC01 — Direct DB Bypass (`R01`)** | `docker exec -e PGPASSWORD="$TARGET_DBA_PASSWORD" target-pg psql -h 127.0.0.1 -p 5432 -U "$TARGET_DBA_USER" -d "$TARGET_DB_NAME" -Atc "SELECT id, full_name FROM customers LIMIT 5;"` | `/stream` ghi nhận kênh `PGAUDIT`; `/alerts` sinh cảnh báo `R01` (`HIGH`, `PCI-DSS 10.2.1.1, 10.2.1.2`, `MITRE T1078`). |
| **TC02 — Bulk Exfiltration & Masking (`R02`)** | `docker exec -e PGPASSWORD="$TARGET_DBA_PASSWORD" target-pg psql -h 172.28.0.15 -p 5433 -U "$TARGET_DBA_USER" -d "$TARGET_DB_NAME" -Atc "SELECT * FROM customers; SELECT * FROM customers WHERE cccd = '001202012345';"` | `/stream` hiện event `CORRELATED`, `rows_affected = 500`, giá trị CCCD bị che thành `[MASKED_CCCD]`; `/alerts` sinh `R02` (`CRITICAL`). |
| **TC03 — Brute-Force Login (`R03`)** | Chạy vòng lặp 6 lần sai mật khẩu vào `dam-proxy:5433`: `for i in {1..6}; do docker exec -e PGPASSWORD="wrong" target-pg psql -h 172.28.0.15 -p 5433 -U "$TARGET_DBA_USER" -d "$TARGET_DB_NAME" -Atc "SELECT 1;" 2>/dev/null; done` | `/stream` ghi nhận `AUTH_FAIL` (`28P01`); `/alerts` sinh `R03` (`HIGH`, ngưỡng `>= 5` lần trong `60s`). |
| **TC04 — Privilege Escalation (`R04`)** | `docker exec -e PGPASSWORD="$TARGET_DBA_PASSWORD" target-pg psql -h 127.0.0.1 -p 5432 -U "$TARGET_DBA_USER" -d "$TARGET_DB_NAME" -Atc "GRANT ALL ON TABLE accounts TO app_svc;"` | `/alerts` sinh `R04` (`CRITICAL`, `MITRE T1098`). *(Sau khi demo nên chạy `REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE accounts FROM app_svc;`)* |
| **TC05 — Off-Hours Access (`R05`)** | Chỉnh `business_hours_utc` trong `dam-engine/rules_config.yaml` thành khung giờ đã qua, bấm **Reload rules_config.yaml** trên `/integrity`, rồi chạy query với `$TARGET_REPORT_USER` qua `172.28.0.15:5433`. | `/alerts` sinh `R05` (`MEDIUM`, `PCI-DSS 10.4.1`). Nhớ khôi phục lại `08:00–17:30` và reload sau khi demo. |
| **TC06 — SQLi & Syntax Anomaly (`R06`)** | Mở trình duyệt hoặc `curl "http://localhost:8001/demo/sqli-search?name='%20UNION%20SELECT%20id,full_name,cccd,phone,email%20FROM%20customers%20--"` | `/alerts` sinh `R06` (`HIGH`, `MITRE T1190`). |
| **TC07 — DBA Disable Audit (`R07`)** | `docker exec -e PGPASSWORD="$TARGET_DBA_PASSWORD" target-pg psql -h 127.0.0.1 -p 5432 -U "$TARGET_DBA_USER" -d "$TARGET_DB_NAME" -c "ALTER SYSTEM SET pgaudit.log = 'none'; SELECT pg_reload_conf();"` và chờ >25 giây. | Badge `PGAUDIT` chuyển đỏ `TAMPERED`; `/alerts` sinh `R07` (`CRITICAL`). Nếu truy vấn qua proxy `5433`, kênh `WIRE_PROXY` vẫn phát hiện `R02` bình thường. **Khôi phục:** `ALTER SYSTEM RESET pgaudit.log; SELECT pg_reload_conf();`. |
| **TC08 — Vault Tampering (`R08`)** | Trên `/integrity` bấm **Write Anchor Now**, sau đó sửa 1 dòng trong `vault-pg` và bấm **Verify HMAC & Anchors**. | Banner báo `STATUS: TAMPERED` kèm chi tiết `CONTENT_MODIFIED` / `ROW_DELETED` / `ANCHOR_MISMATCH`; `/alerts` sinh `R08` (`CRITICAL`). |
| **TC09 — Inline Blocking (`42501`)** | Trên `/integrity` bấm **Enable Blocking ON**, rồi chạy `DROP TABLE transactions;` qua `172.28.0.15:5433`. | Proxy trả lỗi `Blocked by Mini-DAM Proxy security policy` (`42501`), bảng `transactions` vẫn nguyên vẹn, `/stream` gắn tag `BLOCKED` và `/alerts` sinh `R04`. |

---

## 7. Bước 5 — Đánh giá hiệu năng & Độ chính xác thực nghiệm

> Chạy các lệnh dưới đây trong **Bash / WSL** từ thư mục gốc dự án.

### 7.1. Đo Confusion Matrix & Độ trễ phát hiện (`1.100` sự kiện hỗn hợp)
Gửi `1.000` truy vấn sạch qua `banking-web` và `100` sự kiện tấn công (`50` SQLi + `50` Direct Bypass), xuất CSV và tính `TP, FP, FN, TN, Precision, Recall, F1, Avg/p95 Latency`:

```bash
python3 tests/eval_metrics.py
```

Kết quả lưu tại:
- [docs/benchmark_results/alerts_export.csv](docs/benchmark_results/alerts_export.csv)
- [docs/benchmark_results/confusion_matrix.json](docs/benchmark_results/confusion_matrix.json)

### 7.2. Thử nghiệm 1 — Đo dung lượng log trên `1.000` giao dịch
So sánh `log_statement='all'`, `pgaudit`, `Wire Proxy only`, và `Hybrid (pgaudit + Wire Proxy)`:

```bash
bash tests/run_exp1.sh
```

Kết quả lưu tại [docs/benchmark_results/exp1_log_volume_1000tx.txt](docs/benchmark_results/exp1_log_volume_1000tx.txt).

### 7.3. Benchmark hiệu năng `pgbench` (4 cấu hình x 5 lượt)
Mặc định: `PGBENCH_CLIENTS=10`, `PGBENCH_THREADS=2`, `PGBENCH_DURATION=60`, `PGBENCH_RUNS=5`, `PGBENCH_SCALE=10` (chạy khoảng 20–25 phút):

```bash
bash tests/run_pgbench.sh
```

Để chạy nhanh kiểm tra thử (ví dụ `10` giây/lượt, `1` lượt):

```bash
PGBENCH_DURATION=10 PGBENCH_RUNS=1 bash tests/run_pgbench.sh
```

Kết quả tổng hợp lưu tại [docs/benchmark_results/hybrid_pgbench_summary.txt](docs/benchmark_results/hybrid_pgbench_summary.txt) và các file CSV `docs/benchmark_results/hybrid_0*.csv`.

---

## 8. Dừng hệ thống, Reset dữ liệu & Xử lý sự cố

### Dừng container (giữ nguyên dữ liệu DB & volume log)
```bash
docker compose down
```

### Reset sạch toàn bộ dữ liệu để demo lại từ đầu
*(Xóa sạch `target_pgdata`, `vault_pgdata`, `pg_logs`, `anchor_store` — đặc biệt hữu ích sau khi chạy `TC08` làm `vault-pg` bị `TAMPERED`)*:

```bash
docker compose down -v
docker compose up --build -d --wait
```

### Các lỗi thường gặp & cách xử lý
1. **Container `target-pg` báo lỗi bind port `5432`:**
   - Do PostgreSQL cài sẵn trên Windows/Linux đang chiếm cổng `5432`. Tắt service PostgreSQL cục bộ (Windows Services `postgresql-x64-*` hoặc `sudo systemctl stop postgresql`) rồi chạy lại `docker compose up -d`.
2. **Lỗi `bad interpreter` hoặc `\r` khi chạy `.sh` trên WSL:**
   - Nếu clone/mở file trên Windows với CRLF, chạy lệnh làm sạch line ending trước khi thực thi:
     ```bash
     sed -i 's/\r$//' tests/run_exp1.sh tests/run_pgbench.sh
     ```
3. **Sau khi test `TC07` quên bật lại `pgaudit`:**
   - Nếu badge `PGAUDIT` vẫn đỏ sau khi dừng test, khôi phục cấu hình trên `target-pg`:
     ```bash
     docker exec -e PGPASSWORD="$TARGET_DB_ADMIN_PASSWORD" target-pg \
       psql -U "$TARGET_DB_ADMIN_USER" -d "$TARGET_DB_NAME" \
       -c "ALTER SYSTEM RESET pgaudit.log; SELECT pg_reload_conf();"
     ```
4. **Sửa `dam-engine/rules_config.yaml` nhưng chưa thấy áp dụng:**
   - Nhớ bấm nút **Reload `rules_config.yaml`** trên trang `/integrity` (hoặc gọi `curl -X POST http://localhost:8000/api/v1/rules/reload`).
