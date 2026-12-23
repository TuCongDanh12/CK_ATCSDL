-- ==========================================================
-- Mini Core Banking Schema, Roles, Stored Function & 500-row Seed
-- Compliant with PCI-DSS 3.3.1 (no CVV/CVC stored)
-- ==========================================================

SET application_name = 'dam_bootstrap_init';

CREATE EXTENSION IF NOT EXISTS pgaudit;

-- 1. Sensitive PII Table: customers (500 rows for TC02 rows_affected=500)
CREATE TABLE IF NOT EXISTS customers (
    id SERIAL PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    cccd VARCHAR(12) UNIQUE NOT NULL,
    phone VARCHAR(24) NOT NULL,
    email VARCHAR(120) UNIQUE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Sensitive Financial Table: accounts
CREATE TABLE IF NOT EXISTS accounts (
    id SERIAL PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    account_no VARCHAR(24) UNIQUE NOT NULL,
    balance NUMERIC(15, 2) NOT NULL DEFAULT 0 CHECK (balance >= 0),
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Cardholder Table: cards (masked card number + BIN only, NO CVV/SAD)
CREATE TABLE IF NOT EXISTS cards (
    id SERIAL PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    card_number_masked VARCHAR(32) NOT NULL,
    card_bin VARCHAR(6) NOT NULL,
    expiry_date VARCHAR(7) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE'
);

-- 4. Transactions Ledger: transactions
CREATE TABLE IF NOT EXISTS transactions (
    id SERIAL PRIMARY KEY,
    from_account_no VARCHAR(24) NOT NULL REFERENCES accounts(account_no),
    to_account_no VARCHAR(24) NOT NULL REFERENCES accounts(account_no),
    amount NUMERIC(15, 2) NOT NULL CHECK (amount > 0),
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Stored Function for internal transfer (proves pgaudit sees inner SQL vs Proxy)
CREATE OR REPLACE FUNCTION fn_transfer_funds(
    p_from VARCHAR,
    p_to VARCHAR,
    p_amount NUMERIC,
    p_note TEXT DEFAULT 'Internal transfer'
)
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_balance NUMERIC(15, 2);
    v_tx_id INTEGER;
BEGIN
    IF p_amount IS NULL OR p_amount <= 0 THEN
        RAISE EXCEPTION 'Invalid transfer amount: %', p_amount;
    END IF;
    IF p_from = p_to THEN
        RAISE EXCEPTION 'Source and destination accounts must differ';
    END IF;

    SELECT balance INTO v_balance
    FROM accounts
    WHERE account_no = p_from AND status = 'ACTIVE'
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Source account % not found or inactive', p_from;
    END IF;
    IF v_balance < p_amount THEN
        RAISE EXCEPTION 'Insufficient balance on account %', p_from;
    END IF;

    PERFORM 1 FROM accounts WHERE account_no = p_to AND status = 'ACTIVE' FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Destination account % not found or inactive', p_to;
    END IF;

    UPDATE accounts
    SET balance = balance - p_amount, updated_at = NOW()
    WHERE account_no = p_from;

    UPDATE accounts
    SET balance = balance + p_amount, updated_at = NOW()
    WHERE account_no = p_to;

    INSERT INTO transactions (from_account_no, to_account_no, amount, note)
    VALUES (p_from, p_to, p_amount, p_note)
    RETURNING id INTO v_tx_id;

    RETURN v_tx_id;
END;
$$;

-- 6. Roles (loaded via psql \getenv so no credentials are hardcoded)
\getenv app_user TARGET_APP_USER
\getenv app_pw TARGET_APP_PASSWORD
\getenv dba_user TARGET_DBA_USER
\getenv dba_pw TARGET_DBA_PASSWORD
\getenv report_user TARGET_REPORT_USER
\getenv report_pw TARGET_REPORT_PASSWORD
\getenv canary_user TARGET_CANARY_USER
\getenv canary_pw TARGET_CANARY_PASSWORD
SELECT current_database() AS db_name \gset

CREATE ROLE :"app_user" WITH LOGIN PASSWORD :'app_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE :"db_name" TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";
GRANT SELECT, INSERT, UPDATE ON TABLE customers, accounts, cards, transactions TO :"app_user";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_user";
GRANT EXECUTE ON FUNCTION fn_transfer_funds(VARCHAR, VARCHAR, NUMERIC, TEXT) TO :"app_user";

CREATE ROLE :"report_user" WITH LOGIN PASSWORD :'report_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE :"db_name" TO :"report_user";
GRANT USAGE ON SCHEMA public TO :"report_user";
GRANT SELECT ON TABLE customers, accounts, cards, transactions TO :"report_user";

CREATE ROLE :"dba_user" WITH LOGIN PASSWORD :'dba_pw' SUPERUSER CREATEDB CREATEROLE;
GRANT ALL PRIVILEGES ON DATABASE :"db_name" TO :"dba_user";

CREATE ROLE :"canary_user" WITH LOGIN PASSWORD :'canary_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE :"db_name" TO :"canary_user";

-- 7. Seed 500 deterministic banking customers, accounts, and masked cards
INSERT INTO customers (full_name, cccd, phone, email)
SELECT
    CASE gs
        WHEN 1 THEN 'Nguyen Van An'
        WHEN 2 THEN 'Tran Thi Bich'
        WHEN 3 THEN 'Le Hoang Cuong'
        WHEN 4 THEN 'Pham Minh Dao'
        WHEN 5 THEN 'Vo Thanh Giang'
        ELSE 'Khach Hang #' || gs
    END,
    CASE gs
        WHEN 1 THEN '001202012345'
        ELSE LPAD((1202012345 + gs)::TEXT, 12, '0')
    END,
    '090' || LPAD(gs::TEXT, 7, '0'),
    'customer' || gs || '@minibank.local'
FROM generate_series(1, 500) AS gs
ON CONFLICT (cccd) DO NOTHING;

INSERT INTO accounts (customer_id, account_no, balance, status)
SELECT
    c.id,
    '1000' || LPAD(c.id::TEXT, 6, '0'),
    (5000000 + (c.id * 150000))::NUMERIC(15, 2),
    'ACTIVE'
FROM customers c
ON CONFLICT (account_no) DO NOTHING;

INSERT INTO cards (customer_id, card_number_masked, card_bin, expiry_date, status)
SELECT
    c.id,
    '4111-****-****-' || LPAD((1000 + (c.id % 8999))::TEXT, 4, '0'),
    '411111',
    '12/29',
    'ACTIVE'
FROM customers c;

-- Seed initial transfers using fn_transfer_funds
SELECT fn_transfer_funds('1000000001', '1000000002', 250000.00, 'Initial seed transfer #1');
SELECT fn_transfer_funds('1000000002', '1000000003', 100000.00, 'Initial seed transfer #2');
SELECT fn_transfer_funds('1000000003', '1000000004', 50000.00, 'Initial seed transfer #3');
