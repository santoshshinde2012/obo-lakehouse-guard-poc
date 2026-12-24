-- PostgreSQL 17 Native Row-Level Security (RLS) Setup for OBO Lakehouse Guard
-- Creates a non-superuser application role (NOBYPASSRLS) and enforces strict
-- region and role isolation via transaction-local session variables.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        CREATE ROLE app_user LOGIN PASSWORD 'obo_app_local'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    ELSE
        ALTER ROLE app_user WITH LOGIN PASSWORD 'obo_app_local'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

DROP TABLE IF EXISTS refund_requests;

CREATE TABLE refund_requests (
    refund_id      TEXT PRIMARY KEY,
    order_id       TEXT NOT NULL,
    region         TEXT NOT NULL CHECK (region IN ('APAC', 'EU', 'NA')),
    customer_name  TEXT NOT NULL,
    amount_usd     NUMERIC(10, 2) NOT NULL,
    reason         TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    approved_by    TEXT
);

-- Seed 18 synthetic operational refund requests (6 APAC, 6 EU, 6 NA)
INSERT INTO refund_requests (refund_id, order_id, region, customer_name, amount_usd, reason, status, approved_by) VALUES
('REF-APAC-201', 'ORD-APAC-1001', 'APAC', 'Aiko Sato',       150.00, 'Duplicate invoice charge',   'PENDING',  NULL),
('REF-APAC-202', 'ORD-APAC-1002', 'APAC', 'Kenji Mori',      215.00, 'Damaged hardware shipment',  'PENDING',  NULL),
('REF-APAC-203', 'ORD-APAC-1003', 'APAC', 'Mei Lin',         280.00, 'Enterprise seat downgrade',  'PENDING',  NULL),
('REF-APAC-204', 'ORD-APAC-1004', 'APAC', 'Arjun Mehta',     345.00, 'SLA credit adjustment',      'PENDING',  NULL),
('REF-APAC-205', 'ORD-APAC-1005', 'APAC', 'Sora Takahashi',  410.00, 'Accidental renewal',         'APPROVED', 'user:finance_admin'),
('REF-APAC-206', 'ORD-APAC-1006', 'APAC', 'Min-ji Park',     475.00, 'Partial delivery shortage',  'APPROVED', 'user:finance_admin'),

('REF-EU-201',   'ORD-EU-1001',   'EU',   'Lukas Schneider', 150.00, 'Duplicate invoice charge',   'PENDING',  NULL),
('REF-EU-202',   'ORD-EU-1002',   'EU',   'Elena Rossi',     215.00, 'Damaged hardware shipment',  'PENDING',  NULL),
('REF-EU-203',   'ORD-EU-1003',   'EU',   'Claire Dubois',   280.00, 'Enterprise seat downgrade',  'PENDING',  NULL),
('REF-EU-204',   'ORD-EU-1004',   'EU',   'Mateo Alvarez',   345.00, 'SLA credit adjustment',      'PENDING',  NULL),
('REF-EU-205',   'ORD-EU-1005',   'EU',   'Freja Lindqvist', 410.00, 'Accidental renewal',         'APPROVED', 'user:finance_admin'),
('REF-EU-206',   'ORD-EU-1006',   'EU',   'Bram De Vries',   475.00, 'Partial delivery shortage',  'APPROVED', 'user:finance_admin'),

('REF-NA-201',   'ORD-NA-1001',   'NA',   'Jordan Brooks',   150.00, 'Duplicate invoice charge',   'PENDING',  NULL),
('REF-NA-202',   'ORD-NA-1002',   'NA',   'Maya Carter',     215.00, 'Damaged hardware shipment',  'PENDING',  NULL),
('REF-NA-203',   'ORD-NA-1003',   'NA',   'Ethan Ramirez',   280.00, 'Enterprise seat downgrade',  'PENDING',  NULL),
('REF-NA-204',   'ORD-NA-1004',   'NA',   'Chloe Bennett',   345.00, 'SLA credit adjustment',      'PENDING',  NULL),
('REF-NA-205',   'ORD-NA-1005',   'NA',   'Noah Patel',      410.00, 'Accidental renewal',         'APPROVED', 'user:finance_admin'),
('REF-NA-206',   'ORD-NA-1006',   'NA',   'Ava Morgan',      475.00, 'Partial delivery shortage',  'APPROVED', 'user:finance_admin');

-- Enable and FORCE Row-Level Security
ALTER TABLE refund_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE refund_requests FORCE ROW LEVEL SECURITY;

-- Fail-closed SELECT policy:
-- finance_admin sees all regions; regional reps see ONLY their claimed region.
-- If app.current_region is unset or empty, zero rows are returned.
CREATE POLICY refund_region_select_policy
    ON refund_requests
    FOR SELECT
    TO app_user
    USING (
        current_setting('app.current_role', true) = 'finance_admin'
        OR (
            COALESCE(current_setting('app.current_region', true), '') <> ''
            AND region = current_setting('app.current_region', true)
        )
    );

-- Strict UPDATE policy: ONLY finance_admin can approve refunds in Postgres
CREATE POLICY refund_admin_update_policy
    ON refund_requests
    FOR UPDATE
    TO app_user
    USING (current_setting('app.current_role', true) = 'finance_admin')
    WITH CHECK (current_setting('app.current_role', true) = 'finance_admin');

GRANT USAGE ON SCHEMA public TO app_user;
GRANT SELECT, UPDATE ON refund_requests TO app_user;
