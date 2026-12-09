-- Reports for billing (v1.3, requirement 36; docs/v1.3.md "36 Reports for billing"): a computer counts in a month when
-- it reached the server at least once in it (decided 2026-12-09), also one removed later. Written down as it
-- happens, not worked out from the runs, which retention deletes: each computer's month at its first contact in it
-- (its name, the company's to read), and the month's counts per company (kept after the company's removal, with its
-- name, for invoices). The company's administrators read their own; the owner of the server reads the counts of all
-- through the server's own work; only the server writes them.

-- +goose Up
ALTER TABLE computers ADD COLUMN seen_month date; -- the month of its last contact (UTC): its first contact in a month counts it

CREATE TABLE billing_computers (
    company_id    uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    month         date NOT NULL CHECK (month = date_trunc('month', month)::date),
    computer_id   text NOT NULL,
    computer_name text NOT NULL,
    first_at      timestamptz NOT NULL,
    PRIMARY KEY (company_id, month, computer_id)
);
CREATE INDEX billing_computers_month ON billing_computers (month);

-- kind: computers (seen in the month), jobs (single jobs signed), job_runs_ok, job_runs_failed (failed or refused),
-- job_runs_stopped, and action:<name> (the actions approved in advance that ran, done or failed)
CREATE TABLE billing_counts (
    company_id   uuid NOT NULL,
    company_name text NOT NULL,
    month        date NOT NULL CHECK (month = date_trunc('month', month)::date),
    kind         text NOT NULL CHECK (kind IN ('computers', 'jobs', 'job_runs_ok', 'job_runs_failed', 'job_runs_stopped')
                                      OR kind ~ '^action:[A-Za-z0-9._-]{1,64}$'),
    n            bigint NOT NULL CHECK (n >= 0),
    PRIMARY KEY (company_id, month, kind)
);
CREATE INDEX billing_counts_month ON billing_counts (month);

ALTER TABLE billing_computers ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing_computers FORCE ROW LEVEL SECURITY;
CREATE POLICY billing_computers_read ON billing_computers FOR SELECT TO wmanager_runtime USING (wm_admin(company_id));
CREATE POLICY billing_computers_system ON billing_computers TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE billing_counts ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing_counts FORCE ROW LEVEL SECURITY;
CREATE POLICY billing_counts_read ON billing_counts FOR SELECT TO wmanager_runtime USING (wm_admin(company_id));
CREATE POLICY billing_counts_system ON billing_counts TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON billing_computers, billing_counts TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON billing_computers, billing_counts FROM wmanager_runtime;
DROP TABLE billing_counts;
DROP TABLE billing_computers;
ALTER TABLE computers DROP COLUMN seen_month;
