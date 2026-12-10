-- Retention of logs and output (v1.3, requirement 26a; docs/v1.3.md "26 Retention of logs and output"): each kind of
-- data a company keeps has a period its administrators choose within the least and most the owner of the server sets
-- (decided 2026-12-09); the defaults are the fixed periods of before, and the job and action runs get one, a year. A
-- kind not set here has its default (the server's, retention.Kinds), clamped to the owner's limits; the server deletes
-- what is older each day, for each company, and asks the kit's Loki to delete the company's lines older than its
-- period. The billing's counts are kept the owner's period (5 years by default). Only the server writes these.

-- +goose Up
-- The owner's least and most of a kind, in days (a kind not here has the server's defaults)
CREATE TABLE retention_limits (
    kind       text PRIMARY KEY CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts', 'addresses', 'reports',
                                               'diagnostics', 'leavers')),
    least_days integer NOT NULL CHECK (least_days >= 1),
    most_days  integer NOT NULL CHECK (most_days >= least_days AND most_days <= 36600),
    set_at     timestamptz NOT NULL,
    set_by     uuid REFERENCES accounts ON DELETE SET NULL
);

-- The owner's own periods: the billing's counts, in years (one row, or none for the defaults)
CREATE TABLE retention_owner (
    only_row     boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    billing_years integer NOT NULL CHECK (billing_years BETWEEN 1 AND 100),
    set_at       timestamptz NOT NULL,
    set_by       uuid REFERENCES accounts ON DELETE SET NULL
);

-- A company's periods, in days: those its administrators chose (clamped to the owner's limits when used)
CREATE TABLE retention_periods (
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts', 'addresses', 'reports',
                                             'diagnostics', 'leavers')),
    days       integer NOT NULL CHECK (days BETWEEN 1 AND 36600),
    set_at     timestamptz NOT NULL,
    set_by     uuid REFERENCES accounts ON DELETE SET NULL,
    PRIMARY KEY (company_id, kind)
);

-- When the server last deleted a company's data past its periods, and what the kit's Loki answered its last request
CREATE TABLE retention_runs (
    company_id uuid PRIMARY KEY REFERENCES companies ON DELETE CASCADE,
    ran_at     timestamptz,
    loki_at    timestamptz,
    loki_error text NOT NULL DEFAULT ''
);

-- What the deleting looks for, per company
CREATE INDEX job_runs_retention ON job_runs (company_id, (coalesce(ended_at, expires)));
CREATE INDEX action_runs_retention ON action_runs (company_id, (coalesce(ended_at, expires)));
CREATE INDEX security_events_retention ON security_events (company_id, received_at);
CREATE INDEX security_event_gaps_retention ON security_event_gaps (company_id, received_at);
CREATE INDEX inventory_changes_retention ON inventory_changes (company_id, at);
CREATE INDEX employees_left ON employees (company_id, left_on) WHERE left_on IS NOT NULL;

ALTER TABLE retention_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE retention_limits FORCE ROW LEVEL SECURITY;
CREATE POLICY retention_limits_read ON retention_limits FOR SELECT TO wmanager_runtime USING (true);
CREATE POLICY retention_limits_system ON retention_limits TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE retention_owner ENABLE ROW LEVEL SECURITY;
ALTER TABLE retention_owner FORCE ROW LEVEL SECURITY;
CREATE POLICY retention_owner_read ON retention_owner FOR SELECT TO wmanager_runtime USING (true);
CREATE POLICY retention_owner_system ON retention_owner TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE retention_periods ENABLE ROW LEVEL SECURITY;
ALTER TABLE retention_periods FORCE ROW LEVEL SECURITY;
CREATE POLICY retention_periods_read ON retention_periods FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY retention_periods_system ON retention_periods TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE retention_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE retention_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY retention_runs_read ON retention_runs FOR SELECT TO wmanager_runtime USING (wm_admin(company_id));
CREATE POLICY retention_runs_system ON retention_runs TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON retention_limits, retention_owner, retention_periods, retention_runs TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON retention_limits, retention_owner, retention_periods, retention_runs FROM wmanager_runtime;
DROP INDEX employees_left;
DROP INDEX inventory_changes_retention;
DROP INDEX security_event_gaps_retention;
DROP INDEX security_events_retention;
DROP INDEX action_runs_retention;
DROP INDEX job_runs_retention;
DROP TABLE retention_runs;
DROP TABLE retention_periods;
DROP TABLE retention_owner;
DROP TABLE retention_limits;
