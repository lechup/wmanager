-- The statistics of the computers' use (v1.5, requirement 44, part 44c-1; docs/v1.5.md, "On the server"): each
-- person's day on a computer as the computer summed it, and each computer's own day (its power); of each, the one the
-- computer made last kept (rev, its Unix milliseconds); deleted 90 days after their day (activity.Prune, by the
-- retention keeper). No member's policy: read only by the server's own code after its check of the right
-- "statistics" (part 44c-3). The computer's id without a reference, as the security events': the days outlive its
-- removal until their 90 days; the company in the keys, so a computer enrolled again in another company (its key
-- the same) adds to that company's days and never moves the first one's.

-- +goose Up
CREATE TABLE activity_days (
    company_id      uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id     text NOT NULL,
    employee_id     uuid NOT NULL REFERENCES employees ON DELETE CASCADE,
    day             date NOT NULL,
    rev             bigint NOT NULL CHECK (rev > 0),
    received_at     timestamptz NOT NULL,
    active_ms       bigint NOT NULL CHECK (active_ms >= 0),
    not_gathered_ms bigint NOT NULL CHECK (not_gathered_ms >= 0),
    hours_ms        bigint[] NOT NULL CHECK (cardinality(hours_ms) = 24),
    sums            jsonb NOT NULL CHECK (jsonb_typeof(sums) = 'object'),
    PRIMARY KEY (company_id, computer_id, employee_id, day)
);
CREATE INDEX activity_days_employee ON activity_days (company_id, employee_id, day);
CREATE INDEX activity_days_day ON activity_days (company_id, day);

CREATE TABLE activity_power (
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id text NOT NULL,
    day         date NOT NULL,
    rev         bigint NOT NULL CHECK (rev > 0),
    received_at timestamptz NOT NULL,
    power       jsonb NOT NULL CHECK (jsonb_typeof(power) = 'object'),
    PRIMARY KEY (company_id, computer_id, day)
);
CREATE INDEX activity_power_day ON activity_power (company_id, day);

ALTER TABLE activity_days ENABLE ROW LEVEL SECURITY;
ALTER TABLE activity_days FORCE ROW LEVEL SECURITY;
ALTER TABLE activity_power ENABLE ROW LEVEL SECURITY;
ALTER TABLE activity_power FORCE ROW LEVEL SECURITY;
CREATE POLICY activity_days_system ON activity_days TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
CREATE POLICY activity_power_system ON activity_power TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON activity_days, activity_power TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON activity_days, activity_power FROM wmanager_runtime;
DROP TABLE activity_power;
DROP TABLE activity_days;
