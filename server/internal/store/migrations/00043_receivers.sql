-- The event receivers (v1.3, requirement 21b; docs/v1.3.md "21 Export to a SIEM: the event receivers"): places a
-- company's events go to, set by its administrators, each picking the types it gets. This part: webhooks (a POST of the
-- events as JSON, signed as the alerts' webhooks are); syslog and OpenTelemetry come next. The alerts' webhooks of v1.1
-- stay as they are (alert_webhooks, their own body), shown with the receivers; a company has 10 of both at most.

-- +goose Up
CREATE TABLE receivers (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('webhook')),
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    url        text NOT NULL CHECK (length(url) BETWEEN 9 AND 500),
    secret     text NOT NULL,                                          -- the signature's key, shown once
    types      text[] NOT NULL CHECK (types <@ ARRAY['alert', 'audit', 'security', 'computer', 'company', 'run', 'report']
                                      AND cardinality(types) >= 1),
    seq        bigint NOT NULL,                                        -- the last of the company's events it got
    sent_at    timestamptz,                                            -- the last time it took some
    error      text NOT NULL DEFAULT '',                               -- the last sending's error (a message of the panel)
    error_at   timestamptz,
    added_at   timestamptz NOT NULL,
    added_by   uuid REFERENCES accounts ON DELETE SET NULL
);
CREATE UNIQUE INDEX receivers_name ON receivers (company_id, lower(name));

ALTER TABLE receivers ENABLE ROW LEVEL SECURITY;
ALTER TABLE receivers FORCE ROW LEVEL SECURITY;
CREATE POLICY receivers_read ON receivers FOR SELECT TO wmanager_runtime USING (wm_admin(company_id));
CREATE POLICY receivers_system ON receivers TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON receivers TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON receivers FROM wmanager_runtime;
DROP TABLE receivers;
