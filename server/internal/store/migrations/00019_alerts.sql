-- Alerts (v1.1, requirement 13, docs/v1.1.md; decided 2026-12-02: the server evaluates them): what the server finds
-- wrong with a company's computers from what it keeps (their last contact, their newest inventory, the runs of jobs
-- and actions), open while it lasts and ended when it doesn't; a run that failed is an alert that starts and ends at
-- once. Each start and end is an event, for the alerts' sending (e-mail and webhooks), each place sent to keeping
-- how far it got. Each company's settings: which alerts, and their thresholds (the defaults without a row).

-- +goose Up
CREATE TABLE alert_settings (
    company_id    uuid PRIMARY KEY REFERENCES companies ON DELETE CASCADE,
    kinds         text[] NOT NULL,
    off_days      integer NOT NULL CHECK (off_days BETWEEN 1 AND 90),
    disk_pct      integer NOT NULL CHECK (disk_pct BETWEEN 1 AND 50),
    disk_gb       integer NOT NULL CHECK (disk_gb BETWEEN 1 AND 1000),
    restart_days  integer NOT NULL CHECK (restart_days BETWEEN 1 AND 90),
    defender_days integer NOT NULL CHECK (defender_days BETWEEN 1 AND 90),
    set_at        timestamptz NOT NULL,
    set_by        uuid REFERENCES accounts ON DELETE SET NULL
);

CREATE TABLE alerts (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id text REFERENCES computers ON DELETE SET NULL,   -- none once the computer is removed: its alerts end
    computer_name text NOT NULL,              -- its name when the alert started
    kind        text NOT NULL,
    subject     text NOT NULL DEFAULT '',   -- what of the computer: a drive, a health issue, a job, an action's run
    detail      text NOT NULL DEFAULT '',   -- its value when it started: free space, a date, days, an exit code
    started_at  timestamptz NOT NULL,
    ended_at    timestamptz
);
-- One open alert of a kind and subject per computer
CREATE UNIQUE INDEX alerts_open ON alerts (company_id, computer_id, kind, subject) WHERE ended_at IS NULL;
CREATE INDEX alerts_of ON alerts (company_id, computer_id, kind, subject);
CREATE INDEX alerts_ended ON alerts (company_id, ended_at DESC);

CREATE TABLE alert_events (
    seq        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    alert_id   bigint NOT NULL REFERENCES alerts ON DELETE CASCADE,
    ended      boolean NOT NULL,            -- the alert's end; else its start
    at         timestamptz NOT NULL
);
CREATE INDEX alert_events_company ON alert_events (company_id, seq);

-- Since when the company's alerts are evaluated: a run that failed before isn't news
CREATE TABLE alert_marks (
    company_id uuid PRIMARY KEY REFERENCES companies ON DELETE CASCADE,
    since      timestamptz NOT NULL
);

-- The company's members read its settings and alerts (the panel shows a person those of the computers they may see
-- the data of); only the server writes them, the settings after its check that an administrator asked. The events
-- and the marks are the server's own.
ALTER TABLE alert_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY alert_settings_read ON alert_settings FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY alert_settings_system ON alert_settings TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE alerts FORCE ROW LEVEL SECURITY;
CREATE POLICY alerts_read ON alerts FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY alerts_system ON alerts TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE alert_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_events FORCE ROW LEVEL SECURITY;
CREATE POLICY alert_events_system ON alert_events TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE alert_marks ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_marks FORCE ROW LEVEL SECURITY;
CREATE POLICY alert_marks_system ON alert_marks TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON alert_settings, alerts, alert_events, alert_marks TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON alert_settings, alerts, alert_events, alert_marks FROM wmanager_runtime;
DROP TABLE alert_marks;
DROP TABLE alert_events;
DROP TABLE alerts;
DROP TABLE alert_settings;
