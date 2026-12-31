-- The sums kept past the people's days (v1.5, part 44c-4b-2; docs/server.md, "Statistics of the computers' use"):
-- before the days older than the server keeps are deleted (90 days after their day), each unit's and site's sum of
-- each such day of at least 5 people with active time is kept with no names (activity.Keep, by the retention keeper,
-- decided 2026-12-31), its computers as they were then: the place a unit's group's name in lower case or a site's id;
-- its people how many with active time, its computers the ids it was summed of (a page shows it only to whom each of
-- them is now), sums what a unit's or a site's page shows (activity.Summed). Deleted after the company's period of
-- the kind 'activity_sums' (730 days by default, 90 to 1825). No member's policy, as the days': read only by the
-- server's own code after its check of the right "statistics".

-- +goose Up
CREATE TABLE activity_sums (
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('unit', 'site')),
    place      text NOT NULL CHECK (place <> ''),
    day        date NOT NULL,
    people     integer NOT NULL CHECK (people >= 5),
    computers  text[] NOT NULL CHECK (cardinality(computers) > 0),
    sums       jsonb NOT NULL CHECK (jsonb_typeof(sums) = 'object'),
    PRIMARY KEY (company_id, kind, place, day)
);
CREATE INDEX activity_sums_day ON activity_sums (company_id, day);

ALTER TABLE activity_sums ENABLE ROW LEVEL SECURITY;
ALTER TABLE activity_sums FORCE ROW LEVEL SECURITY;
CREATE POLICY activity_sums_system ON activity_sums TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, DELETE ON activity_sums TO wmanager_runtime;

-- Their period: a kind of its own in the retention periods
ALTER TABLE retention_limits DROP CONSTRAINT retention_limits_kind_check,
    ADD CONSTRAINT retention_limits_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers', 'devices', 'checks', 'activity_sums'));
ALTER TABLE retention_periods DROP CONSTRAINT retention_periods_kind_check,
    ADD CONSTRAINT retention_periods_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers', 'devices', 'checks', 'activity_sums'));

-- +goose Down
-- The rows of the kind first (the owner's, whom the tables' forced row security would otherwise hide them from)
ALTER TABLE retention_periods NO FORCE ROW LEVEL SECURITY;
ALTER TABLE retention_limits NO FORCE ROW LEVEL SECURITY;
DELETE FROM retention_periods WHERE kind = 'activity_sums';
DELETE FROM retention_limits WHERE kind = 'activity_sums';
ALTER TABLE retention_periods FORCE ROW LEVEL SECURITY;
ALTER TABLE retention_limits FORCE ROW LEVEL SECURITY;
ALTER TABLE retention_periods DROP CONSTRAINT retention_periods_kind_check,
    ADD CONSTRAINT retention_periods_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers', 'devices', 'checks'));
ALTER TABLE retention_limits DROP CONSTRAINT retention_limits_kind_check,
    ADD CONSTRAINT retention_limits_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers', 'devices', 'checks'));
REVOKE ALL ON activity_sums FROM wmanager_runtime;
DROP TABLE activity_sums;
