-- The updates waiting on each computer, and when the server first saw each (v1.2, requirement 14: the compliance
-- report's check of security updates waiting too long; the inventory's "now" part keeps no history). Kept by the
-- inventory's taking: a new one noted, one no longer waiting forgotten. The company's members read them; only the
-- server's own work writes.

-- +goose Up
CREATE TABLE update_waits (
    computer_id text NOT NULL REFERENCES computers ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    update_id   text NOT NULL,              -- Windows Update's id, as the report keys it
    kind        text NOT NULL,              -- security, critical, ... (lib\WindowsUpdate.ps1)
    first_seen  timestamptz NOT NULL,
    PRIMARY KEY (computer_id, update_id)
);
CREATE INDEX update_waits_company ON update_waits (company_id, kind, first_seen);
ALTER TABLE update_waits ENABLE ROW LEVEL SECURITY;
ALTER TABLE update_waits FORCE ROW LEVEL SECURITY;
CREATE POLICY update_waits_read ON update_waits FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY update_waits_system ON update_waits TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON update_waits TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON update_waits FROM wmanager_runtime;
DROP TABLE update_waits;
