-- +goose Up
-- The inventory (requirement 12, docs/agent.md "The inventory"): each computer's newest report, as it gave it once a
-- day, and when each of its values changed. Reporting needs no signature: the computer only tells (a hacked one, or
-- a hacked server, can show false values). The company's members read them; only the server's own work writes.
CREATE TABLE inventories (
    computer_id text PRIMARY KEY REFERENCES computers ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    first_at    timestamptz NOT NULL,           -- the first report: the changes are known from it on
    reported_at timestamptz NOT NULL,           -- the newest, as the server took it
    said_at     timestamptz,                    -- the newest, as the computer said it made it
    inventory   jsonb NOT NULL,                 -- what the changes are kept of: each value under its path
    now         jsonb NOT NULL,                 -- what changes all the time, as last seen (free space, uptime)
    errors      jsonb NOT NULL                  -- the sections it couldn't read (their values kept from before)
);
CREATE INDEX inventories_company ON inventories (company_id);
CREATE TABLE inventory_changes (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    computer_id text NOT NULL REFERENCES computers ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    at          timestamptz NOT NULL,
    path        text[] NOT NULL,
    kind        text NOT NULL CHECK (kind IN ('added', 'changed', 'removed', 'many')), -- many: past what one report keeps
    old         jsonb,
    new         jsonb
);
CREATE INDEX inventory_changes_computer ON inventory_changes (computer_id, at DESC);
CREATE INDEX inventory_changes_path ON inventory_changes (computer_id, path, at DESC);
ALTER TABLE inventories ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventories FORCE ROW LEVEL SECURITY;
CREATE POLICY inventories_read ON inventories FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY inventories_system ON inventories TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE inventory_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventory_changes FORCE ROW LEVEL SECURITY;
CREATE POLICY inventory_changes_read ON inventory_changes FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY inventory_changes_system ON inventory_changes TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON inventories, inventory_changes TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON inventories, inventory_changes FROM wmanager_runtime;
DROP TABLE inventory_changes;
DROP TABLE inventories;
