-- A computer marked lost (v1.2, requirement 30; decided 2026-12-05, docs/v1.2.md): what its newest mark says, which
-- the server cuts it off by (its secrets' values, the state's files, jobs, actions but isolation), and the public
-- addresses it contacts the server from while marked, which only the company's administrators see, kept until 90
-- days after its found or its removal.

-- +goose Up
-- The newest mark's action while it is a lost one (an ended one too: a found ends it), NULL otherwise
ALTER TABLE computers ADD COLUMN lost text CHECK (lost IN ('lock', 'wipe'));

CREATE TABLE computer_addresses (
    seq           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id    uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id   text NOT NULL,         -- no reference: kept after the computer's removal
    computer_name text NOT NULL,         -- its name then, for after its removal
    address       text NOT NULL,
    first_seen    timestamptz NOT NULL,
    last_seen     timestamptz NOT NULL,
    ended_at      timestamptz            -- its found or its removal; the row is kept 90 days after it
);
CREATE INDEX computer_addresses_computer ON computer_addresses (computer_id, seq DESC);
CREATE INDEX computer_addresses_company ON computer_addresses (company_id);
ALTER TABLE computer_addresses ENABLE ROW LEVEL SECURITY;
ALTER TABLE computer_addresses FORCE ROW LEVEL SECURITY;
CREATE POLICY computer_addresses_read ON computer_addresses FOR SELECT TO wmanager_runtime USING (wm_admin(company_id));
CREATE POLICY computer_addresses_system ON computer_addresses TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON computer_addresses TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON computer_addresses FROM wmanager_runtime;
DROP TABLE computer_addresses;
ALTER TABLE computers DROP COLUMN lost;
