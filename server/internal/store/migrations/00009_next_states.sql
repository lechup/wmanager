-- +goose Up
-- The next state of each company as its administrators edit it in the panel (stage 4a, docs/state.md): one draft
-- per company, with the position of the state it was made from (0, 0 for a company without one). Each edit names
-- what the administrator saw (its hash), so that one made meanwhile isn't overwritten. It reaches wmanager-sign as a
-- waiting draft (drafts), which is what is signed.
CREATE TABLE next_states (
    company_id  uuid PRIMARY KEY REFERENCES companies ON DELETE CASCADE,
    body        bytea NOT NULL,
    revision    bigint NOT NULL CHECK (revision > 0),
    base_admins bigint NOT NULL DEFAULT 0,
    base_serial bigint NOT NULL DEFAULT 0,
    updated_by  uuid REFERENCES accounts ON DELETE SET NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
-- The company's administrators' only (and the server's own work), as enrollment tokens
ALTER TABLE next_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE next_states FORCE ROW LEVEL SECURITY;
CREATE POLICY next_states_admin ON next_states TO wmanager_runtime
    USING (wm_system() OR EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
                                  WHERE m.company_id = next_states.company_id AND m.account_id = wm_account()
                                    AND m.role = 'admin' AND NOT a.disabled))
    WITH CHECK (wm_system() OR EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
                                       WHERE m.company_id = next_states.company_id AND m.account_id = wm_account()
                                         AND m.role = 'admin' AND NOT a.disabled));
GRANT SELECT, INSERT, UPDATE, DELETE ON next_states TO wmanager_runtime;
-- A waiting draft sent from the next state: once signed, the next state is made from that state on
ALTER TABLE drafts ADD COLUMN from_next boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE drafts DROP COLUMN from_next;
REVOKE ALL ON next_states FROM wmanager_runtime;
DROP TABLE next_states;
