-- +goose Up
-- The next state of each company as its administrators edit it in the panel (stage 4a, docs/state.md): one draft
-- per company, saved with a revision, so that two administrators editing at once don't overwrite each other's
-- change. It reaches wmanager-sign as a waiting draft (drafts), which is what is signed.
CREATE TABLE next_states (
    company_id uuid PRIMARY KEY REFERENCES companies ON DELETE CASCADE,
    body       bytea NOT NULL,
    revision   bigint NOT NULL CHECK (revision > 0),
    updated_by uuid REFERENCES accounts ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE next_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE next_states FORCE ROW LEVEL SECURITY;
CREATE POLICY next_states_member ON next_states TO wmanager_runtime
    USING (wm_member(company_id)) WITH CHECK (wm_member(company_id));
GRANT SELECT, INSERT, UPDATE ON next_states TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON next_states FROM wmanager_runtime;
DROP TABLE next_states;
