-- +goose Up
-- The file a run of an action approved in advance left (the diagnostics bundle, stage 5b-3, docs/agent.md
-- "Diagnostics bundle"), in the parts the agent gave it in (at most MaxFilePart each, MaxFile in all), complete when
-- its size and SHA-256 were told and checked. Kept 14 days. Only the company's administrators read it (the panel's
-- download, which the audit log names); the system writes.
CREATE TABLE action_files (
    company_id  uuid NOT NULL,
    id          text NOT NULL,
    computer_id text NOT NULL,
    parts       integer NOT NULL DEFAULT 0,
    size        bigint NOT NULL DEFAULT 0,
    sha256      text NOT NULL DEFAULT '',
    complete    boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL,
    expires     timestamptz NOT NULL,
    PRIMARY KEY (company_id, id, computer_id),
    FOREIGN KEY (company_id, id, computer_id) REFERENCES action_runs ON DELETE CASCADE
);
CREATE INDEX action_files_expires ON action_files (expires);
CREATE TABLE action_file_parts (
    company_id  uuid NOT NULL,
    id          text NOT NULL,
    computer_id text NOT NULL,
    n           integer NOT NULL CHECK (n >= 0),
    data        bytea NOT NULL,
    PRIMARY KEY (company_id, id, computer_id, n),
    FOREIGN KEY (company_id, id, computer_id) REFERENCES action_files ON DELETE CASCADE
);
ALTER TABLE action_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE action_files FORCE ROW LEVEL SECURITY;
ALTER TABLE action_file_parts ENABLE ROW LEVEL SECURITY;
ALTER TABLE action_file_parts FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
CREATE FUNCTION wm_admin(company uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT wm_system() OR EXISTS (
        SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
        WHERE m.company_id = company AND m.account_id = wm_account() AND m.role = 'admin' AND NOT a.disabled)
$$;
-- +goose StatementEnd
CREATE POLICY action_files_read ON action_files FOR SELECT TO wmanager_runtime USING (wm_admin(company_id));
CREATE POLICY action_files_system ON action_files TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
CREATE POLICY action_file_parts_read ON action_file_parts FOR SELECT TO wmanager_runtime USING (wm_admin(company_id));
CREATE POLICY action_file_parts_system ON action_file_parts TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON action_files, action_file_parts TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON action_files, action_file_parts FROM wmanager_runtime;
DROP TABLE action_file_parts;
DROP TABLE action_files;
DROP FUNCTION wm_admin(uuid);
