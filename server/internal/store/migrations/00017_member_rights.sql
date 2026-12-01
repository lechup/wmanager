-- The rights in the panel of a person (a member who isn't an administrator) that only the server checks (requirement
-- 24, docs/architecture.md "People and their rights", decided 2026-12-01): seeing the data of the computers of their
-- units, and starting the actions approved in advance there. Their units are groups and single computers (by id); a
-- group's computers are those the company's newest state puts in it. Set by the company's administrators in the
-- panel, not signed: a hacked server shows its data anyway. The rights the computers check are the signed state's.

-- +goose Up
CREATE TABLE member_rights (
    account_id uuid NOT NULL,
    company_id uuid NOT NULL,
    groups     text[] NOT NULL DEFAULT '{}',
    computers  text[] NOT NULL DEFAULT '{}',
    rights     text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (account_id, company_id),
    FOREIGN KEY (account_id, company_id) REFERENCES memberships ON DELETE CASCADE
);
CREATE INDEX member_rights_company ON member_rights (company_id);

-- The company's members read them (the panel says each one's own); the server writes them, after its check that an
-- administrator asked.
ALTER TABLE member_rights ENABLE ROW LEVEL SECURITY;
ALTER TABLE member_rights FORCE ROW LEVEL SECURITY;
CREATE POLICY member_rights_member ON member_rights TO wmanager_runtime
    USING (wm_member(company_id)) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON member_rights TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON member_rights FROM wmanager_runtime;
DROP TABLE member_rights;
