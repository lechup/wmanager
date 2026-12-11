-- API tokens (v1.3, requirement 22; docs/v1.3.md "22 API and webhooks", decided 2026-12-09 and 2026-12-11): a
-- company's tokens, made by its administrators, each a principal of its own. A request with a token sets, for its
-- transaction, wmanager.token to the token's id; only the tables a token may read let it in (wm_token_of), each read
-- also limited by the server to the token's rights and units. The secrets, BitLocker's keys, the diagnostics bundles,
-- the statements and the settings stay closed to a token in the database itself. Only the server writes tokens.

-- +goose Up
CREATE TABLE api_tokens (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    hash       bytea NOT NULL UNIQUE CHECK (length(hash) = 32), -- the SHA-256 of the token, shown once
    -- data: read the computers of its units, their inventory, runs, alerts and events (with all units: the audit log
    -- and the billing too); actions: start the actions named; records: the records of its units' computers (with all
    -- units: every record, the employees and the sites)
    rights     text[] NOT NULL CHECK (rights <@ ARRAY['data', 'actions', 'records'] AND cardinality(rights) >= 1),
    all_units  boolean NOT NULL,
    groups     text[] NOT NULL DEFAULT '{}',
    computers  text[] NOT NULL DEFAULT '{}',
    actions    text[] NOT NULL DEFAULT '{}', -- the actions approved in advance it may start
    addresses  cidr[] NOT NULL DEFAULT '{}', -- where it may come from (none: anywhere)
    expires    timestamptz NOT NULL,
    created_by uuid REFERENCES accounts ON DELETE SET NULL,
    created_at timestamptz NOT NULL,
    last_used  timestamptz,
    uses       bigint NOT NULL DEFAULT 0,
    UNIQUE (company_id, name),
    CHECK (expires <= created_at + interval '366 days'),
    CHECK (cardinality(groups) <= 1000 AND cardinality(computers) <= 1000 AND cardinality(actions) <= 1000
           AND cardinality(addresses) <= 100)
);

-- +goose StatementBegin
-- The token of the transaction, or none
CREATE FUNCTION wm_token() RETURNS uuid LANGUAGE sql STABLE AS $$
    SELECT nullif(coalesce(current_setting('wmanager.token', true), ''), '')::uuid
$$;

-- Is the transaction's token one of this company's, not ended? (The token's own row is readable to it, so this
-- needs no rights of the tables' owner.)
CREATE FUNCTION wm_token_of(company uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT wm_token() IS NOT NULL AND EXISTS (
        SELECT 1 FROM api_tokens t WHERE t.id = wm_token() AND t.company_id = company AND t.expires > now())
$$;
-- +goose StatementEnd

ALTER TABLE api_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY api_tokens_read ON api_tokens FOR SELECT TO wmanager_runtime USING (wm_admin(company_id) OR id = wm_token());
CREATE POLICY api_tokens_system ON api_tokens TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON api_tokens TO wmanager_runtime;

-- What a token may read: its company's rows of these tables, no others
CREATE POLICY computers_token ON computers FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY inventories_token ON inventories FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY inventory_changes_token ON inventory_changes FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY job_runs_token ON job_runs FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY action_runs_token ON action_runs FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY alerts_token ON alerts FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY security_events_token ON security_events FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY audit_log_token ON audit_log FOR SELECT TO wmanager_runtime
    USING (company_id IS NOT NULL AND wm_token_of(company_id));
CREATE POLICY audit_anchors_token ON audit_anchors FOR SELECT TO wmanager_runtime
    USING (company_id IS NOT NULL AND wm_token_of(company_id));
CREATE POLICY records_token ON records FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY employees_token ON employees FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY sites_token ON sites FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY billing_counts_token ON billing_counts FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));
CREATE POLICY billing_computers_token ON billing_computers FOR SELECT TO wmanager_runtime USING (wm_token_of(company_id));

-- The frame's tables without row-level security (the server reads them to sign people in) are closed to a token: the
-- accounts with their passwords' hashes and second factors, the memberships, the sessions and recovery codes, and
-- other companies than its own. Enabled, not forced: the migrations, as the tables' owner, still see them.
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY accounts_not_token ON accounts TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
CREATE POLICY memberships_not_token ON memberships TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY sessions_not_token ON sessions TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
ALTER TABLE recovery_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY recovery_codes_not_token ON recovery_codes TO wmanager_runtime USING (wm_token() IS NULL)
    WITH CHECK (wm_token() IS NULL);
ALTER TABLE companies ENABLE ROW LEVEL SECURITY;
CREATE POLICY companies_not_token ON companies TO wmanager_runtime USING (wm_token() IS NULL OR wm_token_of(id))
    WITH CHECK (wm_token() IS NULL);

-- +goose Down
DROP POLICY companies_not_token ON companies;
DROP POLICY IF EXISTS companies_monitor ON companies;
ALTER TABLE companies DISABLE ROW LEVEL SECURITY;
DROP POLICY recovery_codes_not_token ON recovery_codes;
ALTER TABLE recovery_codes DISABLE ROW LEVEL SECURITY;
DROP POLICY sessions_not_token ON sessions;
ALTER TABLE sessions DISABLE ROW LEVEL SECURITY;
DROP POLICY memberships_not_token ON memberships;
ALTER TABLE memberships DISABLE ROW LEVEL SECURITY;
DROP POLICY accounts_not_token ON accounts;
ALTER TABLE accounts DISABLE ROW LEVEL SECURITY;
DROP POLICY billing_computers_token ON billing_computers;
DROP POLICY billing_counts_token ON billing_counts;
DROP POLICY sites_token ON sites;
DROP POLICY employees_token ON employees;
DROP POLICY records_token ON records;
DROP POLICY audit_anchors_token ON audit_anchors;
DROP POLICY audit_log_token ON audit_log;
DROP POLICY security_events_token ON security_events;
DROP POLICY alerts_token ON alerts;
DROP POLICY action_runs_token ON action_runs;
DROP POLICY job_runs_token ON job_runs;
DROP POLICY inventory_changes_token ON inventory_changes;
DROP POLICY inventories_token ON inventories;
DROP POLICY computers_token ON computers;
REVOKE ALL ON api_tokens FROM wmanager_runtime;
DROP TABLE api_tokens;
DROP FUNCTION wm_token_of(uuid);
DROP FUNCTION wm_token();
