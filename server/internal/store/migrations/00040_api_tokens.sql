-- API tokens (v1.3, requirement 22; docs/v1.3.md "22 API and webhooks", decided 2026-12-09 and 2026-12-11): a
-- company's tokens, made by its administrators, each a principal of its own. A request with a token sets, for its
-- transaction, wmanager.token to the token's id; only the tables a token may read let it in, by its company and its
-- rights (wm_token_may), each read also limited by the server to the token's units. The secrets, BitLocker's keys, the
-- diagnostics bundles, the statements, the settings and the accounts stay closed to a token in the database itself.
-- Only the server writes tokens.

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
    CHECK (expires <= created_at + interval '366 days'),
    CHECK (cardinality(groups) <= 1000 AND cardinality(computers) <= 1000 AND cardinality(actions) <= 1000
           AND cardinality(addresses) <= 100)
);

CREATE UNIQUE INDEX api_tokens_name ON api_tokens (company_id, lower(name));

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

-- May the transaction's token read this company's rows of a table that needs the right, and all units (all_units)?
-- (Its parameters' names aren't the columns': in SQL, a column's name wins.)
CREATE FUNCTION wm_token_may(p_company uuid, p_right text, p_all boolean) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT wm_token() IS NOT NULL AND EXISTS (
        SELECT 1 FROM api_tokens t WHERE t.id = wm_token() AND t.company_id = p_company AND t.expires > now()
                                     AND p_right = ANY(t.rights) AND (t.all_units OR NOT p_all))
$$;
-- +goose StatementEnd

ALTER TABLE api_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY api_tokens_read ON api_tokens FOR SELECT TO wmanager_runtime USING (wm_admin(company_id) OR id = wm_token());
CREATE POLICY api_tokens_system ON api_tokens TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON api_tokens TO wmanager_runtime;

-- What a token may read: its company's rows of these tables, no others, by its rights
CREATE POLICY computers_token ON computers FOR SELECT TO wmanager_runtime USING (wm_token_may(company_id, 'data', false));
CREATE POLICY inventories_token ON inventories FOR SELECT TO wmanager_runtime USING (wm_token_may(company_id, 'data', false));
CREATE POLICY inventory_changes_token ON inventory_changes FOR SELECT TO wmanager_runtime
    USING (wm_token_may(company_id, 'data', false));
CREATE POLICY job_runs_token ON job_runs FOR SELECT TO wmanager_runtime USING (wm_token_may(company_id, 'data', false));
CREATE POLICY action_runs_token ON action_runs FOR SELECT TO wmanager_runtime USING (wm_token_may(company_id, 'data', false));
CREATE POLICY alerts_token ON alerts FOR SELECT TO wmanager_runtime USING (wm_token_may(company_id, 'data', false));
CREATE POLICY security_events_token ON security_events FOR SELECT TO wmanager_runtime
    USING (wm_token_may(company_id, 'data', false));
CREATE POLICY audit_log_token ON audit_log FOR SELECT TO wmanager_runtime
    USING (company_id IS NOT NULL AND wm_token_may(company_id, 'data', true));
CREATE POLICY audit_anchors_token ON audit_anchors FOR SELECT TO wmanager_runtime
    USING (company_id IS NOT NULL AND wm_token_may(company_id, 'data', true));
CREATE POLICY billing_counts_token ON billing_counts FOR SELECT TO wmanager_runtime USING (wm_token_may(company_id, 'data', true));
CREATE POLICY billing_computers_token ON billing_computers FOR SELECT TO wmanager_runtime
    USING (wm_token_may(company_id, 'data', true));
CREATE POLICY records_token ON records FOR SELECT TO wmanager_runtime USING (wm_token_may(company_id, 'records', false));
CREATE POLICY employees_token ON employees FOR SELECT TO wmanager_runtime USING (wm_token_may(company_id, 'records', true));
CREATE POLICY sites_token ON sites FOR SELECT TO wmanager_runtime USING (wm_token_may(company_id, 'records', true));

-- The tables without row-level security (the server reads them to sign people in) are closed to a token: the accounts
-- with their passwords' hashes and second factors, the memberships, the sessions and recovery codes, the passkeys, the
-- setup links, wmanager-sign's codes, tokens and keys; and other companies than its own, which it only reads. Enabled,
-- not forced: the migrations, as the tables' owner, still see them.
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY accounts_not_token ON accounts TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
CREATE POLICY memberships_not_token ON memberships TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY sessions_not_token ON sessions TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
ALTER TABLE recovery_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY recovery_codes_not_token ON recovery_codes TO wmanager_runtime USING (wm_token() IS NULL)
    WITH CHECK (wm_token() IS NULL);
ALTER TABLE passkeys ENABLE ROW LEVEL SECURITY;
CREATE POLICY passkeys_not_token ON passkeys TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
ALTER TABLE setup_links ENABLE ROW LEVEL SECURITY;
CREATE POLICY setup_links_not_token ON setup_links TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
ALTER TABLE sign_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY sign_codes_not_token ON sign_codes TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
ALTER TABLE sign_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY sign_tokens_not_token ON sign_tokens TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
ALTER TABLE signing_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY signing_keys_not_token ON signing_keys TO wmanager_runtime USING (wm_token() IS NULL)
    WITH CHECK (wm_token() IS NULL);
ALTER TABLE companies ENABLE ROW LEVEL SECURITY;
CREATE POLICY companies_not_token ON companies TO wmanager_runtime USING (wm_token() IS NULL) WITH CHECK (wm_token() IS NULL);
CREATE POLICY companies_token_read ON companies FOR SELECT TO wmanager_runtime USING (wm_token_of(id));

-- +goose Down
DROP POLICY companies_token_read ON companies;
DROP POLICY companies_not_token ON companies;
DROP POLICY IF EXISTS companies_monitor ON companies;
ALTER TABLE companies DISABLE ROW LEVEL SECURITY;
DROP POLICY signing_keys_not_token ON signing_keys;
ALTER TABLE signing_keys DISABLE ROW LEVEL SECURITY;
DROP POLICY sign_tokens_not_token ON sign_tokens;
ALTER TABLE sign_tokens DISABLE ROW LEVEL SECURITY;
DROP POLICY sign_codes_not_token ON sign_codes;
ALTER TABLE sign_codes DISABLE ROW LEVEL SECURITY;
DROP POLICY setup_links_not_token ON setup_links;
ALTER TABLE setup_links DISABLE ROW LEVEL SECURITY;
DROP POLICY passkeys_not_token ON passkeys;
ALTER TABLE passkeys DISABLE ROW LEVEL SECURITY;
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
DROP FUNCTION wm_token_may(uuid, text, boolean);
DROP FUNCTION wm_token_of(uuid);
DROP FUNCTION wm_token();
