-- SSO for the panel (v1.3, requirement 20; docs/v1.3.md "20 SSO for the panel"), its connections: each company's
-- provider, set by its administrators (company_id), and the owner's of the server for their own team (company_id
-- NULL), each with its issuer, its client (the secret kept as a company's Loki token is: written, never shown), the
-- claim of its groups, the amr and acr values that prove the provider's second factor, and the mapping of its groups
-- to roles; and the e-mail domains each signs in, each domain one connection's only, once the owner approved it.

-- +goose Up
CREATE TABLE sso_connections (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id    uuid UNIQUE REFERENCES companies ON DELETE CASCADE, -- NULL: the owner's
    name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    issuer        text NOT NULL CHECK (issuer LIKE 'https://%' AND length(issuer) BETWEEN 9 AND 500),
    client_id     text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 300),
    client_secret text NOT NULL CHECK (length(client_secret) BETWEEN 1 AND 2000),
    groups_claim  text NOT NULL CHECK (length(groups_claim) BETWEEN 1 AND 100),
    mfa_amr       text[] NOT NULL DEFAULT '{}',  -- an amr value of these proves the second factor (trial 39)
    mfa_acr       text[] NOT NULL DEFAULT '{}',  -- or an acr value of these
    mapping       jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(mapping) = 'array'),
    set_at        timestamptz NOT NULL,
    set_by        uuid REFERENCES accounts ON DELETE SET NULL
);
-- One owner's connection
CREATE UNIQUE INDEX sso_connections_owner ON sso_connections ((true)) WHERE company_id IS NULL;

CREATE TABLE sso_domains (
    domain        text PRIMARY KEY CHECK (domain = lower(domain) AND length(domain) BETWEEN 3 AND 253),
    connection_id uuid NOT NULL REFERENCES sso_connections ON DELETE CASCADE,
    asked_at      timestamptz NOT NULL,
    asked_by      uuid REFERENCES accounts ON DELETE SET NULL,
    approved_at   timestamptz,                    -- NULL: waiting for the owner
    approved_by   uuid REFERENCES accounts ON DELETE SET NULL
);
CREATE INDEX sso_domains_connection ON sso_domains (connection_id);

-- A company's administrators read their company's connection and domains (never the secret through the panel); the
-- server writes, and reads the owner's; an API token reads nothing (its principal is no administrator)
ALTER TABLE sso_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_connections FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_connections_admin ON sso_connections FOR SELECT TO wmanager_runtime USING (company_id IS NOT NULL AND wm_admin(company_id));
CREATE POLICY sso_connections_system ON sso_connections TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE sso_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_domains FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_domains_admin ON sso_domains FOR SELECT TO wmanager_runtime
    USING (EXISTS (SELECT 1 FROM sso_connections c WHERE c.id = connection_id AND c.company_id IS NOT NULL AND wm_admin(c.company_id)));
CREATE POLICY sso_domains_system ON sso_domains TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON sso_connections, sso_domains TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON sso_domains, sso_connections FROM wmanager_runtime;
DROP TABLE sso_domains;
DROP TABLE sso_connections;
