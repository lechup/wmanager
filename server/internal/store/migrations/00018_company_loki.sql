-- A company's own Loki (requirement 19, decided 2026-12-01: Grafana Cloud as an option): where its computers' logs go
-- instead of the server's Loki (WMANAGER_LOKI_URL, the company's id as the tenant). Its address, user and token (a
-- token that may only write logs); set by the company's administrators in the panel after a test line went through.
-- The token is read by the server only, to pass the logs on: the panel never shows it again.

-- +goose Up
CREATE TABLE company_loki (
    company_id uuid PRIMARY KEY REFERENCES companies ON DELETE CASCADE,
    url        text NOT NULL CHECK (url ~ '^https://'),
    login      text NOT NULL,
    token      text NOT NULL,
    set_at     timestamptz NOT NULL,
    set_by     uuid REFERENCES accounts ON DELETE SET NULL
);

-- The company's administrators read it (the panel shows the address and the user); the server writes it, after its
-- check that an administrator asked, and reads it to pass the logs on.
ALTER TABLE company_loki ENABLE ROW LEVEL SECURITY;
ALTER TABLE company_loki FORCE ROW LEVEL SECURITY;
CREATE POLICY company_loki_admin ON company_loki TO wmanager_runtime
    USING (wm_system() OR EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
                                  WHERE m.company_id = company_loki.company_id AND m.account_id = wm_account()
                                    AND m.role = 'admin' AND NOT a.disabled))
    WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON company_loki TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON company_loki FROM wmanager_runtime;
DROP TABLE company_loki;
