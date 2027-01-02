-- The computers' sealing keys (v1.5, part 45a-3; docs/agent.md, "The sealing keys"): each computer's RSA key in its
-- TPM that others seal secrets to, as it gave it last, signed by its own key. The server checks it, keeps it and
-- passes it on to the company's computers, each of which checks it again against the computer's id its verified
-- state names before it seals to it. The company's members read them; only the server's own work writes.

-- +goose Up
CREATE TABLE seal_keys (
    computer_id text PRIMARY KEY REFERENCES computers ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    public_key  text NOT NULL,           -- PKIX DER in standard base64, as the computer signed it
    signed_at   timestamptz NOT NULL,    -- when the computer signed it, as it says (to the second)
    signature   bytea NOT NULL           -- the computer's key's, of agentproto.SealKeyDigest
);
CREATE INDEX seal_keys_company ON seal_keys (company_id);
ALTER TABLE seal_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE seal_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY seal_keys_read ON seal_keys FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY seal_keys_system ON seal_keys TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON seal_keys TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON seal_keys FROM wmanager_runtime;
DROP TABLE seal_keys;
