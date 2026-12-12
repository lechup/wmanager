-- A passkey checked in a session from SSO (v1.3, requirement 20a; docs/v1.3.md "20 SSO for the panel"): what would
-- outlast a provider taken over (the keys, the receivers, the tokens...) wants, in a session from SSO, a passkey of the
-- panel checked in it within 5 minutes, one the company vouched for: its administrator (or the server's owner) compared
-- a short code the passkey shows with the one on the person's screen. The code is the server's, drawn at random (from
-- a passkey's id, which its authenticator chooses, a provider taken over could grind one matching the person's). One
-- vouched for in one company counts in no other; the owner's vouching (company NULL) counts for the owner's team, in
-- each company of theirs.

-- +goose Up
ALTER TABLE passkeys ADD COLUMN vouch_code text NOT NULL DEFAULT upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8));
ALTER TABLE sessions ADD COLUMN passkey_at timestamptz; -- a passkey checked in this session, when
ALTER TABLE sessions ADD COLUMN passkey_id bytea;       -- which

CREATE TABLE passkey_vouches (
    passkey_id bytea NOT NULL REFERENCES passkeys ON DELETE CASCADE,
    company_id uuid REFERENCES companies ON DELETE CASCADE, -- NULL: the owner's, for the owner's team
    vouched_by uuid REFERENCES accounts ON DELETE SET NULL,
    vouched_at timestamptz NOT NULL,
    UNIQUE NULLS NOT DISTINCT (passkey_id, company_id)
);
ALTER TABLE passkey_vouches ENABLE ROW LEVEL SECURITY;
ALTER TABLE passkey_vouches FORCE ROW LEVEL SECURITY;
CREATE POLICY passkey_vouches_system ON passkey_vouches TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON passkey_vouches TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON passkey_vouches FROM wmanager_runtime;
DROP TABLE passkey_vouches;
ALTER TABLE sessions DROP COLUMN passkey_id;
ALTER TABLE sessions DROP COLUMN passkey_at;
ALTER TABLE passkeys DROP COLUMN vouch_code;
