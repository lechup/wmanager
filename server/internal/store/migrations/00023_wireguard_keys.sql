-- The public keys of the computers' WireGuard tunnels (v1.1, requirement 40; decided 2026-12-03): each signed by the
-- computer's own key, as it gave them. The server only passes them on: wmanager-sign checks each against the
-- computer's key, whose id the signed state names, before it prints them for the VPN server. The company's members
-- read them; only the server's own work writes.

-- +goose Up
CREATE TABLE wireguard_keys (
    computer_id text REFERENCES computers ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    tunnel      text NOT NULL,
    public_key  text NOT NULL,
    signed_at   timestamptz NOT NULL,    -- when the computer signed it, as it says (to the second)
    signature   bytea NOT NULL,          -- the computer's key's, of agentproto.WireGuardDigest
    given_at    timestamptz NOT NULL,    -- when the computer first gave this key of the tunnel
    PRIMARY KEY (computer_id, tunnel)
);
CREATE INDEX wireguard_keys_company ON wireguard_keys (company_id);
ALTER TABLE wireguard_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE wireguard_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY wireguard_keys_read ON wireguard_keys FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY wireguard_keys_system ON wireguard_keys TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON wireguard_keys TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON wireguard_keys FROM wmanager_runtime;
DROP TABLE wireguard_keys;
