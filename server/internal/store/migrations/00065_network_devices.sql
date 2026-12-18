-- A network's devices (v1.4, part 16c-2; docs/v1.4.md "16 Network discovery"): each device the discoveries found in a
-- signed network, by its MAC address there (never a random one: those are only counted, per day), with what the last
-- discovery that saw it found (its addresses, names, ports, its UPnP description's maker and model), when it was seen
-- first and last, and an administrator's mark that they know it (its name and notes). The maker by the MAC address's
-- prefix and whether it is a computer of the company (its adapters' MAC addresses, computer_macs) are the server's to
-- tell when shown.
-- Only the server writes these; the company's members read them, and the server shows a person what their rights
-- reach. Kept the company's period of devices (retention, 90 days by default) after they were last seen.

-- +goose Up
CREATE TABLE network_devices (
    network_id  uuid NOT NULL REFERENCES networks ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    mac         macaddr NOT NULL CHECK (substr(mac::text, 2, 1) IN ('0', '4', '8', 'c')), -- not a local or group one
    ipv4        inet[] NOT NULL CHECK (cardinality(ipv4) <= 16),
    names       jsonb NOT NULL CHECK (jsonb_typeof(names) = 'array'),
    ports       integer[] NOT NULL,
    upnp_maker  text NOT NULL DEFAULT '' CHECK (length(upnp_maker) <= 255),
    upnp_model  text NOT NULL DEFAULT '' CHECK (length(upnp_model) <= 255),
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    -- An administrator's mark: they know it (NULL: not known)
    known_name  text CHECK (length(known_name) BETWEEN 1 AND 100),
    known_notes text NOT NULL DEFAULT '' CHECK (length(known_notes) <= 1000),
    known_by    uuid REFERENCES accounts ON DELETE SET NULL,
    known_at    timestamptz,
    PRIMARY KEY (network_id, mac)
);
CREATE INDEX network_devices_company ON network_devices (company_id, last_seen);

-- How many different random MAC addresses the day's discoveries of a network saw (the most one of them saw: they are
-- counted by the computers, not given), by the day (UTC)
CREATE TABLE network_random (
    network_id uuid NOT NULL REFERENCES networks ON DELETE CASCADE,
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    day        date NOT NULL,
    random     integer NOT NULL CHECK (random >= 0),
    PRIMARY KEY (network_id, day)
);
CREATE INDEX network_random_company ON network_random (company_id, day);

-- Each MAC address a computer's inventory gave an adapter (not a random one), when last given: a computer's adapter
-- that isn't up now (a dock's, a dongle's) is still the computer's when a discovery finds it. Kept 90 days after it
-- was last given, as the computers' sightings in networks
CREATE TABLE computer_macs (
    computer_id text NOT NULL REFERENCES computers ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    mac         macaddr NOT NULL CHECK (substr(mac::text, 2, 1) IN ('0', '4', '8', 'c')),
    last_seen   timestamptz NOT NULL,
    PRIMARY KEY (computer_id, mac)
);
CREATE INDEX computer_macs_company ON computer_macs (company_id, last_seen);

ALTER TABLE network_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_devices FORCE ROW LEVEL SECURITY;
CREATE POLICY network_devices_read ON network_devices FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY network_devices_system ON network_devices TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE network_random ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_random FORCE ROW LEVEL SECURITY;
CREATE POLICY network_random_read ON network_random FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY network_random_system ON network_random TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE computer_macs ENABLE ROW LEVEL SECURITY;
ALTER TABLE computer_macs FORCE ROW LEVEL SECURITY;
CREATE POLICY computer_macs_read ON computer_macs FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY computer_macs_system ON computer_macs TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON network_devices, network_random, computer_macs TO wmanager_runtime;

-- The devices' period: a kind of its own in the retention periods
ALTER TABLE retention_limits DROP CONSTRAINT retention_limits_kind_check,
    ADD CONSTRAINT retention_limits_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers', 'devices'));
ALTER TABLE retention_periods DROP CONSTRAINT retention_periods_kind_check,
    ADD CONSTRAINT retention_periods_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers', 'devices'));

-- +goose Down
-- The rows of the kind first (the owner's, whom the tables' forced row security would otherwise hide them from)
ALTER TABLE retention_periods NO FORCE ROW LEVEL SECURITY;
ALTER TABLE retention_limits NO FORCE ROW LEVEL SECURITY;
DELETE FROM retention_periods WHERE kind = 'devices';
DELETE FROM retention_limits WHERE kind = 'devices';
ALTER TABLE retention_periods FORCE ROW LEVEL SECURITY;
ALTER TABLE retention_limits FORCE ROW LEVEL SECURITY;
ALTER TABLE retention_periods DROP CONSTRAINT retention_periods_kind_check,
    ADD CONSTRAINT retention_periods_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers'));
ALTER TABLE retention_limits DROP CONSTRAINT retention_limits_kind_check,
    ADD CONSTRAINT retention_limits_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers'));
REVOKE ALL ON network_devices, network_random, computer_macs FROM wmanager_runtime;
DROP TABLE computer_macs;
DROP TABLE network_random;
DROP TABLE network_devices;
