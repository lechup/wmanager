-- A network's watched devices (v1.4, part 38a-2; docs/v1.4.md "38 Network devices and the internet link"): devices an
-- administrator watches in a network with a site, a found one by its MAC address or one added by hand by its address
-- (its MAC address learned at its first check), each checked every few minutes by a computer of the state in the
-- network (a network's work of the kind 'monitor', which keeps the devices it handed, in their order, in `asked`).
-- Each check is kept the company's period of checks (retention, 30 days by default).
-- Only the server writes these; the company's members read them, and the server shows them to those who see the
-- network.

-- +goose Up
CREATE TABLE watched_devices (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    network_id uuid NOT NULL REFERENCES networks ON DELETE CASCADE,
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    address    inet NOT NULL CHECK (family(address) = 4 AND masklen(address) = 32),
    mac        macaddr CHECK (substr(mac::text, 2, 1) IN ('0', '2', '4', '6', '8', 'a', 'c', 'e')), -- not a group's
    added_by   uuid REFERENCES accounts ON DELETE SET NULL,
    added_at   timestamptz NOT NULL,
    -- checked at each statement's end: a discovery moves two devices whose addresses DHCP swapped in one
    UNIQUE (network_id, address) DEFERRABLE INITIALLY IMMEDIATE
);
CREATE UNIQUE INDEX watched_devices_mac ON watched_devices (network_id, mac) WHERE mac IS NOT NULL;
CREATE INDEX watched_devices_company ON watched_devices (company_id);

-- Each check of a watched device: what the computer gave back (the ping answered, its round trip, the MAC address that
-- had the address: a random one not kept, only said, as discoveries keep none one by one), and what the server told
-- from it then: the device up (its MAC address there, or, not known yet, something answering at its address)
CREATE TABLE device_checks (
    device_id   uuid NOT NULL REFERENCES watched_devices ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    at          timestamptz NOT NULL,
    computer_id text REFERENCES computers ON DELETE SET NULL,
    answered    boolean NOT NULL,
    rtt         integer CHECK (rtt BETWEEN 0 AND 10000),
    mac         macaddr,
    random      boolean NOT NULL DEFAULT false CHECK (NOT random OR mac IS NULL),
    up          boolean NOT NULL,
    PRIMARY KEY (device_id, at)
);
CREATE INDEX device_checks_company ON device_checks (company_id, at);
CREATE INDEX device_checks_computer ON device_checks (computer_id) WHERE computer_id IS NOT NULL; -- (a computer deleted)

ALTER TABLE watched_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE watched_devices FORCE ROW LEVEL SECURITY;
CREATE POLICY watched_devices_read ON watched_devices FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY watched_devices_system ON watched_devices TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE device_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_checks FORCE ROW LEVEL SECURITY;
CREATE POLICY device_checks_read ON device_checks FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY device_checks_system ON device_checks TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON watched_devices, device_checks TO wmanager_runtime;

-- The monitoring's work, with the devices it handed
ALTER TABLE network_work DROP CONSTRAINT network_work_kind_check,
    ADD CONSTRAINT network_work_kind_check CHECK (kind IN ('discovery', 'monitor'));
ALTER TABLE network_work ADD COLUMN asked jsonb CHECK (jsonb_typeof(asked) = 'array');
-- The work being done, which each poll of a network's computers reads (a monitoring's rows: hundreds a day)
CREATE INDEX network_work_live ON network_work (network_id) WHERE status IN ('waiting', 'given');

-- The checks' period: a kind of its own in the retention periods
ALTER TABLE retention_limits DROP CONSTRAINT retention_limits_kind_check,
    ADD CONSTRAINT retention_limits_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers', 'devices', 'checks'));
ALTER TABLE retention_periods DROP CONSTRAINT retention_periods_kind_check,
    ADD CONSTRAINT retention_periods_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers', 'devices', 'checks'));

-- +goose Down
-- The rows of the kind first (the owner's, whom the tables' forced row security would otherwise hide them from)
ALTER TABLE retention_periods NO FORCE ROW LEVEL SECURITY;
ALTER TABLE retention_limits NO FORCE ROW LEVEL SECURITY;
ALTER TABLE network_work NO FORCE ROW LEVEL SECURITY;
DELETE FROM retention_periods WHERE kind = 'checks';
DELETE FROM retention_limits WHERE kind = 'checks';
DELETE FROM network_work WHERE kind = 'monitor';
ALTER TABLE retention_periods FORCE ROW LEVEL SECURITY;
ALTER TABLE retention_limits FORCE ROW LEVEL SECURITY;
ALTER TABLE network_work FORCE ROW LEVEL SECURITY;
ALTER TABLE retention_periods DROP CONSTRAINT retention_periods_kind_check,
    ADD CONSTRAINT retention_periods_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers', 'devices'));
ALTER TABLE retention_limits DROP CONSTRAINT retention_limits_kind_check,
    ADD CONSTRAINT retention_limits_kind_check CHECK (kind IN ('runs', 'loki', 'events', 'inventory', 'alerts',
        'addresses', 'reports', 'diagnostics', 'leavers', 'devices'));
DROP INDEX network_work_live;
ALTER TABLE network_work DROP COLUMN asked;
ALTER TABLE network_work DROP CONSTRAINT network_work_kind_check,
    ADD CONSTRAINT network_work_kind_check CHECK (kind IN ('discovery'));
REVOKE ALL ON watched_devices, device_checks FROM wmanager_runtime;
DROP TABLE device_checks;
DROP TABLE watched_devices;
