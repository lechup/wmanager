-- A network's link and new devices' alerts (v1.4, part 38d-2; docs/v1.4.md "38 Network devices and the internet
-- link"): when the network's first discovery was (a device found then isn't new; kept, as its devices may all go when
-- not seen for the company's period), and indexes for the alerts' evaluation every few minutes: the outages judged
-- `down` since a time, and a network's alerts of a kind and subject (in place of 00070's by network: its removal's
-- SET NULL uses it as well).

-- +goose Up
ALTER TABLE networks ADD COLUMN discovered_at timestamptz;
-- (the owner's rows are its tables' only with their RLS lifted: forced, a step changes none)
ALTER TABLE networks NO FORCE ROW LEVEL SECURITY;
ALTER TABLE network_devices NO FORCE ROW LEVEL SECURITY;
UPDATE networks n SET discovered_at = (SELECT min(d.first_seen) FROM network_devices d WHERE d.network_id = n.id);
ALTER TABLE network_devices FORCE ROW LEVEL SECURITY;
ALTER TABLE networks FORCE ROW LEVEL SECURITY;
CREATE INDEX network_outages_down ON network_outages (company_id, judged_at) WHERE verdict = 'down';
CREATE INDEX alerts_network_kind ON alerts (network_id, kind, subject) WHERE network_id IS NOT NULL;
DROP INDEX alerts_network;

-- +goose Down
CREATE INDEX alerts_network ON alerts (network_id) WHERE network_id IS NOT NULL;
DROP INDEX alerts_network_kind;
DROP INDEX network_outages_down;
ALTER TABLE networks DROP COLUMN discovered_at;
ALTER TABLE alerts NO FORCE ROW LEVEL SECURITY;
DELETE FROM alerts WHERE kind IN ('link', 'new_device');
ALTER TABLE alerts FORCE ROW LEVEL SECURITY;
ALTER TABLE alert_settings NO FORCE ROW LEVEL SECURITY;
UPDATE alert_settings SET kinds = array_remove(array_remove(kinds, 'link'), 'new_device');
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;
