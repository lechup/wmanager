-- The company's networks (v1.4, docs/v1.4.md "The common base: the company's networks"): each IPv4 subnet behind a
-- gateway's MAC address that its computers' inventories report (now.adapters), with the computers seen in it, their
-- kind of link and Wi-Fi's name, and when. An administrator gives a network a name and a site; that is the only way
-- it becomes the company's. One without a site goes once not seen for 90 days (retention.Keeper), and a computer's
-- sighting once that computer hasn't been seen in it for 90 days. Only the server writes them, after its check that an
-- administrator asked (network.set in the company's audit log); the company's members read them, and the server
-- shows a person those their rights reach.

-- +goose Up
CREATE TABLE networks (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    subnet      cidr NOT NULL CHECK (family(subnet) = 4),
    gateway_mac macaddr NOT NULL,
    name        text NOT NULL DEFAULT '' CHECK (length(name) <= 100),
    site_id     uuid REFERENCES sites,
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    set_at      timestamptz,
    set_by      uuid REFERENCES accounts ON DELETE SET NULL,
    UNIQUE (company_id, subnet, gateway_mac)
);
CREATE INDEX networks_site ON networks (site_id) WHERE site_id IS NOT NULL;

CREATE TABLE network_computers (
    network_id  uuid NOT NULL REFERENCES networks ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id text NOT NULL REFERENCES computers ON DELETE CASCADE,
    kind        text NOT NULL CHECK (kind IN ('cable', 'wifi')),
    ssid        text NOT NULL DEFAULT '' CHECK (length(ssid) <= 96),
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    PRIMARY KEY (network_id, computer_id)
);
CREATE INDEX network_computers_computer ON network_computers (computer_id);
CREATE INDEX network_computers_company ON network_computers (company_id, last_seen);

ALTER TABLE networks ENABLE ROW LEVEL SECURITY;
ALTER TABLE networks FORCE ROW LEVEL SECURITY;
CREATE POLICY networks_read ON networks FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY networks_system ON networks TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE network_computers ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_computers FORCE ROW LEVEL SECURITY;
CREATE POLICY network_computers_read ON network_computers FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY network_computers_system ON network_computers TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON networks, network_computers TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON networks, network_computers FROM wmanager_runtime;
DROP TABLE network_computers;
DROP TABLE networks;
