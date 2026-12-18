-- A network's internet link (v1.4, part 38c-2; docs/v1.4.md "38 Network devices and the internet link"): each
-- measurement a monitoring's computer gave back (the hop past the router pinged, the server's name looked up, a
-- request to the server timed), and the addresses the server saw the network's computers from (its public address:
-- one row each time it changes). Both kept the company's period of checks (retention, 30 days by default).
-- Only the server writes these; the company's members read them, and the server shows them to those who see the
-- network.

-- +goose Up
CREATE TABLE link_checks (
    network_id  uuid NOT NULL REFERENCES networks ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    at          timestamptz NOT NULL,
    computer_id text REFERENCES computers ON DELETE SET NULL,
    target      text NOT NULL CHECK (target IN ('server', 'public')),
    hop         inet CHECK (family(hop) = 4 AND masklen(hop) = 32),
    sent        smallint NOT NULL CHECK (sent BETWEEN 1 AND 100),
    answered    smallint NOT NULL CHECK (answered BETWEEN 0 AND sent),
    rtt         integer CHECK (rtt BETWEEN 0 AND 10000),
    rtt_max     integer CHECK (rtt_max BETWEEN rtt AND 10000),
    dns         text NOT NULL CHECK (dns IN ('ok', 'failed', 'none')),
    dns_ms      integer CHECK (dns_ms BETWEEN 0 AND 10000),
    request     text NOT NULL CHECK (request IN ('ok', 'failed')),
    request_ms  integer CHECK (request_ms BETWEEN 0 AND 30000),
    PRIMARY KEY (network_id, at),
    CHECK ((answered = 0) = (hop IS NULL) AND (answered = 0) = (rtt IS NULL) AND (rtt IS NULL) = (rtt_max IS NULL)),
    CHECK ((dns = 'ok') = (dns_ms IS NOT NULL) AND (request = 'ok') = (request_ms IS NOT NULL))
);
CREATE INDEX link_checks_company ON link_checks (company_id, at);
CREATE INDEX link_checks_computer ON link_checks (computer_id) WHERE computer_id IS NOT NULL; -- (a computer deleted)

-- The public addresses the server saw a network's computers from, as a monitoring's result came: a row each time it
-- changes. An IPv6 address by its /64, which the site's computers share (each its own address in it, changing daily)
CREATE TABLE network_addresses (
    network_id uuid NOT NULL REFERENCES networks ON DELETE CASCADE,
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    address    inet NOT NULL CHECK (masklen(address) = CASE family(address) WHEN 4 THEN 32 ELSE 64 END
                                    AND address = network(address)),
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL CHECK (last_seen >= first_seen),
    PRIMARY KEY (network_id, first_seen)
);
CREATE INDEX network_addresses_company ON network_addresses (company_id, last_seen);

ALTER TABLE link_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE link_checks FORCE ROW LEVEL SECURITY;
CREATE POLICY link_checks_read ON link_checks FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY link_checks_system ON link_checks TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE network_addresses ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_addresses FORCE ROW LEVEL SECURITY;
CREATE POLICY network_addresses_read ON network_addresses FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY network_addresses_system ON network_addresses TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON link_checks, network_addresses TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON link_checks, network_addresses FROM wmanager_runtime;
DROP TABLE network_addresses;
DROP TABLE link_checks;
