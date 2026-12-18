-- A network's link down (v1.4, part 38c-2b; docs/v1.4.md "38 Network devices and the internet link"): the outages its
-- computers tell once they reach the server again (agentproto.Outage: from their first request that got no answer to
-- their last), judged by what else reached the server meanwhile: the network's own computers (none may have), the
-- other networks' over the internet (any company's), or, none of them trying, the server itself, running with
-- internet of its own (decided 2026-12-18: its connection to a public address, each minute).

-- +goose Up
-- The minutes a network's computers reached the server, as spans of minutes (a span goes on while its polls come
-- within 3 minutes of its end), of two kinds: alone, the polls that told this network alone (from any address: the
-- network's own computers reaching the server); public, the polls from a public address (the server reached over the
-- internet, decided 2026-12-18)
CREATE TABLE network_reached (
    network_id uuid NOT NULL REFERENCES networks ON DELETE CASCADE,
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('alone', 'public')),
    began      timestamptz NOT NULL,
    ended      timestamptz NOT NULL CHECK (ended >= began),
    PRIMARY KEY (network_id, kind, began)
);
CREATE INDEX network_reached_public ON network_reached USING gist (tstzrange(began, ended, '[]')) WHERE kind = 'public';
CREATE INDEX network_reached_ended ON network_reached (ended);
CREATE INDEX network_reached_company ON network_reached (company_id, ended);

-- The minutes the server ran with internet of its own (its connection to the public address went through), as spans
-- of minutes: the server's, no company's
CREATE TABLE server_reached (
    began timestamptz PRIMARY KEY,
    ended timestamptz NOT NULL CHECK (ended >= began)
);
CREATE INDEX server_reached_range ON server_reached USING gist (tstzrange(began, ended, '[]'));
CREATE INDEX server_reached_ended ON server_reached (ended);

-- The outages a computer told, a row a network it was in, on the server's clock (the computer's offset taken off),
-- and their verdict once judged: down (the network's link), reached (the network's other computers reached the server
-- meanwhile), server (the server wasn't shown to be serving then: not judged the link's), short (less than 10
-- minutes). back is its estimated end: the computer's next contact, 2 minutes after its last failure at most (in
-- signed networks the agent asks again within a minute and a half), or another computer of the network reaching the
-- server sooner, as judged (decided 2026-12-18)
CREATE TABLE network_outages (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    network_id  uuid NOT NULL REFERENCES networks ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id text REFERENCES computers ON DELETE SET NULL,
    began       timestamptz NOT NULL,
    ended       timestamptz NOT NULL CHECK (ended > began),
    back        timestamptz NOT NULL CHECK (back >= ended),
    fails       integer NOT NULL CHECK (fails >= 2),
    received_at timestamptz NOT NULL,
    verdict     text CHECK (verdict IN ('down', 'reached', 'server', 'short')),
    judged_at   timestamptz,
    CHECK ((verdict IS NULL) = (judged_at IS NULL)),
    UNIQUE (network_id, computer_id, began)
);
CREATE INDEX network_outages_range ON network_outages USING gist (tstzrange(began, ended, '[]'));
CREATE INDEX network_outages_unjudged ON network_outages (back) WHERE verdict IS NULL;
CREATE INDEX network_outages_company ON network_outages (company_id, ended);
CREATE INDEX network_outages_network ON network_outages (network_id, began);
CREATE INDEX network_outages_computer ON network_outages (computer_id, network_id, began) WHERE computer_id IS NOT NULL;

ALTER TABLE network_reached ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_reached FORCE ROW LEVEL SECURITY;
CREATE POLICY network_reached_read ON network_reached FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY network_reached_system ON network_reached TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE server_reached ENABLE ROW LEVEL SECURITY;
ALTER TABLE server_reached FORCE ROW LEVEL SECURITY;
CREATE POLICY server_reached_system ON server_reached TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE network_outages ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_outages FORCE ROW LEVEL SECURITY;
CREATE POLICY network_outages_read ON network_outages FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY network_outages_system ON network_outages TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON network_reached, server_reached, network_outages TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON network_reached, server_reached, network_outages FROM wmanager_runtime;
DROP TABLE network_outages;
DROP TABLE server_reached;
DROP TABLE network_reached;
