-- Security events (v1.2, requirement 29; decided 2026-12-05, docs/v1.2.md "29 Security events"): what the computers
-- read from Windows' event logs and give the server, only the fields each kind names (agentproto.EventFields), kept a
-- year, also after the computer's removal (as its lost addresses: no reference to it, its name kept); the counts of
-- those a computer dropped over its limit (600 an hour), by kind; the stretches of a log lost (rolled over while the
-- computer was off); and the sends taken (a send given again adds nothing). The company's members read the events,
-- counts and stretches (the panel scopes them to a person's units); only the server's own work writes.

-- +goose Up
CREATE TABLE security_events (
    seq           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id    uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id   text NOT NULL,
    computer_name text NOT NULL,
    kind          text NOT NULL CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb')),
    at            timestamptz NOT NULL,          -- Windows' time of it, the computer's word
    log           text NOT NULL,
    event_id      integer NOT NULL,
    record        bigint NOT NULL,               -- its record in its log: given again, the same event
    fields        jsonb NOT NULL,
    received_at   timestamptz NOT NULL,
    UNIQUE (computer_id, log, record)
);
CREATE INDEX security_events_company ON security_events (company_id, at DESC);
CREATE INDEX security_events_computer ON security_events (computer_id, at DESC);
CREATE INDEX security_events_received ON security_events (computer_id, received_at);
CREATE INDEX security_events_prune ON security_events (received_at);

CREATE TABLE security_event_drops (
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id text NOT NULL,
    hour        timestamptz NOT NULL,            -- the hour they were given in
    kind        text NOT NULL CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb')),
    count       bigint NOT NULL CHECK (count > 0),
    PRIMARY KEY (computer_id, hour, kind)
);
CREATE INDEX security_event_drops_company ON security_event_drops (company_id, hour DESC);
CREATE INDEX security_event_drops_prune ON security_event_drops (hour);

CREATE TABLE security_event_gaps (
    seq         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id text NOT NULL,
    log         text NOT NULL,
    first       bigint NOT NULL,
    last        bigint NOT NULL,
    received_at timestamptz NOT NULL,
    UNIQUE (computer_id, log, first)
);
CREATE INDEX security_event_gaps_computer ON security_event_gaps (computer_id, received_at DESC);
CREATE INDEX security_event_gaps_prune ON security_event_gaps (received_at);

CREATE TABLE security_event_sends (
    computer_id text NOT NULL,
    send        text NOT NULL,
    received_at timestamptz NOT NULL,
    PRIMARY KEY (computer_id, send)
);
CREATE INDEX security_event_sends_prune ON security_event_sends (received_at);

ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events FORCE ROW LEVEL SECURITY;
ALTER TABLE security_event_drops ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_event_drops FORCE ROW LEVEL SECURITY;
ALTER TABLE security_event_gaps ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_event_gaps FORCE ROW LEVEL SECURITY;
ALTER TABLE security_event_sends ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_event_sends FORCE ROW LEVEL SECURITY;
CREATE POLICY security_events_read ON security_events FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY security_events_system ON security_events TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
CREATE POLICY security_event_drops_read ON security_event_drops FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY security_event_drops_system ON security_event_drops TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
CREATE POLICY security_event_gaps_read ON security_event_gaps FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY security_event_gaps_system ON security_event_gaps TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
CREATE POLICY security_event_sends_system ON security_event_sends TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON security_events, security_event_drops, security_event_gaps, security_event_sends TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON security_events, security_event_drops, security_event_gaps, security_event_sends FROM wmanager_runtime;
DROP TABLE security_event_sends;
DROP TABLE security_event_gaps;
DROP TABLE security_event_drops;
DROP TABLE security_events;
