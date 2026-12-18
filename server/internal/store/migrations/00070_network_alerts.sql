-- The alerts about a network or a device of it, not a computer (v1.4, part 38d; docs/v1.4.md "38 Network devices and
-- the internet link"): the network (its name when the alert started) and the device's name, the computer's left
-- empty. Off until the company's administrators turn them on (decided 2026-12-17): the settings kept already don't
-- name them. A removed network's alerts end (its id gone, as a removed computer's).

-- +goose Up
ALTER TABLE alerts
    ADD COLUMN network_id   uuid REFERENCES networks ON DELETE SET NULL,
    ADD COLUMN network_name text NOT NULL DEFAULT '' CHECK (length(network_name) <= 100),
    ADD COLUMN device_name  text NOT NULL DEFAULT '' CHECK (length(device_name) <= 100),
    ADD CONSTRAINT alerts_one_of CHECK (computer_id IS NULL OR network_id IS NULL);
-- One open alert of a kind and subject per network (a computer's: alerts_open); a network's for its removal (its
-- alerts' network_id set NULL: the daily prune of networks unseen, without a full scan for each)
CREATE UNIQUE INDEX alerts_open_network ON alerts (company_id, network_id, kind, subject) WHERE ended_at IS NULL AND network_id IS NOT NULL;
CREATE INDEX alerts_network ON alerts (network_id) WHERE network_id IS NOT NULL;

-- An alert started or ended, for the event receivers: its network and device too
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wm_event_alert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM wm_event(NEW.company_id, 'alert', CASE WHEN NEW.ended THEN 'ended' ELSE 'started' END,
                     (SELECT jsonb_build_object('alert', a.id, 'computer', a.computer_id, 'computer_name', a.computer_name,
                                                'network', a.network_id, 'network_name', a.network_name,
                                                'device_name', a.device_name,
                                                'kind', a.kind, 'subject', a.subject, 'detail', a.detail,
                                                'started_at', a.started_at, 'ended_at', a.ended_at)
                      FROM alerts a WHERE a.id = NEW.alert_id));
    RETURN NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wm_event_alert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM wm_event(NEW.company_id, 'alert', CASE WHEN NEW.ended THEN 'ended' ELSE 'started' END,
                     (SELECT jsonb_build_object('alert', a.id, 'computer', a.computer_id, 'computer_name', a.computer_name,
                                                'kind', a.kind, 'subject', a.subject, 'detail', a.detail,
                                                'started_at', a.started_at, 'ended_at', a.ended_at)
                      FROM alerts a WHERE a.id = NEW.alert_id));
    RETURN NULL;
END $$;
-- +goose StatementEnd
-- (the owner's rows are its tables' only with their RLS lifted: forced, a step changes none)
ALTER TABLE alerts NO FORCE ROW LEVEL SECURITY;
DELETE FROM alerts WHERE network_id IS NOT NULL OR kind IN ('device', 'supply');
ALTER TABLE alerts FORCE ROW LEVEL SECURITY;
DROP INDEX alerts_network;
DROP INDEX alerts_open_network;
ALTER TABLE alerts DROP CONSTRAINT alerts_one_of, DROP COLUMN device_name, DROP COLUMN network_name, DROP COLUMN network_id;
ALTER TABLE alert_settings NO FORCE ROW LEVEL SECURITY;
UPDATE alert_settings SET kinds = array_remove(array_remove(kinds, 'device'), 'supply');
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;
