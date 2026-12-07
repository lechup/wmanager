-- The security events' alerts (v1.2, requirement 29; docs/v1.2.md "29 Security events"): a change of the local
-- Administrators, failed sign-ins over the threshold and a log cleared alert by default, so the companies that saved
-- their settings get them on as well (a new service, a USB drive and a new program stay off until turned on). The
-- failed sign-ins of a computer are counted within their minutes by their times; the programs added found by their
-- company and time. The tables' owner, which runs the
-- migrations, is under their forced row-level security too: lifted for the settings' update, within the
-- migration's transaction.

-- +goose Up
ALTER TABLE alert_settings NO FORCE ROW LEVEL SECURITY;
UPDATE alert_settings SET kinds = kinds || ARRAY(SELECT k FROM unnest(ARRAY['admins', 'signins', 'log_cleared']) k WHERE k <> ALL(kinds));
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;
CREATE INDEX security_events_kind_at ON security_events (company_id, kind, computer_id, at);
CREATE INDEX security_events_kind_received ON security_events (company_id, kind, received_at);
CREATE INDEX inventory_changes_added ON inventory_changes (company_id, at) WHERE kind = 'added';

-- +goose Down
DROP INDEX inventory_changes_added;
DROP INDEX security_events_kind_received;
DROP INDEX security_events_kind_at;
ALTER TABLE alert_settings NO FORCE ROW LEVEL SECURITY;
UPDATE alert_settings SET kinds = array_remove(array_remove(array_remove(array_remove(array_remove(array_remove(kinds,
    'admins'), 'signins'), 'log_cleared'), 'service'), 'usb'), 'program');
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;
