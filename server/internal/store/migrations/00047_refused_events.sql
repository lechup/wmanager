-- The agent's refusals of signed statements (v1.3, requirement 21; docs/v1.3.md): a security event of their own, in
-- the agent's own log; their alert on by default for what has no run of its own (decided 2026-12-12: a state, an admin
-- list, a job's stop, a lost computer's mark; a refused job keeps its own alert), so the companies that saved their
-- settings get it on as well.

-- +goose Up
ALTER TABLE security_events DROP CONSTRAINT security_events_kind_check,
    ADD CONSTRAINT security_events_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb', 'log_cleared', 'threat', 'refused'));
ALTER TABLE security_event_drops DROP CONSTRAINT security_event_drops_kind_check,
    ADD CONSTRAINT security_event_drops_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb', 'log_cleared', 'threat', 'refused'));
-- The tables' owner, which runs the migrations, is under their forced row-level security too: lifted for the rows'
-- changes, within the migration's transaction
ALTER TABLE alert_settings NO FORCE ROW LEVEL SECURITY;
UPDATE alert_settings SET kinds = kinds || ARRAY['refused'] WHERE NOT 'refused' = ANY(kinds);
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;

-- +goose Down
ALTER TABLE security_events NO FORCE ROW LEVEL SECURITY;
ALTER TABLE security_event_drops NO FORCE ROW LEVEL SECURITY;
ALTER TABLE alert_settings NO FORCE ROW LEVEL SECURITY;
DELETE FROM security_events WHERE kind = 'refused';
DELETE FROM security_event_drops WHERE kind = 'refused';
UPDATE alert_settings SET kinds = array_remove(kinds, 'refused');
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;
ALTER TABLE security_events FORCE ROW LEVEL SECURITY;
ALTER TABLE security_event_drops FORCE ROW LEVEL SECURITY;
ALTER TABLE security_events DROP CONSTRAINT security_events_kind_check,
    ADD CONSTRAINT security_events_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb', 'log_cleared', 'threat'));
ALTER TABLE security_event_drops DROP CONSTRAINT security_event_drops_kind_check,
    ADD CONSTRAINT security_event_drops_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb', 'log_cleared', 'threat'));
