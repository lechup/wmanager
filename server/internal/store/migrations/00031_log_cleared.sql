-- A log cleared (v1.2, requirement 29; decided 2026-12-07, when asked): a security event of its own, Security 1102 (the
-- Security log) and System 104 (another log), which log and who cleared it; its alert on by default.

-- +goose Up
ALTER TABLE security_events DROP CONSTRAINT security_events_kind_check,
    ADD CONSTRAINT security_events_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb', 'log_cleared'));
ALTER TABLE security_event_drops DROP CONSTRAINT security_event_drops_kind_check,
    ADD CONSTRAINT security_event_drops_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb', 'log_cleared'));

-- +goose Down
-- The tables' owner, which runs the migrations, is under their forced row-level security too: lifted for the rows'
-- removal, within the migration's transaction
ALTER TABLE security_events NO FORCE ROW LEVEL SECURITY;
ALTER TABLE security_event_drops NO FORCE ROW LEVEL SECURITY;
DELETE FROM security_events WHERE kind = 'log_cleared';
DELETE FROM security_event_drops WHERE kind = 'log_cleared';
ALTER TABLE security_events FORCE ROW LEVEL SECURITY;
ALTER TABLE security_event_drops FORCE ROW LEVEL SECURITY;
ALTER TABLE security_events DROP CONSTRAINT security_events_kind_check,
    ADD CONSTRAINT security_events_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb'));
ALTER TABLE security_event_drops DROP CONSTRAINT security_event_drops_kind_check,
    ADD CONSTRAINT security_event_drops_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb'));
