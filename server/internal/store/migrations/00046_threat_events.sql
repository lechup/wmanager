-- Defender's detections (v1.3, requirement 21; docs/v1.3.md, trial 31): a security event of their own, Defender's
-- 1116 (a threat found) and 1117 (an action taken), its ids sent (Windows words their names in its language); their
-- alert on by default, so the companies that saved their settings get it on as well.

-- +goose Up
ALTER TABLE security_events DROP CONSTRAINT security_events_kind_check,
    ADD CONSTRAINT security_events_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb', 'log_cleared', 'threat'));
ALTER TABLE security_event_drops DROP CONSTRAINT security_event_drops_kind_check,
    ADD CONSTRAINT security_event_drops_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb', 'log_cleared', 'threat'));
-- The tables' owner, which runs the migrations, is under their forced row-level security too: lifted for the rows'
-- changes, within the migration's transaction
ALTER TABLE alert_settings NO FORCE ROW LEVEL SECURITY;
UPDATE alert_settings SET kinds = kinds || ARRAY['threat'] WHERE NOT 'threat' = ANY(kinds);
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;

-- +goose Down
ALTER TABLE security_events NO FORCE ROW LEVEL SECURITY;
ALTER TABLE security_event_drops NO FORCE ROW LEVEL SECURITY;
ALTER TABLE alert_settings NO FORCE ROW LEVEL SECURITY;
DELETE FROM security_events WHERE kind = 'threat';
DELETE FROM security_event_drops WHERE kind = 'threat';
UPDATE alert_settings SET kinds = array_remove(kinds, 'threat');
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;
ALTER TABLE security_events FORCE ROW LEVEL SECURITY;
ALTER TABLE security_event_drops FORCE ROW LEVEL SECURITY;
ALTER TABLE security_events DROP CONSTRAINT security_events_kind_check,
    ADD CONSTRAINT security_events_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb', 'log_cleared'));
ALTER TABLE security_event_drops DROP CONSTRAINT security_event_drops_kind_check,
    ADD CONSTRAINT security_event_drops_kind_check CHECK (kind IN ('admins', 'signin_failed', 'service', 'usb', 'log_cleared'));
