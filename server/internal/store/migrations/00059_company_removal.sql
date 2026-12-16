-- A company's removal announced by the owner of the server (v1.3, requirement 26c; docs/server.md "Removing a
-- company"): when, and the closing date the owner plans, which its administrators are told (the owner closes it, by
-- hand). Withdrawn: both null again.

-- +goose Up
ALTER TABLE companies ADD COLUMN removal_announced_at timestamptz;
ALTER TABLE companies ADD COLUMN removal_close_on date;
ALTER TABLE companies ADD CONSTRAINT companies_removal CHECK ((removal_announced_at IS NULL) = (removal_close_on IS NULL));

-- +goose StatementBegin
-- The company's event of it, for its receivers: announced (again, when the date changed) or withdrawn
CREATE FUNCTION wm_event_company() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.removal_announced_at IS NOT NULL THEN
        PERFORM wm_event(NEW.id, 'company', 'announced',
                         jsonb_build_object('name', NEW.name, 'announced_at', NEW.removal_announced_at,
                                            'close_on', NEW.removal_close_on));
    ELSE
        PERFORM wm_event(NEW.id, 'company', 'withdrawn', jsonb_build_object('name', NEW.name));
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER companies_removal_event AFTER UPDATE OF removal_announced_at, removal_close_on ON companies FOR EACH ROW
    WHEN (OLD.removal_announced_at IS DISTINCT FROM NEW.removal_announced_at
          OR OLD.removal_close_on IS DISTINCT FROM NEW.removal_close_on)
    EXECUTE FUNCTION wm_event_company();

-- +goose Down
DROP TRIGGER companies_removal_event ON companies;
DROP FUNCTION wm_event_company();
ALTER TABLE companies DROP CONSTRAINT companies_removal;
ALTER TABLE companies DROP COLUMN removal_close_on;
ALTER TABLE companies DROP COLUMN removal_announced_at;
