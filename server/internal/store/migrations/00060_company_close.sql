-- A company closed by the owner of the server, its removal announced (v1.3, requirement 26c; docs/server.md "Removing a
-- company"): its members can't open it, its computers and API tokens are refused, its receivers stop after its
-- `company` closed event. The time of closing is the database's own, not before the closing date planned (UTC); a
-- closed company changes only when the owner opens it again (all three columns null: it works as before; the time of
-- that, the database's too, kept: a computer not seen since is "off" counted from then, as it comes back). The
-- server's role loses DELETE on the companies, and UPDATE but on the columns it changes.

-- +goose Up
ALTER TABLE companies ADD COLUMN closed_at timestamptz;
ALTER TABLE companies ADD COLUMN reopened_at timestamptz;
ALTER TABLE companies ADD CONSTRAINT companies_closed CHECK (closed_at IS NULL OR removal_close_on IS NOT NULL);

-- +goose StatementBegin
CREATE FUNCTION wm_company_closed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.closed_at IS NOT NULL THEN
        IF OLD.closed_at IS NULL THEN
            NEW.closed_at := now();
            IF NEW.removal_close_on IS NULL OR (now() AT TIME ZONE 'UTC')::date < NEW.removal_close_on THEN
                RAISE EXCEPTION 'wmanager: a company closes from the closing date planned on' USING ERRCODE = 'check_violation',
                    CONSTRAINT = 'companies_close_date';
            END IF;
        ELSIF NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'wmanager: a closed company changes only when it is opened again' USING ERRCODE = 'check_violation',
                CONSTRAINT = 'companies_closed_kept';
        END IF;
    ELSIF OLD.closed_at IS NOT NULL THEN
        NEW.reopened_at := now();
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER companies_closed BEFORE UPDATE ON companies FOR EACH ROW EXECUTE FUNCTION wm_company_closed();

-- +goose StatementBegin
-- The company's event of it, for its receivers: announced (again, when the date changed), withdrawn, closed (the last
-- its receivers get), or opened again
CREATE OR REPLACE FUNCTION wm_event_company() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.closed_at IS NOT NULL AND OLD.closed_at IS NULL THEN
        PERFORM wm_event(NEW.id, 'company', 'closed',
                         jsonb_build_object('name', NEW.name, 'closed_at', NEW.closed_at,
                                            'deleted_after', NEW.closed_at + interval '168 hours'));
    ELSIF NEW.closed_at IS NULL AND OLD.closed_at IS NOT NULL THEN
        PERFORM wm_event(NEW.id, 'company', 'reopened', jsonb_build_object('name', NEW.name));
    ELSIF NEW.removal_announced_at IS NOT NULL THEN
        PERFORM wm_event(NEW.id, 'company', 'announced',
                         jsonb_build_object('name', NEW.name, 'announced_at', NEW.removal_announced_at,
                                            'close_on', NEW.removal_close_on));
    ELSE
        PERFORM wm_event(NEW.id, 'company', 'withdrawn', jsonb_build_object('name', NEW.name));
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
DROP TRIGGER companies_removal_event ON companies;
CREATE TRIGGER companies_removal_event AFTER UPDATE OF removal_announced_at, removal_close_on, closed_at ON companies FOR EACH ROW
    WHEN (OLD.removal_announced_at IS DISTINCT FROM NEW.removal_announced_at
          OR OLD.removal_close_on IS DISTINCT FROM NEW.removal_close_on
          OR OLD.closed_at IS DISTINCT FROM NEW.closed_at)
    EXECUTE FUNCTION wm_event_company();

REVOKE UPDATE, DELETE ON companies FROM wmanager_runtime;
GRANT UPDATE (sso_required, removal_announced_at, removal_close_on, closed_at) ON companies TO wmanager_runtime;

-- +goose Down
REVOKE UPDATE (sso_required, removal_announced_at, removal_close_on, closed_at) ON companies FROM wmanager_runtime;
GRANT UPDATE, DELETE ON companies TO wmanager_runtime;
DROP TRIGGER companies_removal_event ON companies;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wm_event_company() RETURNS trigger LANGUAGE plpgsql AS $$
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
DROP TRIGGER companies_closed ON companies;
DROP FUNCTION wm_company_closed();
ALTER TABLE companies DROP CONSTRAINT companies_closed;
ALTER TABLE companies DROP COLUMN reopened_at;
ALTER TABLE companies DROP COLUMN closed_at;
