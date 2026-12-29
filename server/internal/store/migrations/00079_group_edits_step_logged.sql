-- The groups renamed and removed in the next state's editor (server-core/03, decided again 2026-12-29: the rights
-- given by a group's name follow the group, and go only with an explicit removal), in place of 78's renames: the
-- next state's, in their order ({"id", "from", "to"} each, no "to" for a removal), and those a waiting draft sent
-- from it had then. When the state signed from that draft is kept, those of them still waiting are done to the names
-- in the people's rights, the API tokens' units and the SSO rules' units, and no longer wait. Renames waiting in 78's
-- column (none was released) aren't carried over. IF [NOT] EXISTS: a database that ran 78 as it was briefly written
-- (group_edits already, no renames) takes it too.
--
-- And whether a computer's last step report was logged (server-core/02): one past MaxMarkStepsHour is kept as the
-- last step but not logged, so its repeat within MarkStepAgain is no repeat of a logged one, and is logged (within
-- the limit). The receivers' event of a step follows it: only a step logged, never one past the limit.

-- +goose Up
ALTER TABLE next_states DROP COLUMN IF EXISTS renames;
ALTER TABLE drafts DROP COLUMN IF EXISTS renames;
ALTER TABLE next_states ADD COLUMN IF NOT EXISTS group_edits jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(group_edits) = 'array');
ALTER TABLE drafts ADD COLUMN IF NOT EXISTS group_edits jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(group_edits) = 'array');

ALTER TABLE computers ADD COLUMN mark_step_logged boolean NOT NULL DEFAULT true;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wm_event_computer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM wm_event(NEW.company_id, 'computer', 'enrolled',
                         jsonb_build_object('computer', NEW.id, 'name', NEW.name, 'enrolled_at', NEW.enrolled_at));
    ELSIF TG_OP = 'DELETE' THEN
        -- (not when the company itself goes: its events go with it)
        IF EXISTS (SELECT 1 FROM companies WHERE id = OLD.company_id) THEN
            PERFORM wm_event(OLD.company_id, 'computer', 'removed', jsonb_build_object('computer', OLD.id, 'name', OLD.name));
        END IF;
    -- A step as the audit log has it (statements.reportMarkStep): one logged (not past the hourly limit), and not
    -- the same step of the same mark within an hour (statements.MarkStepAgain) of one logged
    ELSIF NEW.mark_step IS NOT NULL AND NEW.mark_step_logged
          AND NOT (OLD.mark_step_logged AND NEW.mark_step IS NOT DISTINCT FROM OLD.mark_step
                   AND NEW.mark_step_mark IS NOT DISTINCT FROM OLD.mark_step_mark
                   AND OLD.mark_step_at IS NOT NULL AND NEW.mark_step_at < OLD.mark_step_at + interval '1 hour') THEN
        PERFORM wm_event(NEW.company_id, 'computer', 'lost_step',
                         jsonb_build_object('computer', NEW.id, 'name', NEW.name, 'mark', encode(NEW.mark_step_mark, 'hex'),
                                            'step', NEW.mark_step, 'detail', NEW.mark_step_detail, 'at', NEW.mark_step_at));
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
ALTER TABLE drafts DROP COLUMN IF EXISTS group_edits;
ALTER TABLE next_states DROP COLUMN IF EXISTS group_edits;
ALTER TABLE next_states ADD COLUMN IF NOT EXISTS renames jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(renames) = 'array');
ALTER TABLE drafts ADD COLUMN IF NOT EXISTS renames jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(renames) = 'array');
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wm_event_computer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM wm_event(NEW.company_id, 'computer', 'enrolled',
                         jsonb_build_object('computer', NEW.id, 'name', NEW.name, 'enrolled_at', NEW.enrolled_at));
    ELSIF TG_OP = 'DELETE' THEN
        -- (not when the company itself goes: its events go with it)
        IF EXISTS (SELECT 1 FROM companies WHERE id = OLD.company_id) THEN
            PERFORM wm_event(OLD.company_id, 'computer', 'removed', jsonb_build_object('computer', OLD.id, 'name', OLD.name));
        END IF;
    -- A step as the audit log has it (statements.MarkStepAgain): another step or mark, or the same an hour on, not
    -- each report of a computer shut down at each start
    ELSIF NEW.mark_step IS NOT NULL AND (NEW.mark_step IS DISTINCT FROM OLD.mark_step
                                         OR NEW.mark_step_mark IS DISTINCT FROM OLD.mark_step_mark
                                         OR OLD.mark_step_at IS NULL
                                         OR NEW.mark_step_at >= OLD.mark_step_at + interval '1 hour') THEN
        PERFORM wm_event(NEW.company_id, 'computer', 'lost_step',
                         jsonb_build_object('computer', NEW.id, 'name', NEW.name, 'mark', encode(NEW.mark_step_mark, 'hex'),
                                            'step', NEW.mark_step, 'detail', NEW.mark_step_detail, 'at', NEW.mark_step_at));
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
ALTER TABLE computers DROP COLUMN mark_step_logged;
