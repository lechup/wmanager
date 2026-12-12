-- The company's events (v1.3, requirement 21a; docs/v1.3.md "21 Export to a SIEM: the event receivers"), which the
-- event receivers send: alerts started and ended, each audit entry with its hash, each security event, computers
-- enrolled, removed and a lost one's steps, job and action runs ended (their status, without the output), monthly
-- compliance reports made.
--
-- Decided 2026-12-12: triggers on those tables write each event in the transaction that makes it (a part rolled back,
-- e.g. a savepoint of the alerts' evaluation, takes its events along; no code path forgets one), without a number. The
-- company's number is given after the commit (feed.Number), under its row of company_event_heads, in the order the
-- events are seen committed: a receiver reading on from the last number it got never skips one committed later.
-- Kept 7 days (the retention's keeper deletes the older ones).

-- +goose Up
CREATE TABLE company_events (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, -- the order rows are added in, not the company's number
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    seq        bigint CHECK (seq >= 1),                         -- the company's number, given after the commit
    added      timestamptz NOT NULL DEFAULT clock_timestamp(),
    type       text NOT NULL CHECK (type IN ('alert', 'audit', 'security', 'computer', 'company', 'run', 'report')),
    kind       text NOT NULL CHECK (length(kind) BETWEEN 1 AND 100),
    data       jsonb NOT NULL
);
CREATE UNIQUE INDEX company_events_seq ON company_events (company_id, seq) WHERE seq IS NOT NULL;
CREATE INDEX company_events_unnumbered ON company_events (company_id, id) WHERE seq IS NULL;
CREATE INDEX company_events_added ON company_events (company_id, added);

-- Each company's last number given
CREATE TABLE company_event_heads (
    company_id uuid PRIMARY KEY REFERENCES companies ON DELETE CASCADE,
    seq        bigint NOT NULL DEFAULT 0
);

ALTER TABLE company_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE company_events FORCE ROW LEVEL SECURITY;
CREATE POLICY company_events_read ON company_events FOR SELECT TO wmanager_runtime USING (wm_admin(company_id));
CREATE POLICY company_events_system ON company_events TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE company_event_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE company_event_heads FORCE ROW LEVEL SECURITY;
CREATE POLICY company_event_heads_system ON company_event_heads TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON company_events, company_event_heads TO wmanager_runtime;
-- The tables' owner: what it changes in a source by hand (that table's row-level security lifted) makes events too
CREATE POLICY company_events_owner ON company_events TO CURRENT_USER USING (true) WITH CHECK (true);
CREATE POLICY company_event_heads_owner ON company_event_heads TO CURRENT_USER USING (true) WITH CHECK (true);

-- +goose StatementBegin
-- An event of the company, unnumbered
CREATE FUNCTION wm_event(p_company uuid, p_type text, p_kind text, p_data jsonb) RETURNS void LANGUAGE sql AS $$
    INSERT INTO company_events (company_id, type, kind, data) VALUES (p_company, p_type, p_kind, p_data)
$$;

-- Each entry of a company's audit log, exactly as hashed, with its hash: a SIEM off the server's host holds the chain
CREATE FUNCTION wm_event_audit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- (the action read from the entry's text: parsing it as JSON refuses a \u0000 an entry may have elsewhere)
    PERFORM wm_event(NEW.company_id, 'audit',
                     coalesce(substring(convert_from(NEW.entry, 'UTF8') from '"action":"([A-Za-z0-9._-]{1,100})"'), 'entry'),
                     jsonb_build_object('seq', NEW.seq, 'entry', convert_from(NEW.entry, 'UTF8'), 'hash', encode(NEW.hash, 'hex')));
    RETURN NULL;
END $$;

-- An alert started or ended
CREATE FUNCTION wm_event_alert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM wm_event(NEW.company_id, 'alert', CASE WHEN NEW.ended THEN 'ended' ELSE 'started' END,
                     (SELECT jsonb_build_object('alert', a.id, 'computer', a.computer_id, 'computer_name', a.computer_name,
                                                'kind', a.kind, 'subject', a.subject, 'detail', a.detail,
                                                'started_at', a.started_at, 'ended_at', a.ended_at)
                      FROM alerts a WHERE a.id = NEW.alert_id));
    RETURN NULL;
END $$;

-- A security event
CREATE FUNCTION wm_event_security() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM wm_event(NEW.company_id, 'security', NEW.kind,
                     jsonb_build_object('computer', NEW.computer_id, 'computer_name', NEW.computer_name, 'at', NEW.at,
                                        'log', NEW.log, 'event_id', NEW.event_id, 'record', NEW.record, 'fields', NEW.fields,
                                        'received_at', NEW.received_at));
    RETURN NULL;
END $$;

-- A computer enrolled, removed, or a step of a lost one's mark
CREATE FUNCTION wm_event_computer() RETURNS trigger LANGUAGE plpgsql AS $$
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

-- A job's or an action's run ended: its status, without the output
CREATE FUNCTION wm_event_job_run() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status IN ('done', 'failed', 'expired', 'refused', 'stopped') AND NEW.status IS DISTINCT FROM OLD.status THEN
        PERFORM wm_event(NEW.company_id, 'run', 'job',
                         jsonb_build_object('job', NEW.job, 'seq', NEW.seq, 'computer', NEW.computer_id, 'status', NEW.status,
                                            'exit_code', NEW.exit_code, 'took_ms', NEW.took_ms, 'reason', NEW.reason,
                                            'started_at', NEW.started_at, 'ended_at', NEW.ended_at));
    END IF;
    RETURN NULL;
END $$;

CREATE FUNCTION wm_event_action_run() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status IN ('done', 'failed', 'expired', 'refused') AND NEW.status IS DISTINCT FROM OLD.status THEN
        PERFORM wm_event(NEW.company_id, 'run', 'action',
                         jsonb_build_object('id', NEW.id, 'action', NEW.action, 'seq', NEW.seq, 'computer', NEW.computer_id,
                                            'status', NEW.status, 'exit_code', NEW.exit_code, 'took_ms', NEW.took_ms,
                                            'reason', NEW.reason, 'started_at', NEW.started_at, 'ended_at', NEW.ended_at));
    END IF;
    RETURN NULL;
END $$;

-- A monthly compliance report made
CREATE FUNCTION wm_event_report() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM wm_event(NEW.company_id, 'report', 'made', jsonb_build_object('month', to_char(NEW.month, 'YYYY-MM'),
                                                                          'made_at', NEW.made_at));
    RETURN NULL;
END $$;
-- +goose StatementEnd

CREATE TRIGGER audit_log_event AFTER INSERT ON audit_log FOR EACH ROW WHEN (NEW.company_id IS NOT NULL)
    EXECUTE FUNCTION wm_event_audit();
CREATE TRIGGER alert_events_event AFTER INSERT ON alert_events FOR EACH ROW EXECUTE FUNCTION wm_event_alert();
CREATE TRIGGER security_events_event AFTER INSERT ON security_events FOR EACH ROW EXECUTE FUNCTION wm_event_security();
CREATE TRIGGER computers_event_added AFTER INSERT ON computers FOR EACH ROW EXECUTE FUNCTION wm_event_computer();
CREATE TRIGGER computers_event_removed AFTER DELETE ON computers FOR EACH ROW EXECUTE FUNCTION wm_event_computer();
CREATE TRIGGER computers_event_step AFTER UPDATE OF mark_step, mark_step_at, mark_step_mark ON computers FOR EACH ROW
    EXECUTE FUNCTION wm_event_computer();
CREATE TRIGGER job_runs_event AFTER UPDATE OF status ON job_runs FOR EACH ROW EXECUTE FUNCTION wm_event_job_run();
CREATE TRIGGER action_runs_event AFTER UPDATE OF status ON action_runs FOR EACH ROW EXECUTE FUNCTION wm_event_action_run();
CREATE TRIGGER compliance_reports_event AFTER INSERT ON compliance_reports FOR EACH ROW EXECUTE FUNCTION wm_event_report();

-- +goose Down
DROP TRIGGER compliance_reports_event ON compliance_reports;
DROP TRIGGER action_runs_event ON action_runs;
DROP TRIGGER job_runs_event ON job_runs;
DROP TRIGGER computers_event_step ON computers;
DROP TRIGGER computers_event_removed ON computers;
DROP TRIGGER computers_event_added ON computers;
DROP TRIGGER security_events_event ON security_events;
DROP TRIGGER alert_events_event ON alert_events;
DROP TRIGGER audit_log_event ON audit_log;
DROP FUNCTION wm_event_report();
DROP FUNCTION wm_event_action_run();
DROP FUNCTION wm_event_job_run();
DROP FUNCTION wm_event_computer();
DROP FUNCTION wm_event_security();
DROP FUNCTION wm_event_alert();
DROP FUNCTION wm_event_audit();
DROP FUNCTION wm_event(uuid, text, text, jsonb);
REVOKE ALL ON company_events, company_event_heads FROM wmanager_runtime;
DROP TABLE company_event_heads;
DROP TABLE company_events;
