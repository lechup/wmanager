-- The audit log's cut (v1.3, requirement 26b; docs/v1.3.md "26 Retention of logs and output"): a chain may lose its
-- oldest entries, past its period (the company's signed audit_keep; the server's chain, the owner's setting), and is
-- checked from then on from an anchor, the last entry cut. The limits are the database's, binding the server's role:
--   - each entry has the time it was added, set by a trigger to the database's own time whatever an insert says
--     (the entries from before get this migration's time; a restored dump keeps the times it had, as pg_dump makes
--     the triggers after loading the rows);
--   - only wm_audit_cut, a function of the tables' owner, deletes for the server's role: the oldest entries of one
--     chain, never one added less than 730 days ago nor the newest stored; it keeps the last one's number and hash,
--     and the period it was cut by, as the chain's anchor (audit_anchors, which only the owner writes);
--   - the append-only trigger lets a delete through only for the tables' owner with the function's mark set, in that
--     transaction, to that chain; the owner gets policies to read and delete the audit tables (the row-level
--     security binds it too); the functions' search_path is fixed, pg_catalog first, so nothing the server's role
--     could make (a function, a temporary table) stands in for what they call.
-- Someone with the database's owner (who could set the mark, or drop the trigger) or a superuser deletes what they
-- like: the heads off the server's host (wmanager-sign's, a SIEM's entries, a Loki elsewhere) are what catch that.

-- +goose Up
-- +goose StatementBegin
-- The function below runs as whoever makes it: the tables' owner, or it would be refused by the trigger (or, made by a
-- superuser, be a superuser's)
DO $$ BEGIN
    IF (SELECT relowner FROM pg_catalog.pg_class WHERE oid = 'audit_log'::regclass) <>
       (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user) THEN
        RAISE EXCEPTION 'run the migrations as the role that owns the tables';
    END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE audit_log ADD COLUMN added timestamptz NOT NULL DEFAULT now();

-- +goose StatementBegin
CREATE FUNCTION wm_audit_added() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    NEW.added := clock_timestamp();
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER audit_log_added BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION wm_audit_added();
CREATE INDEX audit_log_added ON audit_log (chain, added);

-- Each chain's anchor: the last entry cut, which the chain is checked from
CREATE TABLE audit_anchors (
    chain      text PRIMARY KEY,
    company_id uuid REFERENCES companies ON DELETE RESTRICT,
    seq        bigint NOT NULL CHECK (seq >= 1),
    hash       bytea NOT NULL CHECK (length(hash) = 32),
    cut_at     timestamptz NOT NULL,
    keep_days  integer NOT NULL CHECK (keep_days BETWEEN 730 AND 36600), -- the period it was cut by
    CHECK (chain = coalesce('company:' || company_id::text, 'server'))
);

-- +goose StatementBegin
-- Entries are never changed or removed, not even by the role that owns the table (unless it drops this), but by
-- wm_audit_cut: a delete as the tables' owner, with the function's mark of the transaction set to the entry's chain.
CREATE OR REPLACE FUNCTION wm_audit_append_only() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'DELETE' AND TG_LEVEL = 'ROW'
       AND coalesce(current_setting('wmanager.audit_cut', true), '') = OLD.chain
       AND (SELECT relowner FROM pg_catalog.pg_class WHERE oid = TG_RELID) =
           (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'the audit log is append-only';
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
-- wm_audit_cut deletes a chain's entries up to upto (its oldest), and keeps the last one as the chain's anchor, with
-- the period keep (days) the server cut by. It refuses to take the chain's newest entry stored (not the head the
-- server's role may write), one cut already, or one added less than 730 days ago (by the database's clock). The server
-- adds an entry audit.cut naming the anchor, in the same transaction.
CREATE FUNCTION wm_audit_cut(p_chain text, p_upto bigint, p_keep integer, OUT anchor_seq bigint, OUT anchor_hash bytea)
LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
    v_last    bigint;
    v_from    bigint;
    v_count   bigint;
    v_newest  timestamptz;
    v_company uuid;
BEGIN
    IF coalesce(current_setting('wmanager.system', true), '') <> 'on' THEN
        RAISE EXCEPTION 'audit cut: the server''s own work only';
    END IF;
    IF p_keep IS NULL OR p_keep < 730 OR p_keep > 36600 THEN
        RAISE EXCEPTION 'audit cut: a period of 730 to 36600 days, not %', p_keep;
    END IF;
    -- One cut of a chain at a time
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('wmanager.audit_cut:' || p_chain, 0::bigint));
    SELECT max(l.seq) INTO v_last FROM audit_log l WHERE l.chain = p_chain;
    IF v_last IS NULL THEN
        RAISE EXCEPTION 'audit cut: no chain %', p_chain;
    END IF;
    IF p_upto >= v_last THEN
        RAISE EXCEPTION 'audit cut: never the newest entry (#%) of %', v_last, p_chain;
    END IF;
    SELECT coalesce(max(a.seq), 0) INTO v_from FROM audit_anchors a WHERE a.chain = p_chain;
    IF p_upto <= v_from THEN
        RAISE EXCEPTION 'audit cut: entry #% of % is cut already', p_upto, p_chain;
    END IF;
    SELECT count(*), max(l.added) INTO v_count, v_newest FROM audit_log l WHERE l.chain = p_chain AND l.seq <= p_upto;
    IF v_count <> p_upto - v_from THEN
        RAISE EXCEPTION 'audit cut: entries of % are missing before #%', p_chain, p_upto;
    END IF;
    IF v_newest > clock_timestamp() - interval '730 days' THEN
        RAISE EXCEPTION 'audit cut: entries of % up to #% were added less than 730 days ago', p_chain, p_upto;
    END IF;
    SELECT l.hash, l.company_id INTO anchor_hash, v_company FROM audit_log l WHERE l.chain = p_chain AND l.seq = p_upto;
    PERFORM set_config('wmanager.audit_cut', p_chain, true);
    DELETE FROM audit_log l WHERE l.chain = p_chain AND l.seq <= p_upto;
    PERFORM set_config('wmanager.audit_cut', '', true);
    INSERT INTO audit_anchors (chain, company_id, seq, hash, cut_at, keep_days)
        VALUES (p_chain, v_company, p_upto, anchor_hash, clock_timestamp(), p_keep)
        ON CONFLICT (chain) DO UPDATE SET seq = EXCLUDED.seq, hash = EXCLUDED.hash, cut_at = EXCLUDED.cut_at,
                                          keep_days = EXCLUDED.keep_days;
    anchor_seq := p_upto;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
-- The function finds the built-in functions first, then only the tables of this schema, never a temporary one of the
-- caller's
DO $$ BEGIN
    EXECUTE format('ALTER FUNCTION wm_audit_cut(text, bigint, integer) SET search_path = pg_catalog, %I, pg_temp',
                   current_schema());
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION wm_audit_cut(text, bigint, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wm_audit_cut(text, bigint, integer) TO wmanager_runtime;

-- The tables' owner reads and deletes the audit tables (through wm_audit_cut: the trigger refuses any other delete)
CREATE POLICY audit_log_owner_read ON audit_log FOR SELECT TO CURRENT_USER USING (true);
CREATE POLICY audit_log_owner_cut ON audit_log FOR DELETE TO CURRENT_USER USING (true);
CREATE POLICY audit_heads_owner_read ON audit_heads FOR SELECT TO CURRENT_USER USING (true);

ALTER TABLE audit_anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_anchors FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_anchors_owner ON audit_anchors TO CURRENT_USER USING (true) WITH CHECK (true);
-- Readable as the chain's entries are: the server's by the owner of the server, a company's by its members
CREATE POLICY audit_anchors_read ON audit_anchors FOR SELECT TO wmanager_runtime
    USING (CASE WHEN company_id IS NULL
                THEN wm_system() OR EXISTS (SELECT 1 FROM accounts a
                                            WHERE a.id = wm_account() AND a.is_owner AND NOT a.disabled)
                ELSE wm_member(company_id) END);
GRANT SELECT ON audit_anchors TO wmanager_runtime;

-- The server's own chain's period, the owner's setting (none: whole)
ALTER TABLE retention_owner ADD COLUMN audit_days integer CHECK (audit_days BETWEEN 730 AND 36600);

-- +goose Down
-- +goose StatementBegin
-- A chain cut can't be checked without its anchor
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM audit_anchors) THEN
        RAISE EXCEPTION 'audit chains were cut: their anchors are needed to check them';
    END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE retention_owner DROP COLUMN audit_days;
REVOKE ALL ON audit_anchors FROM wmanager_runtime;
DROP TABLE audit_anchors;
DROP POLICY audit_heads_owner_read ON audit_heads;
DROP POLICY audit_log_owner_cut ON audit_log;
DROP POLICY audit_log_owner_read ON audit_log;
DROP FUNCTION wm_audit_cut(text, bigint, integer);
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wm_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the audit log is append-only';
END $$;
-- +goose StatementEnd
DROP INDEX audit_log_added;
DROP TRIGGER audit_log_added ON audit_log;
DROP FUNCTION wm_audit_added();
ALTER TABLE audit_log DROP COLUMN added;
