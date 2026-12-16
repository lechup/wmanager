-- A closed company deleted (v1.3, requirement 26c; docs/server.md "Removing a company"), decided 2026-12-16: by the
-- server's own hourly work, once 168 hours have passed since its closing by the database's clock, with everything of
-- it in the database (its rows, its audit chain with its anchor and head), and the accounts left in no other company
-- (its members' and its SSO connection's, never the owner's). The server's role has no DELETE on the companies (00060)
-- nor on the audit log: only wm_company_delete, a function of the tables' owner, deletes a company for it, and only
-- one closed 168 hours ago. An e-mail to its administrators and the owner of the server, after it is gone, is an admin
-- notice of no company: its name, the addresses and the language kept in the notice.

-- +goose Up
-- +goose StatementBegin
-- The function below runs as whoever makes it: the tables' owner, or the audit log's trigger would refuse it
DO $$ BEGIN
    IF (SELECT relowner FROM pg_catalog.pg_class WHERE oid = 'audit_log'::regclass) <>
       (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user) THEN
        RAISE EXCEPTION 'run the migrations as the role that owns the tables';
    END IF;
END $$;
-- +goose StatementEnd

-- The tables' owner reads the SSO connections (whose accounts go with their company) and deletes the audit heads
-- (through wm_company_delete: the server's role can't)
CREATE POLICY sso_connections_owner_read ON sso_connections FOR SELECT TO CURRENT_USER USING (true);
CREATE POLICY audit_heads_owner_delete ON audit_heads FOR DELETE TO CURRENT_USER USING (true);

-- +goose StatementBegin
-- wm_company_delete deletes a company closed 168 hours ago or more (by the database's clock), in the server's own work,
-- with its audit chain, and the accounts it leaves in no company (its members and its SSO connection's, not the
-- owner's); it returns how many accounts, and the chain's last head (none: the chain empty). The server adds the entry
-- company.deleted, with that head, to its own audit log, in the same transaction.
CREATE FUNCTION wm_company_delete(p_company uuid, OUT accounts_deleted integer, OUT head_seq bigint, OUT head_hash bytea)
LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
    v_closed   timestamptz;
    v_chain    text := 'company:' || p_company::text;
    v_seen     uuid[];
    v_accounts uuid[];
BEGIN
    IF coalesce(current_setting('wmanager.system', true), '') <> 'on' THEN
        RAISE EXCEPTION 'company delete: the server''s own work only';
    END IF;
    SELECT c.closed_at INTO v_closed FROM companies c WHERE c.id = p_company FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'company delete: no company %', p_company;
    END IF;
    IF v_closed IS NULL OR v_closed > clock_timestamp() - interval '168 hours' THEN
        RAISE EXCEPTION 'company delete: % is deleted 168 hours after its closing', p_company
            USING ERRCODE = 'check_violation', CONSTRAINT = 'companies_delete_after';
    END IF;
    SELECT h.seq, h.hash INTO head_seq, head_hash FROM audit_heads h WHERE h.chain = v_chain;
    -- Its accounts, locked before they are judged: a membership of another company added meanwhile (its foreign key
    -- waits on the lock) is either seen below, the account kept, or refused once the account is gone
    SELECT coalesce(array_agg(a.id ORDER BY a.id), '{}') INTO v_seen FROM accounts a
     WHERE NOT a.is_owner
       AND (EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.company_id = p_company)
            OR a.sso_connection IN (SELECT s.id FROM sso_connections s WHERE s.company_id = p_company));
    PERFORM 1 FROM accounts a WHERE a.id = ANY (v_seen) ORDER BY a.id FOR UPDATE;
    SELECT coalesce(array_agg(a.id), '{}') INTO v_accounts FROM accounts a
     WHERE a.id = ANY (v_seen) AND NOT a.is_owner
       AND NOT EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.company_id <> p_company);
    PERFORM set_config('wmanager.audit_cut', v_chain, true);
    DELETE FROM audit_log l WHERE l.chain = v_chain;
    PERFORM set_config('wmanager.audit_cut', '', true);
    DELETE FROM audit_anchors a WHERE a.chain = v_chain;
    DELETE FROM audit_heads h WHERE h.chain = v_chain;
    DELETE FROM companies c WHERE c.id = p_company;
    DELETE FROM accounts a WHERE a.id = ANY (v_accounts);
    accounts_deleted := cardinality(v_accounts);
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
-- The function finds the built-in functions first, then only the tables of this schema, never a temporary one of the
-- caller's
DO $$ BEGIN
    EXECUTE format('ALTER FUNCTION wm_company_delete(uuid) SET search_path = pg_catalog, %I, pg_temp', current_schema());
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION wm_company_delete(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wm_company_delete(uuid) TO wmanager_runtime;

-- A notice of a company deleted: no company, its name, the addresses and the language kept
ALTER TABLE admin_notices ALTER COLUMN company_id DROP NOT NULL;
ALTER TABLE admin_notices ADD COLUMN company_name text CHECK (length(company_name) <= 200);
ALTER TABLE admin_notices ADD COLUMN emails text[];
ALTER TABLE admin_notices ADD COLUMN lang text CHECK (length(lang) <= 10);
ALTER TABLE admin_notices ADD CONSTRAINT admin_notices_gone
    CHECK (company_id IS NOT NULL OR (company_name IS NOT NULL AND emails IS NOT NULL));

-- +goose Down
-- (the notices of companies deleted: the owner has no policy of its own on the table)
ALTER TABLE admin_notices NO FORCE ROW LEVEL SECURITY;
DELETE FROM admin_notices WHERE company_id IS NULL;
ALTER TABLE admin_notices FORCE ROW LEVEL SECURITY;
ALTER TABLE admin_notices DROP CONSTRAINT admin_notices_gone;
ALTER TABLE admin_notices DROP COLUMN lang;
ALTER TABLE admin_notices DROP COLUMN emails;
ALTER TABLE admin_notices DROP COLUMN company_name;
ALTER TABLE admin_notices ALTER COLUMN company_id SET NOT NULL;
DROP FUNCTION wm_company_delete(uuid);
DROP POLICY audit_heads_owner_delete ON audit_heads;
DROP POLICY sso_connections_owner_read ON sso_connections;
