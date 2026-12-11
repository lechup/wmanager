// Package store is the server's PostgreSQL: the connection pool, the migrations built into the program, and
// transactions that tell row-level security who is asking.
//
// Two roles reach the database (see migrations/00001_frame.sql): the one that owns the tables runs the
// migrations, and the server runs as a role in the group wmanager_runtime, which can't change or remove audit
// entries or turn row-level security off.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrations embed.FS

// RuntimeGroup is the role the server's own role must be in.
const RuntimeGroup = "wmanager_runtime"

// MonitorGroup is the role Grafana's login is in, when the kit made one: it may read the computers' names, when
// they enrolled and their last contact, and the companies' names, nothing else.
const MonitorGroup = "wmanager_monitor"

// monitorGrants gives MonitorGroup what Grafana's panel of computers that are off reads, when the role is there. It
// runs after every migration, as the owner of the tables, so a kit that makes the role later still gets them. It
// changes the grants only when they differ from these (a column or a right more is taken back too), under a lock of
// the migrations' table, which the monitor can't take: two servers migrating at the same start don't write them
// together, and a Grafana taken over can't hold the migrations back with it.
const monitorGrants = `DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '` + MonitorGroup + `')
       OR NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'computers') THEN
        RETURN;
    END IF;
    LOCK TABLE goose_db_version IN SHARE ROW EXCLUSIVE MODE;
    IF (SELECT coalesce(array_agg(column_name::text ORDER BY column_name::text), '{}') FROM information_schema.column_privileges
        WHERE grantee = '` + MonitorGroup + `' AND table_schema = current_schema() AND table_name = 'computers')
       IS DISTINCT FROM ARRAY['company_id', 'enrolled_at', 'id', 'last_contact', 'name']
       OR has_table_privilege('` + MonitorGroup + `', 'computers', 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') THEN
        REVOKE ALL ON computers FROM ` + MonitorGroup + `;
        GRANT SELECT (id, company_id, name, enrolled_at, last_contact) ON computers TO ` + MonitorGroup + `;
    END IF;
    IF (SELECT coalesce(array_agg(column_name::text ORDER BY column_name::text), '{}') FROM information_schema.column_privileges
        WHERE grantee = '` + MonitorGroup + `' AND table_schema = current_schema() AND table_name = 'companies')
       IS DISTINCT FROM ARRAY['id', 'name']
       OR has_table_privilege('` + MonitorGroup + `', 'companies', 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') THEN
        REVOKE ALL ON companies FROM ` + MonitorGroup + `;
        GRANT SELECT (id, name) ON companies TO ` + MonitorGroup + `;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = current_schema() AND tablename = 'computers'
                   AND policyname = 'computers_monitor') THEN
        CREATE POLICY computers_monitor ON computers FOR SELECT TO ` + MonitorGroup + ` USING (true);
    END IF;
    -- The companies have row-level security since v1.3 (closed to an API token)
    IF EXISTS (SELECT 1 FROM pg_class WHERE oid = 'companies'::regclass AND relrowsecurity)
       AND NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = current_schema() AND tablename = 'companies'
                       AND policyname = 'companies_monitor') THEN
        CREATE POLICY companies_monitor ON companies FOR SELECT TO ` + MonitorGroup + ` USING (true);
    END IF;
END $$`

// migrateLockWait is how long a migration waits for a lock (PostgreSQL's lock_timeout).
var migrateLockWait = "1min"

// lockHint says what to do when a migration waited too long for a lock.
func lockHint(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		return " (another session holds the tables: stop Grafana and anything else reading the database, then start again)"
	}
	return ""
}

// Store is the database.
type Store struct {
	Pool *pgxpool.Pool
}

func provider(db *sql.DB) (*goose.Provider, error) {
	p, err := goose.NewProvider(goose.DialectPostgres, db, mustSub(migrations, "migrations"))
	if err != nil {
		return nil, fmt.Errorf("store: migrations: %w", err)
	}
	return p, nil
}

// Migrate brings the schema up to date, connected as the role that owns the tables.
func Migrate(ctx context.Context, ownerURL string) error {
	cfg, err := pgxpool.ParseConfig(ownerURL)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	// A migration waits a minute at most for a lock: a session that holds a table open (Grafana's role reads two)
	// ends it with an error rather than holding the server's start back for ever.
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = migrateLockWait
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer pool.Close()
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	p, err := provider(db)
	if err != nil {
		return err
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("store: migrations: %w%s", err, lockHint(err))
	}
	if _, err := pool.Exec(ctx, monitorGrants); err != nil {
		return fmt.Errorf("store: the monitor's grants: %w%s", err, lockHint(err))
	}
	return nil
}

// Open connects as the server's role. It refuses a role that is a superuser, bypasses row-level security, owns
// the tables or isn't in wmanager_runtime, and a database whose migrations haven't all run.
func Open(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	s := &Store{Pool: pool}
	if err := s.check(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) check(ctx context.Context) error {
	var super, bypass, member bool
	err := s.Pool.QueryRow(ctx, `SELECT rolsuper, rolbypassrls, pg_has_role(current_user, $1, 'member')
	                             FROM pg_roles WHERE rolname = current_user`, RuntimeGroup).Scan(&super, &bypass, &member)
	if err != nil {
		return fmt.Errorf("store: %w (is the role %s there?)", err, RuntimeGroup)
	}
	if super || bypass {
		return errors.New("store: the server's database role is a superuser or bypasses row-level security; " +
			"give the server a role of its own in " + RuntimeGroup)
	}
	if !member {
		return errors.New("store: the server's database role is not in " + RuntimeGroup)
	}
	// Grafana's group sees every company's computers: the server's role in it would too.
	var monitor bool
	if err := s.Pool.QueryRow(ctx, `SELECT coalesce(bool_or(pg_has_role(current_user, oid, 'MEMBER')), false)
	                                FROM pg_roles WHERE rolname = $1`, MonitorGroup).Scan(&monitor); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if monitor {
		return errors.New("store: the server's database role is in " + MonitorGroup + ", Grafana's; give the server " +
			"a role of its own in " + RuntimeGroup + " only")
	}
	// Owning the tables, or being in the role that owns them, would let the server's role turn row-level security
	// and the append-only triggers off.
	var exists, owns, tooMuch bool
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) > 0,
	                                       coalesce(bool_or(pg_has_role(current_user, tableowner, 'MEMBER')), false),
	                                       coalesce(bool_or(has_table_privilege(current_user, 'audit_log', 'UPDATE') OR
	                                                        has_table_privilege(current_user, 'audit_log', 'DELETE') OR
	                                                        has_table_privilege(current_user, 'audit_log', 'TRUNCATE')), false)
	                                FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'audit_log'`).
		Scan(&exists, &owns, &tooMuch); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if !exists {
		return errors.New("store: the database is not migrated (wmanager-server migrate)")
	}
	if owns || tooMuch {
		return errors.New("store: the server's database role owns the tables, is in the role that does, or may " +
			"change the audit log; run the migrations as another role (WMANAGER_MIGRATE_DATABASE_URL) and the " +
			"server as a role in " + RuntimeGroup + " only")
	}
	// A function of its own in the tables' schema could stand in for one the owner's functions call (v1.3: they
	// search pg_catalog first, but a role that may make objects there is more than the server needs)
	var create bool
	if err := s.Pool.QueryRow(ctx, `SELECT has_schema_privilege(current_user, current_schema(), 'CREATE')`).
		Scan(&create); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if create {
		return errors.New("store: the server's database role may create objects in the tables' schema; revoke CREATE " +
			"on it from the role (PostgreSQL 15 and later don't give it by default)")
	}
	db := stdlib.OpenDBFromPool(s.Pool)
	defer db.Close()
	p, err := provider(db)
	if err != nil {
		return err
	}
	pending, err := p.HasPending(ctx)
	if err != nil {
		return fmt.Errorf("store: checking the migrations: %w", err)
	}
	if pending {
		return errors.New("store: the database is not migrated (wmanager-server migrate)")
	}
	return nil
}

// Close closes the pool.
func (s *Store) Close() { s.Pool.Close() }

// Who is asking, for row-level security.
type Who struct {
	Account string // the signed-in account's id, or ""
	System  bool   // the server's own work
	Token   string // an API token's id (v1.3, requirement 22), or "": it reads only what its policies let it
}

// System is the server's own work: sign-in, the audit log, background jobs.
var System = Who{System: true}

// Tx runs fn in a transaction that row-level security sees as who. It commits when fn returns nil. The settings
// are local to the transaction, so a pooled connection doesn't carry them to the next one.
func (s *Store) Tx(ctx context.Context, who Who, fn func(pgx.Tx) error) error {
	return s.TxWith(ctx, pgx.TxOptions{}, who, fn)
}

// TxWith is Tx with transaction options, e.g. a snapshot (pgx.RepeatableRead) for reads that must agree.
func (s *Store) TxWith(ctx context.Context, opts pgx.TxOptions, who Who, fn func(pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.Pool, opts, func(tx pgx.Tx) error {
		if err := SetWho(ctx, tx, who); err != nil {
			return err
		}
		return fn(tx)
	})
}

// SetWho changes, within a transaction, who row-level security sees.
func SetWho(ctx context.Context, tx pgx.Tx, who Who) error {
	system := ""
	if who.System {
		system = "on"
	}
	_, err := tx.Exec(ctx, `SELECT set_config('wmanager.system', $1, true), set_config('wmanager.account', $2, true),
	                               set_config('wmanager.token', $3, true)`, system, who.Account, who.Token)
	return err
}
