package store

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

// SetMigrateLockWait shortens how long a migration waits for a lock, for a test; the function it returns puts it back.
func SetMigrateLockWait(wait string) func() {
	old := migrateLockWait
	migrateLockWait = wait
	return func() { migrateLockWait = old }
}

// MigrateTo moves the database's migrations, as the role of the URL, down or up to the version: a test of a
// migration's steps over rows, as the tables' owner runs them (row-level security forced on it too).
func MigrateTo(ctx context.Context, url string, version int64) error {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	p, err := provider(db)
	if err != nil {
		return err
	}
	now, err := p.GetDBVersion(ctx)
	if err != nil {
		return err
	}
	if version < now {
		_, err = p.DownTo(ctx, version)
	} else {
		_, err = p.UpTo(ctx, version)
	}
	return err
}
