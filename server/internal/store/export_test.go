package store

// SetMigrateLockWait shortens how long a migration waits for a lock, for a test; the function it returns puts it back.
func SetMigrateLockWait(wait string) func() {
	old := migrateLockWait
	migrateLockWait = wait
	return func() { migrateLockWait = old }
}
