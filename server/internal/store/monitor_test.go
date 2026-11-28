package store_test

import (
	"context"
	"crypto/rand"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// Grafana's login, in wmanager_monitor, reads the computers' names and last contact and the companies' names, and
// nothing else: no key, no account, no audit entry.
func TestMonitorRole(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	admin, err := pgx.Connect(ctx, storetest.AdminURL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	name := "wm_test_grafana_" + strings.ToLower(rand.Text()[:12])
	pw := rand.Text()
	u, _ := url.Parse(d.URL)
	if _, err := admin.Exec(ctx, `CREATE ROLE `+name+` LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '`+pw+`' IN ROLE `+store.MonitorGroup); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(context.Background(), `DROP OWNED BY `+name+`; DROP ROLE IF EXISTS `+name) })
	if _, err := admin.Exec(ctx, `GRANT CONNECT ON DATABASE `+strings.TrimPrefix(u.Path, "/")+` TO `+name); err != nil {
		t.Fatal(err)
	}
	// The grants come with the migrations: run them again now that the role is there, as a kit made later does.
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, d.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if _, err := owner.Exec(ctx, `ALTER TABLE computers NO FORCE ROW LEVEL SECURITY;
		INSERT INTO companies (id, name) VALUES ('11111111-1111-4111-8111-111111111111', 'Acme');
		INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES (repeat('a', 64), '11111111-1111-4111-8111-111111111111', '\x00', 'OFFICE-03', now());
		ALTER TABLE computers FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(name, pw)
	g, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close(ctx)
	var company, computer string
	if err := g.QueryRow(ctx, `SELECT co.name, c.name FROM computers c JOIN companies co ON co.id = c.company_id
	                           WHERE c.last_contact IS NOT NULL`).Scan(&company, &computer); err != nil || company != "Acme" || computer != "OFFICE-03" {
		t.Fatalf("what Grafana reads: %q %q %v", company, computer, err)
	}
	for _, q := range []string{`SELECT public_key FROM computers`, `SELECT last_address FROM computers`, `SELECT * FROM accounts`,
		`SELECT * FROM audit_log`, `SELECT * FROM secrets`, `SELECT * FROM enrollment_tokens`, `UPDATE computers SET name = 'x'`} {
		var x any
		if err := g.QueryRow(ctx, q).Scan(&x); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", q, err)
		}
	}
}

// The grants are exact after every migration (a column granted by hand is taken back), and two migrations at the
// same start don't trip on each other.
func TestMonitorGrantsExact(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	owner, err := pgx.Connect(ctx, d.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if _, err := owner.Exec(ctx, `GRANT SELECT (public_key, last_address) ON computers TO `+store.MonitorGroup); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 4)
	for range 4 {
		go func() { errs <- store.Migrate(ctx, d.OwnerURL) }()
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Fatalf("migrating together: %v", err)
		}
	}
	var key, address, contact bool
	if err := owner.QueryRow(ctx, `SELECT has_column_privilege($1, 'computers', 'public_key', 'SELECT'),
	                                      has_column_privilege($1, 'computers', 'last_address', 'SELECT'),
	                                      has_column_privilege($1, 'computers', 'last_contact', 'SELECT')`,
		store.MonitorGroup).Scan(&key, &address, &contact); err != nil {
		t.Fatal(err)
	}
	if key || address || !contact {
		t.Errorf("after the migrations: the key %v, the address %v, the last contact %v", key, address, contact)
	}
}

// The server's role in Grafana's group would see every company's computers: the server refuses it.
func TestRefusesServerRoleInMonitorGroup(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	admin, err := pgx.Connect(ctx, storetest.AdminURL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	u, _ := url.Parse(d.URL)
	if _, err := admin.Exec(ctx, `GRANT `+store.MonitorGroup+` TO `+u.User.Username()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(ctx, d.URL); err == nil || !strings.Contains(err.Error(), store.MonitorGroup) {
		t.Fatalf("a server role in %s: %v", store.MonitorGroup, err)
	}
}
