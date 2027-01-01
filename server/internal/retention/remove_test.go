package retention_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/notices"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

type mails struct{ sent []string }

func (m *mails) Send(_ context.Context, to []string, subject, _ string, _ time.Time) error {
	m.sent = append(m.sent, strings.Join(to, ",")+"|"+subject)
	return nil
}

// A company closed 168 hours ago, by the database's clock, is deleted by the Keeper's hourly run (v1.3, requirement
// 26c, decided 2026-12-16): the kit's Loki asked first (waited for a day past its time), then everything of it in the
// database, its audit chain with its anchor and head, the accounts it leaves in no company (its members', its SSO
// connection's; not the owner's, nor one in another company), its files' folder; the server's audit log has
// company.deleted, its administrators and the owner of the server an e-mail; the billing's counts stay.
func TestRemoveClosed(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	su := storetest.Superuser(t, f.s)
	var solo, sso, conn, pia, ola string
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// Employees' accounts of a passkey alone (v1.5, part 44d-2): Pia bound in Acme and Other, Ola in Acme only
		for _, a := range []struct {
			id        *string
			email     string
			companies []string
		}{{&pia, "pia@example.com", []string{f.acme, f.other}}, {&ola, "ola@example.com", []string{f.acme}}} {
			if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, name, passkey_only) VALUES ($1, 'E', true) RETURNING id`, a.email).Scan(a.id); err != nil {
				return err
			}
			for _, c := range a.companies {
				if _, err := tx.Exec(ctx, `WITH e AS (INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, 'E', $2, now()) RETURNING id)
				                           INSERT INTO employee_accounts (employee_id, company_id, account_id, bound_at) SELECT e.id, $1, $3, now() FROM e`,
					c, a.email, *a.id); err != nil {
					return err
				}
			}
		}
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('solo@example.com', 'x') RETURNING id`).Scan(&solo); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO sso_connections (company_id, name, issuer, client_id, client_secret, groups_claim, set_at)
		                            VALUES ($1, 'IdP', 'https://idp.example.com', 'c', 's', 'groups', now()) RETURNING id`, f.acme).Scan(&conn); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash, sso_connection) VALUES ('sso@example.com', '', $1) RETURNING id`, conn).Scan(&sso); err != nil {
			return err
		}
		for _, c := range []string{f.acme, f.other} {
			if _, err := audit.Append(ctx, tx, audit.CompanyChain(c), c, "system", "test.entry", nil); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $3, 'admin'), ($2, $3, 'person'), ($1, $4, 'admin')`,
		solo, f.owner, f.acme, f.other)
	f.exec(`INSERT INTO billing_counts (company_id, company_name, month, kind, n) VALUES ($1, 'Acme', date_trunc('month', now())::date, 'jobs', 1)`, f.acme)
	f.exec(`INSERT INTO stored_files (company_id, hash, size) VALUES ($1, $2, 1)`, f.acme, make([]byte, 32))
	if _, err := su.Exec(ctx, `INSERT INTO audit_anchors (chain, company_id, seq, hash, cut_at, keep_days) VALUES ($1, $2, 1, $3, now(), 730)`,
		audit.CompanyChain(f.acme), f.acme, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	files := t.TempDir()
	stale := "00000000-0000-4000-8000-000000000000" // a company's gone before
	for _, d := range []string{f.acme, f.other, f.own, stale, ".uploads"} {
		if err := os.MkdirAll(filepath.Join(files, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(files, d, "x"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// closed ago: the time of closing set back, its trigger left out (a closed row changes no more)
	closeAgo := func(company string, ago time.Duration) {
		t.Helper()
		if _, err := su.Exec(ctx, `SET session_replication_role = replica`); err != nil {
			t.Fatal(err)
		}
		_, err := su.Exec(ctx, `UPDATE companies SET removal_announced_at = now() - interval '30 days', removal_close_on = current_date - 10,
		                        closed_at = now() - make_interval(secs => $2) WHERE id = $1`, company, ago.Seconds())
		if _, err2 := su.Exec(ctx, `RESET session_replication_role`); err != nil || err2 != nil {
			t.Fatal(err, err2)
		}
	}
	fake := &lokiFake{}
	lk := httptest.NewServer(fake)
	defer lk.Close()
	k := &retention.Keeper{Store: f.s, LokiURL: lk.URL, LokiKeep: 90, FilesDir: files, Client: lk.Client()}
	companies := func() int { return f.count(`SELECT count(*) FROM companies WHERE id = $1`, f.acme) }

	// Closed 6 days ago: kept
	closeAgo(f.acme, 6*retention.Day)
	if err := k.Run(ctx, time.Now()); err != nil || companies() != 1 {
		t.Fatalf("closed 6 days ago: %d %v", companies(), err)
	}
	// The function itself: a company not closed 168 hours ago, or not the server's own work, refused
	var pe *pgconn.PgError
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT wm_company_delete($1)`, f.acme).Scan(new(int))
	}); !errors.As(err, &pe) || pe.ConstraintName != "companies_delete_after" {
		t.Fatalf("closed 6 days ago, deleted: %v", err)
	}
	if err := f.s.Tx(ctx, store.Who{Account: f.owner}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT wm_company_delete($1)`, f.acme).Scan(new(int))
	}); err == nil || !strings.Contains(err.Error(), "the server's own work only") {
		t.Fatalf("deleted by an account: %v", err)
	}
	// 7 days and an hour ago, the kit's Loki refusing: kept, tried again
	closeAgo(f.acme, 7*retention.Day+time.Hour)
	fake.refuses = f.acme
	if err := k.Run(ctx, time.Now()); err == nil || !strings.Contains(err.Error(), "the kit's Loki") || companies() != 1 {
		t.Fatalf("Loki refusing: %d %v", companies(), err)
	}
	fake.refuses = ""
	fake.asked = nil
	// Person, Acme's only, made a member of Other while Acme is deleted: the deleting waits on the account, then sees
	// the membership and keeps it (the review's race)
	join, err := f.s.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer join.Rollback(ctx)
	if err := store.SetWho(ctx, join, store.System); err != nil {
		t.Fatal(err)
	}
	if _, err := join.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'person')`, f.person, f.other); err != nil {
		t.Fatal(err)
	}
	ran := make(chan error, 1)
	go func() { ran <- k.Run(ctx, time.Now()) }()
	for i := 0; ; i++ {
		var waiting int
		if err := su.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE NOT granted AND pid IN (SELECT pid FROM pg_stat_activity WHERE datname = current_database())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if i == 200 {
			t.Fatal("the deleting doesn't wait on the account joining another company")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := join.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-ran; err != nil || companies() != 0 {
		t.Fatalf("deleted: %d %v", companies(), err)
	}
	// Pia still bound in Other: kept; Ola's account gone with it, in the server's log
	if f.count(`SELECT count(*) FROM accounts WHERE id = $1`, pia) != 1 || f.count(`SELECT count(*) FROM accounts WHERE id = $1`, ola) != 0 ||
		f.count(`SELECT count(*) FROM audit_log WHERE chain = 'server' AND convert_from(entry, 'UTF8') LIKE '%"account.remove"%' AND convert_from(entry, 'UTF8') LIKE '%'||$1||'%'`, ola) != 1 {
		t.Fatal("the accounts of a passkey alone after the company's deletion")
	}
	// Zoe's, unbound, bound by an invitation taken while the removal runs: the removal waits on the account, then sees
	// the binding and keeps it
	var zoe string
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO accounts (email, name, passkey_only) VALUES ('zoe@example.com', 'Z', true) RETURNING id`).Scan(&zoe)
	}); err != nil {
		t.Fatal(err)
	}
	bind, err := f.s.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Rollback(ctx)
	if err := store.SetWho(ctx, bind, store.System); err != nil {
		t.Fatal(err)
	}
	if _, err := bind.Exec(ctx, `SELECT 1 FROM accounts WHERE id = $1 FOR SHARE`, zoe); err != nil {
		t.Fatal(err)
	}
	if _, err := bind.Exec(ctx, `WITH e AS (INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, 'Z', 'zoe@example.com', now()) RETURNING id)
	                             INSERT INTO employee_accounts (employee_id, company_id, account_id, bound_at) SELECT e.id, $1, $2, now() FROM e`, f.other, zoe); err != nil {
		t.Fatal(err)
	}
	type removed struct {
		n   int
		err error
	}
	unbound := make(chan removed, 1)
	go func() { n, err := records.RemoveUnbound(ctx, f.s); unbound <- removed{n, err} }()
	for i := 0; ; i++ {
		var waiting int
		// a waiting lock of this database's, not another package's test's (a row's waits on a transaction id: no database)
		if err := su.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE NOT granted AND pid IN (SELECT pid FROM pg_stat_activity WHERE datname = current_database())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if i == 200 {
			t.Fatal("the removal doesn't wait on the account being bound")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := bind.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if r := <-unbound; r.err != nil || r.n != 0 || f.count(`SELECT count(*) FROM accounts WHERE id = $1`, zoe) != 1 {
		t.Fatalf("Zoe's account, bound meanwhile: %+v", r)
	}
	if len(fake.asked) != 1 || fake.asked[0].Header.Get("X-Scope-OrgID") != f.acme || fake.asked[0].URL.Query().Get("query") != `{computer=~".+"}` {
		t.Fatalf("Loki asked: %+v", fake.asked)
	}
	// Nothing of it left, but the billing's counts
	rows, err := su.Query(ctx, `SELECT table_name FROM information_schema.columns
	                            WHERE column_name = 'company_id' AND table_schema = current_schema() ORDER BY table_name`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) < 40 {
		t.Fatalf("tables: %d %v", len(tables), err)
	}
	for _, table := range tables {
		var n int
		if err := su.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{table}.Sanitize()+` WHERE company_id = $1`, f.acme).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{true: 1}[table == "billing_counts"]; n != want {
			t.Errorf("%s: %d rows of the company deleted", table, n)
		}
	}
	for _, table := range []string{"audit_log", "audit_heads", "audit_anchors"} {
		var n int
		if err := su.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE chain = $1`, audit.CompanyChain(f.acme)).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d %v", table, n, err)
		}
	}
	// The accounts in no other company: gone; the owner's, and Acme's administrator also Own's, kept
	var left []string
	if err := su.QueryRow(ctx, `SELECT array_agg(email ORDER BY email) FROM accounts`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if want := []string{"admin@example.com", "owner@example.com", "person@example.com", "pia@example.com", "solo@example.com", "zoe@example.com"}; !slices.Equal(left, want) {
		t.Fatalf("accounts left: %v", left) // solo is in Other too, and person now; Pia and Zoe bound in Other
	}
	if n := f.count(`SELECT count(*) FROM memberships WHERE account_id = $1 AND company_id = $2`, f.person, f.other); n != 1 {
		t.Fatalf("person's membership of Other: %d", n)
	}
	// The server's audit log
	var entry []byte
	if err := su.QueryRow(ctx, `SELECT entry FROM audit_log WHERE chain = 'server' AND convert_from(entry, 'UTF8') LIKE '%"company.deleted"%'
	                            ORDER BY seq DESC LIMIT 1`).Scan(&entry); err != nil {
		t.Fatal(err)
	}
	var e audit.Entry
	if err := json.Unmarshal(entry, &e); err != nil {
		t.Fatal(err)
	}
	// (with the deleted chain's last head: its one entry, the anchor set by hand before)
	if h, _ := e.Details["hash"].(string); e.Action != "company.deleted" || e.Actor != "system" || e.Details["company"] != f.acme ||
		e.Details["name"] != "Acme" || e.Details["accounts_deleted"] != float64(1) || e.Details["loki"] != "requested" ||
		e.Details["seq"] != float64(1) || len(h) != 64 {
		t.Fatalf("the entry: %s", entry)
	}
	// The e-mail, to its administrators and the owner of the server, after it is gone
	m := &mails{}
	sender := &notices.Sender{Store: f.s, Mail: m, Words: func(lang, key string, args ...any) string { return lang + ":" + key + fmt.Sprint(args...) }}
	if err := sender.Send(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	closedAt := e.Details["closed_at"].(string)
	if at, err := time.Parse(time.RFC3339, closedAt); err != nil ||
		!slices.Equal(m.sent, []string{"admin@example.com,owner@example.com,solo@example.com|en:notice.removal.deleted.subjectAcme" + at.Format("2006-01-02 15:04 UTC")}) {
		t.Fatalf("e-mails: %q %v", m.sent, err)
	}
	// Its files' folder; not the others', nor one of no company the server deleted (a database restored from an
	// older dump has no row of a company made after it), nor the uploads'
	for d, kept := range map[string]bool{f.acme: false, stale: true, f.other: true, f.own: true, ".uploads": true} {
		if _, err := os.Stat(filepath.Join(files, d)); (err == nil) != kept {
			t.Errorf("%s kept %v: %v", d, kept, err)
		}
	}
	// A folder of a company deleted left (the server stopped in between): removed at the next run
	if err := os.MkdirAll(filepath.Join(files, f.acme), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := k.Run(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(files, f.acme)); err == nil {
		t.Fatal("a company deleted's folder left")
	}

	// Closed long ago, the kit's Loki refusing past its day: deleted all the same, its answer in the entry
	closeAgo(f.other, 9*retention.Day)
	fake.refuses = f.other
	if err := k.Run(ctx, time.Now()); err != nil || f.count(`SELECT count(*) FROM companies WHERE id = $1`, f.other) != 0 {
		t.Fatalf("Loki refusing past its day: %v", err)
	}
	if err := su.QueryRow(ctx, `SELECT entry FROM audit_log WHERE chain = 'server' AND convert_from(entry, 'UTF8') LIKE '%"company.deleted"%'
	                            ORDER BY seq DESC LIMIT 1`).Scan(&entry); err != nil {
		t.Fatal(err)
	}
	// Pia's and Zoe's accounts, bound there too, gone with it
	if f.count(`SELECT count(*) FROM accounts WHERE id = ANY($1)`, []string{pia, zoe}) != 0 {
		t.Fatal("Pia's account left, both companies deleted")
	}
	if !strings.Contains(string(entry), `"loki":"Loki answered 403 Forbidden: deletion is not available`) || !strings.Contains(string(entry), `"accounts_deleted":2`) {
		t.Fatalf("the entry: %s", entry)
	}
	// Its e-mail doesn't say the server's Loki deletes its computers' logs
	m.sent = nil
	if err := sender.Send(ctx, time.Now()); err != nil || len(m.sent) != 1 || !strings.Contains(m.sent[0], "|en:notice.removal.deletednoloki.subjectOther") {
		t.Fatalf("e-mails: %q %v", m.sent, err)
	}
}
