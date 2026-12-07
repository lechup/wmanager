package compliance_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/compliance"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// A company's report: each computer's results by the company's settings, of the computers given (none: none), with
// each check's counts; its settings kept as an administrator asks, in the audit log; a person may read, not set them.
func TestReport(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	var acme, admin, person string
	pcA, pcB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &acme},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &person}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $3, 'admin'), ($2, $3, 'person')`,
			admin, person, acme); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact)
		                           VALUES ($1, $3, '\x00', 'OFFICE-01', $4), ($2, $3, '\x00', 'OFFICE-02', $5)`,
			pcA, pcB, acme, now.Add(-time.Hour), now.Add(-30*24*time.Hour)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO bitlocker_keys (computer_id, company_id, protector, drive, given_at) VALUES ($1, $2, '{A}', 'C:', $3)`,
			pcA, acme, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	g, err := inventory.Parse([]byte(`{"version":1,"inventory":{"system":{"build":"26200.1","edition":"Professional"},` +
		`"security":{"tpm_present":true,"secure_boot":"on","firewall":{"Domain":true,"Private":true,"Public":true}},` +
		`"bitlocker":{"C:":{"type":"system","protection":"on","protectors":{"{A}":"recovery password"}}},` +
		`"defender":{"mode":"Normal","realtime":true},"local_admins":["OFFICE-01\\Administrator"]},` +
		`"now":{"defender":{"signature_age_days":1},"updates":{"waiting":{}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inventory.Take(ctx, s, computers.Computer{ID: pcA, Company: acme, Name: "OFFICE-01"}, g, now, time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	set := compliance.Defaults()
	set.Admins = []string{"Administrator"}
	if err := compliance.SetSettings(ctx, s, person, acme, set, now); !errors.Is(err, compliance.ErrNotAdmin) {
		t.Fatalf("a person's settings: %v", err)
	}
	if err := compliance.SetSettings(ctx, s, admin, acme, set, now); err != nil {
		t.Fatal(err)
	}
	r, err := compliance.Of(ctx, s, admin, acme, nil, now)
	if err != nil || len(r.Rows) != 2 || r.Rows[0].Name != "OFFICE-01" || r.Checked == "" {
		t.Fatalf("the report: %+v %v", r, err)
	}
	for _, res := range r.Rows[0].Results {
		if res.Status != compliance.OK {
			t.Errorf("OFFICE-01 %s: %+v", res.Check, res)
		}
	}
	// OFFICE-02: no report, not seen for 30 days
	for _, sm := range r.Summary {
		want := compliance.Summary{Check: sm.Check, OK: 1, Unknown: 1}
		if sm.Check == compliance.Contact {
			want = compliance.Summary{Check: sm.Check, OK: 1, Fail: 1}
		}
		if sm != want {
			t.Errorf("the summary: %+v", sm)
		}
	}
	// A person: the computers given (theirs), none when none
	if r, err := compliance.Of(ctx, s, person, acme, []string{pcB}, now); err != nil || len(r.Rows) != 1 || r.Rows[0].Name != "OFFICE-02" ||
		len(r.Settings.Admins) != 1 {
		t.Fatalf("a person's: %+v %v", r, err)
	}
	if r, err := compliance.Of(ctx, s, person, acme, []string{}, now); err != nil || len(r.Rows) != 0 || r.Summary[0].OK != 0 {
		t.Fatalf("a person's with none: %+v %v", r, err)
	}
	if _, err := compliance.Of(ctx, s, strings.Repeat("0", 8)+"-0000-0000-0000-000000000000", acme, nil, now); err == nil {
		t.Fatal("a stranger's")
	}
	var n int
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE company_id = $1 AND position('compliance.set' in convert_from(entry, 'UTF8')) > 0`, acme).Scan(&n)
	}); err != nil || n != 1 {
		t.Fatalf("the audit log: %d %v", n, err)
	}
}
