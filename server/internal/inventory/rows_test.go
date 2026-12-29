package inventory_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// The rows' policies: a company's members read its computers' inventories, no other account does, and none writes
// them (only the server's own work).
func TestInventoryRows(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, globex, anna, bob string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &acme},
			{`INSERT INTO companies (name) VALUES ('Globex') RETURNING id`, &globex},
			{`INSERT INTO accounts (email, password_hash) VALUES ('anna@example.com', 'x') RETURNING id`, &anna},
			{`INSERT INTO accounts (email, password_hash) VALUES ('bob@example.com', 'x') RETURNING id`, &bob}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'person'), ($3, $4, 'admin')`,
			anna, acme, bob, globex); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-03')`,
			strings.Repeat("a", 64), acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pc := computers.Computer{ID: strings.Repeat("a", 64), Company: acme, Name: "OFFICE-03"}
	g, err := inventory.Parse([]byte(`{"version":1,"inventory":{"last_user":"jan"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if taken, err := inventory.Take(ctx, s, pc, g, time.Now(), time.Nanosecond); err != nil || !taken {
		t.Fatal(taken, err)
	}
	if r, _, _, err := inventory.Of(ctx, s, anna, acme, pc.ID); err != nil || r == nil || r.Inventory["last_user"] != "jan" {
		t.Fatalf("a member reads it: %v %v", r, err)
	}
	if _, _, _, err := inventory.Of(ctx, s, bob, acme, pc.ID); !errors.Is(err, inventory.ErrNotMember) {
		t.Fatalf("another company's administrator: %v", err)
	}
	if r, _, _, err := inventory.Of(ctx, s, bob, globex, pc.ID); err != nil || r != nil {
		t.Fatalf("under his own company: %v %v", r, err)
	}
	// Straight to the tables, as an account: another's rows unseen, none written, none removed
	for who, sql := range map[string]string{
		anna: `INSERT INTO inventory_changes (computer_id, company_id, at, path, kind) VALUES ($1, $2, now(), '{a}', 'added')`,
		bob:  `UPDATE inventories SET errors = '{}' WHERE computer_id = $1 AND company_id = $2`,
	} {
		err := s.Tx(ctx, store.Who{Account: who}, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, sql, pc.ID, acme)
			if err == nil && tag.RowsAffected() == 0 {
				return errors.New("no row")
			}
			return err
		})
		if err == nil {
			t.Errorf("an account wrote: %s", sql)
		}
	}
	for _, who := range []string{anna, bob} {
		var n int
		if err := s.Tx(ctx, store.Who{Account: who}, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM inventories WHERE computer_id = $1`, pc.ID)
			if err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT count(*) FROM inventories`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		if want := map[string]int{anna: 1, bob: 0}[who]; n != want {
			t.Errorf("rows seen (after a DELETE): %d, not %d", n, want)
		}
	}
}

// The updates waiting (v1.2, requirement 14): when the server first saw each, kept by the reports that tell them; one
// no longer waiting forgotten; a report that couldn't read them changes nothing.
func TestWaits(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	pc := strings.Repeat("a", 64)
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('a@example.com', 'x') RETURNING id`).Scan(&admin); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin')`, admin, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'PC')`, pc, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t1 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	take := func(now string, at time.Time) {
		t.Helper()
		g, err := inventory.Parse([]byte(`{"version":1,"inventory":{},"now":` + now + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inventory.Take(ctx, s, computers.Computer{ID: pc, Company: acme, Name: "PC"}, g, at, time.Nanosecond); err != nil {
			t.Fatal(err)
		}
	}
	waits := func(kind string) (out []string) {
		t.Helper()
		ws, err := inventory.Waits(ctx, s, admin, acme, kind)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range ws {
			out = append(out, w.Update+" "+w.Kind+" "+w.FirstSeen.UTC().Format("01-02"))
		}
		return out
	}
	// A and a driver; then A superseded by C (as each month's cumulative update): C waits since A did, the driver is
	// installed; an odd value left out, a kind not known "other"
	take(`{"updates":{"waiting":{"A":{"kind":"security"},"B":{"kind":"driver"}}}}`, t1)
	take(`{"updates":{"waiting":{"C":{"kind":"security"},"D":null,"E":"x","F":{"kind":"`+strings.Repeat("z", 3000)+`"}}}}`, t1.Add(48*time.Hour))
	if got := strings.Join(waits(""), ","); got != "C security 12-01,F other 12-03" {
		t.Fatalf("the waits: %s", got)
	}
	if got := strings.Join(waits("security"), ","); got != "C security 12-01" {
		t.Fatalf("of a kind: %s", got)
	}
	// A report that couldn't read them, or that has no updates at all: nothing changed
	take(`{"updates":{"waiting_error":"0x8024402c"}}`, t1.Add(72*time.Hour))
	take(`{}`, t1.Add(73*time.Hour))
	if got := strings.Join(waits("security"), ","); got != "C security 12-01" {
		t.Fatalf("a report that couldn't read them: %s", got)
	}
	// None waiting: forgotten; a security update after the gap waits since it came
	take(`{"updates":{"waiting":{}}}`, t1.Add(96*time.Hour))
	if got := waits(""); len(got) != 0 {
		t.Fatalf("none waiting: %q", got)
	}
	take(`{"updates":{"waiting":{"G":{"kind":"security"}}}}`, t1.Add(120*time.Hour))
	if got := strings.Join(waits(""), ","); got != "G security 12-06" {
		t.Fatalf("after the gap: %s", got)
	}
	if _, err := inventory.Waits(ctx, s, strings.Repeat("0", 8)+"-0000-0000-0000-000000000000", acme, ""); err == nil {
		t.Fatal("a stranger read them")
	}
}

// A report keeps its computer's record's serial number and model the inventory's (v1.4, part 33c-1: the record made at
// its enrollment, before its first report): a maker's placeholder or none leaves the record's own; another
// computer's record is left.
func TestRecordFromInventory(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme string
	pc := computers.Computer{ID: strings.Repeat("a", 64), Name: "OFFICE-03"}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		for _, id := range []string{pc.ID, strings.Repeat("b", 64)} {
			if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'PC')`, id, acme); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO records (company_id, computer_id, set_at) VALUES ($1, $2, now())`, acme, id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	pc.Company = acme
	record := func(id string) (serial, model string) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT serial, model FROM records WHERE computer_id = $1`, id).Scan(&serial, &model)
		}); err != nil {
			t.Fatal(err)
		}
		return
	}
	at := time.Now()
	for _, c := range []struct{ system, serial, model string }{
		{`{"serial":" PF3ABC12 ","model":"Latitude  5490"}`, "PF3ABC12", "Latitude 5490"},
		{`{"serial":"To be filled by O.E.M.","model":"Latitude 5490"}`, "PF3ABC12", "Latitude 5490"}, // its own kept
		{`{"os":"Windows 11 Pro"}`, "PF3ABC12", "Latitude 5490"},
		{`{"serial":"PF3XYZ99","model":"Latitude 5590"}`, "PF3XYZ99", "Latitude 5590"},
		{`"not an object"`, "PF3XYZ99", "Latitude 5590"},
	} {
		at = at.Add(time.Hour)
		g, err := inventory.Parse([]byte(`{"version":1,"inventory":{"system":` + c.system + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		if taken, err := inventory.Take(ctx, s, pc, g, at, time.Nanosecond); err != nil || !taken {
			t.Fatal(c.system, taken, err)
		}
		if serial, model := record(pc.ID); serial != c.serial || model != c.model {
			t.Errorf("%s: %q %q", c.system, serial, model)
		}
	}
	if serial, model := record(strings.Repeat("b", 64)); serial != "" || model != "" {
		t.Errorf("another computer's record: %q %q", serial, model)
	}
}

// A report's parts it couldn't read keep the server's copy of them, within a report's limits still: a report bringing
// a new large section and naming the one before as unread is kept as given, without it, once the inventory kept would
// be larger than a report may be; the ordinary case (one section unread) keeps the server's copy.
func TestRestoreBounded(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme string
	pc := computers.Computer{ID: strings.Repeat("a", 64), Name: "OFFICE-03"}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-03')`, pc.ID, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pc.Company = acme
	// section is a section of about 0.6 of a report's limit
	section := func() string {
		var b strings.Builder
		b.WriteString("{")
		for i := range 150 {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`"k` + strconv.Itoa(i) + `":"` + strings.Repeat("x", 4000) + `"`)
		}
		b.WriteString("}")
		return b.String()
	}
	at := time.Now()
	take := func(report string) error {
		t.Helper()
		g, err := inventory.Parse([]byte(report))
		if err != nil {
			t.Fatal(err)
		}
		at = at.Add(2 * time.Hour)
		_, err = inventory.Take(ctx, s, pc, g, at, time.Nanosecond)
		return err
	}
	kept := func() (size int, sections string) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT length(inventory::text), (SELECT string_agg(k, ',' ORDER BY k) FROM jsonb_object_keys(inventory) k)
			                         FROM inventories WHERE computer_id = $1`, pc.ID).Scan(&size, &sections)
		}); err != nil {
			t.Fatal(err)
		}
		return size, sections
	}
	if err := take(`{"version":1,"inventory":{"s1":` + section() + `}}`); err != nil {
		t.Fatal(err)
	}
	// A report whose unread part kept would pass the limit: kept as given, without it
	if err := take(`{"version":1,"inventory":{"s2":` + section() + `},"errors":{"s1":"unread"}}`); err != nil {
		t.Fatalf("a report whose unread part kept would pass the limit: %v", err)
	}
	if size, sections := kept(); size > inventory.MaxSize || sections != "s2" {
		t.Fatalf("kept: %d bytes, sections %s", size, sections)
	}
	// The ordinary case: one section unread keeps the server's copy of it
	if err := take(`{"version":1,"inventory":{"s3":{"a":"b"}},"errors":{"s2":"unread"}}`); err != nil {
		t.Fatal(err)
	}
	if size, sections := kept(); size > inventory.MaxSize || sections != "s2,s3" {
		t.Fatalf("kept: %d bytes, sections %s", size, sections)
	}
}
