package records_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

type fixture struct {
	s                     *store.Store
	acme, other           string
	admin, person, other_ string
	pc1, pc2              string
}

func setup(t *testing.T) fixture {
	t.Helper()
	ctx := context.Background()
	f := fixture{s: storetest.New(t), pc1: strings.Repeat("a", 64), pc2: strings.Repeat("b", 64)}
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &f.acme}, {`INSERT INTO companies (name) VALUES ('Other') RETURNING id`, &f.other},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &f.admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &f.person},
			{`INSERT INTO accounts (email, password_hash) VALUES ('other@example.com', 'x') RETURNING id`, &f.other_}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		for _, m := range [][3]string{{f.admin, f.acme, "admin"}, {f.person, f.acme, "person"}, {f.other_, f.other, "admin"}} {
			if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, $3)`, m[0], m[1], m[2]); err != nil {
				return err
			}
		}
		for i, pc := range []string{f.pc1, f.pc2} {
			if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', $3)`,
				pc, f.acme, []string{"OFFICE-01", "OFFICE-02"}[i]); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		                        VALUES ($1, $2, now(), now(), '{"system": {"serial": "PF3ABC12", "model": "ThinkPad T14"}}', '{}', '{}')`, f.pc1, f.acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

func entries(t *testing.T, f fixture, action string) []string {
	t.Helper()
	var out []string
	if err := f.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), `SELECT convert_from(entry, 'UTF8') FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"action":"'||$2||'"%' ORDER BY seq`,
			f.acme, action)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func day(s string) *time.Time {
	d, err := records.Date(s)
	if err != nil {
		panic(err)
	}
	return d
}

// Sites, employees and records: an administrator's to edit, each change in the audit log by what changed, never the
// values; a person or another company's administrator changes nothing.
func TestEdits(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	var bad *records.BadError

	site, err := records.SaveSite(ctx, f.s, f.admin, f.acme, records.Site{Name: "Kraków office"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := records.SaveSite(ctx, f.s, f.admin, f.acme, records.Site{Name: "KRAKÓW OFFICE"}); !errors.Is(err, records.ErrNameTaken) {
		t.Errorf("same name again: %v", err)
	}
	for who, want := range map[string]error{f.person: records.ErrNotAdmin, f.other_: records.ErrNotMember} {
		if _, err := records.SaveSite(ctx, f.s, who, f.acme, records.Site{Name: "Warehouse"}); !errors.Is(err, want) {
			t.Errorf("site by %s: %v", who, err)
		}
	}

	jan, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, records.Employee{Name: "Jan Kowalski", Email: "jan@acme.example",
		Account: "jkowalski", SiteID: site, Joined: day("2026-01-05")}, []string{"wmadmin"}, now)
	if err != nil {
		t.Fatal(err)
	}
	// Windows' rules for the account, its built-in ones and the state's admin_account refused; one account per
	// employee who hasn't left
	for _, e := range []records.Employee{{Name: "A", Account: "Administrator"}, {Name: "B", Account: "WMADMIN"},
		{Name: "C", Account: "toolongaccountname_123"}, {Name: "D", Account: "a b"}, {Name: "", Account: "x"},
		{Name: "E", Email: "not-an-address"}, {Name: "F", Joined: day("2026-02-01"), Left: day("2026-01-01")},
		{Name: "G", Account: ".jan"}, {Name: "H", Account: "jan."}, {Name: "I", Account: "-jan"}, {Name: "J", Left: day("2027-01-31")}} {
		var be *records.BadError
		if _, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, e, []string{"wmadmin"}, now); !errors.As(err, &be) {
			t.Errorf("%+v: %v", e, err)
		}
	}
	if _, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, records.Employee{Name: "Jan K.", Account: "JKOWALSKI"}, nil, now); !errors.Is(err, records.ErrAccountTaken) {
		t.Errorf("an account taken: %v", err)
	}
	if _, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, records.Employee{Name: "X", SiteID: "00000000-0000-0000-0000-000000000000"}, nil, now); !errors.As(err, &bad) || bad.Field != "site" {
		t.Errorf("another company's site: %v", err)
	}
	if _, err := records.SaveEmployee(ctx, f.s, f.person, f.acme, records.Employee{Name: "X"}, nil, now); !errors.Is(err, records.ErrNotAdmin) {
		t.Errorf("a person's employee: %v", err)
	}

	// A record of an enrolled computer takes the inventory's serial number and model; one not enrolled needs its
	// serial (a maker's placeholder isn't one)
	rec, err := records.Save(ctx, f.s, f.admin, f.acme, records.Record{ComputerID: f.pc1, EmployeeID: jan, SiteID: site,
		AssetTag: "IT-0042", Purchased: day("2025-03-01"), WarrantyUntil: day("2028-03-01"), Serial: "typed"}, now)
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := records.Of(ctx, f.s, f.admin, f.acme, "", f.pc1, nil)
	if err != nil || !found || got.ID != rec || got.Serial != "PF3ABC12" || got.Model != "ThinkPad T14" || got.ComputerName != "OFFICE-01" ||
		got.WarrantyUntil.Format(time.DateOnly) != "2028-03-01" {
		t.Fatalf("the record: %+v %v %v", got, found, err)
	}
	if _, err := records.Save(ctx, f.s, f.admin, f.acme, records.Record{ComputerID: f.pc1}, now); !errors.Is(err, records.ErrComputerTaken) {
		t.Errorf("a second record of a computer: %v", err)
	}
	var be *records.BadError
	if _, err := records.Save(ctx, f.s, f.admin, f.acme, records.Record{Serial: "To be filled by O.E.M."}, now); !errors.As(err, &be) || be.Field != "serial" {
		t.Errorf("a placeholder serial: %v", err)
	}
	spare, err := records.Save(ctx, f.s, f.admin, f.acme, records.Record{Serial: " SPARE-7 ", Model: "Dell 5440"}, now)
	if err != nil {
		t.Fatal(err)
	}

	// The audit log: what changed, never the values (an employee by id, not by name)
	later := now.Add(time.Hour)
	got.Notes, got.AssetTag = "screen scratched", "IT-0043"
	if _, err := records.Save(ctx, f.s, f.admin, f.acme, got, later); err != nil {
		t.Fatal(err)
	}
	sets := entries(t, f, "record.set")
	if len(sets) != 3 || !strings.Contains(sets[2], `"changed":["asset_tag","notes"]`) || strings.Contains(sets[2], "scratched") {
		t.Errorf("record.set entries: %v", sets)
	}
	if es := entries(t, f, "employee.set"); len(es) != 1 || strings.Contains(es[0], "Kowalski") || !strings.Contains(es[0], jan) {
		t.Errorf("employee.set entries: %v", es)
	}

	// A person sees the records of the computers their scope allows, never one not enrolled; edits nothing
	may := func(pc string) bool { return pc == f.pc1 }
	list, err := records.List(ctx, f.s, f.person, f.acme, may)
	if err != nil || len(list) != 1 || list[0].ID != rec {
		t.Errorf("a person's records: %+v %v", list, err)
	}
	if _, found, err := records.Of(ctx, f.s, f.person, f.acme, spare, "", may); found || err != nil {
		t.Errorf("a person's spare: %v %v", found, err)
	}
	if _, err := records.List(ctx, f.s, f.person, f.acme, nil); !errors.Is(err, records.ErrNotAdmin) {
		t.Errorf("a person's list without a scope: %v", err)
	}
	if list, err := records.List(ctx, f.s, f.admin, f.acme, nil); err != nil || len(list) != 2 || list[0].ID != rec || list[1].ID != spare {
		t.Errorf("an administrator's records: %+v %v", list, err)
	}
	if err := records.Remove(ctx, f.s, f.person, f.acme, spare, false); !errors.Is(err, records.ErrNotAdmin) {
		t.Errorf("a person's removal: %v", err)
	}
	if _, err := records.Employees(ctx, f.s, f.person, f.acme); !errors.Is(err, records.ErrNotAdmin) {
		t.Errorf("a person's employees: %v", err)
	}

	// A site in use stays
	if err := records.RemoveSite(ctx, f.s, f.admin, f.acme, site); !errors.Is(err, records.ErrInUse) {
		t.Errorf("a site in use: %v", err)
	}
}

// Who had the equipment: a new holder ends the last one's holding; an employee who leaves gives theirs back; the
// record outlives its computer's removal, by its serial number.
func TestHoldersAndRemoval(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	jan, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, records.Employee{Name: "Jan", Account: "jan"}, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	anna, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, records.Employee{Name: "Anna", Account: "anna"}, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := records.Save(ctx, f.s, f.admin, f.acme, records.Record{ComputerID: f.pc1, EmployeeID: jan}, t0)
	if err != nil {
		t.Fatal(err)
	}
	r, _, _ := records.Of(ctx, f.s, f.admin, f.acme, rec, "", nil)
	r.EmployeeID = anna
	if _, err := records.Save(ctx, f.s, f.admin, f.acme, r, t0.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, held, err := records.EmployeeOf(ctx, f.s, f.admin, f.acme, jan)
	if err != nil || len(held) != 1 || held[0].Until == nil || !held[0].Until.Equal(t0.Add(24*time.Hour)) || held[0].ComputerName != "OFFICE-01" {
		t.Errorf("Jan's holdings: %+v %v", held, err)
	}

	// Anna leaves: the computer is no one's, her holding ended; her account isn't taken any more
	e, _, _ := records.EmployeeOf(ctx, f.s, f.admin, f.acme, anna)
	e.Left = day("2026-12-11")
	if _, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, e, nil, t0.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	r, _, _ = records.Of(ctx, f.s, f.admin, f.acme, rec, "", nil)
	if r.EmployeeID != "" {
		t.Errorf("still Anna's: %+v", r)
	}
	r.EmployeeID = anna
	var be *records.BadError
	if _, err := records.Save(ctx, f.s, f.admin, f.acme, r, t0.Add(72*time.Hour)); !errors.As(err, &be) || be.Field != "employee" {
		t.Errorf("to an employee who left: %v", err)
	}
	if _, held, _ := records.EmployeeOf(ctx, f.s, f.admin, f.acme, anna); len(held) != 1 || held[0].Until == nil {
		t.Errorf("Anna's holdings: %+v", held)
	}
	if _, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, records.Employee{Name: "Anna Nowak", Account: "ANNA"}, nil, t0); err != nil {
		t.Errorf("a left employee's account again: %v", err)
	}

	// The computer removed: its record stays, by its serial number
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM computers WHERE id = $1`, f.pc1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if r, found, err := records.Of(ctx, f.s, f.admin, f.acme, rec, "", nil); err != nil || !found || r.ComputerID != "" || r.Serial != "PF3ABC12" {
		t.Errorf("after the removal: %+v %v %v", r, found, err)
	}

	// An employee whose Windows account wmanager made stays until it is gone from the computers
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE employees SET account_made = true WHERE id = $1`, jan)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := records.RemoveEmployee(ctx, f.s, f.admin, f.acme, jan); !errors.Is(err, records.ErrAccountMade) {
		t.Errorf("removing Jan: %v", err)
	}
	e, _, _ = records.EmployeeOf(ctx, f.s, f.admin, f.acme, jan)
	e.Account = "jan2"
	if _, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, e, nil, t0); !errors.Is(err, records.ErrAccountMade) {
		t.Errorf("renaming a made account: %v", err)
	}
	if err := records.RemoveEmployee(ctx, f.s, f.admin, f.acme, anna); err != nil {
		t.Errorf("removing Anna: %v", err)
	}
}

func TestSerial(t *testing.T) {
	for in, want := range map[string]string{" PF3ABC12 ": "PF3ABC12", "To be filled by O.E.M.": "", "Default string": "",
		"0000000000": "", "": "", "System Serial Number": "", "5CG1234XYZ": "5CG1234XYZ"} {
		if got := records.Serial(in); got != want {
			t.Errorf("Serial(%q) = %q, want %q", in, got, want)
		}
	}
}

// Files of records and employees: a whole file is taken or none of it; rows match by serial number, e-mail or
// Windows account; the columns a file has are set; a site named is added; one audit entry per file. A computer
// enrolled again is offered the record of its serial number.
func TestImportAndOffers(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	row := func(line int, kv ...string) records.Row {
		r := records.Row{Line: line, Values: map[string]string{}}
		for i := 0; i+1 < len(kv); i += 2 {
			r.Values[kv[i]] = kv[i+1]
		}
		return r
	}
	var hash [32]byte
	done, errs, err := records.ImportEmployees(ctx, f.s, f.admin, f.acme, []records.Row{
		row(2, "name", "Jan Kowalski", "email", "jan@acme.example", "account", "jkowalski", "site", "Kraków"),
		row(3, "name", "Anna Nowak", "account", "anowak", "site", "kraków", "joined", "2025-02-01"),
	}, nil, hash, now)
	if err != nil || errs != nil || done != (records.Imported{Added: 2, Sites: 1}) {
		t.Fatalf("employees: %+v %v %v", done, errs, err)
	}
	// Again, one changed by e-mail, one the same by account; a bad row stops the file, nothing taken
	if _, errs, err := records.ImportEmployees(ctx, f.s, f.admin, f.acme, []records.Row{
		row(2, "email", "jan@acme.example", "notes", "desk 12"), row(3, "account", "Administrator", "name", "X"),
	}, nil, hash, now); !errors.Is(err, records.ErrImport) || len(errs) != 1 || errs[0].Line != 3 || errs[0].Field != "account" {
		t.Fatalf("a bad row: %+v %v", errs, err)
	}
	done, errs, err = records.ImportEmployees(ctx, f.s, f.admin, f.acme, []records.Row{
		row(2, "email", "jan@acme.example", "notes", "desk 12"), row(3, "account", "anowak"),
	}, nil, hash, now)
	if err != nil || done != (records.Imported{Changed: 1, Same: 1}) {
		t.Fatalf("employees again: %+v %v %v", done, errs, err)
	}

	// Records: the serial of OFFICE-01's inventory makes its record; another is equipment not enrolled
	done, errs, err = records.ImportRecords(ctx, f.s, f.admin, f.acme, []records.Row{
		row(2, "serial", "pf3abc12", "account", "jkowalski", "warranty", "2028-03-01", "asset_tag", "IT-1"),
		row(3, "serial", "SPARE-9", "model", "Dell 5440", "site", "Warehouse"),
	}, hash, now)
	if err != nil || done != (records.Imported{Added: 2, Sites: 1}) {
		t.Fatalf("records: %+v %v %v", done, errs, err)
	}
	r, found, _ := records.Of(ctx, f.s, f.admin, f.acme, "", f.pc1, nil)
	if !found || r.AssetTag != "IT-1" || r.EmployeeID == "" || r.WarrantyUntil.Format(time.DateOnly) != "2028-03-01" {
		t.Fatalf("OFFICE-01's record: %+v %v", r, found)
	}
	if _, errs, err := records.ImportRecords(ctx, f.s, f.admin, f.acme, []records.Row{row(2, "serial", "To be filled by O.E.M."),
		row(3, "serial", "SPARE-9", "account", "nobody"), row(4, "serial", "SPARE-8", "warranty", "soon")}, hash, now); !errors.Is(err, records.ErrImport) ||
		len(errs) != 3 || errs[0].Field != "serial" || errs[1].Field != "employee" || errs[2].Field != "warranty" {
		t.Fatalf("bad records: %+v %v", errs, err)
	}
	if n := len(entries(t, f, "records.import")); n != 1 {
		t.Errorf("records.import entries: %d", n)
	}
	if es := entries(t, f, "employees.import"); len(es) != 2 || !strings.Contains(es[0], `"added":2`) || strings.Contains(es[0], "Kowalski") {
		t.Errorf("employees.import entries: %v", es)
	}

	// OFFICE-01 removed and enrolled again (a new id, the same serial): offered its record back
	pc3 := strings.Repeat("c", 64)
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM computers WHERE id = $1`, f.pc1); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-01')`, pc3, f.acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		                        VALUES ($1, $2, now(), now(), '{"system": {"serial": "PF3ABC12"}}', '{}', '{}')`, pc3, f.acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	offers, err := records.Offers(ctx, f.s, f.admin, f.acme)
	if err != nil || len(offers) != 1 || offers[pc3].ID != r.ID {
		t.Fatalf("offers: %+v %v", offers, err)
	}
	if _, err := records.Offers(ctx, f.s, f.person, f.acme); !errors.Is(err, records.ErrNotAdmin) {
		t.Errorf("a person's offers: %v", err)
	}
	r.ComputerID = pc3
	if _, err := records.Save(ctx, f.s, f.admin, f.acme, r, now); err != nil {
		t.Fatal(err)
	}
	if r, _, _ := records.Of(ctx, f.s, f.admin, f.acme, "", pc3, nil); r.AssetTag != "IT-1" {
		t.Errorf("taken: %+v", r)
	}
}

// What the review of 35b found, each a file a company would give: an employee without a Windows account keeps their
// equipment; a rehired employee (two entries of one account, one left) is told apart by the leaving date; an entry
// matched by its account when the row adds an e-mail; one with neither, by its name; a computer without a serial
// number, by its name; two rows of one entry refused.
func TestImportMatching(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	row := func(line int, kv ...string) records.Row {
		r := records.Row{Line: line, Values: map[string]string{}}
		for i := 0; i+1 < len(kv); i += 2 {
			r.Values[kv[i]] = kv[i+1]
		}
		return r
	}
	var hash [32]byte
	imp := func(want records.Imported, rows ...records.Row) {
		t.Helper()
		done, errs, err := records.ImportEmployees(ctx, f.s, f.admin, f.acme, rows, nil, hash, now)
		if err != nil || done != want {
			t.Fatalf("employees: %+v %+v %v", done, errs, err)
		}
	}
	// The old Jan left; the new one has his account again
	imp(records.Imported{Added: 3},
		row(2, "name", "Jan Old", "account", "jan", "left", "2025-01-01"),
		row(3, "name", "Jan New", "account", "jan", "left", ""),
		row(4, "name", "Ewa Bez", "account", "", "email", ""))
	// As downloaded, taken back: the same
	imp(records.Imported{Same: 3},
		row(2, "name", "Jan New", "account", "jan", "left", ""),
		row(3, "name", "Jan Old", "account", "jan", "left", "2025-01-01"),
		row(4, "name", "Ewa Bez", "account", "", "email", ""))
	// An e-mail added to the new Jan, matched by his account
	imp(records.Imported{Changed: 1}, row(2, "name", "Jan New", "email", "jan@acme.example", "account", "jan"))
	// Two rows of one entry
	if _, errs, err := records.ImportEmployees(ctx, f.s, f.admin, f.acme, []records.Row{row(2, "account", "jan", "name", "A"),
		row(3, "email", "jan@acme.example", "name", "B")}, nil, hash, now); !errors.Is(err, records.ErrImport) || len(errs) != 1 || errs[0].Field != "match" {
		t.Fatalf("two rows of one: %+v %v", errs, err)
	}

	// Records: OFFICE-02 has no serial; Ewa (no account) holds it, Jan OFFICE-01
	done, errs, err := records.ImportRecords(ctx, f.s, f.admin, f.acme, []records.Row{
		row(2, "computer", "OFFICE-01", "serial", "PF3ABC12", "employee", "Jan New", "account", "jan"),
		row(3, "computer", "OFFICE-02", "serial", "", "employee", "Ewa Bez", "account", ""),
	}, hash, now)
	if err != nil || done != (records.Imported{Added: 2}) {
		t.Fatalf("records: %+v %+v %v", done, errs, err)
	}
	done, errs, err = records.ImportRecords(ctx, f.s, f.admin, f.acme, []records.Row{
		row(2, "computer", "OFFICE-01", "serial", "PF3ABC12", "employee", "Jan New", "account", "jan"),
		row(3, "computer", "OFFICE-02", "serial", "", "employee", "Ewa Bez", "account", ""),
	}, hash, now)
	if err != nil || done != (records.Imported{Same: 2}) {
		t.Fatalf("records taken back: %+v %+v %v", done, errs, err)
	}
	if r, _, _ := records.Of(ctx, f.s, f.admin, f.acme, "", f.pc2, nil); r.EmployeeID == "" {
		t.Errorf("Ewa's computer lost its holder: %+v", r)
	}
}

// Two rows of a file for one new record, or one new employee: refused as two rows of one entry there before are (the
// second row's "match"), nothing taken; one new row is added.
func TestImportTwoRowsNew(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	row := func(line int, kv ...string) records.Row {
		r := records.Row{Line: line, Values: map[string]string{}}
		for i := 0; i+1 < len(kv); i += 2 {
			r.Values[kv[i]] = kv[i+1]
		}
		return r
	}
	var hash [32]byte
	count := func(sql string) (n int) {
		t.Helper()
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, f.acme).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, errs, err := records.ImportRecords(ctx, f.s, f.admin, f.acme, []records.Row{
		row(2, "serial", "ABC123", "asset_tag", "17"), row(3, "serial", "abc123", "asset_tag", "18"),
	}, hash, now); !errors.Is(err, records.ErrImport) || len(errs) != 1 || errs[0].Line != 3 || errs[0].Field != "match" {
		t.Fatalf("two rows of one new record: %+v %v", errs, err)
	}
	if n := count(`SELECT count(*) FROM records WHERE company_id = $1 AND lower(serial) = 'abc123'`); n != 0 || len(entries(t, f, "records.import")) != 0 {
		t.Fatalf("%d records kept, %d entries", n, len(entries(t, f, "records.import")))
	}
	if _, errs, err := records.ImportEmployees(ctx, f.s, f.admin, f.acme, []records.Row{
		row(2, "name", "Anna", "email", "anna@acme.example", "notes", "desk 1"),
		row(3, "name", "Anna", "email", "Anna@acme.example", "notes", "desk 2"),
	}, nil, hash, now); !errors.Is(err, records.ErrImport) || len(errs) != 1 || errs[0].Line != 3 || errs[0].Field != "match" {
		t.Fatalf("two rows of one new employee: %+v %v", errs, err)
	}
	if n := count(`SELECT count(*) FROM employees WHERE company_id = $1 AND lower(email) = 'anna@acme.example'`); n != 0 ||
		len(entries(t, f, "employees.import")) != 0 {
		t.Fatalf("%d employees kept, %d entries", n, len(entries(t, f, "employees.import")))
	}
	// One new row of each: added
	if done, errs, err := records.ImportRecords(ctx, f.s, f.admin, f.acme, []records.Row{row(2, "serial", "ABC123", "asset_tag", "17")},
		hash, now); err != nil || done != (records.Imported{Added: 1}) {
		t.Fatalf("one new record: %+v %+v %v", done, errs, err)
	}
	if done, errs, err := records.ImportEmployees(ctx, f.s, f.admin, f.acme, []records.Row{row(2, "name", "Anna", "email", "anna@acme.example")},
		nil, hash, now); err != nil || done != (records.Imported{Added: 1}) {
		t.Fatalf("one new employee: %+v %+v %v", done, errs, err)
	}
}

// A record's save and an employee's leaving, side by side, lock the employee before the record both: neither waits
// for the other forever (a deadlock the API's token check once made, the panel's saves too).
func TestLockOrder(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	emp, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, records.Employee{Name: "Ewa"}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := records.Save(ctx, f.s, f.admin, f.acme, records.Record{Serial: "SN-1", EmployeeID: emp}, now)
	if err != nil {
		t.Fatal(err)
	}
	// What an employee's leaving does: the employee's row, then the records it holds
	tx, err := f.s.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := store.SetWho(ctx, tx, store.System); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM employees WHERE id = $1 FOR UPDATE`, emp); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := records.Save(ctx, f.s, f.admin, f.acme, records.Record{ID: rec, Serial: "SN-1", EmployeeID: emp, Notes: "x"}, now)
		done <- err
	}()
	time.Sleep(300 * time.Millisecond) // the save waits for the employee
	if _, err := tx.Exec(ctx, `UPDATE records SET notes = 'left' WHERE employee_id = $1`, emp); err != nil {
		t.Fatalf("the leaving's update: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("the record's save: %v", err)
	}
}

// An employee's Windows accounts, by the inventories' local accounts that hold their mark (v1.3, requirement 31):
// enabled, their password still to change and since when; another employee's, or an account without the mark, not.
func TestAccountsOf(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	jan, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, records.Employee{Name: "Jan Kowalski", Account: "jkowalski"}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	hex := strings.ReplaceAll(jan, "-", "")
	first := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for i, inv := range []string{
			`{"local_accounts":{"jkowalski":{"enabled":true,"employee":"` + hex + `","password_required":false},"hand":{"enabled":true},` +
				`"msa":{"enabled":true,"source":"MicrosoftAccount","employee":"` + hex + `"}}}`,
			`{"local_accounts":{"jkowalski":{"enabled":false,"employee":"` + hex + `","source":"Local","password_required":true},"other":{"enabled":true,"employee":"` + strings.Repeat("c", 32) + `"}}}`,
		} {
			if _, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
			                           VALUES ($1, $2, $3, $3, $4, '{}', '{}')
			                           ON CONFLICT (computer_id) DO UPDATE SET first_at = $3, inventory = $4`,
				[]string{f.pc1, f.pc2}[i], f.acme, first, inv); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := records.AccountsOf(ctx, f.s, f.admin, f.acme, jan)
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if a := got[0]; a.ComputerName != "OFFICE-01" || a.Name != "jkowalski" || !a.Enabled || !a.NoPassword || !a.Since.Equal(first) {
		t.Errorf("the first: %+v", a)
	}
	if a := got[1]; a.ComputerName != "OFFICE-02" || a.Enabled || a.NoPassword {
		t.Errorf("the second: %+v", a)
	}
	if _, err := records.AccountsOf(ctx, f.s, f.person, f.acme, jan); err == nil {
		t.Error("a person who isn't an administrator sees them")
	}
}

// An employee marked as left with their leave's drafts (v1.3, 31b): only that field, from the joining to now, in the
// caller's transaction; marked on that date already, nothing changes; on another, refused; what they held goes back;
// an administrator's only.
func TestMarkLeft(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	jan, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, records.Employee{Name: "Jan Kowalski", Account: "jkowalski",
		Joined: day("2026-01-05"), PanelAccount: f.person}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := records.Save(ctx, f.s, f.admin, f.acme, records.Record{ComputerID: f.pc1, EmployeeID: jan}, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	mark := func(by, id, date string) error {
		return f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return records.MarkLeft(ctx, tx, by, f.acme, id, *day(date), now)
		})
	}
	for _, d := range []string{"2026-01-04", "2026-12-15"} {
		var bad *records.BadError
		if err := mark(f.admin, jan, d); !errors.As(err, &bad) || bad.Field != "left" {
			t.Fatalf("left on %s: %v", d, err)
		}
	}
	if err := mark(f.person, jan, "2026-12-14"); !errors.Is(err, records.ErrNotAdmin) {
		t.Fatalf("a person's: %v", err)
	}
	if err := mark(f.other_, jan, "2026-12-14"); !errors.Is(err, records.ErrNotMember) {
		t.Fatalf("another company's administrator: %v", err)
	}
	if err := mark(f.admin, "nope", "2026-12-14"); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("no such employee: %v", err)
	}
	// Their panel account no longer a member (as SSO's mapping removes it): only the date changes, still
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM memberships WHERE account_id = $1 AND company_id = $2`, f.person, f.acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := mark(f.admin, jan, "2026-12-13"); err != nil {
		t.Fatal(err)
	}
	e, _, err := records.EmployeeOf(ctx, f.s, f.admin, f.acme, jan)
	if err != nil || e.Left == nil || e.Left.Format("2006-01-02") != "2026-12-13" || e.Name != "Jan Kowalski" || e.PanelAccount != f.person {
		t.Fatalf("marked: %+v %v", e, err)
	}
	if r, _, _ := records.Of(ctx, f.s, f.admin, f.acme, rec, "", nil); r.EmployeeID != "" {
		t.Errorf("the computer still held: %+v", r)
	}
	if _, held, _ := records.EmployeeOf(ctx, f.s, f.admin, f.acme, jan); len(held) != 1 || held[0].Until == nil || !held[0].Until.Equal(now) {
		t.Errorf("Jan's holdings: %+v", held)
	}
	if err := mark(f.admin, jan, "2026-12-13"); err != nil {
		t.Fatalf("again on the date: %v", err)
	}
	if err := mark(f.admin, jan, "2026-12-14"); !errors.Is(err, records.ErrLeftOther) {
		t.Fatalf("on another date: %v", err)
	}
	if es := entries(t, f, "employee.set"); len(es) != 2 || !strings.Contains(es[1], `"left"`) {
		t.Errorf("employee.set entries: %v", es)
	}

	// The date of a leave not started yet changes; once a leave's draft waits or its job ran, it stays (however
	// saved: the panel's form, the API)
	e.Left, e.PanelAccount = day("2026-12-12"), "" // no longer a member: the employee's form saves no panel account
	if _, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, e, nil, now); err != nil {
		t.Fatalf("a leave not started: %v", err)
	}
	hex := strings.ReplaceAll(jan, "-", "")
	for _, q := range []string{
		`INSERT INTO drafts (company_id, type, body, created_by, once_key) VALUES ($1, 'job', '{}', $3, 'employee-leave:' || $2 || ':pc:jan')`,
		`DELETE FROM drafts WHERE company_id = $1 AND $2::text IS NOT NULL AND $3::uuid IS NOT NULL`,
		`INSERT INTO job_runs (company_id, job, computer_id, expires, script, item, employee)
		 SELECT $1, repeat('9', 32), (SELECT id FROM computers WHERE company_id = $1 LIMIT 1), now(), decode(repeat('00', 32), 'hex'), 'employee-leave', $2
		 WHERE $3::uuid IS NOT NULL`,
	} {
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, q, f.acme, hex, f.admin)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(q, "DELETE") {
			continue
		}
		for _, left := range []*time.Time{day("2026-12-11"), nil} {
			e.Left = left
			if _, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, e, nil, now); !errors.Is(err, records.ErrLeaveDated) {
				t.Fatalf("the date of a leave started (%.20s), to %v: %v", q, left, err)
			}
		}
	}
	e.Left, e.Notes = day("2026-12-12"), "the same date"
	if _, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, e, nil, now); err != nil {
		t.Fatalf("the same date: %v", err)
	}
}

// An employee's waiting drafts of employee-join and employee-adopt go as they leave (marked, or their date saved) or
// are removed, and their such jobs' runs not handed out end refused (v1.3, 31b-2); another employee's stay.
func TestDropJoins(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	ids := map[string]string{}
	for _, n := range []string{"Jan", "Ewa", "Ola", "Kai"} {
		id, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, records.Employee{Name: n, Joined: day("2026-01-05")}, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		ids[n] = id
	}
	hex := func(n string) string { return strings.ReplaceAll(ids[n], "-", "") }
	sql := func(q string, args ...any) {
		t.Helper()
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, q, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	waiting := func(n string) (drafts, runs int) {
		t.Helper()
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM drafts WHERE company_id = $1 AND once_key LIKE '%:' || $2 || ':%'),
			                                (SELECT count(*) FROM job_runs WHERE company_id = $1 AND employee = $2 AND status = 'waiting')`,
				f.acme, hex(n)).Scan(&drafts, &runs)
		}); err != nil {
			t.Fatal(err)
		}
		return
	}
	for i, n := range []string{"Jan", "Ewa", "Ola", "Kai"} {
		for j, item := range []string{"employee-join", "employee-adopt"} {
			sql(`INSERT INTO drafts (company_id, type, body, created_by, once_key) VALUES ($1, 'job', '{}', $2, $3)`,
				f.acme, f.admin, item+":"+hex(n)+":"+f.pc1+":x")
			sql(`INSERT INTO job_runs (company_id, job, computer_id, expires, script, item, employee)
			     VALUES ($1, $2, $3, now() + interval '1 hour', decode(repeat('00', 32), 'hex'), $4, $5)`,
				f.acme, strings.Repeat(string(rune('a'+i*2+j)), 32), f.pc1, item, hex(n))
		}
	}
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return records.MarkLeft(ctx, tx, f.admin, f.acme, ids["Jan"], *day("2026-12-14"), now)
	}); err != nil {
		t.Fatal(err)
	}
	e, _, _ := records.EmployeeOf(ctx, f.s, f.admin, f.acme, ids["Ewa"])
	e.Left = day("2026-12-13")
	if _, err := records.SaveEmployee(ctx, f.s, f.admin, f.acme, e, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := records.RemoveEmployee(ctx, f.s, f.admin, f.acme, ids["Ola"]); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"Jan", "Ewa", "Ola"} {
		if d, r := waiting(n); d != 0 || r != 0 {
			t.Errorf("%s's joins after their leave: %d drafts, %d runs", n, d, r)
		}
	}
	if d, r := waiting("Kai"); d != 2 || r != 2 {
		t.Errorf("another employee's: %d drafts, %d runs", d, r)
	}
}
