package web

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The hardware records in the panel (v1.3, requirement 35): an administrator adds a site, an employee and the record
// of a computer, which its page shows; an employee's Windows account can't be the state's administrator account; a
// person with "data" for the computer sees its record (the employee's name too) but no form, no other record, no
// employees; nobody but an administrator changes anything.
func TestRecordsPanel(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	personID := owner.idOf("person@example.com")
	pc, pc2 := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $3, '\x00', 'OFFICE-01'), ($2, $3, '\x00', 'OFFICE-02')`,
			pc, pc2, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		                        VALUES ($1, $2, now(), now(), $3, '{}', '{}')`, pc, acme,
			`{"system": {"serial": "PF3ABC12", "model": "ThinkPad T14"}, "last_user": "OFFICE-01\\anowak"}`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// A signed state naming both computers, with its administrator account
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	settings := verify.DefaultSettings()
	settings.AdminAccount = "wmadmin"
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: hex.EncodeToString(h[:]), Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: settings, Computers: []verify.Computer{{ID: pc, Name: "OFFICE-01", Groups: []string{"office"}}, {ID: pc2, Name: "OFFICE-02", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}

	c := "/c/" + acme
	owner.get(c + "/records")
	if !strings.Contains(owner.last, "Computers without a record") || !strings.Contains(owner.last, "/record?computer="+pc) {
		t.Fatalf("the records page: %.4000s", owner.last)
	}
	owner.get(c + "/sites")
	if code, _ := owner.post(c+"/sites", url.Values{"name": {"Kraków office"}}); code != http.StatusOK || !strings.Contains(owner.last, `value="Kraków office"`) {
		t.Fatalf("a site: %d %.3000s", code, owner.last)
	}
	site := regexp.MustCompile(`name="id" value="([0-9a-f-]{36})"`).FindStringSubmatch(owner.last)[1]

	// An employee: the state's administrator account refused as theirs
	owner.get(c + "/employee/new")
	if code, _ := owner.post(c+"/employee/new", url.Values{"name": {"Jan Kowalski"}, "account": {"WMADMIN"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "the Windows account (up to 20 letters") {
		t.Fatalf("the administrator account as an employee's: %d %.3000s", code, owner.last)
	}
	if code, _ := owner.post(c+"/employee/new", url.Values{"name": {"Jan Kowalski"}, "account": {"jkowalski"}, "site": {site},
		"joined": {"2026-01-05"}}); code != http.StatusOK || !strings.Contains(owner.last, "Saved.") {
		t.Fatalf("an employee: %d %.3000s", code, owner.last)
	}
	jan := regexp.MustCompile(`/employee/([0-9a-f-]{36})`).FindStringSubmatch(owner.last)[1]

	// The record of OFFICE-01, assigned to Jan: the inventory's serial number; the last user isn't Jan's account
	owner.get(c + "/record?computer=" + pc)
	if code, _ := owner.post(c+"/record", url.Values{"computer": {pc}, "employee": {jan}, "site": {site}, "asset_tag": {"IT-0042"},
		"warranty": {"2028-03-01"}, "purchased": {"bad"}}); code != http.StatusBadRequest || !strings.Contains(owner.last, "the purchase date") {
		t.Fatalf("a bad date: %d %.3000s", code, owner.last)
	}
	if code, _ := owner.post(c+"/record", url.Values{"computer": {pc}, "employee": {jan}, "site": {site}, "asset_tag": {"IT-0042"},
		"warranty": {"2028-03-01"}}); code != http.StatusOK || !strings.Contains(owner.last, "PF3ABC12") || !strings.Contains(owner.last, "Who had it") {
		t.Fatalf("the record: %d %.3000s", code, owner.last)
	}
	owner.get(c + "/records")
	for _, want := range []string{"OFFICE-01", "Jan Kowalski", "Kraków office", "IT-0042", "2028-03-01", "last signed in: OFFICE-01\\anowak"} {
		if !strings.Contains(owner.last, want) {
			t.Errorf("the records page lacks %q", want)
		}
	}
	owner.get(c + "/computer/" + pc)
	if !strings.Contains(owner.last, "Assigned to <strong>Jan Kowalski</strong>") || !strings.Contains(owner.last, "not the employee&#39;s Windows account") {
		t.Errorf("the computer's page: %.3000s", owner.last)
	}
	// The employee's Windows account on OFFICE-01, as its inventory tells it (v1.3, requirement 31): its password
	// still to set, on the employee's page; the computer's page shows its local accounts
	owner.get(c + "/employee/" + jan)
	if !strings.Contains(owner.last, "None the computers&#39; inventories tell") {
		t.Errorf("the employee's page without accounts: %.3000s", owner.last)
	}
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE inventories SET inventory = inventory || jsonb_build_object('local_accounts',
		                          jsonb_build_object('jkowalski', jsonb_build_object('enabled', true, 'password_required', false,
		                            'employee', replace($2::uuid::text, '-', ''))))
		                        WHERE computer_id = $1`, pc, jan)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get(c + "/employee/" + jan)
	if !strings.Contains(owner.last, "/computer/"+pc+`">OFFICE-01</a>: <code>jkowalski</code>`) || !strings.Contains(owner.last, "no password of their own yet, since") {
		t.Errorf("the employee's page: %.3000s", owner.last)
	}
	owner.get(c + "/computer/" + pc)
	if !strings.Contains(owner.last, "Local accounts") || !strings.Contains(owner.last, "jkowalski") {
		t.Errorf("the computer's local accounts: %.3000s", owner.last)
	}
	owner.get(c)
	if !strings.Contains(owner.last, "record.set") || !strings.Contains(owner.last, "employee.set") || strings.Contains(owner.last, "IT-0042") {
		t.Errorf("the audit log: what changed, not the values")
	}

	// A person with "data" for OFFICE-01: its record, read only; nothing else
	owner.get(c + "/member/" + personID)
	if code, _ := owner.post(c+"/member/"+personID, url.Values{"rights": {"data"}, "computers": {pc}}); code != http.StatusOK {
		t.Fatalf("the person's rights: %d", code)
	}
	person.get(c + "/records")
	if !strings.Contains(person.last, "OFFICE-01") || !strings.Contains(person.last, "Jan Kowalski") || strings.Contains(person.last, "/employees") ||
		strings.Contains(person.last, "Computers without a record") {
		t.Errorf("the person's records: %.3000s", person.last)
	}
	person.get(c + "/record?computer=" + pc)
	if !strings.Contains(person.last, "IT-0042") || strings.Contains(person.last, `name="asset_tag"`) {
		t.Errorf("the person's record: %.3000s", person.last)
	}
	for _, path := range []string{c + "/employees", c + "/employee/" + jan, c + "/sites"} {
		if code, _ := person.get(path); code != http.StatusForbidden {
			t.Errorf("a person's %s: %d", path, code)
		}
	}
	if code, _ := person.get(c + "/record?computer=" + pc2); code != http.StatusNotFound {
		t.Errorf("a record out of the person's units: %d", code)
	}
	person.get(c + "/records")
	if code, _ := person.post(c+"/record", url.Values{"computer": {pc2}}); code != http.StatusForbidden {
		t.Errorf("a person's record: %d", code)
	}
}

// The records and the employees as CSV (35b): downloaded in the panel's language; taken back with the columns named
// in any language, separated by a comma or a semicolon; a file with a row that can't be taken takes nothing and says
// which; a computer enrolled again takes the record of its serial number.
func TestRecordsCSV(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	pc := strings.Repeat("a1", 32)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-01')`, pc, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		                        VALUES ($1, $2, now(), now(), '{"system": {"serial": "PF3ABC12", "model": "ThinkPad T14"}}', '{}', '{}')`, pc, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	c := "/c/" + acme

	// No offer, no form to take one
	owner.get(c + "/records")
	if strings.Contains(owner.last, `name="record"`) {
		t.Fatalf("a take form without an offer: %.3000s", owner.last)
	}
	// Employees in Polish, separated by semicolons, with a spreadsheet's empty column and row
	owner.get(c + "/employees")
	file := "\ufeffImię i nazwisko;E-mail;Konto Windows;Lokalizacja;;\nJan Kowalski;jan@acme.example;jkowalski;Kraków;;\n;;;;;\nAnna Nowak;;anowak;Kraków;;\n"
	if code, _ := owner.postFile(c+"/employees/import", url.Values{}, "file", "employees.csv", []byte(file)); code != http.StatusOK ||
		!strings.Contains(owner.last, "Imported: 2 added, 0 changed, 0 the same; 1 sites added.") || !strings.Contains(owner.last, "Anna Nowak") {
		t.Fatalf("employees imported: %d %.3000s", code, owner.last)
	}

	// Records: OFFICE-01's by its serial, and a spare; a formula's quote taken off
	owner.get(c + "/records")
	file = "Serial number,Windows account,Warranty until,Asset tag,Notes\npf3abc12,jkowalski,2028-03-01,IT-1,'=1+1\nSPARE-9,,,,\n"
	if code, _ := owner.postFile(c+"/records/import", url.Values{}, "file", "records.csv", []byte(file)); code != http.StatusOK ||
		!strings.Contains(owner.last, "Imported: 2 added") {
		t.Fatalf("records imported: %d %.3000s", code, owner.last)
	}
	code, body := owner.get(c + "/records.csv")
	if code != http.StatusOK || !strings.HasPrefix(body, "\ufeffComputer,Serial number,Model,Employee,Windows account,Site,") ||
		!strings.Contains(body, "OFFICE-01,PF3ABC12,ThinkPad T14,Jan Kowalski,jkowalski,,IT-1,,,,2028-03-01,'=1+1") || !strings.Contains(body, ",SPARE-9,") {
		t.Fatalf("the records' file: %d %s", code, body)
	}
	// Downloaded and taken back: nothing changes
	owner.get(c + "/records")
	if code, _ := owner.postFile(c+"/records/import", url.Values{}, "file", "records.csv", []byte(body)); code != http.StatusOK ||
		!strings.Contains(owner.last, "Imported: 0 added, 0 changed, 2 the same") {
		t.Fatalf("the file taken back: %d %.3000s", code, owner.last)
	}

	// What can't be taken: an unknown column, a file without serial numbers, rows (nothing taken)
	for _, f := range []struct{ file, want string }{
		{"Serial number,Colour\nX1,red\n", "A column the panel doesn&#39;t know: Colour"},
		{"Asset tag\nIT-9\n", "no column of serial numbers"},
		{"Serial number,Warranty until,Windows account\nX1,soon,\nX2,,nobody\n", "Row 2: This isn&#39;t right: the warranty&#39;s end"},
	} {
		owner.get(c + "/records")
		if code, _ := owner.postFile(c+"/records/import", url.Values{}, "file", "r.csv", []byte(f.file)); code != http.StatusBadRequest ||
			!strings.Contains(owner.last, f.want) {
			t.Errorf("%q: %d %.3000s", f.file, code, owner.last)
		}
	}
	if !strings.Contains(owner.last, "Row 3: This isn&#39;t right: the employee") {
		t.Errorf("every row's error: %.3000s", owner.last)
	}

	// OFFICE-01 removed and enrolled again, with the empty record its enrollment makes (v1.4): it takes its record
	// back, its empty one gone; a third, its record not empty, is offered none
	pc2, pc3 := strings.Repeat("b2", 32), strings.Repeat("c3", 32)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM computers WHERE id = $1`, pc); err != nil {
			return err
		}
		for _, id := range []string{pc2, pc3} {
			if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-01')`, id, acme); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
			                           VALUES ($1, $2, now(), now(), '{"system": {"serial": "PF3ABC12"}}', '{}', '{}')`, id, acme); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO records (company_id, computer_id, serial, notes, set_at)
		                        VALUES ($1, $2, 'PF3ABC12', '', now()), ($1, $3, 'PF3ABC12', 'a note', now())`, acme, pc2, pc3)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get(c + "/records")
	m := regexp.MustCompile(`name="record" value="([0-9a-f-]{36})"><input type="hidden" name="computer" value="` + pc2 + `"`).FindStringSubmatch(owner.last)
	if m == nil || !strings.Contains(owner.last, "Take the record of serial number PF3ABC12") {
		t.Fatalf("no offer: %.4000s", owner.last)
	}
	if strings.Contains(owner.last, `name="computer" value="`+pc3+`"`) {
		t.Fatalf("a computer whose record isn't empty is offered one: %.4000s", owner.last)
	}
	// The file downloaded now, three records of one serial (two of computers named OFFICE-01), is taken back as it is
	code, body = owner.get(c + "/records.csv")
	owner.get(c + "/records")
	if code, _ := owner.postFile(c+"/records/import", url.Values{}, "file", "records.csv", []byte(body)); code != http.StatusOK ||
		!strings.Contains(owner.last, "Imported: 0 added, 0 changed, 4 the same") {
		t.Fatalf("the file taken back with a computer enrolled again: %d %.3000s", code, owner.last)
	}
	// The record without a computer edited in a file: the one without a computer, not the enrolled one's
	owner.get(c + "/records")
	if code, _ := owner.postFile(c+"/records/import", url.Values{}, "file", "r.csv", []byte("Serial number,Asset tag\nPF3ABC12,IT-1B\n")); code != http.StatusOK ||
		!strings.Contains(owner.last, "Imported: 0 added, 1 changed") {
		t.Fatalf("the orphan's row: %d %.3000s", code, owner.last)
	}
	// A fourth computer giving the same serial, its record empty: the record is offered to none (one may give
	// another's); removed, its empty record goes with it, and the offer is back
	pc4 := strings.Repeat("d4", 32)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-04')`, pc4, acme); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		                           VALUES ($1, $2, now(), now(), '{"system": {"serial": "PF3ABC12"}}', '{}', '{}')`, pc4, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO records (company_id, computer_id, serial, set_at) VALUES ($1, $2, 'PF3ABC12', now())`, acme, pc4)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get(c + "/records")
	if strings.Contains(owner.last, "Take the record of serial number") {
		t.Fatalf("a record two computers give the serial of is offered: %.4000s", owner.last)
	}
	owner.get(c)
	if code, _ := owner.post(c+"/computer-remove", url.Values{"computer": {pc4}}); code != http.StatusOK {
		t.Fatalf("the fourth removed: %d", code)
	}
	var serials int
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM records WHERE company_id = $1 AND serial = 'PF3ABC12'`, acme).Scan(&serials)
	}); err != nil || serials != 3 {
		t.Fatalf("the removed computer's empty record stays: %d %v", serials, err)
	}
	owner.get(c + "/records")
	if !strings.Contains(owner.last, `name="computer" value="`+pc2+`"`) {
		t.Fatalf("the offer back: %.4000s", owner.last)
	}
	owner.post(c+"/record/take", url.Values{"record": {m[1]}, "computer": {pc3}}) // refused: pc2 takes it below
	owner.get(c + "/records")
	if code, _ := owner.post(c+"/record/take", url.Values{"record": {m[1]}, "computer": {pc2}}); code != http.StatusOK || !strings.Contains(owner.last, "IT-1") {
		t.Fatalf("taken: %d %.3000s", code, owner.last)
	}
	var mine []string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM records WHERE computer_id = $1`, pc2)
		if err != nil {
			return err
		}
		mine, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	entries, _, err := audit.Read(ctx, e.panel.Store, store.System, audit.CompanyChain(acme))
	if err != nil {
		t.Fatal(err)
	}
	replaced, _ := entries[len(entries)-1].Entry.Details["replaced"].(string)
	var notes string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT notes FROM records WHERE computer_id = $1`, pc3).Scan(&notes)
	}); err != nil || notes != "a note" {
		t.Fatalf("the third's own record: %q %v", notes, err)
	}
	if len(mine) != 1 || mine[0] != m[1] || replaced == "" || replaced == m[1] {
		t.Fatalf("the computer's records %v, the empty one %q", mine, replaced)
	}
	// An enrolled computer's record removed: an empty one in its place
	var third string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM records WHERE computer_id = $1`, pc3).Scan(&third)
	}); err != nil {
		t.Fatal(err)
	}
	owner.get(c + "/record?id=" + third)
	if code, _ := owner.post(c+"/record/remove", url.Values{"id": {third}}); code != http.StatusOK {
		t.Fatalf("the third's record removed: %d", code)
	}
	var fresh, freshNotes string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text, notes FROM records WHERE computer_id = $1`, pc3).Scan(&fresh, &freshNotes)
	}); err != nil || fresh == third || freshNotes != "" {
		t.Fatalf("the third's new record: %q %q %v", fresh, freshNotes, err)
	}
	// Equipment not enrolled holding a BIOS password, the only copy: removed only when the administrator ticks that
	// it goes with it (v1.4, part 33c-2; decided 2026-12-19)
	var spare string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO records (company_id, serial, set_at) VALUES ($1, 'SN-BIOS', now()) RETURNING id::text`,
			acme).Scan(&spare); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO bios_passwords (record_id, company_id, pending_id, pending_at) VALUES ($1, $2, $3, now())`,
			spare, acme, strings.Repeat("ab", 16))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, b := owner.get(c + "/record?id=" + spare); !strings.Contains(b, `name="bios_password" value="remove" required`) {
		t.Fatalf("no warning: %s", b)
	}
	if _, b := owner.get(c + "/record?id=" + fresh); strings.Contains(b, `name="bios_password"`) {
		t.Fatal("a warning for an enrolled computer's record")
	}
	if code, _ := owner.post(c+"/record/remove", url.Values{"id": {spare}}); code != http.StatusConflict {
		t.Fatalf("removed unticked: %d", code)
	}
	owner.get(c + "/record?id=" + spare)
	if code, _ := owner.post(c+"/record/remove", url.Values{"id": {spare}, "bios_password": {"remove"}}); code != http.StatusOK {
		t.Fatalf("removed ticked: %d", code)
	}
	if entries, _, err := audit.Read(ctx, e.panel.Store, store.System, audit.CompanyChain(acme)); err != nil ||
		entries[len(entries)-1].Entry.Details["bios_password"] != "removed" {
		t.Fatalf("the removal's entry: %v", err)
	}
}

// Each language names the columns of a file differently from each other, so a file in it is read back.
func TestImportHeaders(t *testing.T) {
	for _, l := range languages {
		for _, h := range []map[string]string{recordHeaders, employeeHeaders} {
			seen := map[string]string{}
			for key, msg := range h {
				name := strings.ToLower(translate(l, msg))
				if other, ok := seen[name]; ok {
					t.Errorf("%s: %q names %s and %s", l, name, key, other)
				}
				seen[name] = key
				if got, ok := columnOf(h, name); !ok || got != key {
					t.Errorf("%s: %q read as %q", l, name, got)
				}
			}
		}
	}
}

// The billing pages (v1.3, requirement 36): a company's administrator sees its month with the computers counted and
// downloads them; a person doesn't; the owner of the server sees every company's counts, not the computers.
func TestBillingPages(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	pc := strings.Repeat("a1", 32)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-01')`, pc, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := computers.Contact(ctx, e.panel.Store, pc, "203.0.113.5", e.clock.now()); err != nil {
		t.Fatal(err)
	}
	month := e.clock.now().UTC().Format("2006-01")
	c := "/c/" + acme
	owner.get(c + "/billing")
	for _, want := range []string{"Billing: " + month, "Computers counted in " + month, "OFFICE-01", "1 computers, 0 jobs, 0 actions"} {
		if !strings.Contains(owner.last, want) {
			t.Errorf("the company's billing lacks %q", want)
		}
	}
	if code, body := owner.get(c + "/billing.csv?month=" + month); code != http.StatusOK || !strings.Contains(body, "OFFICE-01,"+pc) {
		t.Errorf("the company's file: %d %s", code, body)
	}
	if code, _ := person.get(c + "/billing"); code != http.StatusForbidden {
		t.Errorf("a person's billing: %d", code)
	}
	owner.get("/admin/billing")
	if !strings.Contains(owner.last, "<td>Acme</td><td>1</td>") || strings.Contains(owner.last, "OFFICE-01") {
		t.Errorf("the owner's billing: %.3000s", owner.last)
	}
	if code, body := owner.get("/admin/billing.csv?month=" + month); code != http.StatusOK || !strings.Contains(body, "Acme,1,0,0,0,0,0,") {
		t.Errorf("the owner's file: %d %s", code, body)
	}
	if code, body := owner.get("/admin/billing-computers.csv?month=" + month); code != http.StatusOK || !strings.Contains(body, "Acme,OFFICE-01,"+pc) {
		t.Errorf("the owner's computers: %d %s", code, body)
	}
	if code, _ := person.get("/admin/billing"); code != http.StatusNotFound {
		t.Errorf("a person's owner billing: %d", code)
	}
}
