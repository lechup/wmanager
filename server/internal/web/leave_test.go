package web

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// An employee leaving from their page (v1.3, 31b): the company's share for the leavers' profiles, checked as the
// leave's job checks it; the leave drafted on each computer and account of theirs, together, the employee marked as
// left in the same transaction; a second click drafts nothing more while the drafts wait; the share's secrets named
// when the state has both; the leave's runs shown by computer and account, linked to their job, and drafted again
// where they didn't finish with the leave's own date (its runs' when the employee isn't marked) and the company's
// share now; the date fixed from then on; refused for an agent too old for values, outside the joining to today,
// and to a person.
func TestEmployeeLeave(t *testing.T) {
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
	pc, pc2 := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	sql := func(q string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, q, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	sql(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $3, '\x00', 'OFFICE-01', $4), ($2, $3, '\x00', 'OFFICE-02', $4)`,
		pc, pc2, acme, verify.JobValuesLevel)
	sql(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
	     VALUES ($1, $3, now(), now(), '{}', '{}', '{}'), ($2, $3, now(), now(), '{}', '{}', '{}')`, pc, pc2, acme)
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	companyHex := hex.EncodeToString(h[:])
	state := func(serial int64, secrets []statements.Secret) {
		t.Helper()
		hashes := map[string]string{}
		for _, s := range secrets {
			hashes[s.Name] = verify.SecretHash(companyHex, s.Name, s.Salt, s.Value)
		}
		raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
			Company: companyHex, Admins: 1, Serial: serial, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
			Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pc, Name: "OFFICE-01", Groups: []string{"office"}},
				{ID: pc2, Name: "OFFICE-02", Groups: []string{"office"}}},
			Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: hashes})
		st, _ := anna.SignStatement(raw, softkey.Options{})
		if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", secrets); err != nil {
			t.Fatal(err)
		}
	}
	state(1, nil)
	c := "/c/" + acme
	today := e.clock.now().UTC().Format("2006-01-02")
	tomorrow := e.clock.now().UTC().AddDate(0, 0, 1).Format("2006-01-02")
	employee := func(name, account string) (string, string) {
		t.Helper()
		owner.get(c + "/employee/new")
		owner.post(c+"/employee/new", url.Values{"name": {name}, "account": {account}, "joined": {"2026-01-05"}})
		id := regexp.MustCompile(`/employee/([0-9a-f-]{36})`).FindStringSubmatch(owner.last)[1]
		return id, strings.ReplaceAll(id, "-", "")
	}
	accountOn := func(computer, name, emp string) {
		t.Helper()
		sql(`UPDATE inventories SET inventory = jsonb_set(CASE WHEN inventory ? 'local_accounts' THEN inventory ELSE inventory || '{"local_accounts": {}}' END,
		       ARRAY['local_accounts', $2::text], jsonb_build_object('enabled', true, 'password_required', true, 'employee', $3::text))
		     WHERE computer_id = $1`, computer, name, emp)
	}
	leftOn := func(id string) string {
		t.Helper()
		var d *time.Time
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT left_on FROM employees WHERE id = $1`, id).Scan(&d)
		}); err != nil {
			t.Fatal(err)
		}
		if d == nil {
			return ""
		}
		return d.Format("2006-01-02")
	}
	type jobDraft struct {
		Computers []string          `json:"computers"`
		Secrets   []string          `json:"secrets"`
		Item      string            `json:"item"`
		Values    map[string]string `json:"values"`
		ValidFor  int64             `json:"valid_for"`
		Limit     int64             `json:"limit"`
	}
	drafts := func() ([]statements.Draft, []jobDraft) {
		t.Helper()
		ds, err := statements.Drafts(ctx, e.panel.Store, me, acme)
		if err != nil {
			t.Fatal(err)
		}
		var out []jobDraft
		for _, d := range ds {
			full, err := statements.DraftBody(ctx, e.panel.Store, me, acme, d.ID)
			if err != nil {
				t.Fatal(err)
			}
			var j jobDraft
			if err := json.Unmarshal(full.Body, &j); err != nil {
				t.Fatal(err)
			}
			out = append(out, j)
		}
		return ds, out
	}
	leave := func(id, date string) int {
		t.Helper()
		owner.get(c + "/employee/" + id)
		code, _ := owner.post(c+"/employee/"+id+"/leave", url.Values{"left": {date}})
		return code
	}

	// Ewa, without an account: only marked as left
	ewa, _ := employee("Ewa Nowak", "enowak")
	owner.get(c + "/employee/" + ewa)
	if !strings.Contains(owner.last, "only marked as left") || !strings.Contains(owner.last, "Mark as left") {
		t.Fatalf("an employee without accounts: %.4000s", owner.last)
	}
	if code := leave(ewa, today); code != http.StatusOK || !strings.Contains(owner.last, "Marked as left.") || leftOn(ewa) != today {
		t.Fatalf("marked as left: %d %s", code, leftOn(ewa))
	}

	// Ola, on OFFICE-02, without a share: her leave's job copies nothing, names no secret
	ola, olaEmp := employee("Ola Lis", "olis")
	accountOn(pc2, "olis", olaEmp)
	owner.get(c + "/employee/" + ola)
	if !strings.Contains(owner.last, "Prepare the leave on the computers (1)") || !strings.Contains(owner.last, "No share for the leavers") {
		t.Fatalf("Ola's leave: %.5000s", owner.last)
	}
	if code := leave(ola, today); code != http.StatusOK || !strings.Contains(owner.last, "drafted (1)") || leftOn(ola) != today {
		t.Fatalf("Ola's leave: %d %.3000s", code, owner.last)
	}
	ds, js := drafts()
	if len(ds) != 1 || ds[0].Batch != "" || js[0].Values["share"] != "" || len(js[0].Secrets) != 0 || js[0].Values["account"] != "olis" {
		t.Fatalf("Ola's draft: %+v %+v", ds, js)
	}
	// A second click while it waits: nothing more drafted; it shows as waiting
	if code := leave(ola, today); code != http.StatusOK || !strings.Contains(owner.last, "drafted, waiting for wmanager-sign") ||
		!strings.Contains(owner.last, "wait to be signed (1)") || strings.Contains(owner.last, "Prepare the leave") ||
		strings.Contains(owner.last, "Marked as left.") || strings.Contains(owner.last, "drafted (") {
		t.Fatalf("a second click: %d %.5000s", code, owner.last)
	}
	if ds, _ := drafts(); len(ds) != 1 {
		t.Fatalf("a second click drafted more: %d", len(ds))
	}
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)

	// The share: checked as the job checks it; kept, in the audit log
	owner.get(c + "/employees")
	for _, bad := range []string{`nas\leavers`, `\\nas\leavers\..\x`, `\\nas\a:b`, "\\\\nas\\a\u2028b", "\\\\nas\\a\u3164b"} {
		if code, _ := owner.post(c+"/employees/leavers-share", url.Values{"share": {bad}}); code != http.StatusBadRequest ||
			!strings.Contains(owner.last, "up to 7 folders") {
			t.Fatalf("the share %q: %d %.3000s", bad, code, owner.last)
		}
	}
	if code, _ := owner.post(c+"/employees/leavers-share", url.Values{"share": {` \\nas\leavers `}}); code != http.StatusOK ||
		!strings.Contains(owner.last, `value="\\nas\leavers"`) {
		t.Fatalf("the share: %d %.3000s", code, owner.last)
	}
	owner.get(c)
	if !strings.Contains(owner.last, "company.leavers_share") {
		t.Errorf("the share's change not in the audit log")
	}
	if code, _ := person.get(c + "/employees"); code != http.StatusForbidden {
		t.Errorf("a person's employees page: %d", code)
	}

	// Jan: two accounts on OFFICE-01 (made, then one adopted), another on OFFICE-02; the state with only one of the
	// share's secrets: the copy as the computer itself, said
	jan, emp := employee("Jan Kowalski", "jkowalski")
	accountOn(pc, "jkowalski", emp)
	accountOn(pc, "jk-old", emp)
	accountOn(pc2, "Jan K", emp)
	salt := make([]byte, verify.SecretSaltSize)
	state(2, []statements.Secret{{Name: "LeaversShareUser", Salt: salt, Value: []byte(`NAS\leavers`)}})
	owner.get(c + "/employee/" + jan)
	for _, want := range []string{"Prepare the leave on the computers (3)", `copied to \\nas\leavers`, "only one of the secrets", "not started"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("Jan's leave lacks %q: %.5000s", want, owner.last)
		}
	}
	state(3, []statements.Secret{{Name: "LeaversShareUser", Salt: salt, Value: []byte(`NAS\leavers`)},
		{Name: "LeaversSharePassword", Salt: salt, Value: []byte("pw")}})

	// Refused: outside the joining to today, to a person, for an agent too old
	for _, d := range []string{"2025-12-31", tomorrow} {
		if code := leave(jan, d); code != http.StatusBadRequest || !strings.Contains(owner.last, "from the joining to today") || leftOn(jan) != "" {
			t.Fatalf("a leave on %s: %d %.3000s", d, code, owner.last)
		}
	}
	if code, _ := person.post(c+"/employee/"+jan+"/leave", url.Values{"left": {today}}); code != http.StatusForbidden {
		t.Fatalf("a person's leave: %d", code)
	}
	sql(`UPDATE computers SET state_level = 3 WHERE id = $1`, pc2)
	if code := leave(jan, today); code != http.StatusBadRequest || !strings.Contains(owner.last, "OFFICE-02") || leftOn(jan) != "" {
		t.Fatalf("a leave for an old agent: %d %.3000s", code, owner.last)
	}
	sql(`UPDATE computers SET state_level = $2 WHERE id = $1`, pc2, verify.JobValuesLevel)
	if ds, _ := drafts(); len(ds) != 0 {
		t.Fatalf("drafts after the refusals: %d", len(ds))
	}

	// The leave: one job for each computer and account, together, with both secrets; marked as left
	if code := leave(jan, today); code != http.StatusOK || !strings.Contains(owner.last, "drafted (3)") ||
		!strings.Contains(owner.last, "wmanager-sign sign Acme") || leftOn(jan) != today {
		t.Fatalf("the leave: %d %s %.3000s", code, leftOn(jan), owner.last)
	}
	ds, js = drafts()
	if len(ds) != 3 || ds[0].Batch == "" || ds[1].Batch != ds[0].Batch || ds[2].Batch != ds[0].Batch {
		t.Fatalf("the leave's drafts: %+v", ds)
	}
	for i, x := range [][2]string{{pc, "jk-old"}, {pc, "jkowalski"}, {pc2, "Jan K"}} {
		j := js[i]
		want := map[string]string{"employee": emp, "account": x[1], "share": `\\nas\leavers`, "leave_date": today}
		if len(j.Computers) != 1 || j.Computers[0] != x[0] || j.Item != "employee-leave" || !maps.Equal(j.Values, want) ||
			len(j.Secrets) != 2 || j.ValidFor != 86400 || j.Limit != 86400 {
			t.Fatalf("the leave's job on %s: %+v", x[1], j)
		}
	}
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)

	// Its runs, by account: jk-old's copy failed, jkowalski's done, Jan K's waits; the share changed meanwhile.
	// Drafted again for jk-old only, with the leave's date and the share now
	if code, _ := owner.post(c+"/employees/leavers-share", url.Values{"share": {`\\nas2\other`}}); code != http.StatusOK {
		t.Fatalf("the share changed: %d", code)
	}
	for i, x := range []struct {
		pc, account, status string
		code                *int
	}{{pc, "jk-old", "done", new(12)}, {pc, "jkowalski", "done", new(0)}, {pc2, "Jan K", "waiting", nil}} {
		values, _ := json.Marshal(map[string]string{"employee": emp, "account": x.account, "share": `\\nas\leavers`, "leave_date": today})
		sql(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, started_at, ended_at, exit_code, script, item, employee, job_values)
		     VALUES ($1, $2, $3, $4, now() + interval '1 day', now(), now(), $5, '\x`+strings.Repeat("00", 32)+`', 'employee-leave', $6, $7)`,
			acme, strings.Repeat(string(rune('c'+i)), 32), x.pc, x.status, x.code, emp, values)
	}
	owner.get(c + "/employee/" + jan)
	for _, want := range []string{"exit code 12", "exit code 0", "finished", "/jobs/" + strings.Repeat("c", 32), "waiting",
		"Prepare the leave again on the computers it didn&#39;t end on (1)", `name="left" value="` + today + `" max="` + today + `" required readonly`,
		`copied to \\nas2\other`} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the leave's runs lack %q: %.6000s", want, owner.last)
		}
	}
	if code := leave(jan, "2026-01-06"); code != http.StatusOK || !strings.Contains(owner.last, "drafted (1)") {
		t.Fatalf("the leave again: %d %.3000s", code, owner.last)
	}
	ds, js = drafts()
	if len(ds) != 1 || ds[0].Batch != "" || js[0].Computers[0] != pc || js[0].Values["account"] != "jk-old" ||
		js[0].Values["leave_date"] != today || js[0].Values["share"] != `\\nas2\other` {
		t.Fatalf("the leave again: %+v %+v", ds, js)
	}
	// The run's link is a page of the panel's (the job's; this one has no signed job), not an unknown address
	if _, _ = owner.get(c + "/jobs/" + strings.Repeat("c", 32)); strings.HasPrefix(owner.last, "404 page not found") || !strings.Contains(owner.last, "<html") {
		t.Fatalf("the run's link: %.2000s", owner.last)
	}
	if _, _ = owner.get(c + "/job/" + strings.Repeat("c", 32)); !strings.HasPrefix(owner.last, "404 page not found") {
		t.Fatalf("an unknown address answers as a page: %.300s", owner.last)
	}

	// The leave's date stays: the employee's form refuses another, the date shown as it stays
	owner.get(c + "/employee/" + jan)
	if code, _ := owner.post(c+"/employee/"+jan, url.Values{"name": {"Jan Kowalski"}, "account": {"jkowalski"}, "joined": {"2026-01-05"},
		"left": {"2026-02-01"}}); code != http.StatusBadRequest || !strings.Contains(owner.last, "stays once its jobs are drafted") ||
		leftOn(jan) != today || strings.Contains(owner.last, "2026-02-01") {
		t.Fatalf("another leave date: %d %s %.3000s", code, leftOn(jan), owner.last)
	}

	// Piotr's leave ran as a job of its own before (on 2026-02-01, not finished), the employee not marked: the
	// leave takes its runs' date, whatever the form's
	piotr, piotrEmp := employee("Piotr Wo", "pwo")
	accountOn(pc2, "pwo", piotrEmp)
	values, _ := json.Marshal(map[string]string{"employee": piotrEmp, "account": "pwo", "share": "", "leave_date": "2026-02-01"})
	sql(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, script, item, employee, job_values, reason)
	     VALUES ($1, $2, $3, 'failed', now() + interval '1 day', '\x`+strings.Repeat("00", 32)+`', 'employee-leave', $4, $5, 'x')`,
		acme, strings.Repeat("f", 32), pc2, piotrEmp, values)
	owner.get(c + "/employee/" + piotr)
	if !strings.Contains(owner.last, `name="left" value="2026-02-01"`) {
		t.Fatalf("Piotr's leave's date: %.5000s", owner.last)
	}
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)
	if code := leave(piotr, today); code != http.StatusOK || leftOn(piotr) != "2026-02-01" {
		t.Fatalf("Piotr's leave: %d %s %.3000s", code, leftOn(piotr), owner.last)
	}
	if _, js := drafts(); len(js) != 1 || js[0].Values["leave_date"] != "2026-02-01" || js[0].Values["share"] != `\\nas2\other` {
		t.Fatalf("Piotr's leave's job: %+v", js)
	}
}
