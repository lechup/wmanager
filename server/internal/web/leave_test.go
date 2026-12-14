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

// An employee leaving from their page (v1.3, 31b): the company's share for the leavers' profiles, checked by
// employee-leave's rule; the leave drafted on each computer with the employee's account, together, and the employee
// marked as left; the leave's runs shown by computer, and drafted again, to the same date's folders, where it didn't
// end; refused for an agent too old for values, before the joining, and to a person.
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
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: hex.EncodeToString(h[:]), Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pc, Name: "OFFICE-01", Groups: []string{"office"}},
			{ID: pc2, Name: "OFFICE-02", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	c := "/c/" + acme
	today := e.clock.now().UTC().Format("2006-01-02")
	tomorrow := e.clock.now().UTC().AddDate(0, 0, 1).Format("2006-01-02")
	owner.get(c + "/employee/new")
	owner.post(c+"/employee/new", url.Values{"name": {"Jan Kowalski"}, "account": {"jkowalski"}, "joined": {"2026-01-05"}})
	jan := regexp.MustCompile(`/employee/([0-9a-f-]{36})`).FindStringSubmatch(owner.last)[1]
	emp := strings.ReplaceAll(jan, "-", "")

	// Without an account of theirs: only marked as left
	owner.get(c + "/employee/" + jan)
	if !strings.Contains(owner.last, "Leaving") || !strings.Contains(owner.last, "only marked as left") || !strings.Contains(owner.last, "Mark as left") {
		t.Fatalf("an employee without accounts: %.4000s", owner.last)
	}
	// Their accounts on both computers (another name on the second, as adopted)
	for _, x := range [][2]string{{pc, "jkowalski"}, {pc2, "Jan K"}} {
		sql(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		     VALUES ($1, $2, now(), now(), jsonb_build_object('local_accounts', jsonb_build_object($3::text, jsonb_build_object('enabled', true,
		       'password_required', true, 'employee', $4::text))), '{}', '{}')`, x[0], acme, x[1], emp)
	}
	owner.get(c + "/employee/" + jan)
	for _, want := range []string{"Prepare the leave on the computers (2)", "No share for the leavers", "not started"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the leave's form lacks %q: %.5000s", want, owner.last)
		}
	}

	// The share: checked by the item's rule; kept, in the audit log
	owner.get(c + "/employees")
	for _, bad := range []string{`nas\leavers`, `\\nas\leavers\..\x`, `\\nas\a:b`} {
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
	owner.get(c + "/employee/" + jan)
	if !strings.Contains(owner.last, `copied to \\nas\leavers`) || !strings.Contains(owner.last, "connecting as the computer itself") {
		t.Fatalf("the leave with a share: %.5000s", owner.last)
	}

	// Refused: before the joining, to a person, for an agent too old
	if code, _ := owner.post(c+"/employee/"+jan+"/leave", url.Values{"left": {"2025-12-31"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "from the joining to today") {
		t.Fatalf("a leave before the joining: %d %.3000s", code, owner.last)
	}
	if code, _ := owner.post(c+"/employee/"+jan+"/leave", url.Values{"left": {tomorrow}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "from the joining to today") {
		t.Fatalf("a leave tomorrow: %d %.3000s", code, owner.last)
	}
	if code, _ := person.post(c+"/employee/"+jan+"/leave", url.Values{"left": {today}}); code != http.StatusForbidden {
		t.Fatalf("a person's leave: %d", code)
	}
	sql(`UPDATE computers SET state_level = 3 WHERE id = $1`, pc2)
	owner.get(c + "/employee/" + jan)
	if code, _ := owner.post(c+"/employee/"+jan+"/leave", url.Values{"left": {today}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "OFFICE-02") {
		t.Fatalf("a leave for an old agent: %d %.3000s", code, owner.last)
	}
	sql(`UPDATE computers SET state_level = $2 WHERE id = $1`, pc2, verify.JobValuesLevel)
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
	if ds, _ := drafts(); len(ds) != 0 {
		t.Fatalf("drafts after the refusals: %d", len(ds))
	}

	// The leave: one job for each computer, together; the employee marked as left
	owner.get(c + "/employee/" + jan)
	if code, _ := owner.post(c+"/employee/"+jan+"/leave", url.Values{"left": {today}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "drafted (2)") || !strings.Contains(owner.last, "wmanager-sign sign Acme") {
		t.Fatalf("the leave: %d %.3000s", code, owner.last)
	}
	ds, js := drafts()
	if len(ds) != 2 || ds[0].Batch == "" || ds[1].Batch != ds[0].Batch {
		t.Fatalf("the leave's drafts: %+v", ds)
	}
	for i, x := range [][2]string{{pc, "jkowalski"}, {pc2, "Jan K"}} {
		j := js[i]
		want := map[string]string{"employee": emp, "account": x[1], "share": `\\nas\leavers`, "leave_date": today}
		if len(j.Computers) != 1 || j.Computers[0] != x[0] || j.Item != "employee-leave" || !maps.Equal(j.Values, want) ||
			len(j.Secrets) != 0 || j.ValidFor != 86400 || j.Limit != 86400 {
			t.Fatalf("the leave's job on %s: %+v", x[1], j)
		}
	}
	owner.get(c + "/employees")
	if !strings.Contains(owner.last, "left on "+today) && !strings.Contains(owner.last, today) {
		t.Fatalf("not marked as left: %.3000s", owner.last)
	}

	// Its runs: done on OFFICE-01, the copy failed on OFFICE-02; drafted again there only, the date kept
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)
	for _, x := range []struct {
		pc, job string
		code    int
	}{{pc, strings.Repeat("c3", 16), 0}, {pc2, strings.Repeat("d4", 16), 12}} {
		sql(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, started_at, ended_at, exit_code, script, item, employee)
		     VALUES ($1, $2, $3, 'done', now() + interval '1 day', now(), now(), $4, '\x`+strings.Repeat("00", 32)+`', 'employee-leave', $5)`,
			acme, x.job, x.pc, x.code, emp)
	}
	owner.get(c + "/employee/" + jan)
	for _, want := range []string{"exit code 0", "finished", "exit code 12", "(1)", `value="` + today + `"`, "readonly"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the leave's runs lack %q: %.5000s", want, owner.last)
		}
	}
	if code, _ := owner.post(c+"/employee/"+jan+"/leave", url.Values{"left": {"2026-01-06"}}); code != http.StatusOK || !strings.Contains(owner.last, "drafted (1)") {
		t.Fatalf("the leave again: %d %.3000s", code, owner.last)
	}
	ds, js = drafts()
	if len(ds) != 1 || ds[0].Batch != "" || js[0].Computers[0] != pc2 || js[0].Values["leave_date"] != today || js[0].Values["account"] != "Jan K" {
		t.Fatalf("the leave again: %+v %+v", ds, js)
	}
}
