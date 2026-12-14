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

// A leaver's computers, from their page (v1.3, 31b-3): each reset, or given to an employee who stays with the
// leaver's accounts there removed (employee-remove, before the join, together). Either only once the leave finished
// there with the profile copied, or with the administrator's word that it goes without a copy; never while the leave
// runs or waits to be signed there. No reset while an employee who stays has an account there, or a join for it waits.
func TestLeaverComputer(t *testing.T) {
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
	pc, pc2, pc3 := strings.Repeat("a1", 32), strings.Repeat("b2", 32), strings.Repeat("c3", 32)
	sql := func(q string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, q, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	sql(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $4, '\x00', 'OFFICE-01', $5),
	     ($2, $4, '\x00', 'OFFICE-02', $5), ($3, $4, '\x00', 'OFFICE-03', $5)`, pc, pc2, pc3, acme, verify.JobValuesLevel)
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: hex.EncodeToString(h[:]), Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pc, Name: "OFFICE-01"}, {ID: pc2, Name: "OFFICE-02"}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	c := "/c/" + acme
	employee := func(name, account string) string {
		t.Helper()
		owner.get(c + "/employee/new")
		owner.post(c+"/employee/new", url.Values{"name": {name}, "account": {account}, "joined": {"2026-01-05"}})
		return regexp.MustCompile(`/employee/([0-9a-f-]{36})`).FindStringSubmatch(owner.last)[1]
	}
	jan, ewa, ola := employee("Jan Kowalski", "jank"), employee("Ewa Nowak", "ewa"), employee("Ola Lis", "ola")
	hexOf := func(id string) string { return strings.ReplaceAll(id, "-", "") }
	inv := func(accounts map[string]string) string {
		m := map[string]any{}
		for name, emp := range accounts {
			m[name] = map[string]any{"enabled": false, "source": "Local", "employee": hexOf(emp)}
		}
		b, _ := json.Marshal(map[string]any{"local_accounts": m})
		return string(b)
	}
	sql(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
	     VALUES ($1, $4, now(), now(), $5, '{}', '{}'), ($2, $4, now(), now(), $6, '{}', '{}'), ($3, $4, now(), now(), $7, '{}', '{}')`,
		pc, pc2, pc3, acme, inv(map[string]string{"jank": jan, "jk2": jan}), inv(map[string]string{"jank": jan, "ewa": ewa}),
		inv(map[string]string{"jank": jan}))
	type jobDraft struct {
		Computers []string          `json:"computers"`
		Item      string            `json:"item"`
		Values    map[string]string `json:"values"`
	}
	drafts := func() ([]statements.Draft, []jobDraft) {
		t.Helper()
		ds, err := statements.Drafts(ctx, e.panel.Store, me, acme)
		if err != nil {
			t.Fatal(err)
		}
		var jobs []jobDraft
		for _, d := range ds {
			full, err := statements.DraftBody(ctx, e.panel.Store, me, acme, d.ID)
			if err != nil {
				t.Fatal(err)
			}
			var j jobDraft
			if err := json.Unmarshal(full.Body, &j); err != nil {
				t.Fatal(err)
			}
			jobs = append(jobs, j)
		}
		return ds, jobs
	}
	reset := func(computer string, nocopy bool) int {
		t.Helper()
		owner.get(c + "/employee/" + jan)
		v := url.Values{"computer": {computer}}
		if nocopy {
			v.Set("nocopy", "on")
		}
		code, _ := owner.post(c+"/employee/"+jan+"/reset", v)
		return code
	}
	refused := func(code int, want, what string) {
		t.Helper()
		if code != http.StatusBadRequest || !strings.Contains(owner.last, want) {
			t.Fatalf("%s: %d %.6000s", what, code, owner.last)
		}
	}

	// Jan hasn't left: no such part, a reset refused
	owner.get(c + "/employee/" + jan)
	if strings.Contains(owner.last, "This employee&#39;s computers") {
		t.Fatalf("a part for one who hasn't left: %.6000s", owner.last)
	}
	refused(reset(pc, true), "The employee hasn&#39;t left", "a reset for one who hasn't left")

	// The leave drafted (Jan marked as left): each computer busy, no reset
	if code, _ := owner.post(c+"/employees/leavers-share", url.Values{"share": {`\\nas\leavers`}}); code != http.StatusOK {
		t.Fatalf("the share: %d", code)
	}
	owner.get(c + "/employee/" + jan)
	today := e.clock.now().UTC().Format("2006-01-02")
	if code, _ := owner.post(c+"/employee/"+jan+"/leave", url.Values{"left": {today}}); code != http.StatusOK {
		t.Fatalf("the leave: %d %.3000s", code, owner.last)
	}
	if !strings.Contains(owner.last, "This employee&#39;s computers") || !strings.Contains(owner.last, "The leave still runs here") {
		t.Fatalf("the leaver's computers while the leave waits: %.6000s", owner.last)
	}
	refused(reset(pc, true), "The leave still runs on this computer", "a reset while the leave waits")

	// Its runs: OFFICE-01's both copied; OFFICE-02's failed; OFFICE-03 not in the state
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)
	for i, x := range []struct {
		pc, account string
		code        int
	}{{pc, "jank", 0}, {pc, "jk2", 0}, {pc2, "jank", 12}} {
		values, _ := json.Marshal(map[string]string{"employee": hexOf(jan), "account": x.account, "share": `\\nas\leavers`, "leave_date": today})
		sql(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, started_at, ended_at, exit_code, script, item, employee, job_values)
		     VALUES ($1, $2, $3, 'done', now() + interval '1 day', now(), now(), $4, '\x`+strings.Repeat("00", 32)+`', 'employee-leave', $5, $6)`,
			acme, strings.Repeat(string(rune('c'+i)), 32), x.pc, x.code, hexOf(jan), values)
	}
	owner.get(c + "/employee/" + jan)
	for _, want := range []string{"The leave finished here, the profile copied.", "The leave didn&#39;t finish here with a copy",
		"No reset: employees who stay have an account here: Ewa Nowak (ewa)", "OFFICE-03", `action="/c/` + acme + `/employee/` + jan + `/reset"`,
		`<option value="` + ewa + `">Ewa Nowak</option>`} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the leaver's computers lack %q: %.8000s", want, owner.last)
		}
	}
	if strings.Contains(owner.last, `<option value="`+jan+`">`) {
		t.Fatalf("the leaver to give to: %.8000s", owner.last)
	}

	// Refusals: OFFICE-02 not copied (without the word), others there (with it); OFFICE-03 not in the state; a
	// computer not Jan's; a person
	refused(reset(pc2, false), "confirm the profile goes without one", "a reset without a copy")
	refused(reset(pc2, true), "a reset would remove theirs too. Nothing was drafted. (Ewa Nowak (ewa))", "a reset with others there")
	refused(reset(pc3, true), "isn&#39;t in the newest state", "a reset of a computer not in the state")
	refused(reset(strings.Repeat("d4", 32), true), "The computer isn&#39;t one of this employee&#39;s", "a reset of another computer")
	person.get(c + "/employees")
	if code, _ := person.post(c+"/employee/"+jan+"/reset", url.Values{"computer": {pc}}); code != http.StatusForbidden {
		t.Fatalf("a person's reset: %d", code)
	}
	if ds, _ := drafts(); len(ds) != 0 {
		t.Fatalf("drafts after the refusals: %+v", ds)
	}

	// OFFICE-01 reset: the job drafted, no values; once
	if code := reset(pc, false); code != http.StatusOK || !strings.Contains(owner.last, "The reset is drafted") ||
		!strings.Contains(owner.last, "A reset of this computer waits, or runs.") {
		t.Fatalf("the reset: %d %.6000s", code, owner.last)
	}
	if ds, js := drafts(); len(ds) != 1 || js[0].Item != "reset" || len(js[0].Computers) != 1 || js[0].Computers[0] != pc || len(js[0].Values) != 0 {
		t.Fatalf("the reset's draft: %+v %+v", ds, js)
	}
	refused(reset(pc, false), "A reset of this computer waits, or runs, already", "a second reset")
	// A give meanwhile: refused (the reset would remove the account made); "Give to" not offered
	if !strings.Contains(owner.last, "A reset of this computer waits, or runs.") ||
		strings.Contains(owner.last, `giveto" class="row"><input type="hidden" name="computer" value="`+pc+`"`) {
		t.Fatalf("OFFICE-01 with a reset waiting: %.8000s", owner.last)
	}
	owner.get(c + "/employee/" + ola + "?give=" + pc)
	if code, _ := owner.post(c+"/employee/"+ola+"/give", url.Values{"computer": {pc}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "A reset of this computer waits, or runs: the account would go with it") {
		t.Fatalf("a give while a reset waits: %d %.6000s", code, owner.last)
	}
	// (signed, its run waiting: the same; past its expiry (the server's clock): not; the computer marked as being reset
	// with none pending: reset, neither a reset nor a give)
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)
	sql(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, script, item)
	     VALUES ($1, $2, $3, 'waiting', $4, '\x`+strings.Repeat("00", 32)+`', 'reset')`,
		acme, strings.Repeat("e", 32), pc, e.clock.now().Add(time.Hour))
	refused(reset(pc, false), "A reset of this computer waits, or runs, already", "a reset with one's run waiting")
	sql(`UPDATE job_runs SET expires = $2 WHERE job = $1`, strings.Repeat("e", 32), e.clock.now().Add(-time.Minute))
	resetForm := `employee/` + jan + `/reset" class="row"><input type="hidden" name="csrf" value="`
	offered := func(what string) {
		t.Helper()
		owner.get(c + "/employee/" + jan)
		if !strings.Contains(owner.last, resetForm) {
			t.Fatalf("no reset offered %s: %.8000s", what, owner.last)
		}
	}
	offered("with a reset's run expired")
	sql(`UPDATE computers SET reset_at = now() WHERE id = $1`, pc)
	refused(reset(pc, false), "This computer was reset: it comes back as a new one", "a reset of a computer reset")
	owner.get(c + "/employee/" + ola + "?give=" + pc)
	if code, _ := owner.post(c+"/employee/"+ola+"/give", url.Values{"computer": {pc}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "This computer was reset: it comes back as a new one, enrolled again, to give then") {
		t.Fatalf("a give of a computer reset: %d %.6000s", code, owner.last)
	}
	sql(`UPDATE computers SET reset_at = NULL WHERE id = $1`, pc)

	// A join for OFFICE-01 waiting (Ola given it): no reset
	owner.get(c + "/employee/" + ola + "?give=" + pc)
	if code, _ := owner.post(c+"/employee/"+ola+"/give", url.Values{"computer": {pc}}); code != http.StatusOK {
		t.Fatalf("Ola given OFFICE-01: %d %.3000s", code, owner.last)
	}
	refused(reset(pc, false), "An employee-join or employee-adopt for this computer waits", "a reset with a join waiting")
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)
	// (signed, its run not ended: the same; past its expiry: not; done: until the inventory shows the account, or a
	// day; failed: not)
	olaValues, _ := json.Marshal(map[string]string{"employee": hexOf(ola), "account": "ola"})
	sql(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, script, item, employee, job_values)
	     VALUES ($1, $2, $3, 'waiting', $5, '\x`+strings.Repeat("00", 32)+`', 'employee-join', $4, $6)`,
		acme, strings.Repeat("f", 32), pc, hexOf(ola), e.clock.now().Add(time.Hour), olaValues)
	refused(reset(pc, false), "An employee-join or employee-adopt for this computer waits", "a reset with a join's run waiting")
	sql(`UPDATE job_runs SET expires = $2 WHERE job = $1`, strings.Repeat("f", 32), e.clock.now().Add(-time.Minute))
	offered("with a join's run expired")
	sql(`UPDATE job_runs SET status = 'done', exit_code = 0, ended_at = now() WHERE job = $1`, strings.Repeat("f", 32))
	refused(reset(pc, false), "An employee-join or employee-adopt for this computer waits", "a reset with a join done, not inventoried")
	sql(`UPDATE inventories SET reported_at = now() + interval '1 minute' WHERE computer_id = $1`, pc)
	refused(reset(pc, false), "An employee-join or employee-adopt for this computer waits", "a reset with a join done, a newer inventory without it")
	sql(`UPDATE inventories SET inventory = jsonb_set(inventory, '{local_accounts,OLA}', $2::jsonb) WHERE computer_id = $1`,
		pc, `{"enabled": true, "source": "Local", "employee": "`+hexOf(ola)+`"}`)
	refused(reset(pc, false), "a reset would remove theirs too. Nothing was drafted. (Ola Lis (OLA))", "a reset with the join inventoried")
	sql(`UPDATE inventories SET inventory = inventory #- '{local_accounts,OLA}' WHERE computer_id = $1`, pc)
	sql(`UPDATE job_runs SET exit_code = 3 WHERE job = $1`, strings.Repeat("f", 32))
	offered("with a join failed")
	// An adoption drafted for the computer: the same; for another computer: not; its run waiting: the same
	sql(`INSERT INTO drafts (company_id, type, body, created_by, once_key) VALUES ($1, 'job', '{}', $2, $3)`,
		acme, me, "employee-adopt:"+hexOf(ola)+":"+pc2+":olas")
	offered("with an adoption drafted for another computer")
	sql(`INSERT INTO drafts (company_id, type, body, created_by, once_key) VALUES ($1, 'job', '{}', $2, $3)`,
		acme, me, "employee-adopt:"+hexOf(ola)+":"+pc+":olas")
	refused(reset(pc, false), "An employee-join or employee-adopt for this computer waits", "a reset with an adoption drafted")
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)
	sql(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, script, item, employee, job_values)
	     VALUES ($1, $2, $3, 'waiting', $5, '\x`+strings.Repeat("00", 32)+`', 'employee-adopt', $4, $6)`,
		acme, strings.Repeat("8", 32), pc, hexOf(ola), e.clock.now().Add(time.Hour), olaValues)
	refused(reset(pc, false), "An employee-join or employee-adopt for this computer waits", "a reset with an adoption's run waiting")
	sql(`DELETE FROM job_runs WHERE job = $1`, strings.Repeat("8", 32))

	// An adoption on a computer whose reset waits: refused
	sql(`INSERT INTO drafts (company_id, type, body, created_by, once_key) VALUES ($1, 'job', '{}', $2, $3)`,
		acme, me, "reset:"+pc)
	sql(`UPDATE inventories SET inventory = jsonb_set(inventory, '{local_accounts,olas}', '{"enabled": true, "source": "Local"}'::jsonb) WHERE computer_id = $1`, pc)
	owner.get(c + "/employee/" + ola)
	if code, _ := owner.post(c+"/employee/"+ola+"/adopt", url.Values{"account": {pc + ":olas"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "A reset of one of these computers waits or runs") {
		t.Fatalf("an adoption while a reset waits: %d %.6000s", code, owner.last)
	}
	sql(`UPDATE inventories SET inventory = inventory #- '{local_accounts,olas}' WHERE computer_id = $1`, pc)
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)

	// Kai, who left too, with an account on OFFICE-01: their leave waiting, no reset; failed, only with the word; the
	// give's removal of Jan's accounts unaffected
	kai := employee("Kai Nowak", "kai")
	sql(`UPDATE inventories SET inventory = jsonb_set(inventory, '{local_accounts,kai}', $2::jsonb) WHERE computer_id = $1`,
		pc, `{"enabled": false, "source": "Local", "employee": "`+hexOf(kai)+`"}`)
	owner.get(c + "/employee/" + kai)
	if code, _ := owner.post(c+"/employee/"+kai+"/leave", url.Values{"left": {today}}); code != http.StatusOK {
		t.Fatalf("Kai's leave: %d %.3000s", code, owner.last)
	}
	owner.get(c + "/employee/" + jan)
	if !strings.Contains(owner.last, "Others who left have accounts here too, which a reset removes as well: Kai Nowak (kai)") ||
		!strings.Contains(owner.last, "Their leave still runs here") {
		t.Fatalf("another leaver's leave waiting: %.8000s", owner.last)
	}
	refused(reset(pc, true), "The leave of others who left still runs on this computer", "a reset while another leaver's leave waits")
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)
	values, _ := json.Marshal(map[string]string{"employee": hexOf(kai), "account": "kai", "share": `\\nas\leavers`, "leave_date": today})
	sql(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, started_at, ended_at, exit_code, script, item, employee, job_values)
	     VALUES ($1, $2, $3, 'done', now() + interval '1 day', now(), now(), 3, '\x`+strings.Repeat("00", 32)+`', 'employee-leave', $4, $5)`,
		acme, strings.Repeat("9", 32), pc, hexOf(kai), values)
	owner.get(c + "/employee/" + jan)
	if !strings.Contains(owner.last, "Their leave didn&#39;t finish here with a copy of each profile.") ||
		!strings.Contains(owner.last, `<input type="checkbox" name="nocopy" required>`) {
		t.Fatalf("another leaver's copy failed: %.8000s", owner.last)
	}
	refused(reset(pc, false), "The leave of others who left didn&#39;t finish on this computer", "a reset without another leaver's copy")
	if code := reset(pc, true); code != http.StatusOK || !strings.Contains(owner.last, "The reset is drafted") {
		t.Fatalf("the reset with the word: %d %.6000s", code, owner.last)
	}
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)
	// (Kai's copied: no word asked)
	sql(`UPDATE job_runs SET exit_code = 0 WHERE job = $1`, strings.Repeat("9", 32))
	owner.get(c + "/employee/" + jan)
	if strings.Contains(owner.last, `name="nocopy" required`) || !strings.Contains(owner.last, resetForm) {
		t.Fatalf("another leaver's copy done: %.8000s", owner.last)
	}
	if code := reset(pc, false); code != http.StatusOK || !strings.Contains(owner.last, "The reset is drafted") {
		t.Fatalf("the reset, every copy done: %d %.6000s", code, owner.last)
	}
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)

	// OFFICE-01 given to Ewa from Jan's page: her give, from Jan, the removal checked (copied)
	owner.get(c + "/employee/" + jan + "/giveto?computer=" + pc + "&to=" + ewa)
	for _, want := range []string{"Give a computer", "From Jan Kowalski, who left", `name="from" value="` + jan + `"`, `name="remove" checked`,
		"<code>jank</code>, <code>jk2</code>"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("Ewa's give from Jan lacks %q: %.8000s", want, owner.last)
		}
	}
	give := func(id, computer string, remove, nocopy bool) int {
		t.Helper()
		owner.get(c + "/employee/" + id + "?give=" + computer + "&from=" + jan)
		v := url.Values{"computer": {computer}, "from": {jan}}
		if remove {
			v.Set("remove", "on")
		}
		if nocopy {
			v.Set("nocopy", "on")
		}
		code, _ := owner.post(c+"/employee/"+id+"/give", v)
		return code
	}
	if code := give(ewa, pc, true, false); code != http.StatusOK || !strings.Contains(owner.last, "drafts are made (3)") {
		t.Fatalf("OFFICE-01 given to Ewa: %d %.6000s", code, owner.last)
	}
	ds, js := drafts()
	if len(ds) != 3 || ds[0].Batch == "" || ds[1].Batch != ds[0].Batch || ds[2].Batch != ds[0].Batch {
		t.Fatalf("the give's drafts: %+v", ds)
	}
	for i, want := range []jobDraft{
		{Item: "employee-remove", Values: map[string]string{"employee": hexOf(jan), "account": "jank"}},
		{Item: "employee-remove", Values: map[string]string{"employee": hexOf(jan), "account": "jk2"}},
		{Item: "employee-join", Values: map[string]string{"employee": hexOf(ewa), "account": "ewa", "full_name": "Ewa Nowak", "min_length": "12"}},
	} {
		if js[i].Item != want.Item || !maps.Equal(js[i].Values, want.Values) || len(js[i].Computers) != 1 || js[i].Computers[0] != pc {
			t.Fatalf("the give's job %d: %+v", i, js[i])
		}
	}
	refused(give(ewa, pc, true, false), "or employee-remove of the leaver&#39;s accounts on it, waits", "a second give with the removal")
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)

	// OFFICE-02 (not copied) given to Ola: the removal unchecked, refused without the word, drafted with it; without
	// the removal, the join alone
	owner.get(c + "/employee/" + ola + "?give=" + pc2 + "&from=" + jan)
	if !strings.Contains(owner.last, `name="remove">`) || !strings.Contains(owner.last, `name="nocopy"`) {
		t.Fatalf("Ola's give of OFFICE-02 from Jan: %.8000s", owner.last)
	}
	refused(give(ola, pc2, true, false), "confirm the profile goes without one", "a removal without a copy")
	if code := give(ola, pc2, true, true); code != http.StatusOK || !strings.Contains(owner.last, "drafts are made (2)") {
		t.Fatalf("OFFICE-02 given to Ola, the profile without a copy: %d %.6000s", code, owner.last)
	}
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)
	if code := give(ola, pc2, false, false); code != http.StatusOK || !strings.Contains(owner.last, "drafts are made (1)") {
		t.Fatalf("OFFICE-02 given to Ola, no removal: %d %.6000s", code, owner.last)
	}
	if _, js := drafts(); len(js) != 1 || js[0].Item != "employee-join" {
		t.Fatalf("the join alone: %+v", js)
	}
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)

	// A removal named for one who hasn't left, or a computer not the leaver's: refused
	owner.get(c + "/employee/" + ola + "?give=" + pc)
	if code, _ := owner.post(c+"/employee/"+ola+"/give", url.Values{"computer": {pc}, "from": {ewa}, "remove": {"on"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "The employee hasn&#39;t left") {
		t.Fatalf("a removal for one who hasn't left: %d %.6000s", code, owner.last)
	}
	sql(`DELETE FROM inventories WHERE computer_id = $1`, pc2)
	owner.get(c + "/employee/" + ola + "?give=" + pc2)
	if code, _ := owner.post(c+"/employee/"+ola+"/give", url.Values{"computer": {pc2}, "from": {jan}, "remove": {"on"}, "nocopy": {"on"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "The computer isn&#39;t one of this employee&#39;s") {
		t.Fatalf("a removal on a computer not the leaver's: %d %.6000s", code, owner.last)
	}
	if ds, _ := drafts(); len(ds) != 0 {
		t.Fatalf("drafts after the refusals: %+v", ds)
	}
}
