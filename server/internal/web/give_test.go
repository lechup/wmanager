package web

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// A computer given to an employee from their page (v1.3, 31b-2): employee-join drafted for it; the computer's groups
// set as chosen, a change drafted as the next state together with the job (refused while the next state has other
// changes not signed yet); the record's holder as the box says (checked when the computer is free); one join's draft
// waiting at a time. An account adopted: employee-adopt for each account checked, together, of those the inventories
// list as adoptable (not one Windows makes, not the state's administrator account, not marked, local). Refused to one
// who left, to a person, for an agent too old, for a computer not in the state.
func TestEmployeeGive(t *testing.T) {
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
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { return tx.QueryRow(ctx, q, args...).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	sql(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $4, '\x00', 'OFFICE-01', $5),
	     ($2, $4, '\x00', 'OFFICE-02', $5), ($3, $4, '\x00', 'OFFICE-03', $5)`, pc, pc2, pc3, acme, verify.JobValuesLevel)
	sql(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
	     VALUES ($1, $2, now(), now(), '{"local_accounts": {"pc3user": {"enabled": true, "source": "Local"}}}', '{}', '{}')`, pc3, acme)
	sql(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
	     VALUES ($1, $3, now(), now(), $4, '{}', '{}'), ($2, $3, now(), now(), $5, '{}', '{}')`, pc, pc2, acme,
		`{"local_accounts": {"jan.k": {"enabled": true, "source": "Local", "builtin": false},
		                     "Administrator": {"enabled": false, "source": "Local", "builtin": true},
		                     "wmadmin": {"enabled": true, "source": "Local", "admin": true},
		                     "olis": {"enabled": true, "source": "Local", "employee": "`+strings.Repeat("0", 32)+`"},
		                     "msa": {"enabled": true, "source": "MicrosoftAccount"}}}`,
		`{"local_accounts": {"JKowalski": {"enabled": true, "source": "Local", "password_required": false}}}`)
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
		Settings: settings, Computers: []verify.Computer{{ID: pc, Name: "OFFICE-01", Groups: []string{"office"}},
			{ID: pc2, Name: "OFFICE-02", Groups: []string{"sales"}}}, Default: []string{"all"},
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
	type jobDraft struct {
		Computers []string          `json:"computers"`
		Item      string            `json:"item"`
		Values    map[string]string `json:"values"`
		ValidFor  int64             `json:"valid_for"`
		Limit     int64             `json:"limit"`
		RunAs     string            `json:"run_as"`
	}
	drafts := func() ([]statements.Draft, []jobDraft, *verify.StateDraft) {
		t.Helper()
		ds, err := statements.Drafts(ctx, e.panel.Store, me, acme)
		if err != nil {
			t.Fatal(err)
		}
		var jobs []jobDraft
		var state *verify.StateDraft
		for _, d := range ds {
			full, err := statements.DraftBody(ctx, e.panel.Store, me, acme, d.ID)
			if err != nil {
				t.Fatal(err)
			}
			if d.Type == verify.TypeState {
				state = new(verify.StateDraft)
				if err := json.Unmarshal(full.Body, state); err != nil {
					t.Fatal(err)
				}
				continue
			}
			var j jobDraft
			if err := json.Unmarshal(full.Body, &j); err != nil {
				t.Fatal(err)
			}
			jobs = append(jobs, j)
		}
		return ds, jobs, state
	}
	give := func(id, computer string, holder bool, groups ...string) int {
		t.Helper()
		owner.get(c + "/employee/" + id + "?give=" + computer)
		v := url.Values{"computer": {computer}, "groups": groups}
		if holder {
			v.Set("holder", "on")
		}
		code, _ := owner.post(c+"/employee/"+id+"/give", v)
		return code
	}
	holder := func(computer string) string {
		t.Helper()
		var id *string
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			err := tx.QueryRow(ctx, `SELECT employee_id::text FROM records WHERE computer_id = $1`, computer).Scan(&id)
			if err == pgx.ErrNoRows {
				return nil
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if id == nil {
			return ""
		}
		return *id
	}

	// Jan: the computers to choose; OFFICE-01 chosen: its group checked, the holder's box checked (free)
	jan := employee("Jan Kowalski", "jkowalski")
	emp := strings.ReplaceAll(jan, "-", "")
	owner.get(c + "/employee/" + jan)
	for _, want := range []string{"Give a computer", `<option value="` + pc + `"`, "OFFICE-02", "Adopt an account"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("Jan's page lacks %q: %.6000s", want, owner.last)
		}
	}
	owner.get(c + "/employee/" + jan + "?give=" + pc)
	for _, want := range []string{`value="office" checked>`, `value="sales">`, `value="all" checked disabled>`, `name="holder" checked`,
		"makes the account jkowalski"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("OFFICE-01 chosen lacks %q: %.6000s", want, owner.last)
		}
	}

	// Its groups as they are: employee-join alone, the record's holder Jan
	if code := give(jan, pc, true, "office"); code != http.StatusOK || !strings.Contains(owner.last, "The drafts are made (1)") {
		t.Fatalf("OFFICE-01 given: %d %.3000s", code, owner.last)
	}
	ds, jobs, state := drafts()
	want := map[string]string{"employee": emp, "account": "jkowalski", "full_name": "Jan Kowalski", "min_length": "12"}
	if len(ds) != 1 || state != nil || jobs[0].Item != "employee-join" || !maps.Equal(jobs[0].Values, want) ||
		!slices.Equal(jobs[0].Computers, []string{pc}) || jobs[0].ValidFor != 7200 || jobs[0].Limit != 600 || jobs[0].RunAs != "system" {
		t.Fatalf("OFFICE-01's drafts: %+v %+v %+v", ds, jobs, state)
	}
	if holder(pc) != jan {
		t.Fatalf("OFFICE-01's holder: %q", holder(pc))
	}
	owner.get(c + "/employee/" + jan)
	if !strings.Contains(owner.last, "employee-join waits for wmanager-sign on: OFFICE-01") {
		t.Fatalf("the join waiting: %.6000s", owner.last)
	}
	// Again while it waits: nothing more
	if code := give(jan, pc, true, "office"); code != http.StatusBadRequest || !strings.Contains(owner.last, "waits to be signed already") {
		t.Fatalf("OFFICE-01 given again: %d %.3000s", code, owner.last)
	}
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)

	// Another group (a default one given too, aside): the next state with them, first in the batch, sent from the
	// next state, made from the newest state as signed (no maintenance added)
	if code := give(jan, pc, true, "sales", "office", "all"); code != http.StatusOK || !strings.Contains(owner.last, "The drafts are made (2)") {
		t.Fatalf("OFFICE-01 given with sales: %d %.3000s", code, owner.last)
	}
	ds, jobs, state = drafts()
	if len(ds) != 2 || ds[0].Type != verify.TypeState || ds[0].Batch == "" || ds[1].Batch != ds[0].Batch || len(jobs) != 1 || state == nil {
		t.Fatalf("the batch: %+v", ds)
	}
	if i := slices.IndexFunc(state.Computers, func(x verify.Computer) bool { return x.ID == pc }); i < 0 ||
		!slices.Equal(state.Computers[i].Groups, []string{"office", "sales"}) || state.Settings.AdminAccount != "wmadmin" ||
		state.Maintenance != nil || !slices.Equal(state.Default, []string{"all"}) {
		t.Fatalf("the state's draft: %+v %+v", state.Computers, state.Maintenance)
	}
	if n := count(`SELECT count(*) FROM drafts WHERE company_id = $1 AND type = 'state' AND from_next`, acme); n != 1 {
		t.Fatalf("the state's draft from the next state: %d", n)
	}
	if n := count(`SELECT count(*) FROM next_states WHERE company_id = $1`, acme); n != 1 {
		t.Fatalf("the next state kept: %d", n)
	}
	owner.get(c)
	if !strings.Contains(owner.last, "state.sent") {
		t.Errorf("the state's sending not in the audit log")
	}

	// Ewa on OFFICE-02 with another group: the next state has a change not signed yet, refused, the holder's change
	// with it; OFFICE-01 with its groups as the newest state has them, not as they will be: refused; as they will be,
	// given. OFFICE-01 is Jan's: the box unchecked, the holder stays
	ewa := employee("Ewa Nowak", "enowak")
	if code := give(ewa, pc2, true, "office"); code != http.StatusBadRequest || !strings.Contains(owner.last, "changes not signed yet") ||
		holder(pc2) != "" {
		t.Fatalf("a give with the next state changed: %d %s %.3000s", code, holder(pc2), owner.last)
	}
	if code := give(ewa, pc, false, "office"); code != http.StatusBadRequest || !strings.Contains(owner.last, "changes not signed yet") {
		t.Fatalf("a give against the groups as they will be: %d %.3000s", code, owner.last)
	}
	if n := count(`SELECT count(*) FROM drafts WHERE company_id = $1`, acme); n != 2 {
		t.Fatalf("drafts after the refusals: %d", n)
	}
	owner.get(c + "/employee/" + ewa + "?give=" + pc)
	if !strings.Contains(owner.last, `name="holder">`) || !strings.Contains(owner.last, "Jan Kowalski holds it now") ||
		!strings.Contains(owner.last, `value="sales" checked>`) {
		t.Fatalf("OFFICE-01 held by Jan: %.6000s", owner.last)
	}
	if code := give(ewa, pc, false, "office", "sales"); code != http.StatusOK || holder(pc) != jan || !strings.Contains(owner.last, "The drafts are made (1)") {
		t.Fatalf("OFFICE-01 given to Ewa too: %d %s %.3000s", code, holder(pc), owner.last)
	}

	// Refused: a computer not in the state, a person, an agent too old, an employee without an account, one who left
	if code := give(ewa, pc3, true); code != http.StatusBadRequest || !strings.Contains(owner.last, "isn&#39;t in the newest state") {
		t.Fatalf("OFFICE-03: %d %.3000s", code, owner.last)
	}
	if code, _ := person.post(c+"/employee/"+ewa+"/give", url.Values{"computer": {pc2}}); code != http.StatusForbidden {
		t.Fatalf("a person's give: %d", code)
	}
	sql(`UPDATE computers SET state_level = 3 WHERE id = $1`, pc2)
	if code := give(ewa, pc2, true, "sales"); code != http.StatusBadRequest || !strings.Contains(owner.last, "too old to take a job with values") {
		t.Fatalf("an agent too old: %d %.3000s", code, owner.last)
	}
	sql(`UPDATE computers SET state_level = $2 WHERE id = $1`, pc2, verify.JobValuesLevel)
	nobody := employee("Piotr Wo", "")
	owner.get(c + "/employee/" + nobody)
	if !strings.Contains(owner.last, "Set the employee&#39;s Windows account") {
		t.Fatalf("an employee without an account: %.5000s", owner.last)
	}
	if code := give(nobody, pc2, true, "sales"); code != http.StatusBadRequest || !strings.Contains(owner.last, "isn&#39;t one employee-join takes") {
		t.Fatalf("a give without an account: %d %.3000s", code, owner.last)
	}
	// Ewa leaves: her waiting join's draft goes with it; nothing given to her after
	if n := count(`SELECT count(*) FROM drafts WHERE company_id = $1 AND starts_with(once_key, 'employee-join:' || $2)`, acme,
		strings.ReplaceAll(ewa, "-", "")); n != 1 {
		t.Fatalf("Ewa's join waiting: %d", n)
	}
	owner.get(c + "/employee/" + ewa)
	if code, _ := owner.post(c+"/employee/"+ewa+"/leave", url.Values{"left": {e.clock.now().UTC().Format("2006-01-02")}}); code != http.StatusOK {
		t.Fatalf("Ewa's leave: %d %.3000s", code, owner.last)
	}
	if n := count(`SELECT count(*) FROM drafts WHERE company_id = $1 AND starts_with(once_key, 'employee-join:' || $2)`, acme,
		strings.ReplaceAll(ewa, "-", "")); n != 0 {
		t.Fatalf("Ewa's join after her leave: %d", n)
	}
	if code := give(ewa, pc2, true, "sales"); code != http.StatusBadRequest || !strings.Contains(owner.last, "The employee left") {
		t.Fatalf("a give to one who left: %d %.3000s", code, owner.last)
	}
	if code, _ := owner.post(c+"/employee/"+ewa+"/adopt", url.Values{"account": {pc + ":jan.k"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "The employee left") {
		t.Fatalf("an adoption for one who left: %d %.3000s", code, owner.last)
	}
	owner.get(c + "/employee/" + ewa)
	if strings.Contains(owner.last, "Give a computer") || strings.Contains(owner.last, "Adopt an account") {
		t.Fatalf("one who left offered a computer: %.5000s", owner.last)
	}
	sql(`DELETE FROM drafts WHERE company_id = $1`, acme)
	sql(`DELETE FROM next_states WHERE company_id = $1`, acme)

	// Adopting: the inventories' adoptable accounts, Jan's name first and checked; not the built-in, the state's
	// administrator account, another employee's, a Microsoft account
	owner.get(c + "/employee/" + jan)
	i, j := strings.Index(owner.last, "JKowalski"), strings.Index(owner.last, "jan.k")
	if i < 0 || j < 0 || i > j || !strings.Contains(owner.last, `value="`+pc2+`:JKowalski" aria-label="OFFICE-02 JKowalski" checked`) ||
		strings.Contains(owner.last, `:jan.k" aria-label="OFFICE-01 jan.k" checked`) {
		t.Fatalf("the adoptable accounts: %.8000s", owner.last)
	}
	for _, not := range []string{":Administrator", ":wmadmin", ":olis", ":msa", ":pc3user"} {
		if strings.Contains(owner.last, not+`"`) {
			t.Fatalf("%s offered to adopt", not)
		}
	}
	adopt := func(values ...string) int {
		t.Helper()
		owner.get(c + "/employee/" + jan)
		code, _ := owner.post(c+"/employee/"+jan+"/adopt", url.Values{"account": values})
		return code
	}
	if code := adopt(); code != http.StatusBadRequest || !strings.Contains(owner.last, "Check an account to adopt") {
		t.Fatalf("nothing chosen: %d", code)
	}
	if code := adopt(pc + ":wmadmin"); code != http.StatusBadRequest || !strings.Contains(owner.last, "isn&#39;t one to adopt any more") {
		t.Fatalf("the administrator account: %d %.3000s", code, owner.last)
	}
	if code := adopt(pc3 + ":pc3user"); code != http.StatusBadRequest || !strings.Contains(owner.last, "isn&#39;t one to adopt any more") {
		t.Fatalf("a computer not in the state: %d %.3000s", code, owner.last)
	}
	sql(`UPDATE computers SET state_level = 3 WHERE id = $1`, pc2)
	if code := adopt(pc2 + ":JKowalski"); code != http.StatusBadRequest || !strings.Contains(owner.last, "too old to take a job with values") {
		t.Fatalf("an adoption for an agent too old: %d %.3000s", code, owner.last)
	}
	sql(`UPDATE computers SET state_level = $2 WHERE id = $1`, pc2, verify.JobValuesLevel)
	if code := adopt(pc2+":JKowalski", pc+":jan.k"); code != http.StatusOK || !strings.Contains(owner.last, "The drafts are made (2)") {
		t.Fatalf("adopted: %d %.3000s", code, owner.last)
	}
	ds, jobs, _ = drafts()
	if len(ds) != 2 || ds[0].Batch == "" || ds[1].Batch != ds[0].Batch {
		t.Fatalf("the adoption's drafts: %+v", ds)
	}
	for k, x := range [][2]string{{pc2, "JKowalski"}, {pc, "jan.k"}} {
		want := map[string]string{"employee": emp, "account": x[1], "min_length": "12"}
		if jobs[k].Item != "employee-adopt" || !slices.Equal(jobs[k].Computers, []string{x[0]}) || !maps.Equal(jobs[k].Values, want) ||
			jobs[k].ValidFor != 86400 {
			t.Fatalf("the adoption of %s: %+v", x[1], jobs[k])
		}
	}
	if holder(pc2) != "" {
		t.Fatalf("an adoption changed a record: %s", holder(pc2))
	}
	owner.get(c + "/employee/" + jan)
	if strings.Contains(owner.last, `value="`+pc2+`:JKowalski"`) || !strings.Contains(owner.last, "drafted, waiting for wmanager-sign") {
		t.Fatalf("the adoption waiting: %.8000s", owner.last)
	}
	if code := adopt(pc2 + ":JKowalski"); code != http.StatusBadRequest || !strings.Contains(owner.last, "waits to be signed already") {
		t.Fatalf("adopted again: %d %.3000s", code, owner.last)
	}
	if code, _ := person.post(c+"/employee/"+jan+"/adopt", url.Values{"account": {pc + ":jan.k"}}); code != http.StatusForbidden {
		t.Fatalf("a person's adoption: %d", code)
	}
}
