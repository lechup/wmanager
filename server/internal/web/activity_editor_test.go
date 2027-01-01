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
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The statistics' editor (v1.5, part 44e-2): offered once every computer's agent takes the member; on needs a start
// from 14 days ahead (after the announced day while it stays on) and a notice, each language's title and text
// together; off keeps what it had, or takes the member out while a computer doesn't take it; a draft saved before the
// newest state had the member keeps the newest's.
func TestActivityPage(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state/activity"
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	next := func() statements.Next {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	seen := func() string {
		t.Helper()
		m := regexp.MustCompile(`name="seen" value="([0-9a-f]+)"`).FindStringSubmatch(owner.last)
		if m == nil {
			return "00"
		}
		return m[1]
	}
	day := func(n int) string { return e.clock.now().Local().AddDate(0, 0, n).Format(verify.DayLayout) }
	form := func(on bool, start string, more ...string) url.Values {
		v := url.Values{"seen": {seen()}, "start": {start}, "title_pl": {"Statystyki pracy"},
			"text_pl": {"Od startu zbieramy czas pracy.  \r\n\r\nSzczegóły w regulaminie.\r\n"}}
		if on {
			v.Set("on", "1")
		}
		for i := 0; i+1 < len(more); i += 2 {
			v[more[i]] = append(v[more[i]], more[i+1])
		}
		return v
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $3, '\x00', 'OFFICE-01', $4), ($2, $3, '\x00', 'OFFICE-02', $5)`,
		strings.Repeat("a", 64), strings.Repeat("b", 64), acme, verify.ActivityLevel, verify.ActivityLevel-1)

	// A computer of v1.4: not turned on; turned off, the member left out
	owner.get(base)
	if !strings.Contains(owner.last, "1 of the company&#39;s 2 computers run an agent that doesn&#39;t take this yet") ||
		!strings.Contains(owner.last, "not set, nothing gathered") {
		t.Fatalf("a computer of v1.4: %.3000s", owner.last)
	}
	if code, _ := owner.post(base, form(true, day(14))); code != http.StatusConflict || next().Draft.Activity != nil {
		t.Fatalf("on with a computer of v1.4: %d", code)
	}
	owner.get(base)
	if code, _ := owner.post(base, form(false, "")); code != http.StatusOK || next().Draft.Activity != nil {
		t.Fatalf("off with a computer of v1.4: %d %+v", code, next().Draft.Activity)
	}

	// Every computer of v1.5: refusals first
	exec(`UPDATE computers SET state_level = $1 WHERE company_id = $2`, verify.ActivityLevel, acme)
	owner.get(base)
	owner.post("/c/"+acme+"/state/groups/new", url.Values{"seen": {seen()}, "name": {"laptops"}})
	owner.get(base)
	if strings.Contains(owner.last, "doesn&#39;t take this yet") || !strings.Contains(owner.last, `name="left_out" value="laptops"`) ||
		!strings.Contains(owner.last, `min="`+day(14)+`"`) || !strings.Contains(owner.last, "Polski (pl)") {
		t.Fatalf("every computer of v1.5: %.4000s", owner.last)
	}
	for name, c := range map[string]struct {
		v    url.Values
		want string
	}{
		"13 days":          {form(true, day(13)), "must be " + day(14) + " or later"},
		"no start":         {form(true, ""), "must be " + day(14) + " or later"},
		"not a date":       {form(true, "18.01.2027"), "isn&#39;t a date"},
		"no notice":        {url.Values{"on": {"1"}, "start": {day(14)}}, "needs the notice in one language at least"},
		"a title alone":    {form(true, day(14), "title_en", "Work statistics"), "The notice in en needs both a title and a text"},
		"a text alone":     {form(true, day(14), "text_de", "Die Computer zählen."), "The notice in de needs both a title and a text"},
		"no such group":    {form(true, day(14), "left_out", "office"), ""},
		"a title too long": {form(true, day(14), "title_en", strings.Repeat("a", 101), "text_en", "x"), "a notice&#39;s title"},
	} {
		owner.get(base)
		c.v.Set("seen", seen())
		code, body := owner.post(base, c.v)
		if code != http.StatusBadRequest || !strings.Contains(body, c.want) || next().Draft.Activity != nil {
			t.Errorf("%s: %d %.300s", name, code, body)
		}
	}

	// On: from 14 days ahead, the text as typed with its lines split by \n, trimmed, the group left out
	owner.get(base)
	if code, _ := owner.post(base, form(true, day(14), "left_out", "laptops", "title_en", " Work statistics ", "text_en", "The computers count active time.")); code != http.StatusOK ||
		!strings.Contains(owner.last, "Saved in the next state") {
		t.Fatalf("on: %d %.2000s", code, owner.last)
	}
	a := next().Draft.Activity
	if a == nil || !a.On || a.Start != day(14) || a.Announced != "" || len(a.Notice) != 2 || a.Notice[0].Lang != "en" ||
		a.Notice[0].Title != "Work statistics" || a.Notice[1].Text != "Od startu zbieramy czas pracy.\n\nSzczegóły w regulaminie." ||
		len(a.LeftOut) != 1 || a.LeftOut[0] != "laptops" {
		t.Fatalf("on: %+v", a)
	}
	owner.get("/c/" + acme + "/state")
	if !strings.Contains(owner.last, base) || strings.Contains(owner.last, "run an agent that refuses it") {
		t.Fatalf("the state's page: %.3000s", owner.last)
	}
	// Off keeps what it had
	owner.get(base)
	if code, _ := owner.post(base, form(false, day(14), "left_out", "laptops")); code != http.StatusOK {
		t.Fatalf("off: %d", code)
	}
	if a := next().Draft.Activity; a == nil || a.On || a.Start != day(14) || len(a.Notice) != 1 || len(a.LeftOut) != 1 {
		t.Fatalf("off: %+v", a)
	}
	// A computer of v1.4 enrolled after: the state's page warns while the draft has the member
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $2, '\x00', 'OFFICE-03', $3)`,
		strings.Repeat("c", 64), acme, verify.ActivityLevel-1)
	owner.get("/c/" + acme + "/state")
	if !strings.Contains(owner.last, "but 1 of the company&#39;s 3 computers run an agent that refuses it") {
		t.Fatalf("the state's page, a computer of v1.4: %.3000s", owner.last)
	}
	exec(`DELETE FROM computers WHERE id = $1`, strings.Repeat("c", 64))

	// The newest state on since 10 days ago: the earliest start 14 days after its announced day, a draft saved before
	// it keeping its member
	signed := verify.Activity{On: true, Announced: day(-10), Start: day(4), Notice: []verify.ActivityNotice{{Lang: "en", Title: "T", Text: "x"}},
		LeftOut: []string{}}
	exec(`DELETE FROM next_states WHERE company_id = $1`, acme)
	owner.get(base)
	owner.post("/c/"+acme+"/state/groups/new", url.Values{"seen": {seen()}, "name": {"office"}}) // saved with no member
	if n := next(); n.Revision == 0 || n.Draft.Activity != nil {
		t.Fatalf("saved with no member: %+v", n.Draft.Activity)
	}
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: hex.EncodeToString(h[:]), Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{}, Activity: &signed})
	st, err := anna.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	if n := next(); n.Revision == 0 || n.Draft.Activity == nil || !n.Draft.Activity.On || n.Draft.Activity.Announced != day(-10) {
		t.Fatalf("a draft saved before the newest had it: %+v", n.Draft.Activity)
	}
	exec(`DELETE FROM next_states WHERE company_id = $1`, acme)
	if a := next().Draft.Activity; a == nil || !a.On || a.Announced != day(-10) {
		t.Fatalf("made from the newest: %+v", a)
	}
	owner.get(base)
	if !strings.Contains(owner.last, "on, announced "+day(-10)+", gathered from "+day(4)) || !strings.Contains(owner.last, `min="`+day(4)+`"`) {
		t.Fatalf("the newest on: %.3000s", owner.last)
	}
	if code, _ := owner.post(base, form(true, day(4))); code != http.StatusOK {
		t.Fatalf("a start 14 days after the announced day: %d %.2000s", code, owner.last)
	}
	owner.get(base)
	if code, body := owner.post(base, form(true, day(3))); code != http.StatusBadRequest || !strings.Contains(body, "must be "+day(4)+" or later") {
		t.Fatalf("13 days after the announced day: %d", code)
	}
}
