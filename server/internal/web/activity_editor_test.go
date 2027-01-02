package web

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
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

// The statistics' editor (v1.5, part 44e-2): offered once every computer's agent takes the member; on needs a start
// from 14 days ahead (after the announced day while it stays on) and a notice, each language's title and text
// together; off keeps what it had, or takes the member out while a computer doesn't take it; a draft without the
// member keeps none when a state with it is kept; one made from the newest state has the newest's.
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
		!strings.Contains(owner.last, "Polski (pl)") {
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
		"a title alone":    {form(true, day(14), "title_en", "Work statistics"), "The notice in English needs both a title and a text"},
		"a text alone":     {form(true, day(14), "text_de", "Die Computer zählen."), "The notice in Deutsch needs both a title and a text"},
		"no such group":    {form(true, day(14), "left_out", "office"), ""},
		"a title too long": {form(true, day(14), "title_en", strings.Repeat("a", 101), "text_en", "x"), "a notice&#39;s title"},
	} {
		owner.get(base)
		c.v.Set("seen", seen())
		code, body := owner.post(base, c.v)
		if code != http.StatusBadRequest || !strings.Contains(body, c.want) || next().Draft.Activity != nil {
			t.Errorf("%s: %d %.300s", name, code, body)
		}
		if c.v.Get("title_pl") != "" && !strings.Contains(body, `value="Statystyki pracy"`) {
			t.Errorf("%s: not shown as typed: %.3000s", name, body)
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
	if n := next(); n.Revision == 0 || n.Draft.Activity != nil || n.Activity == nil {
		t.Fatalf("a draft without the member, a state with it kept (wmanager-sign's own, a file added to what it holds): %+v", n.Draft.Activity)
	}
	exec(`DELETE FROM next_states WHERE company_id = $1`, acme)
	if a := next().Draft.Activity; a == nil || !a.On || a.Announced != day(-10) {
		t.Fatalf("made from the newest: %+v", a)
	}
	owner.get(base)
	if !strings.Contains(owner.last, "on, announced "+day(-10)+", gathered from "+day(4)) || !strings.Contains(owner.last, "Earliest start now: "+day(4)) {
		t.Fatalf("the newest on: %.3000s", owner.last)
	}
	if code, _ := owner.post(base, form(true, day(4))); code != http.StatusOK {
		t.Fatalf("a start 14 days after the announced day: %d %.2000s", code, owner.last)
	}
	if a := next().Draft.Activity; a == nil || a.Announced != day(-10) || a.Start != day(4) {
		t.Fatalf("kept on: the newest's announced day: %+v", a)
	}
	owner.get(base)
	if code, body := owner.post(base, form(true, day(3))); code != http.StatusBadRequest || !strings.Contains(body, "must be "+day(4)+" or later") {
		t.Fatalf("13 days after the announced day: %d", code)
	}
}

// activityEnv is a company with an administrator whose key signs states as wmanager-sign does.
type activityEnv struct {
	t      *testing.T
	e      *env
	owner  *browser
	acme   string
	me     string
	anna   *softkey.Key
	chain  string
	serial int64
}

func newActivityEnv(t *testing.T) *activityEnv {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	x := &activityEnv{t: t, e: e, owner: owner, acme: acme, me: me, anna: anna, chain: hex.EncodeToString(h[:])}
	x.exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $2, '\x00', 'OFFICE-01', $3)`,
		strings.Repeat("a", 64), acme, verify.ActivityLevel)
	return x
}

func (x *activityEnv) exec(sql string, args ...any) {
	x.t.Helper()
	ctx := context.Background()
	if err := x.e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
		x.t.Fatal(err)
	}
}

func (x *activityEnv) next() statements.Next {
	x.t.Helper()
	n, err := statements.NextState(context.Background(), x.e.panel.Store, x.me, x.acme, x.e.panel.draftDefaults())
	if err != nil {
		x.t.Fatal(err)
	}
	return n
}

func (x *activityEnv) seen() string {
	if m := regexp.MustCompile(`name="seen" value="([0-9a-f]+)"`).FindStringSubmatch(x.owner.last); m != nil {
		return m[1]
	}
	return "00"
}

func (x *activityEnv) day(n int) string {
	return x.e.clock.now().Local().AddDate(0, 0, n).Format(verify.DayLayout)
}

// sign signs a state from the draft as wmanager-sign does, the announced day its own while on (announced), and keeps
// it, as sent from the next state when draftID is given.
func (x *activityEnv) sign(d verify.StateDraft, announced, draftID string) {
	x.t.Helper()
	x.serial++
	d = d.Filled()
	if d.Release == "" {
		d.Release = strings.Repeat("ab", 32)
	}
	if d.Version.Name == "" {
		d.Version.Name = "v1.0.0"
	}
	st := verify.State{Format: 1, Type: "state", SignedAt: x.e.clock.now().UTC().Truncate(time.Second), Company: x.chain,
		Admins: 1, Serial: x.serial, Server: "https://wm.example.com", Release: d.Release, Computers: d.Computers,
		Default: d.Default, DefaultNew: d.DefaultNew, Files: d.Files, Version: d.Version, Settings: d.Settings,
		Secrets: map[string]string{}, People: d.People, Actions: d.Actions, Maintenance: d.Maintenance, AuditKeep: d.AuditKeep,
		Networks: d.Networks, Activity: d.Activity}
	if st.Activity != nil {
		a := *st.Activity
		a.Announced = ""
		if a.On {
			a.Announced = announced
		}
		st.Activity = &a
	}
	raw, err := verify.Marshal(st)
	if err != nil {
		x.t.Fatal(err)
	}
	signed, err := x.anna.SignStatement(raw, softkey.Options{})
	if err != nil {
		x.t.Fatal(err)
	}
	if _, err := statements.SubmitState(context.Background(), x.e.panel.Store, "https://wm.example.com", x.me, x.acme, signed, draftID, nil); err != nil {
		x.t.Fatal(err)
	}
}

// send sends the next state to be signed, as the state's page does.
func (x *activityEnv) send() (statements.Next, string) {
	x.t.Helper()
	n := x.next()
	id, err := statements.SendNext(context.Background(), x.e.panel.Store, x.me, x.acme, n.Seen, x.e.panel.draftDefaults())
	if err != nil {
		x.t.Fatal(err)
	}
	return n, id
}

func (x *activityEnv) on(start string, more ...string) int {
	x.t.Helper()
	x.owner.get("/c/" + x.acme + "/state/activity")
	v := url.Values{"seen": {x.seen()}, "on": {"1"}, "start": {start}, "title_en": {"Work statistics"}, "text_en": {"The computers count."}}
	for i := 0; i+1 < len(more); i += 2 {
		v[more[i]] = append(v[more[i]], more[i+1])
	}
	code, _ := x.owner.post("/c/"+x.acme+"/state/activity", v)
	return code
}

// The next state settles once the state signed from it is kept, its announced day wmanager-sign's: a give isn't
// refused after; kept on, the draft is the newest's. Off with a computer of v1.4 takes the member out for good: a
// state sent with it before, kept after, doesn't bring it back.
func TestActivitySettle(t *testing.T) {
	ctx := context.Background()
	x := newActivityEnv(t)
	x.sign(x.next().Draft, "", "") // a first state, without the member
	if code := x.on(x.day(14)); code != http.StatusOK {
		t.Fatalf("on: %d %.2000s", code, x.owner.last)
	}
	n, id := x.send()
	x.sign(n.Draft, x.day(0), id)
	if n := x.next(); n.Revision != 0 || n.Activity == nil || n.Activity.Announced != x.day(0) {
		t.Fatalf("signed from the next state: revision %d, newest %+v", n.Revision, n.Activity)
	}
	// Saved again as it is: still the newest's (its announced day kept), so a give goes on
	if code := x.on(x.day(14)); code != http.StatusOK {
		t.Fatalf("saved again: %d", code)
	}
	if n := x.next(); n.Revision == 0 || n.Draft.Activity == nil || n.Draft.Activity.Announced != x.day(0) {
		t.Fatalf("saved again: %d %+v", n.Revision, n.Draft.Activity)
	}
	if err := x.e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := statements.NextDraft(ctx, tx, x.me, x.acme, x.e.panel.draftDefaults(), func(d *verify.StateDraft) error {
			d.Default = []string{"all"}
			return nil
		})
		return err
	}); err != nil {
		t.Fatalf("a give after: %v", err)
	}

	// Sent with the member on, then off with a computer of v1.4 (none saved): the state sent kept, the none stays
	x.owner.get("/c/" + x.acme + "/state/groups")
	x.owner.post("/c/"+x.acme+"/state/groups/new", url.Values{"seen": {x.seen()}, "name": {"office"}})
	if code := x.on(x.day(14), "left_out", "office"); code != http.StatusOK {
		t.Fatalf("on, office left out: %d", code)
	}
	n, id = x.send()
	x.exec(`UPDATE computers SET state_level = $1 WHERE company_id = $2`, verify.ActivityLevel-1, x.acme)
	x.owner.get("/c/" + x.acme + "/state/activity")
	x.owner.post("/c/"+x.acme+"/state/activity", url.Values{"seen": {x.seen()}}) // off with a computer of v1.4: none
	x.exec(`UPDATE computers SET state_level = $1 WHERE company_id = $2`, verify.ActivityLevel, x.acme)
	if n := x.next(); n.Revision == 0 || n.Draft.Activity != nil {
		t.Fatalf("none saved: %d %+v", n.Revision, n.Draft.Activity)
	}
	x.sign(n.Draft, x.day(0), id)
	if n := x.next(); n.Revision == 0 || n.Draft.Activity != nil || n.Activity == nil {
		t.Fatalf("the state sent before kept: %d %+v", n.Revision, n.Draft.Activity)
	}
	n, id = x.send()
	x.sign(n.Draft, x.day(0), id)
	if n := x.next(); n.Revision != 0 || n.Activity != nil {
		t.Fatalf("none signed: %d %+v", n.Revision, n.Activity)
	}
	if code := x.on(x.day(14)); code != http.StatusOK { // on again, for what follows
		t.Fatalf("on again: %d", code)
	}
	n, id = x.send()
	x.sign(n.Draft, x.day(0), id)

	// Off with a computer of v1.4 while the newest has the member: none, and none stays
	x.exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $2, '\x00', 'OLD', $3)`,
		strings.Repeat("c", 64), x.acme, verify.ActivityLevel-1)
	x.owner.get("/c/" + x.acme + "/state/activity")
	if code, _ := x.owner.post("/c/"+x.acme+"/state/activity", url.Values{"seen": {x.seen()}}); code != http.StatusOK {
		t.Fatalf("off with a computer of v1.4: %d", code)
	}
	if n := x.next(); n.Draft.Activity != nil || n.Activity == nil {
		t.Fatalf("off with a computer of v1.4: %+v", n.Draft.Activity)
	}
	x.owner.get("/c/" + x.acme + "/state/activity")
	if strings.Contains(x.owner.last, ` name="on" value="1" checked`) || strings.Contains(x.owner.last, "run an agent that refuses it") {
		t.Fatalf("off with a computer of v1.4, the page: %.3000s", x.owner.last)
	}
	x.owner.get("/c/" + x.acme + "/state")
	if strings.Contains(x.owner.last, "run an agent that refuses it") {
		t.Fatalf("off with a computer of v1.4, the state's page: %.3000s", x.owner.last)
	}
}

// A group left out stays so when renamed (in another case too), and isn't when removed; a name in another case is
// the group's; only an administrator sees or sets the member.
func TestActivityGroups(t *testing.T) {
	x := newActivityEnv(t)
	groups := "/c/" + x.acme + "/state/groups"
	for _, g := range []string{"management", "office"} {
		x.owner.get(groups)
		x.owner.post(groups+"/new", url.Values{"seen": {x.seen()}, "name": {g}})
	}
	if code := x.on(x.day(14), "left_out", "MANAGEMENT", "left_out", "office", "left_out", "Office"); code != http.StatusOK {
		t.Fatalf("on: %d %.2000s", code, x.owner.last)
	}
	if a := x.next().Draft.Activity; a == nil || !slices.Equal(a.LeftOut, []string{"management", "office"}) {
		t.Fatalf("by the draft's names: %+v", a)
	}
	x.owner.get(groups)
	x.owner.post(groups+"/rename", url.Values{"seen": {x.seen()}, "group": {"management"}, "name": {"board"}})
	x.owner.get(groups)
	x.owner.post(groups+"/rename", url.Values{"seen": {x.seen()}, "group": {"office"}, "name": {"Office"}})
	if a := x.next().Draft.Activity; a == nil || !slices.Equal(a.LeftOut, []string{"board", "Office"}) {
		t.Fatalf("renamed: %+v", a)
	}
	x.owner.get("/c/" + x.acme + "/state/activity")
	if !strings.Contains(x.owner.last, `name="left_out" value="board" checked`) || !strings.Contains(x.owner.last, `name="left_out" value="Office" checked`) {
		t.Fatalf("renamed, the page: %.3000s", x.owner.last)
	}
	x.owner.get(groups)
	x.owner.post(groups+"/rename", url.Values{"seen": {x.seen()}, "group": {"board"}, "name": {"zeta"}})
	if code := x.on(x.day(14), "left_out", "Office", "left_out", "zeta"); code != http.StatusOK { // as the page sends them
		t.Fatalf("saved as it is: %d", code)
	}
	if a := x.next().Draft.Activity; a == nil || !slices.Equal(a.LeftOut, []string{"zeta", "Office"}) {
		t.Fatalf("saved as it is, the draft's order: %+v", a)
	}
	x.owner.get(groups)
	x.owner.post(groups+"/rename", url.Values{"seen": {x.seen()}, "group": {"zeta"}, "name": {"board"}})
	x.owner.get(groups)
	x.owner.post(groups+"/remove", url.Values{"seen": {x.seen()}, "group": {"board"}, "confirm": {"board"}})
	if a := x.next().Draft.Activity; a == nil || !slices.Equal(a.LeftOut, []string{"Office"}) {
		t.Fatalf("removed: %+v", a)
	}

	// A state signed elsewhere naming the group in another case (the computers fold it): the page shows it left out
	signed := x.next().Draft
	other := *signed.Activity
	other.LeftOut = []string{"OFFICE"}
	signed.Activity = &other
	x.sign(signed, x.day(0), "")
	x.exec(`DELETE FROM next_states WHERE company_id = $1`, x.acme) // the draft made from it
	x.owner.get("/c/" + x.acme + "/state/activity")
	if !strings.Contains(x.owner.last, `name="left_out" value="Office" checked`) {
		t.Fatalf("another case, the page: %.3000s", x.owner.last)
	}

	// The notice at its largest in every language: the form taken whole
	var big []string
	for _, l := range verify.ActivityLanguages {
		big = append(big, "title_"+l, strings.Repeat("ż", verify.MaxNoticeTitle), "text_"+l, strings.Repeat("ż", verify.MaxNoticeText))
	}
	if code := x.on(x.day(14), big...); code != http.StatusOK {
		t.Fatalf("the largest notice: %d %.500s", code, x.owner.last)
	}
	if a := x.next().Draft.Activity; a == nil || len(a.Notice) != len(verify.ActivityLanguages) {
		t.Fatalf("the largest notice: %d", len(a.Notice))
	}

	person := x.e.person(x.owner, "person@example.com", x.acme, "person")
	if code, _ := person.get("/c/" + x.acme + "/state/activity"); code != http.StatusForbidden {
		t.Fatalf("a person's page: %d", code)
	}
	person.get("/account")
	if code, _ := person.post("/c/"+x.acme+"/state/activity", url.Values{"start": {x.day(20)}}); code != http.StatusForbidden ||
		x.next().Draft.Activity == nil || !x.next().Draft.Activity.On {
		t.Fatalf("a person's save: %d", code)
	}
}

// The employee's own page shows the company's notice as its newest state has it (v1.5, part 44e-4): off or none, a
// line; on, the days and the notice, the viewer's language first and the others folded, escaped; an administrator's
// view of the person shows none.
func TestOwnNotice(t *testing.T) {
	x := newActivityEnv(t)
	jan := x.e.person(x.owner, "jan@example.com", "", "")
	var janID string
	if err := x.e.panel.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(context.Background(), `INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, 'Jan Kowalski', 'jan@example.com', now())
		                                              RETURNING replace(id::text, '-', '')`, x.acme).Scan(&janID); err != nil {
			return err
		}
		_, err := tx.Exec(context.Background(), `INSERT INTO employee_accounts (employee_id, company_id, account_id, bound_at)
		                                         SELECT $1::uuid, $2, a.id, now() FROM accounts a WHERE a.email = 'jan@example.com'`, janID, x.acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	page := "/c/" + x.acme + "/statistics/me"
	off := "The company doesn&#39;t gather statistics of use now."
	if code, body := jan.get(page); code != http.StatusOK || !strings.Contains(body, `<section id="notice">`) || !strings.Contains(body, off) {
		t.Fatalf("no state: %d %.4000s", code, body)
	}
	d := x.next().Draft
	d.Activity = &verify.Activity{On: true, Start: x.day(14), Notice: []verify.ActivityNotice{
		{Lang: "en", Title: "Work statistics", Text: "The computers count.\nAsk <b>HR</b>."},
		{Lang: "pl", Title: "Statystyki pracy", Text: "Komputery liczą."},
		{Lang: "de", Title: "Arbeitsstatistik", Text: "Die Computer zählen."}}}
	x.sign(d, x.day(0), "")
	code, body := jan.get(page)
	for _, want := range []string{"Announced on " + x.day(0) + ". From " + x.day(14) + ", statistics are gathered on the computers that show this notice",
		`<h3 lang="en">Work statistics</h3>`, "The computers count.\nAsk &lt;b&gt;HR&lt;/b&gt;.",
		"The notice in the company&#39;s other languages:", `<details lang="pl"><summary>Polski: Statystyki pracy</summary>`,
		`<details lang="de"><summary>Deutsch: Arbeitsstatistik</summary>`} {
		if code != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("on: %d, no %q in %.6000s", code, want, body)
		}
	}
	if strings.Contains(body, off) || strings.Contains(body, "<b>HR") {
		t.Fatal("on: the off line, or the text unescaped")
	}
	// In Polish: the Polish notice first, the English folded
	if _, body := jan.get(page + "?lang=pl"); !strings.Contains(body, "Ogłoszone "+x.day(0)+". Od "+x.day(14)+" statystyki") || !strings.Contains(body, `<h3 lang="pl">Statystyki pracy</h3>`) ||
		!strings.Contains(body, `<details lang="en"><summary>English: Work statistics</summary>`) || strings.Contains(body, `<h3 lang="en">`) {
		t.Fatalf("in Polish: %.6000s", body)
	}
	jan.get(page + "?lang=en")
	// An administrator's view of the person: no notice
	if code, body := x.owner.get("/c/" + x.acme + "/statistics/" + janID); code != http.StatusOK || strings.Contains(body, `id="notice"`) {
		t.Fatalf("the administrator's view: %d", code)
	}
	// One language: nothing folded
	d.Activity.Notice = d.Activity.Notice[:1]
	x.sign(d, x.day(0), "")
	if _, body := jan.get(page); !strings.Contains(body, `<h3 lang="en">Work statistics</h3>`) || strings.Contains(body, "other languages") ||
		strings.Contains(body, "<details") {
		t.Fatalf("one language: %.6000s", body)
	}
	// Off, the notice kept in the state: the line, no notice
	d.Activity.On = false
	x.sign(d, "", "")
	if _, body := jan.get(page); !strings.Contains(body, off) || strings.Contains(body, "Work statistics") || strings.Contains(body, "Announced on") {
		t.Fatalf("off: %.6000s", body)
	}
	// A newest state this server can't read (a newer format): the page without the notice, still shown, its view logged
	signed, err := json.Marshal(verify.Signed{Statement: []byte(`{"format":1,"type":"state","future":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	x.exec(`INSERT INTO statements (company_id, hash, type, admins, serial, signed, signed_by) VALUES ($1, $2, 'state', 1, $3, $4, 'Owner')`,
		x.acme, make([]byte, 32), x.serial+1, signed)
	views := func() (n int) {
		t.Helper()
		if err := x.e.panel.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE company_id = $1
			                                          AND convert_from(entry, 'UTF8') LIKE '%"activity.view"%'`, x.acme).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := views()
	if code, body := jan.get(page); code != http.StatusOK || strings.Contains(body, `id="notice"`) || !strings.Contains(body, "Jan Kowalski") ||
		views() != before+1 {
		t.Fatalf("an unreadable state: %d %d %.4000s", code, views()-before, body)
	}
}
