package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// Each computer's own BIOS password in the panel (v1.4, part 33c-3): the computer's page and its record's say which
// ones the server holds, never a password; an administrator shows them (a form), the showing in the
// audit log and marked "to be changed", its change (bios-password-new) prepared then for the computer of a signed state
// not marked lost (part 33c-4); a person who isn't an administrator is refused; equipment not enrolled shows its own
// from its record's page.
func TestBIOSPasswordPanel(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com" // a state names its server
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	pc, pc2, pc3 := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name)
		                        VALUES ($1, $4, '\x00', 'OFFICE-01'), ($2, $4, '\x00', 'OFFICE-02'), ($3, $4, '\x00', 'OFFICE-03')`, pc, pc2, pc3, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mk := func() agentproto.BIOSPassword {
		p, err := agentproto.NewBIOSPassword()
		if err != nil {
			t.Fatal(err)
		}
		p.Taken = e.clock.now().UTC().Truncate(time.Second)
		return p
	}
	cur, pend, other := mk(), mk(), mk()
	for _, x := range []struct {
		pc string
		in agentproto.BIOSPasswordSend
	}{{pc, agentproto.BIOSPasswordSend{Pending: &cur}}, {pc, agentproto.BIOSPasswordSend{Current: &cur}},
		{pc, agentproto.BIOSPasswordSend{Pending: &pend}}, {pc2, agentproto.BIOSPasswordSend{Pending: &other}},
		{pc2, agentproto.BIOSPasswordSend{Current: &other}}} {
		if _, err := records.TakeBIOSPassword(ctx, e.panel.Store, acme, x.pc, x.in, e.clock.now()); err != nil {
			t.Fatal(err)
		}
	}
	// OFFICE-02 removed: its record, not enrolled, keeps its password
	rec2, _, err := records.Of(ctx, e.panel.Store, me, acme, "", pc2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM computers WHERE id = $1`, pc2)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	page := "/c/" + acme + "/computer/" + pc
	owner.get(page)
	for _, want := range []string{"BIOS password", cur.ID, pend.ID, "Pending", `action="/c/` + acme + `/computer/` + pc + `/bios-password"`} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the computer's page lacks %q: %.6000s", want, owner.last)
		}
	}
	if strings.Contains(owner.last, cur.Password) || strings.Contains(owner.last, pend.Password) || strings.Contains(owner.last, "to be changed") ||
		strings.Contains(owner.last, "/bios-password-change") {
		t.Fatal("a password on the page, or shown before, or its change offered")
	}
	if code, _ := owner.post(page+"/bios-password-change", nil); code != http.StatusNotFound {
		t.Fatalf("a change before a showing: %d", code)
	}
	// None held: said, no form
	owner.get("/c/" + acme + "/computer/" + pc3)
	if !strings.Contains(owner.last, "The server holds no BIOS password of it.") || strings.Contains(owner.last, "/bios-password") {
		t.Fatalf("none held: %.6000s", owner.last)
	}
	if code, _ := owner.post("/c/"+acme+"/computer/"+pc3+"/bios-password", nil); code != http.StatusNotFound {
		t.Fatalf("none held, shown: %d", code)
	}
	// Why the item can't set one (part 33c-4): said, with since when, still none to show
	maker := "maker"
	if _, err := records.TakeBIOSPassword(ctx, e.panel.Store, acme, pc3, agentproto.BIOSPasswordSend{Problem: &maker}, e.clock.now()); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/computer/" + pc3)
	if !strings.Contains(owner.last, "The server holds no BIOS password of it.") || !strings.Contains(owner.last, "Not a Dell, Lenovo or HP") ||
		!strings.Contains(owner.last, "(said since ") || strings.Contains(owner.last, "/bios-password") {
		t.Fatalf("the problem: %.6000s", owner.last)
	}
	// The BIOS update's state, its inventory not given yet (part 33d-3c-2): shown with its heading
	if err := computers.SetBIOSUpdate(ctx, e.panel.Store, computers.Computer{ID: pc3}, agentproto.BIOSUpdateState{State: "none"},
		e.clock.now()); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/computer/" + pc3)
	if !strings.Contains(owner.last, "No inventory yet") || !strings.Contains(owner.last, `<h3 id="bios">`) ||
		!strings.Contains(owner.last, "wmanager&#39;s BIOS update: none marked.") {
		t.Fatalf("its BIOS update without an inventory: %.6000s", owner.last)
	}
	// The BIOS without one, removed for a BIOS update (part 33d-3c)
	removed := "removed"
	if _, err := records.TakeBIOSPassword(ctx, e.panel.Store, acme, pc3, agentproto.BIOSPasswordSend{Problem: &removed}, e.clock.now()); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/computer/" + pc3)
	if !strings.Contains(owner.last, "Its BIOS is without its password: removed for a BIOS update") ||
		strings.Contains(owner.last, "Not a Dell, Lenovo or HP") {
		t.Fatalf("removed: %.6000s", owner.last)
	}
	// A person who isn't an administrator: refused
	person.get("/c/" + acme)
	if code, _ := person.post(page+"/bios-password", nil); code != http.StatusForbidden {
		t.Fatalf("shown to a person: %d", code)
	}
	if code, _ := person.post(page+"/bios-password-change", nil); code != http.StatusForbidden {
		t.Fatalf("a change by a person: %d", code)
	}
	owner.get(page)
	code, body := owner.post(page+"/bios-password", nil)
	if code != http.StatusOK || !strings.Contains(body, cur.Password) || !strings.Contains(body, pend.Password) ||
		!strings.Contains(body, "Try the current one first") || !strings.Contains(body, "audit log") {
		t.Fatalf("shown: %d %.3000s", code, body)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "bios_password.shown") {
		t.Fatal("the showing isn't in the audit log")
	}
	owner.get(page)
	if !strings.Contains(owner.last, ": to be changed") {
		t.Fatalf("shown, not to be changed: %.6000s", owner.last)
	}
	// Its change (part 33c-4): no signed state names the computer yet, so none prepared, said; nor from the page
	if !strings.Contains(body, "no signed state names this computer yet") || !strings.Contains(owner.last, "/bios-password-change") {
		t.Fatalf("no state: %.3000s", body)
	}
	if code, _ := owner.post(page+"/bios-password-change", nil); code != http.StatusConflict {
		t.Fatalf("a change without a state: %d", code)
	}
	// With a signed state naming it: a showing prepares bios-password-new, once; from the page too
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	company := hex.EncodeToString(func() []byte { x := first.Hash(); return x[:] }())
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: company, Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pc, Name: "OFFICE-01", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if code, out := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": st}); code != http.StatusOK {
		t.Fatalf("the state: %d %s", code, out)
	}
	for range 2 {
		owner.get(page)
		if code, body := owner.post(page+"/bios-password", nil); code != http.StatusOK || !strings.Contains(body, "Its change is prepared") {
			t.Fatalf("shown with a state: %d %.2000s", code, body)
		}
	}
	owner.get(page)
	if code, _ := owner.post(page+"/bios-password-change", nil); code != http.StatusOK || !strings.Contains(owner.last, "/jobs") {
		t.Fatalf("the change from the page: %d", code)
	}
	// From the enrolled computer's record too (one waiting: not made again)
	rec1, _, err := records.Of(ctx, e.panel.Store, me, acme, "", pc, nil)
	if err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/record?id=" + rec1.ID)
	if code, body := owner.post("/c/"+acme+"/record/bios-password", url.Values{"id": {rec1.ID}}); code != http.StatusOK ||
		!strings.Contains(body, "Its change is prepared") {
		t.Fatalf("shown from its record: %d %.2000s", code, body)
	}
	d, err := statements.Drafts(ctx, e.panel.Store, me, acme)
	if err != nil || len(d) != 1 || d[0].Type != verify.TypeJob {
		t.Fatalf("drafts: %+v %v", d, err)
	}
	full, _ := statements.DraftBody(ctx, e.panel.Store, me, acme, d[0].ID)
	it, _ := library.Find("bios-password-new")
	h := sha256.Sum256(it.Text)
	var job struct {
		Script    string   `json:"script"`
		Computers []string `json:"computers"`
		RunAs     string   `json:"run_as"`
		Limit     int      `json:"limit"`
	}
	if err := json.Unmarshal(full.Body, &job); err != nil || job.Script != hex.EncodeToString(h[:]) || len(job.Computers) != 1 ||
		job.Computers[0] != pc || job.RunAs != "system" || job.Limit != int(BIOSChangeLimit/time.Second) {
		t.Fatalf("the draft: %s %v", full.Body, err)
	}
	// Marked lost: shown, no change prepared; none from the page either
	lost := func(mark string) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE computers SET lost = nullif($2, '') WHERE id = $1`, pc, mark)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	lost("lock")
	owner.get(page)
	if strings.Contains(owner.last, "/bios-password-change") {
		t.Fatal("a change offered for a computer marked lost")
	}
	if code, body := owner.post(page+"/bios-password", nil); code != http.StatusOK || !strings.Contains(body, "marked lost") ||
		strings.Contains(body, "Its change is prepared") {
		t.Fatalf("shown, lost: %d %.2000s", code, body)
	}
	owner.get("/c/" + acme)
	if code, _ := owner.post(page+"/bios-password-change", nil); code != http.StatusConflict {
		t.Fatalf("a change for a computer marked lost: %d", code)
	}
	owner.get("/c/" + acme + "/record?id=" + rec1.ID)
	if code, body := owner.post("/c/"+acme+"/record/bios-password", url.Values{"id": {rec1.ID}}); code != http.StatusOK ||
		!strings.Contains(body, "marked lost") || strings.Contains(body, "Its change is prepared") {
		t.Fatalf("shown from its record, lost: %d %.2000s", code, body)
	}
	lost("")

	// Equipment not enrolled: from its record's page, by its id
	rp := "/c/" + acme + "/record?id=" + rec2.ID
	owner.get(rp)
	if !strings.Contains(owner.last, other.ID) || !strings.Contains(owner.last, `action="/c/`+acme+`/record/bios-password"`) ||
		strings.Contains(owner.last, other.Password) {
		t.Fatalf("the record's page: %.6000s", owner.last)
	}
	if code, body := owner.post("/c/"+acme+"/record/bios-password", url.Values{"id": {rec2.ID}}); code != http.StatusOK ||
		!strings.Contains(body, other.Password) || strings.Contains(body, "Try the current one first") ||
		!strings.Contains(body, "isn&#39;t enrolled") {
		t.Fatalf("the record's shown: %d %.3000s", code, body)
	}
	for _, id := range []string{"", "nope", "00000000-0000-0000-0000-000000000000"} {
		owner.get(rp)
		if code, _ := owner.post("/c/"+acme+"/record/bios-password", url.Values{"id": {id}}); code != http.StatusNotFound {
			t.Fatalf("record %q: %d", id, code)
		}
	}
	person.get("/c/" + acme)
	if code, _ := person.post("/c/"+acme+"/record/bios-password", url.Values{"id": {rec2.ID}}); code != http.StatusForbidden {
		t.Fatalf("the record's shown to a person: %d", code)
	}
}
