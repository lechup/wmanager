package web

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// A lost computer in the panel (v1.2, requirement 30): an administrator prepares a lost's or a found's draft from the
// computer's page (refused without a state naming it, or with a message the computers don't take); the page shows
// its marks with who signed them, what the cut-off and its edition mean, where it contacted the server from, and
// what it held to change; the company's list marks it; a person can't prepare one.
func TestLostPanel(t *testing.T) {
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
	pc := strings.Repeat("a1", 32)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-01')`, pc, acme); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO wireguard_keys (computer_id, company_id, tunnel, public_key, signed_at, signature, given_at)
		                           VALUES ($1, $2, 'office', 'k', now(), '\x00', now())`, pc, acme); err != nil {
			return err
		}
		// Windows Home, its system drive without BitLocker's protection
		_, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		                        VALUES ($1, $2, now(), now(), $3, '{}', '{}')`, pc, acme,
			`{"system": {"edition": "Core"}, "bitlocker": {"C:": {"type": "system", "protection": "off", "protectors": {}}}}`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	page := "/c/" + acme + "/computer/" + pc
	owner.get(page)
	for _, want := range []string{"Lost computer", "Not marked lost.", "Mark it lost", "(Windows Home: it shuts down at each start instead)"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the page lacks %q: %.6000s", want, owner.last)
		}
	}
	// No state names it yet: refused
	if code, _ := owner.post(page+"/lost", url.Values{"action": {"lock"}, "message": {""}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "No signed state names this computer yet") {
		t.Fatalf("without a state: %d %.4000s", code, owner.last)
	}

	// The state: a group script declaring a secret, a .pfx, a package source's password
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	company := hex.EncodeToString(h[:])
	script, err := statements.PutFile(ctx, e.panel.Store, me, acme, []byte("# wmanager-secrets: WIFI\nWrite-Output 'x'\n"))
	if err != nil {
		t.Fatal(err)
	}
	pfx, err := statements.PutFile(ctx, e.panel.Store, me, acme, []byte("not really a pfx"))
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{1}, 16)
	settings := verify.DefaultSettings()
	settings.ChocolateySources = append(settings.ChocolateySources, verify.ChocolateySource{Name: "nexus",
		URL: "https://nexus.example.com/", Priority: 1, Enabled: true, User: "builder", PasswordSecret: "Nexus"})
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: company, Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: settings, Computers: []verify.Computer{{ID: pc, Name: "OFFICE-01", Groups: []string{"office"}}},
		Files: map[string]string{"groups/office/scripts/10-wifi.ps1": hex.EncodeToString(script[:]),
			"groups/office/cert.pfx": hex.EncodeToString(pfx[:])},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{"Wifi": verify.SecretHash(company, "Wifi", salt, []byte("w")),
			"Nexus": verify.SecretHash(company, "Nexus", salt, []byte("n"))}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "",
		[]statements.Secret{{Name: "Wifi", Salt: salt, Value: []byte("w")}, {Name: "Nexus", Salt: salt, Value: []byte("n")}}); err != nil {
		t.Fatal(err)
	}

	// A found with no lost: refused
	owner.get(page)
	if code, _ := owner.post(page+"/found", nil); code != http.StatusOK || !strings.Contains(owner.last, "It isn&#39;t marked lost") {
		t.Fatalf("a found with no lost: %d %.4000s", code, owner.last)
	}
	// A job it was given, with a secret (its run never told started)
	jobScript, _ := statements.PutFile(ctx, e.panel.Store, me, acme, []byte("Write-Output job\n"))
	now := e.clock.now().UTC().Truncate(time.Second)
	jraw, _ := verify.Marshal(verify.Job{Format: 1, Type: "job", SignedAt: now, Company: company, ID: strings.Repeat("1a", 16),
		Computers: []string{pc}, Script: hex.EncodeToString(jobScript[:]), RunAs: "system", Secrets: []string{"Nexus"},
		StartAfter: now, Expires: now.Add(24 * time.Hour), Limit: 60})
	js, _ := anna.SignStatement(jraw, softkey.Options{})
	if err := statements.SubmitJob(ctx, e.panel.Store, me, acme, js, ""); err != nil {
		t.Fatal(err)
	}
	// Its run gone past the company's period (v1.3, 26a): the job's secret still held, by the signed job
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM job_runs WHERE company_id = $1`, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// A message the computers don't take, no action: refused, no draft
	for form, want := range map[string]string{"call \u202esu": "The message isn&#39;t one the computers take", "": "Choose a lock or a wipe."} {
		owner.get(page)
		action := "lock"
		if form == "" {
			action = "explode"
		}
		if code, _ := owner.post(page+"/lost", url.Values{"action": {action}, "message": {form}}); code != http.StatusOK || !strings.Contains(owner.last, want) {
			t.Fatalf("%q: %d %.4000s", form, code, owner.last)
		}
	}
	// The lost's draft, for wmanager-sign
	owner.get(page)
	if code, _ := owner.post(page+"/lost", url.Values{"action": {"lock"}, "message": {"  Call ACME: +48 600 100 200 "}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "run wmanager-sign sign Acme") || !strings.Contains(owner.last, pc[:8]) {
		t.Fatalf("the lost's draft: %d %.4000s", code, owner.last)
	}
	ds, _ := statements.Drafts(ctx, e.panel.Store, me, acme)
	if len(ds) != 1 || ds[0].Type != "lost" {
		t.Fatalf("drafts: %+v", ds)
	}
	full, _ := statements.DraftBody(ctx, e.panel.Store, me, acme, ds[0].ID)
	var body map[string]string
	if err := json.Unmarshal(full.Body, &body); err != nil || body["computer"] != pc || body["action"] != "lock" || body["message"] != "Call ACME: +48 600 100 200" {
		t.Fatalf("the draft: %s %v", full.Body, err)
	}
	// A person of the company: refused
	person.get(page)
	if code, _ := person.post(page+"/lost", url.Values{"action": {"lock"}, "message": {""}}); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("a person's mark: %d", code)
	}

	// Signed (as wmanager-sign does), and the computer contacting the server from somewhere
	mraw, _ := verify.Marshal(verify.Mark{Format: 1, Type: "lost", SignedAt: e.clock.now().UTC().Truncate(time.Second), Company: company,
		Computer: pc, Admins: 1, Action: "lock", Message: "Call ACME: +48 600 100 200"})
	mark, _ := anna.SignStatement(mraw, softkey.Options{})
	if err := statements.SubmitMark(ctx, e.panel.Store, me, acme, mark, ds[0].ID, e.clock.now()); err != nil {
		t.Fatal(err)
	}
	if err := computers.NoteAddress(ctx, e.panel.Store, computers.Computer{ID: pc, Company: acme, Name: "OFFICE-01"}, "203.0.113.5", e.clock.now()); err != nil {
		t.Fatal(err)
	}
	if err := statements.ReportMarkStep(ctx, e.panel.Store, acme, pc, mark.Hash(), "locked", "restarting now", e.clock.now()); err != nil {
		t.Fatal(err)
	}
	owner.get(page)
	for _, want := range []string{"Lost, to be locked: signed ", " by Owner", "Message on the recovery screen:</span> Call ACME",
		"Its agent is older than v1.2", "Windows Home can&#39;t be locked by BitLocker", "The server no longer gives it secrets",
		"It is found: prepare the end of the mark", "203.0.113.5", "What it held, to change",
		"Secrets its groups&#39; scripts declare (Wi-Fi, VPN, scripts): Wifi", "Package sources&#39; passwords: Nexus",
		"Secrets of the signed jobs it was given: Nexus",
		"groups/office/cert.pfx", "Its WireGuard tunnels", "office</li>",
		"locked: BitLocker&#39;s recovery forced, restarting.", "restarting now"} {
		if !strings.Contains(owner.last, want) {
			t.Errorf("the lost computer's page lacks %q", want)
		}
	}
	if t.Failed() {
		t.Fatalf("%.8000s", owner.last)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "lost (lock)") {
		t.Fatalf("the company's list: %.4000s", owner.last)
	}
	// A person with the right "data" for it sees its marks, not where it is, what it held, nor the forms
	owner.get("/c/" + acme + "/member/" + personID)
	if code, _ := owner.post("/c/"+acme+"/member/"+personID, url.Values{"rights": {"data"}, "computers": {pc}}); code != http.StatusOK {
		t.Fatalf("the person's rights: %d", code)
	}
	person.get(page)
	if !strings.Contains(person.last, "Lost, to be locked: signed ") || strings.Contains(person.last, "203.0.113.5") ||
		strings.Contains(person.last, "What it held") || strings.Contains(person.last, "/lost\"") || strings.Contains(person.last, "/found\"") {
		t.Fatalf("a person's view: %.6000s", person.last)
	}
	// The found's draft
	owner.get(page)
	if code, _ := owner.post(page+"/found", nil); code != http.StatusOK || !strings.Contains(owner.last, "run wmanager-sign sign Acme") {
		t.Fatalf("the found's draft: %d", code)
	}
	if ds, _ := statements.Drafts(ctx, e.panel.Store, me, acme); len(ds) != 1 || ds[0].Type != "found" {
		t.Fatalf("drafts: %+v", ds)
	}

	// A wipe signed: no lost's form, a lost refused; the Home wipe's note
	wraw, _ := verify.Marshal(verify.Mark{Format: 1, Type: "lost", SignedAt: e.clock.now().UTC().Truncate(time.Second).Add(time.Second),
		Company: company, Computer: pc, Admins: 1, Action: "wipe"})
	wipe, _ := anna.SignStatement(wraw, softkey.Options{})
	if err := statements.SubmitMark(ctx, e.panel.Store, me, acme, wipe, "", e.clock.now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	owner.get(page)
	if strings.Contains(owner.last, "Mark it lost") || !strings.Contains(owner.last, "Its recovery keys are deleted from the server") ||
		!strings.Contains(owner.last, "once older than its limit: 30 days by default") || !strings.Contains(owner.last, "the wipe worked in the trial") {
		t.Fatalf("a wipe's page: %.6000s", owner.last)
	}
	if code, _ := owner.post(page+"/lost", url.Values{"action": {"lock"}, "message": {""}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "only a found ends that") {
		t.Fatalf("a lost over a wipe: %d", code)
	}

	// A state that no longer names it: what it held still listed (the state before named it)
	raw2, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: company, Admins: 1, Serial: 2, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{}, Files: map[string]string{},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st2, _ := anna.SignStatement(raw2, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st2, "", nil); err != nil {
		t.Fatal(err)
	}
	owner.get(page)
	if !strings.Contains(owner.last, "groups/office/cert.pfx") || !strings.Contains(owner.last, "declare (Wi-Fi, VPN, scripts): Wifi") {
		t.Fatalf("held after a state without it: %.6000s", owner.last)
	}
}

// A found that ended (a later admin list dropped its signer's key) is confirmed again from the computer's page: the
// panel prepares a found over it, labelled so, and the server takes it signed by a current administrator; over a found
// that stands nothing is offered, and a found's draft is refused.
func TestFoundConfirmedAgain(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	pc := strings.Repeat("b2", 32)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-02')`, pc, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	bob, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	if code, out := e.api("POST", "companies/"+acme+"/chain", tok, first); code != http.StatusOK {
		t.Fatalf("the first list: %d %s", code, out)
	}
	h := first.Hash()
	company := hex.EncodeToString(h[:])
	at := e.clock.now().UTC().Truncate(time.Second)
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: at, Company: company, Admins: 1, Serial: 1,
		Server: "https://wm.example.com", Release: strings.Repeat("ab", 32), Settings: verify.DefaultSettings(),
		Computers: []verify.Computer{{ID: pc, Name: "OFFICE-02", Groups: []string{"office"}}}, Files: map[string]string{},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	mark := func(by *softkey.Key, typ string, admins int64, at time.Time) verify.Signed {
		m := verify.Mark{Format: 1, Type: typ, SignedAt: at, Company: company, Computer: pc, Admins: admins}
		if typ == verify.TypeLost {
			m.Action = verify.MarkLock
		}
		raw, err := verify.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		s, err := by.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for i, typ := range []string{verify.TypeLost, verify.TypeFound} {
		if err := statements.SubmitMark(ctx, e.panel.Store, me, acme, mark(anna, typ, 1, at.Add(time.Duration(i)*time.Second)), "", e.clock.now()); err != nil {
			t.Fatal(err)
		}
	}
	page := "/c/" + acme + "/computer/" + pc

	// Its found stands: nothing to confirm
	owner.get(page)
	if strings.Contains(owner.last, "Confirm the found again") {
		t.Fatalf("a found standing offered to confirm: %.6000s", owner.last)
	}
	if code, _ := owner.post(page+"/found", nil); code != http.StatusOK || !strings.Contains(owner.last, "It isn&#39;t marked lost") {
		t.Fatalf("a found over a found standing: %d %.4000s", code, owner.last)
	}

	// A list that drops Anna's key ends her found: confirmed again, signed by Bob
	e.clock.add(time.Minute)
	if code, out := e.api("POST", "companies/"+acme+"/chain", tok, nextList(t, first, 2, anna, e.clock.now().UTC(), bob)); code != http.StatusOK {
		t.Fatalf("the second list: %d %s", code, out)
	}
	owner.get(page)
	if !strings.Contains(owner.last, "Confirm the found again: prepare a found under the newest admin list") ||
		!strings.Contains(owner.last, "Its found ended: a later admin list dropped its signer&#39;s key") ||
		strings.Contains(owner.last, "It is found: prepare the end of the mark") {
		t.Fatalf("an ended found not offered to confirm: %.6000s", owner.last)
	}
	if code, _ := owner.post(page+"/found", nil); code != http.StatusOK || !strings.Contains(owner.last, "run wmanager-sign sign Acme") {
		t.Fatalf("the found's draft: %d %.4000s", code, owner.last)
	}
	ds, _ := statements.Drafts(ctx, e.panel.Store, me, acme)
	if len(ds) != 1 || ds[0].Type != "found" {
		t.Fatalf("drafts: %+v", ds)
	}
	again := mark(bob, verify.TypeFound, 2, e.clock.now().UTC().Truncate(time.Second).Add(time.Second))
	if err := statements.SubmitMark(ctx, e.panel.Store, me, acme, again, ds[0].ID, e.clock.now()); err != nil {
		t.Fatal(err)
	}
	owner.get(page)
	if strings.Contains(owner.last, "Confirm the found again") {
		t.Fatalf("a found confirmed still offered: %.6000s", owner.last)
	}
	if ms, err := statements.Marks(ctx, e.panel.Store, me, acme, pc, true); err != nil || len(ms) != 3 || ms[0].Type != "found" || ms[0].Ended {
		t.Fatalf("the marks: %+v %v", ms, err)
	}
}
