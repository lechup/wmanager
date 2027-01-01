package web

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/auth/authtest"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/store"
)

// An employee's account of a passkey alone (v1.5, part 44d-2): made at an invitation's page signed out (the passkey
// resident, the person verified), it signs in with the passkey alone and adds a second in a fresh session, never
// removing its only one; never a member, no setup link, no wmanager-sign code; a member's passkey offered alone is
// refused; an invitation for an account of a passkey alone, its passkey made there, replaces its passkeys, ends its
// sessions and removes its other bindings; the account goes with its last binding; not in a company with an SSO
// connection of its own, nor for an e-mail with an account of a password, or one disabled.
func TestEmployeePasskey(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://localhost" // the relying party: browsers refuse an IP address as its id
	newKey := func() *authtest.Passkey { return authtest.NewPasskey("localhost", "https://localhost") }
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	owner.post("/admin/company", url.Values{"name": {"Beta"}})
	acme, beta, me := owner.idOf("Acme"), owner.idOf("Beta"), owner.idOf("owner@example.com")
	for _, c := range []string{acme, beta} {
		owner.post("/admin/member", url.Values{"company": {c}, "account": {me}, "role": {"admin"}})
	}
	exec := func(sql string, args ...any) error {
		t.Helper()
		return e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
	}
	must := func(sql string, args ...any) {
		t.Helper()
		if err := exec(sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	str := func(sql string, args ...any) string {
		t.Helper()
		var s string
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&s) }); err != nil {
			t.Fatal(err)
		}
		return s
	}
	count := func(sql string, args ...any) string {
		t.Helper()
		return str(`SELECT count(*)::text FROM (`+sql+`) x`, args...)
	}
	logged := func(chain, action, like string) string {
		t.Helper()
		return count(`SELECT 1 FROM audit_log WHERE chain = $1 AND convert_from(entry, 'UTF8') LIKE $2 AND convert_from(entry, 'UTF8') LIKE $3`,
			chain, `%"`+action+`"%`, "%"+like+"%")
	}
	employee := func(company, name, email string) string {
		t.Helper()
		return str(`INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, $2, $3, now()) RETURNING id::text`, company, name, email)
	}
	invite := func(company, emp string) string {
		t.Helper()
		owner.post("/c/"+company+"/employee/"+emp+"/invite", nil)
		m := inviteRe.FindStringSubmatch(owner.last)
		if m == nil {
			t.Fatalf("no link: %.4000s", owner.last)
		}
		return "/invite/" + m[1]
	}
	anna, annaB := employee(acme, "Anna Nowak", "anna@example.com"), employee(beta, "Anna N.", "Anna@example.com")
	must(`INSERT INTO activity_days (company_id, computer_id, employee_id, day, rev, received_at, active_ms, not_gathered_ms, hours_ms, sums)
	      VALUES ($1, $2, $3::uuid, $4::date, 1, now(), 60000, 0, $5, '{}')`, acme, strings.Repeat("e1", 32), anna,
		e.clock.now().UTC().Format(time.DateOnly), make([]int64, 24))

	// The invitation's page signed out, no account of the e-mail: its passkey made there
	link := invite(acme, anna)
	out := e.browser()
	if code, _ := out.get(link); code != http.StatusOK || !strings.Contains(out.last, "Make the passkey and accept") ||
		!strings.Contains(out.last, `src="/static/passkey.js"`) || !strings.Contains(out.last, `data-begin="`+link+`/passkey/begin?for=new"`) {
		t.Fatalf("the page: %d %.4000s", code, out.last)
	}
	code, opts := out.postJSON(link+"/passkey/begin?for=new", "", nil)
	if code != http.StatusOK || !strings.Contains(string(opts), `"residentKey":"required"`) || !strings.Contains(string(opts), `"userVerification":"required"`) {
		t.Fatalf("begin: %d %s", code, opts)
	}
	// A security key not verifying the person: refused, the ceremony used up
	noUV := newKey()
	noUV.NoUV = true
	answer, _ := noUV.Register(opts)
	if code, body := out.postJSON(link+"/passkey/finish?name=Key", "", answer); code != http.StatusBadRequest {
		t.Fatalf("no verification: %d %s", code, body)
	}
	pk := newKey()
	answer, _ = pk.Register(opts)
	if code, body := out.postJSON(link+"/passkey/finish?name=Phone", "", answer); code != http.StatusBadRequest {
		t.Fatalf("the ceremony again: %d %s", code, body)
	}
	_, opts = out.postJSON(link+"/passkey/begin?for=new", "", nil)
	e.clock.add(6 * time.Minute)
	answer, _ = pk.Register(opts)
	if code, body := out.postJSON(link+"/passkey/finish?name=Phone", "", answer); code != http.StatusBadRequest {
		t.Fatalf("a ceremony past its time: %d %s", code, body)
	}
	_, opts = out.postJSON(link+"/passkey/begin?for=new", "", nil)
	answer, _ = pk.Register(opts)
	if code, body := out.postJSON(link+"/passkey/finish?name=", "", answer); code != http.StatusBadRequest {
		t.Fatalf("no name: %d %s", code, body)
	}
	if code, body := out.postJSON(link+"/passkey/finish?name=Phone", "", answer); code != http.StatusOK || string(body) != `{"redirect":"/c/`+acme+`/statistics/me"}` {
		t.Fatalf("finish: %d %s", code, body)
	}
	annaAcc := str(`SELECT id::text FROM accounts WHERE email = 'anna@example.com' AND passkey_only AND password_hash IS NULL AND name = 'Anna Nowak'`)
	if logged("server", "account.create", `"passkey_only":true`) != "1" || logged("server", "passkey.add", `"alone":true`) != "1" ||
		logged("company:"+acme, "employee.bind", `"passkey":"new"`) != "1" || count(`SELECT 1 FROM employee_invitations`) != "0" {
		t.Fatal("the entries or the invitation used")
	}
	if code, _ := out.get("/c/" + acme + "/statistics/me"); code != http.StatusOK || !strings.Contains(out.last, "Anna Nowak") {
		t.Fatalf("her page: %d %.3000s", code, out.last)
	}
	if code, _ := out.get("/"); code != http.StatusOK || !strings.Contains(out.last, `href="/c/`+acme+`/statistics/me"`) || strings.Contains(out.last, `href="/c/`+acme+`"`) {
		t.Fatalf("home: %.3000s", out.last)
	}
	if code, _ := out.get("/c/" + acme); code == http.StatusOK {
		t.Fatal("the company's page opened")
	}
	if code, _ := out.get(link); code != http.StatusNotFound {
		t.Fatalf("the link used: %d", code)
	}

	// Her account's page: the passkey alone said, its only one not removed, no wmanager-sign; a second one added
	out.get("/account")
	if !strings.Contains(out.last, "signs in with a passkey alone") || !strings.Contains(out.last, "your only passkey") ||
		strings.Contains(out.last, "/account/passkey/remove") || strings.Contains(out.last, "<h2>wmanager-sign</h2>") ||
		strings.Contains(out.last, "or enter a code") {
		t.Fatalf("the account page: %.6000s", out.last)
	}
	raw, _ := hex.DecodeString(str(`SELECT encode(id, 'hex') FROM passkeys WHERE account_id = $1`, annaAcc))
	only := base64.RawURLEncoding.EncodeToString(raw)
	if code, _ := out.post("/account/passkey/remove", url.Values{"id": {only}}); code != http.StatusConflict || !strings.Contains(out.last, "its only one stays") {
		t.Fatalf("its only passkey removed: %d", code)
	}
	if code, _ := out.post("/account/sign-code", nil); code != http.StatusForbidden || count(`SELECT 1 FROM sign_codes`) != "0" {
		t.Fatalf("a wmanager-sign code: %d", code)
	}
	out.get("/account")
	code, opts = out.postJSON("/account/passkey/begin", "", nil)
	if code != http.StatusOK || !strings.Contains(string(opts), `"residentKey":"required"`) || !strings.Contains(string(opts), `"userVerification":"required"`) {
		t.Fatalf("a second one: %d %s", code, opts)
	}
	pk2 := newKey()
	answer, _ = pk2.Register(opts)
	if code, body := out.postJSON("/account/passkey/finish?name=Laptop", "", answer); code != http.StatusOK {
		t.Fatalf("the second one: %d %s", code, body)
	}
	if out.get("/account"); strings.Count(out.last, "/account/passkey/remove") != 2 {
		t.Fatalf("two to remove: %.6000s", out.last)
	}

	// The owner: listed as an employee's, no setup link, never made a member (the form and the database refuse)
	owner.get("/admin")
	if !strings.Contains(owner.last, "employee&#39;s passkey") || strings.Contains(owner.last, `<option value="`+annaAcc+`"`) {
		t.Fatalf("the owner's list: %.8000s", owner.last)
	}
	if code, _ := owner.post("/admin/link", url.Values{"account": {annaAcc}}); code != http.StatusConflict {
		t.Fatalf("a setup link: %d", code)
	}
	if code, _ := owner.post("/admin/member", url.Values{"company": {acme}, "account": {annaAcc}, "role": {"person"}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "never a member of a company") {
		t.Fatalf("a member: %d", code)
	}
	if err := exec(`INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'person')`, annaAcc, acme); err == nil ||
		!strings.Contains(err.Error(), "passkey alone") {
		t.Fatalf("the database's membership: %v", err)
	}
	if err := exec(`UPDATE accounts SET password_hash = 'x' WHERE id = $1`, annaAcc); err == nil {
		t.Fatal("a password given")
	}
	if err := exec(`UPDATE accounts SET passkey_only = false WHERE id = $1`, annaAcc); err == nil {
		t.Fatal("turned into another account")
	}

	// Signed out, she signs in with a passkey alone; the answer once; a member's passkey refused, a key not verifying
	// her, one of no account here
	out.post("/signout", nil)
	if out.get("/signin"); !strings.Contains(out.last, "Sign in with a passkey") || !strings.Contains(out.last, `src="/static/passkey.js"`) {
		t.Fatalf("the sign-in page: %.3000s", out.last)
	}
	code, opts = out.postJSON("/signin/passkey-alone/begin", "", nil)
	if code != http.StatusOK || strings.Contains(string(opts), "allowCredentials") || !strings.Contains(string(opts), `"userVerification":"required"`) {
		t.Fatalf("begin alone: %d %s", code, opts)
	}
	answer, _ = pk.Assert(opts)
	if code, body := out.postJSON("/signin/passkey-alone/finish", "", answer); code != http.StatusOK || string(body) != `{"redirect":"/"}` {
		t.Fatalf("signed in alone: %d %s", code, body)
	}
	if code, _ := out.get("/c/" + acme + "/statistics/me"); code != http.StatusOK {
		t.Fatalf("her page signed in: %d", code)
	}
	u, _ := url.Parse(e.srv.URL + "/signin/passkey-alone/finish")
	if hasCookie(out.c.Jar.Cookies(u), passkeyAloneCookie) {
		t.Fatal("the ceremony's cookie kept")
	}
	if code, _ := out.postJSON("/signin/passkey-alone/finish", "", answer); code != http.StatusBadRequest {
		t.Fatalf("the answer again: %d", code)
	}
	if logged("server", "signin", annaAcc) == "0" {
		t.Fatal("the sign-in's entry")
	}
	member := e.person(owner, "member@example.com", acme, "person")
	member.get("/account")
	_, opts = member.postJSON("/account/passkey/begin", "", nil)
	mk := newKey()
	answer, _ = mk.Register(opts)
	if code, _ := member.postJSON("/account/passkey/finish?name=Key", "", answer); code != http.StatusOK {
		t.Fatalf("the member's passkey: %d", code)
	}
	try := func(k *authtest.Passkey) (int, string) {
		t.Helper()
		e.clock.add(time.Minute) // a sign-in's two requests count against the address, 20 a minute
		b := e.browser()
		code, opts := b.postJSON("/signin/passkey-alone/begin", "", nil)
		if code != http.StatusOK {
			t.Fatalf("begin: %d", code)
		}
		answer, _ := k.Assert(opts)
		code, body := b.postJSON("/signin/passkey-alone/finish", "", answer)
		return code, string(body)
	}
	if code, body := try(mk); code != http.StatusBadRequest || body != `{"error":"second"}` {
		t.Fatalf("a member's passkey alone: %d %s", code, body)
	}
	pk.NoUV = true
	if code, _ := try(pk); code != http.StatusBadRequest {
		t.Fatalf("not verified: %d", code)
	}
	pk.NoUV = false
	stranger := newKey()
	stranger.SetHandle(base64.RawURLEncoding.EncodeToString(make([]byte, 16)))
	if code, _ := try(stranger); code != http.StatusBadRequest {
		t.Fatalf("no account's: %d", code)
	}
	if code, _ := try(pk2); code != http.StatusOK {
		t.Fatalf("the second passkey: %d", code)
	}
	b := e.browser()
	if code, _ := b.postJSON("/signin/passkey-alone/finish", "", answer); code != http.StatusBadRequest {
		t.Fatalf("no ceremony: %d", code)
	}
	// Its ceremony past its 5 minutes; a passkey whose counter went back (a cloned one)
	_, opts = b.postJSON("/signin/passkey-alone/begin", "", nil)
	e.clock.add(6 * time.Minute)
	answer, _ = pk2.Assert(opts)
	if code, _ := b.postJSON("/signin/passkey-alone/finish", "", answer); code != http.StatusBadRequest {
		t.Fatalf("a ceremony past its time: %d", code)
	}
	pk2.SetCounter(0)
	if code, _ := try(pk2); code != http.StatusBadRequest {
		t.Fatalf("a counter gone back: %d", code)
	}
	pk2.SetCounter(100)

	// Beta invites her too, signed in she accepts with her passkey (kept); then Acme's new invitation, her passkeys
	// lost: the new one replaces them, her sessions end, Beta's binding goes
	linkB := invite(beta, annaB)
	if out.get(linkB); !strings.Contains(out.last, "<button>Accept") {
		t.Fatalf("Beta's invitation signed in: %.3000s", out.last)
	}
	if code, _ := out.post(linkB, nil); code != http.StatusOK || count(`SELECT 1 FROM employee_accounts WHERE account_id = $1`, annaAcc) != "2" {
		t.Fatalf("accepted in Beta: %d", code)
	}
	link = invite(acme, anna)
	fresh := e.browser()
	if fresh.get(link); !strings.Contains(fresh.last, "Lost your passkey?") || !strings.Contains(fresh.last, "Make a new passkey and accept") ||
		!strings.Contains(fresh.last, `data-begin="`+link+`/passkey/begin?for=replace"`) {
		t.Fatalf("the page for her account: %.4000s", fresh.last)
	}
	if code, body := fresh.postJSON(link+"/passkey/begin?for=new", "", nil); code != http.StatusConflict || string(body) != `{"error":"account"}` {
		t.Fatalf("a page for a new account, hers there: %d %s", code, body)
	}
	_, opts = fresh.postJSON(link+"/passkey/begin?for=replace", "", nil)
	pk3 := newKey()
	answer, _ = pk3.Register(opts)
	if code, body := fresh.postJSON(link+"/passkey/finish?name=New", "", answer); code != http.StatusOK {
		t.Fatalf("replaced: %d %s", code, body)
	}
	if str(`SELECT id::text FROM accounts WHERE email = 'anna@example.com'`) != annaAcc || count(`SELECT 1 FROM passkeys WHERE account_id = $1`, annaAcc) != "1" ||
		count(`SELECT 1 FROM employee_accounts WHERE account_id = $1`, annaAcc) != "1" {
		t.Fatal("her account, passkeys or bindings after")
	}
	if code, _ := out.get("/"); code != http.StatusOK || !strings.Contains(out.last, `action="/signin"`) {
		t.Fatalf("her old session: %d %.2000s", code, out.last)
	}
	if code, _ := try(pk); code != http.StatusBadRequest {
		t.Fatalf("the old passkey: %d", code)
	}
	if code, _ := try(pk3); code != http.StatusOK {
		t.Fatalf("the new passkey: %d", code)
	}
	if logged("server", "passkey.replace", `"removed":2`) != "1" || logged("company:"+acme, "employee.bind", `"passkey":"replaced"`) != "1" ||
		logged("company:"+beta, "employee.unbind", `"why":"passkeys replaced"`) != "1" {
		t.Fatal("the replacement's entries")
	}
	// Beta's new invitation, her account no longer bound there: no passkey replaced by it (decided 2027-01-01), she
	// signs in with hers and accepts; a lost one, a company she is bound in invites her
	linkB = invite(beta, annaB)
	again := e.browser()
	if again.get(linkB); strings.Contains(again.last, "passkey/begin") || !strings.Contains(again.last, "Sign in as anna@example.com") ||
		!strings.Contains(again.last, "already shows you your statistics replaces it") {
		t.Fatalf("Beta's page, not bound there: %.4000s", again.last)
	}
	if code, body := again.postJSON(linkB+"/passkey/begin?for=replace", "", nil); code != http.StatusConflict || string(body) != `{"error":"account"}` {
		t.Fatalf("replaced from Beta: %d %s", code, body)
	}

	// Not offered: an e-mail with an account of a password (it signs in), one disabled, a company with SSO of its own
	fresh = e.browser() // signed in as her by the replacement
	pw := employee(acme, "Member", "member@example.com")
	linkPw := invite(acme, pw)
	if fresh.get(linkPw); strings.Contains(fresh.last, "passkey/begin") || !strings.Contains(fresh.last, "Sign in as member@example.com") {
		t.Fatalf("an account of a password: %.3000s", fresh.last)
	}
	if code, body := fresh.postJSON(linkPw+"/passkey/begin", "", nil); code != http.StatusConflict || string(body) != `{"error":"account"}` {
		t.Fatalf("begin for an account of a password: %d %s", code, body)
	}
	link = invite(acme, anna)
	must(`UPDATE accounts SET disabled = true WHERE id = $1`, annaAcc)
	if fresh.get(link); strings.Contains(fresh.last, "passkey/begin") || !strings.Contains(fresh.last, "is disabled") {
		t.Fatalf("disabled: %.3000s", fresh.last)
	}
	if code, _ := fresh.postJSON(link+"/passkey/begin?for=replace", "", nil); code != http.StatusConflict {
		t.Fatalf("begin disabled: %d", code)
	}
	if code, _ := try(pk3); code != http.StatusBadRequest {
		t.Fatalf("a disabled account's passkey: %d", code)
	}
	must(`UPDATE accounts SET disabled = false WHERE id = $1`, annaAcc)
	_, opts = fresh.postJSON(link+"/passkey/begin?for=replace", "", nil)
	must(`INSERT INTO sso_connections (company_id, name, issuer, client_id, client_secret, groups_claim, set_at)
	      VALUES ($1, 'IdP', 'https://idp.example', 'c', 's', 'groups', now())`, acme)
	if fresh.get(link); strings.Contains(fresh.last, "passkey/begin") {
		t.Fatalf("a company with SSO: %.3000s", fresh.last)
	}
	answer, _ = newKey().Register(opts)
	if code, _ := fresh.postJSON(link+"/passkey/finish?name=X", "", answer); code != http.StatusConflict {
		t.Fatalf("finish in a company with SSO: %d", code)
	}
	must(`DELETE FROM sso_connections WHERE company_id = $1`, acme)
	if code, body := fresh.postJSON("/invite/"+strings.Repeat("A", 43)+"/passkey/begin", "", nil); code != http.StatusNotFound || string(body) != `{"error":"invalid"}` {
		t.Fatalf("no invitation: %d %s", code, body)
	}

	// One new e-mail invited by both companies (and by Acme twice, two employees of hers), the pages begun: the first
	// makes the account, the others' ceremonies (made for another new account) are refused, Acme's too though she is
	// bound there now (its passkey would replace hers unwarned)
	ewa, ewaB, ewa2 := employee(acme, "Ewa", "ewa@example.com"), employee(beta, "Ewa", "ewa@example.com"), employee(acme, "Ewa 2", "ewa@example.com")
	l1, l2, l3 := invite(acme, ewa), invite(beta, ewaB), invite(acme, ewa2)
	b1, b2, b3 := e.browser(), e.browser(), e.browser()
	_, o1 := b1.postJSON(l1+"/passkey/begin?for=new", "", nil)
	_, o2 := b2.postJSON(l2+"/passkey/begin?for=new", "", nil)
	_, o3 := b3.postJSON(l3+"/passkey/begin?for=new", "", nil)
	a1, _ := newKey().Register(o1)
	a2, _ := newKey().Register(o2)
	a3, _ := newKey().Register(o3)
	if code, _ := b1.postJSON(l1+"/passkey/finish?name=A", "", a1); code != http.StatusOK {
		t.Fatalf("the first: %d", code)
	}
	if code, body := b3.postJSON(l3+"/passkey/finish?name=C", "", a3); code != http.StatusConflict || string(body) != `{"error":"account"}` ||
		count(`SELECT 1 FROM passkeys p JOIN accounts a ON a.id = p.account_id WHERE a.email = 'ewa@example.com' AND p.name = 'A'`) != "1" {
		t.Fatalf("Acme's other, begun for a new account: %d %s", code, body)
	}
	if code, body := b2.postJSON(l2+"/passkey/finish?name=B", "", a2); code != http.StatusConflict || string(body) != `{"error":"account"}` ||
		count(`SELECT 1 FROM employee_accounts b JOIN accounts a ON a.id = b.account_id WHERE a.email = 'ewa@example.com'`) != "1" {
		t.Fatalf("the second, begun for another account: %d %s", code, body)
	}
	// Its page still shown: begun again, refused too (no replacing her new passkey unwarned); opened again, it says so
	if code, _ := b2.postJSON(l2+"/passkey/begin?for=new", "", nil); code != http.StatusConflict {
		t.Fatalf("the stale page begun again: %d", code)
	}
	if b2.get(l2); !strings.Contains(b2.last, "Lost your passkey?") {
		t.Fatalf("the page opened again: %.3000s", b2.last)
	}
	// Acme's new invitation (she is bound there), its ceremony begun, her account removed by the owner before it is
	// answered (an e-mail taken, decided 2027-01-01): refused, its id never taken again; the removal in both logs
	evaAcc := str(`SELECT id::text FROM accounts WHERE email = 'ewa@example.com'`)
	l1 = invite(acme, ewa)
	_, o1 = b2.postJSON(l1+"/passkey/begin?for=replace", "", nil)
	owner.get("/admin")
	if !strings.Contains(owner.last, `action="/admin/account/remove"`) {
		t.Fatalf("no removal on the owner's page: %.8000s", owner.last)
	}
	if code, _ := member.post("/admin/account/remove", url.Values{"account": {evaAcc}, "email": {"ewa@example.com"}}); code != http.StatusNotFound {
		t.Fatalf("removed by a member: %d", code)
	}
	if code, _ := owner.post("/admin/account/remove", url.Values{"account": {str(`SELECT id::text FROM accounts WHERE email = 'member@example.com'`)}, "email": {"member@example.com"}}); code != http.StatusBadRequest {
		t.Fatalf("a member's account removed so: %d", code)
	}
	if code, _ := owner.post("/admin/account/remove", url.Values{"account": {evaAcc}, "email": {"anna@example.com"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "The e-mail typed isn") || count(`SELECT 1 FROM accounts WHERE id = $1`, evaAcc) != "1" {
		t.Fatalf("removed, another e-mail typed: %d", code)
	}
	if code, _ := owner.post("/admin/account/remove", url.Values{"account": {evaAcc}, "email": {"ewa@example.com"}}); code != http.StatusOK || count(`SELECT 1 FROM accounts WHERE id = $1`, evaAcc) != "0" ||
		logged("company:"+acme, "employee.unbind", "removed by the server's owner") != "1" || logged("server", "account.remove", `"why":"by the owner"`) != "1" {
		t.Fatalf("removed by the owner: %d", code)
	}
	a1, _ = newKey().Register(o1)
	if code, body := b2.postJSON(l1+"/passkey/finish?name=B", "", a1); code != http.StatusConflict || count(`SELECT 1 FROM accounts WHERE id = $1`, evaAcc) != "0" {
		t.Fatalf("a ceremony for an account gone: %d %s", code, body)
	}
	// Bound in both companies, her employee removed in one: kept by the server's removal of unbound accounts
	signedIn := func(k *authtest.Passkey) *browser {
		t.Helper()
		e.clock.add(time.Minute)
		b := e.browser()
		_, opts := b.postJSON("/signin/passkey-alone/begin", "", nil)
		answer, _ := k.Assert(opts)
		if code, _ := b.postJSON("/signin/passkey-alone/finish", "", answer); code != http.StatusOK {
			t.Fatalf("signed in: %d", code)
		}
		return b
	}
	both := signedIn(pk3)
	both.get(linkB)
	if code, _ := both.post(linkB, nil); code != http.StatusOK || count(`SELECT 1 FROM employee_accounts WHERE account_id = $1`, annaAcc) != "2" {
		t.Fatalf("bound in both: %d", code)
	}
	must(`DELETE FROM employees WHERE id = $1`, anna)
	if n, err := records.RemoveUnbound(ctx, e.panel.Store); err != nil || n != 0 || count(`SELECT 1 FROM accounts WHERE id = $1`, annaAcc) != "1" {
		t.Fatalf("removed, still bound in Beta: %d %v", n, err)
	}
	// A member's account bound, its employee removed: the member stays
	member.get(linkPw)
	if code, _ := member.post(linkPw, nil); code != http.StatusOK {
		t.Fatalf("the member accepts: %d", code)
	}
	must(`DELETE FROM employees WHERE id = $1`, pw)
	if count(`SELECT 1 FROM accounts WHERE email = 'member@example.com'`) != "1" {
		t.Fatal("a member's account removed with its binding")
	}

	// Two accounts left unbound, one's employee removed, the other's left: removed by the server, each in its log
	ola := employee(acme, "Ola", "ola@example.com")
	link = invite(acme, ola)
	_, opts = fresh.postJSON(link+"/passkey/begin", "", nil)
	answer, _ = newKey().Register(opts)
	if code, _ := fresh.postJSON(link+"/passkey/finish?name=Ola", "", answer); code != http.StatusOK || count(`SELECT 1 FROM accounts WHERE email = 'ola@example.com'`) != "1" {
		t.Fatalf("Ola's account: %d", code)
	}
	must(`DELETE FROM employees WHERE id = $1`, ola)
	must(`UPDATE employees SET left_on = current_date WHERE id = $1`, annaB)
	if n, err := records.RemoveUnbound(ctx, e.panel.Store); err != nil || n != 2 || count(`SELECT 1 FROM accounts WHERE email = 'ola@example.com'`) != "0" {
		t.Fatalf("Ola's and her account, unbound: %d %v", n, err)
	}
	if count(`SELECT 1 FROM accounts WHERE id = $1`, annaAcc) != "0" || count(`SELECT 1 FROM passkeys WHERE account_id = $1`, annaAcc) != "0" ||
		count(`SELECT 1 FROM accounts WHERE email = 'member@example.com'`) != "1" || logged("server", "account.remove", annaAcc) != "1" {
		t.Fatal("her account after leaving, or another's")
	}
	if code, _ := try(pk3); code != http.StatusBadRequest {
		t.Fatalf("a left employee's passkey: %d", code)
	}

	// An account bound nowhere (her employee left), invited again before the server removes it: taken for none, its
	// page makes a new account (or she signs in with her passkey and accepts), the old one removed when the passkey is
	// begun, in the server's log (the review's)
	e.clock.add(time.Minute)
	iza := employee(acme, "Iza", "iza@example.com")
	link = invite(acme, iza)
	first := e.browser()
	_, opts = first.postJSON(link+"/passkey/begin?for=new", "", nil)
	answer, _ = newKey().Register(opts)
	if code, _ := first.postJSON(link+"/passkey/finish?name=Iza", "", answer); code != http.StatusOK {
		t.Fatalf("Iza's account: %d", code)
	}
	izaOld := str(`SELECT id::text FROM accounts WHERE email = 'iza@example.com'`)
	must(`UPDATE employees SET left_on = current_date WHERE id = $1`, iza)
	iza2 := employee(acme, "Iza", "iza@example.com")
	link = invite(acme, iza2)
	page := e.browser()
	if page.get(link); strings.Contains(page.last, "Lost your passkey?") || !strings.Contains(page.last, "Sign in as iza@example.com") ||
		!strings.Contains(page.last, `data-begin="`+link+`/passkey/begin?for=new"`) {
		t.Fatalf("the page for an account bound nowhere: %.4000s", page.last)
	}
	_, opts = page.postJSON(link+"/passkey/begin?for=new", "", nil)
	if count(`SELECT 1 FROM accounts WHERE id = $1`, izaOld) != "0" || logged("server", "account.remove", izaOld) != "1" {
		t.Fatal("the account bound nowhere, the passkey begun")
	}
	answer, _ = newKey().Register(opts)
	if code, body := page.postJSON(link+"/passkey/finish?name=Iza", "", answer); code != http.StatusOK ||
		count(`SELECT 1 FROM employee_accounts b JOIN accounts a ON a.id = b.account_id AND a.passkey_only WHERE a.email = 'iza@example.com' AND b.employee_id = $1`, iza2) != "1" {
		t.Fatalf("her new account: %d %s", code, body)
	}
}
