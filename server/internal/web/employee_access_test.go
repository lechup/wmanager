package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/activity"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/store"
)

var inviteRe = regexp.MustCompile(`/invite/([A-Za-z0-9_-]{43})`)

// The employee's own statistics (v1.5, part 44d-1): an invitation from their form, shown once or sent by e-mail (a
// newer replacing it); its link's page signed out (sign in first, the home page leading back), as another account
// (refused), as the account of its e-mail (taken once: bound); their own page and export, of all their computers,
// each an entry ("own"); nothing else of the company; lost on their leaving date; one account an employee; a newer
// invitation taken by another account binding it in place of the first.
func TestEmployeeInvitation(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	other := e.person(owner, "person@example.com", acme, "person")
	jan := e.person(owner, "jan@example.com", "", "")
	desk, gone := strings.Repeat("e1", 32), strings.Repeat("e2", 32)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	count := func(sql string, args ...any) int {
		t.Helper()
		var n int
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	entries := func(action string) int {
		t.Helper()
		return count(`SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE $2`, acme, `%"`+action+`"%`)
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $2, '\x00', 'DESK-07', 5)`, desk, acme)
	var janID, ewaID, piotrID string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, x := range []struct {
			id          *string
			name, email string
		}{{&janID, "Jan Kowalski", " Jan@Example.com"}, {&ewaID, "Ewa Nowak", ""}, {&piotrID, "Piotr Zieliński", "jan@example.com"}} {
			if err := tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, $2, $3, now()) RETURNING id::text`,
				acme, x.name, x.email).Scan(x.id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	jan32 := strings.ReplaceAll(janID, "-", "")
	now := e.clock.now()
	today := now.UTC().Format(time.DateOnly)
	yesterday := now.UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	hours := make([]int64, 24)
	hours[10] = 3_600_000
	for _, d := range []struct{ pc, day string }{{desk, today}, {gone, yesterday}} {
		exec(`INSERT INTO activity_days (company_id, computer_id, employee_id, day, rev, received_at, active_ms, not_gathered_ms, hours_ms, sums)
		      VALUES ($1, $2, $3::uuid, $4::date, 1, now(), 3600000, 0, $5, '{"programs":[{"program":"C:\\a\\word.exe","ms":3600000}]}')`, acme, d.pc, janID, d.day, hours)
	}

	// The form: no one sees them; invited, the link shown once (no e-mail), an entry
	form := "/c/" + acme + "/employee/" + janID
	owner.get(form)
	if !strings.Contains(owner.last, "No account sees their statistics.") || !strings.Contains(owner.last, ">Invite them</button>") {
		t.Fatalf("the form: %.8000s", owner.last)
	}
	if code, _ := owner.post(form+"/invite", nil); code != http.StatusOK || !strings.Contains(owner.last, "shown only now") {
		t.Fatalf("invited: %d %.8000s", code, owner.last)
	}
	m := inviteRe.FindStringSubmatch(owner.last)
	if m == nil || !strings.Contains(owner.last, "https://wm.example.com/invite/"+m[1]) || !strings.Contains(owner.last, "An invitation waits until") {
		t.Fatalf("no link: %.8000s", owner.last)
	}
	first := m[1]
	if entries("employee.invite") != 1 || count(`SELECT count(*) FROM employee_invitations WHERE email = 'jan@example.com'`) != 1 {
		t.Fatal("the invitation's entry or row")
	}
	// No e-mail on the list: none made
	if code, _ := owner.post("/c/"+acme+"/employee/"+ewaID+"/invite", nil); code != http.StatusBadRequest || !strings.Contains(owner.last, "no invitation made") {
		t.Fatalf("no e-mail: %d %.3000s", code, owner.last)
	}
	// A person isn't an administrator: refused
	if code, _ := other.post(form+"/invite", nil); code == http.StatusOK || entries("employee.invite") != 1 {
		t.Fatal("a person invited:", code)
	}
	// The server's e-mail: sent, not shown; the first link no longer good
	mail := &pageMail{}
	e.panel.Mail = mail
	owner.post(form+"/invite", nil)
	if !strings.Contains(owner.last, "The invitation was sent to jan@example.com.") || strings.Contains(owner.last, "shown only now") || len(mail.sent) != 1 ||
		!strings.HasPrefix(mail.sent[0], "jan@example.com|Acme: your statistics of use|") {
		t.Fatalf("sent: %q %.3000s", mail.sent, owner.last)
	}
	m = inviteRe.FindStringSubmatch(mail.sent[0])
	if m == nil || m[1] == first {
		t.Fatalf("the e-mail's link: %q", mail.sent)
	}
	link := "/invite/" + m[1]
	if code, _ := jan.get("/invite/" + first); code != http.StatusNotFound || !strings.Contains(jan.last, "isn&#39;t valid") {
		t.Fatalf("the replaced link: %d", code)
	}

	// Signed out: sign in first; the cookie for the home page
	out := e.browser()
	if code, _ := out.get(link); code != http.StatusOK || !strings.Contains(out.last, "Sign in as jan@example.com to accept it.") || strings.Contains(out.last, "<button>Accept") {
		t.Fatalf("signed out: %d %.3000s", code, out.last)
	}
	u, _ := url.Parse(e.srv.URL)
	if c := out.c.Jar.Cookies(u); len(c) != 1 || c[0].Name != inviteCookie || c[0].Value != m[1] {
		t.Fatalf("the cookie: %v", c)
	}
	// Another account signed in on that browser: not led to it, the cookie kept for the right one
	other.c.Jar.SetCookies(u, out.c.Jar.Cookies(u))
	if other.get("/"); strings.Contains(other.last, "You were invited") {
		t.Fatalf("another account led to it: %.3000s", other.last)
	}
	other.get(link)
	if !hasCookie(other.c.Jar.Cookies(u), inviteCookie) {
		t.Fatal("the cookie cleared for another account")
	}
	jan.c.Jar.SetCookies(u, out.c.Jar.Cookies(u))
	jan.get("/")
	if !strings.Contains(jan.last, "You were invited to see your own statistics of use in Acme.") || !strings.Contains(jan.last, `href="`+link+`"`) {
		t.Fatalf("the home page: %.3000s", jan.last)
	}
	// Another account: refused, nothing bound
	other.get(link)
	if !strings.Contains(other.last, "You are signed in as person@example.com; this invitation is for jan@example.com.") {
		t.Fatalf("another account: %.3000s", other.last)
	}
	if code, _ := other.post(link, nil); code != http.StatusConflict || count(`SELECT count(*) FROM employee_accounts`) != 0 {
		t.Fatal("another account took it:", code)
	}
	// Jan: taken, bound, their page; once only
	jan.get(link)
	if hasCookie(jan.c.Jar.Cookies(u), inviteCookie) {
		t.Fatal("the cookie stays, signed in as its account")
	}
	if code, _ := jan.post(link, nil); code != http.StatusOK || !strings.Contains(jan.last, "Your statistics of use: Jan Kowalski") ||
		!strings.Contains(jan.last, "<td>"+today+"</td><td>DESK-07</td>") || !strings.Contains(jan.last, "Active in the period: 2:00") ||
		strings.Contains(jan.last, `href="/c/`+acme+`/computer/`) || !strings.Contains(jan.last, `action="/c/`+acme+`/statistics/me"`) ||
		!strings.Contains(jan.last, `href="/c/`+acme+`/statistics/export/me?from=`) {
		t.Fatalf("taken: %d %.8000s", code, jan.last)
	}
	if entries("employee.bind") != 1 || count(`SELECT count(*) FROM employee_invitations`) != 0 ||
		count(`SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"activity.view"%' AND convert_from(entry, 'UTF8') LIKE '%"own":true%'`, acme) != 1 {
		t.Fatal("the entries:", entries("employee.bind"), entries("activity.view"))
	}
	if code, _ := jan.post(link, nil); code != http.StatusNotFound {
		t.Fatal("taken twice:", code)
	}
	if n := count(`SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"employee.%' AND convert_from(entry, 'UTF8') LIKE '%example.com%'`, acme); n != 0 {
		t.Fatal("an employee's e-mail in the company's log:", n)
	}
	// The computer chosen: a removed one's, by its id; one not theirs not found
	if code, _ := jan.get("/c/" + acme + "/statistics/me?from=" + yesterday + "&to=" + today + "&computer=" + gone); code != http.StatusOK ||
		!strings.Contains(jan.last, "Active in the period: 1:00") {
		t.Fatalf("a removed computer: %d", code)
	}
	if code, _ := jan.get("/c/" + acme + "/statistics/me?computer=" + strings.Repeat("ee", 32)); code != http.StatusNotFound {
		t.Fatal("a computer not theirs:", code)
	}
	// The export: all their computers, an entry of their own
	code, body := jan.get("/c/" + acme + "/statistics/export/me?from=" + yesterday + "&to=" + today)
	if code != http.StatusOK || !strings.HasPrefix(body, "PK") {
		t.Fatalf("the export: %d", code)
	}
	if f := zipFiles(t, body); len(f["days.csv"]) != 3 || f["person.csv"][1][0] != "Jan Kowalski" {
		t.Fatalf("the export's days: %q", f["days.csv"])
	}
	if count(`SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"activity.export"%' AND convert_from(entry, 'UTF8') LIKE '%"own":true%'`, acme) != 1 {
		t.Fatal("the export's entry")
	}
	req, _ := http.NewRequest(http.MethodHead, e.srv.URL+"/c/"+acme+"/statistics/export/me", nil)
	if code, _ := jan.do(req); code != http.StatusMethodNotAllowed {
		t.Fatal("HEAD:", code)
	}
	// Home: their own statistics; nothing else of the company
	jan.get("/")
	if !strings.Contains(jan.last, `<a href="/c/`+acme+`/statistics/me">Acme</a>`) || strings.Contains(jan.last, "You were invited") {
		t.Fatalf("home: %.3000s", jan.last)
	}
	for _, p := range []string{"/c/" + acme, "/c/" + acme + "/statistics", "/c/" + acme + "/statistics/" + jan32, "/c/" + acme + "/statistics/export/" + jan32, form} {
		if code, _ := jan.get(p); code != http.StatusNotFound && code != http.StatusForbidden {
			t.Fatalf("%s: %d", p, code)
		}
	}
	// Not theirs: a person of the company has no own page
	if code, _ := other.get("/c/" + acme + "/statistics/me"); code != http.StatusNotFound {
		t.Fatal("not bound:", code)
	}
	// The form says who sees them
	owner.get(form)
	if !strings.Contains(owner.last, "Their statistics are seen by the account jan@example.com, since") || !strings.Contains(owner.last, ">Invite them again</button>") {
		t.Fatalf("the form, bound: %.8000s", owner.last)
	}
	// One account an employee: Piotr's invitation (the same e-mail) refused to Jan
	owner.post("/c/"+acme+"/employee/"+piotrID+"/invite", nil)
	m = inviteRe.FindStringSubmatch(mail.sent[len(mail.sent)-1])
	jan.get("/invite/" + m[1])
	if code, _ := jan.post("/invite/"+m[1], nil); code != http.StatusConflict || !strings.Contains(jan.last, "another employee") {
		t.Fatalf("a second employee: %d", code)
	}
	// Expired, or the list's e-mail changed since: no longer good
	piotrLink := "/invite/" + m[1]
	exec(`UPDATE employee_invitations SET expires_at = $2 WHERE employee_id = $1`, piotrID, e.clock.now().Add(-time.Second))
	if code, _ := jan.get(piotrLink); code != http.StatusNotFound {
		t.Fatal("expired:", code)
	}
	// The company's invitations past their time go at its next invitation
	exec(`INSERT INTO employee_invitations (employee_id, company_id, token_hash, email, expires_at, created_at) VALUES ($1, $2, $3, 'ewa@example.com', $4, $4)`,
		ewaID, acme, make([]byte, 32), e.clock.now().Add(-time.Hour))
	owner.post("/c/"+acme+"/employee/"+piotrID+"/invite", nil)
	if count(`SELECT count(*) FROM employee_invitations WHERE employee_id = $1`, ewaID) != 0 {
		t.Fatal("an invitation past its time kept")
	}
	m = inviteRe.FindStringSubmatch(mail.sent[len(mail.sent)-1])
	exec(`UPDATE employees SET email = 'piotr@example.com' WHERE id = $1`, piotrID)
	if code, _ := jan.get("/invite/" + m[1]); code != http.StatusNotFound {
		t.Fatal("the e-mail changed:", code)
	}
	// The server's e-mail failing: the link shown instead
	e.panel.Mail = failingMail{}
	if owner.post("/c/"+acme+"/employee/"+piotrID+"/invite", nil); !strings.Contains(owner.last, "didn&#39;t send it") || !inviteRe.MatchString(owner.last) {
		t.Fatalf("the e-mail failing: %.3000s", owner.last)
	}
	e.panel.Mail = mail
	// The binding checked as the days are read: none, nothing read
	var personAccount string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM accounts WHERE email = 'person@example.com'`).Scan(&personAccount)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := activity.ViewOwn(ctx, e.panel.Store, personAccount, acme, jan32, activity.Period{From: today, To: today}); err != activity.ErrNoDays {
		t.Fatal("another account's own:", err)
	}
	// Only an administrator invites, or reads how it stands (the form's own check aside)
	if _, _, err := records.InviteEmployee(ctx, e.panel.Store, personAccount, acme, janID, e.clock.now()); !errors.Is(err, records.ErrNotAdmin) {
		t.Fatal("a person's invitation:", err)
	}
	if _, err := records.AccessOf(ctx, e.panel.Store, personAccount, acme, janID, e.clock.now()); !errors.Is(err, records.ErrNotAdmin) {
		t.Fatal("a person's access:", err)
	}
	// A newer invitation taken by another account binds them in its place
	exec(`UPDATE employees SET email = 'person@example.com' WHERE id = $1`, janID)
	owner.post(form+"/invite", nil)
	m = inviteRe.FindStringSubmatch(mail.sent[len(mail.sent)-1])
	other.get("/invite/" + m[1])
	if code, _ := other.post("/invite/"+m[1], nil); code != http.StatusOK || !strings.Contains(other.last, "Your statistics of use: Jan Kowalski") {
		t.Fatalf("rebound: %d", code)
	}
	if code, _ := jan.get("/c/" + acme + "/statistics/me"); code != http.StatusNotFound {
		t.Fatal("the first account still sees them:", code)
	}
	if count(`SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"employee.bind"%' AND convert_from(entry, 'UTF8') LIKE '%"replaced"%'`, acme) != 1 {
		t.Fatal("no entry naming the account replaced")
	}
	// A company that requires SSO opens to a bound account as to a member: through its connection only
	exec(`UPDATE companies SET sso_required = true WHERE id = $1`, acme)
	if code, _ := other.get("/c/" + acme + "/statistics/me"); code != http.StatusForbidden {
		t.Fatal("SSO required, a password's session:", code)
	}
	exec(`UPDATE companies SET sso_required = false WHERE id = $1`, acme)
	// Their leaving date: lost (the page, the home page, the reading, an invitation waiting), no new invitation
	owner.post(form+"/invite", nil)
	m = inviteRe.FindStringSubmatch(mail.sent[len(mail.sent)-1])
	exec(`UPDATE employees SET left_on = $2::date WHERE id = $1`, janID, today)
	if code, _ := other.get("/invite/" + m[1]); code != http.StatusNotFound {
		t.Fatal("a leaver's invitation:", code)
	}
	if _, err := activity.ViewOwn(ctx, e.panel.Store, personAccount, acme, jan32, activity.Period{From: today, To: today}); err != activity.ErrNoDays {
		t.Fatal("a leaver's own read:", err)
	}
	if _, _, _, err := records.BoundEmployee(ctx, e.panel.Store, personAccount, acme); !errors.Is(err, records.ErrNotFound) {
		t.Fatal("a leaver bound:", err)
	}
	if code, _ := other.get("/c/" + acme + "/statistics/me"); code != http.StatusNotFound {
		t.Fatal("after leaving:", code)
	}
	if other.get("/"); strings.Contains(other.last, "/statistics/me") {
		t.Fatal("after leaving, home")
	}
	if code, _ := owner.post(form+"/invite", nil); code != http.StatusBadRequest {
		t.Fatal("a leaver invited:", code)
	}
	if count(`SELECT count(*) FROM employee_accounts WHERE employee_id = $1`, janID) != 0 || count(`SELECT count(*) FROM employee_invitations WHERE employee_id = $1`, janID) != 0 {
		t.Fatal("a leaver's binding or invitation kept")
	}
	exec(`UPDATE employees SET left_on = NULL WHERE id = $1`, janID)
	if code, _ := other.get("/c/" + acme + "/statistics/me"); code != http.StatusNotFound {
		t.Fatal("the leaving date cleared, seen again:", code)
	}
	// Taken on again, a new entry of the list: the same account bound to it
	var again string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, 'Jan Kowalski', 'person@example.com', now()) RETURNING id::text`, acme).Scan(&again)
	}); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE employees SET left_on = $2::date WHERE id = $1`, janID, today)
	owner.post("/c/"+acme+"/employee/"+again+"/invite", nil)
	m = inviteRe.FindStringSubmatch(mail.sent[len(mail.sent)-1])
	other.get("/invite/" + m[1])
	if code, _ := other.post("/invite/"+m[1], nil); code != http.StatusOK {
		t.Fatalf("taken on again: %d %.3000s", code, other.last)
	}
	// An account that is no member of the company, bound to an employee of it (Jan's, to Piotr)
	var janAccount string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM accounts WHERE email = 'jan@example.com'`).Scan(&janAccount)
	}); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE employees SET email = 'jan@example.com' WHERE id = $1`, piotrID)
	owner.post("/c/"+acme+"/employee/"+piotrID+"/invite", nil)
	m = inviteRe.FindStringSubmatch(mail.sent[len(mail.sent)-1])
	jan.get("/invite/" + m[1])
	if code, _ := jan.post("/invite/"+m[1], nil); code != http.StatusOK || !strings.Contains(jan.last, "Your statistics of use: Piotr Zieliński") {
		t.Fatalf("a non-member bound: %d", code)
	}
	// A company that requires SSO opens to it as to a member: not from a password's session
	exec(`UPDATE companies SET sso_required = true WHERE id = $1`, acme)
	if code, _ := jan.get("/c/" + acme + "/statistics/me"); code != http.StatusForbidden {
		t.Fatal("SSO required, a non-member's password session:", code)
	}
	exec(`UPDATE companies SET sso_required = false WHERE id = $1`, acme)
	// A company closed: opens to its bound employees no more, member or not, nor its invitations
	exec(`UPDATE employees SET email = 'ewa@example.com' WHERE id = $1`, ewaID)
	owner.post("/c/"+acme+"/employee/"+ewaID+"/invite", nil)
	m = inviteRe.FindStringSubmatch(mail.sent[len(mail.sent)-1])
	exec(`UPDATE companies SET removal_announced_at = now(), removal_close_on = current_date, closed_at = now() WHERE id = $1`, acme)
	for _, b := range []*browser{other, jan} {
		if code, _ := b.get("/c/" + acme + "/statistics/me"); code != http.StatusGone {
			t.Fatal("a closed company's own page:", code)
		}
		if b.get("/"); strings.Contains(b.last, "/statistics/me") {
			t.Fatal("a closed company on the home page")
		}
	}
	if code, _ := other.get("/invite/" + m[1]); code != http.StatusNotFound {
		t.Fatal("a closed company's invitation:", code)
	}
	if _, err := activity.ViewOwn(ctx, e.panel.Store, personAccount, acme, strings.ReplaceAll(again, "-", ""), activity.Period{From: today, To: today}); err != activity.ErrNoDays {
		t.Fatal("a closed company's own read:", err)
	}
	if _, _, _, err := records.BoundEmployee(ctx, e.panel.Store, janAccount, acme); !errors.Is(err, records.ErrNotFound) {
		t.Fatal("bound in a closed company:", err)
	}
	// The link's token never in the log
	if redact("/invite/"+m[1]) != "/invite/…" {
		t.Fatal("not redacted")
	}
}

// hasCookie says whether a cookie of the name is among them.
func hasCookie(cs []*http.Cookie, name string) bool {
	for _, c := range cs {
		if c.Name == name {
			return true
		}
	}
	return false
}

// failingMail is a server's e-mail that sends nothing.
type failingMail struct{}

func (failingMail) Send(context.Context, []string, string, string, time.Time) error {
	return errors.New("refused")
}

// zipFiles are a ZIP's CSV files (each with its UTF-8 mark), by name.
func zipFiles(t *testing.T, body string) map[string][][]string {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader([]byte(body)), int64(len(body)))
	if err != nil {
		t.Fatalf("not a ZIP: %v", err)
	}
	out := map[string][][]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		r.Close()
		rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(b, []byte("\ufeff")))).ReadAll()
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		out[f.Name] = rows
	}
	return out
}
