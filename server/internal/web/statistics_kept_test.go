package web

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The sums kept past the days (v1.5, part 44c-4b-2): before the days older than 90 go, the retention keeps each
// unit's and site's sum of each of them of at least 5 people, its computers as then, with no names; a unit's or a
// site's page reads them with the days still kept in a period up to 366 dates back within the sums' retention, their
// people as at most so many a day, no entry for them; the sums go after their period.
func TestStatisticsSumsKept(t *testing.T) {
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
	desk, hall, lab := strings.Repeat("e1", 32), strings.Repeat("e2", 32), strings.Repeat("e3", 32)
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
	views := func(like string) int {
		t.Helper()
		return count(`SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"activity.view"%'
		              AND convert_from(entry, 'UTF8') LIKE $2`, acme, "%"+like+"%")
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $4, '\x00', 'DESK', 5), ($2, $4, '\x01', 'HALL', 5),
	      ($3, $4, '\x02', 'LAB', 5)`, desk, hall, lab, acme)
	now := e.clock.now()
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, now)
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: now.UTC().Truncate(time.Second),
		Company: hex.EncodeToString(h[:]), Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: desk, Name: "DESK", Groups: []string{"Office"}},
			{ID: hall, Name: "HALL", Groups: []string{"office"}}, {ID: lab, Name: "LAB", Groups: []string{"Lab"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	// The site HQ: the desk and the lab
	var hq string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO sites (company_id, name) VALUES ($1, 'HQ') RETURNING id::text`, acme).Scan(&hq)
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO records (company_id, computer_id, site_id, set_at) VALUES ($1, $2, $4, now()), ($1, $3, $4, now())`, acme, desk, lab, hq)
	var people []string
	for i := range 8 {
		var id string
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, created_at) VALUES ($1, $2, now()) RETURNING replace(id::text, '-', '')`,
				acme, fmt.Sprintf("Person %d", i)).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		people = append(people, id)
	}
	date := func(back int) string { return now.UTC().AddDate(0, 0, -back).Format(time.DateOnly) }
	day := func(pc, emp, date string, active int64, sums string) {
		t.Helper()
		hours := make([]int64, 24)
		hours[9] = active
		exec(`INSERT INTO activity_days (company_id, computer_id, employee_id, day, rev, received_at, active_ms, not_gathered_ms, hours_ms, sums)
		      VALUES ($1, $2, $3::uuid, $4::date, 1, now(), $5, 0, $6, $7::jsonb)`, acme, pc, emp, date, active, hours, sums)
	}
	word := `{"programs":[{"program":"C:\\word.exe","name":"Word","ms":3000000}],"titles":[{"browser":"msedge","title":"Secret page","ms":60000}],
		"started":[{"program":"C:\\word.exe","count":1}],"prints":[{"printer":"HP","jobs":1,"pages":2}],"network":[{"program":"C:\\word.exe","sent_bytes":1000000,"recv_bytes":0}]}`
	old := `{"programs":[{"program":"C:\\word.exe","name":"Word","ms":600000},{"program":"C:\\old.exe","ms":2400000}],
		"started":[{"program":"C:\\word.exe","count":2}],"prints":[{"printer":"HP","jobs":1,"pages":4}],
		"network":[{"program":"c:\\WORD.exe","sent_bytes":2000000,"recv_bytes":0}]}`
	// Today: five people in the office (the desk's three, the hall's two), each a minute of old.exe too (second, so
	// past the most of a list the days still kept would give alone)
	for i := range 5 {
		day([]string{desk, hall}[i%2], people[i], date(0), 3_600_000, strings.Replace(word, `"ms":3000000}]`, `"ms":3000000},{"program":"C:\\old.exe","ms":60000}]`, 1))
	}
	// 100 days back: the office's five others (kept), the lab's two (the lab's not: two; the site's: the desk's three
	// and the lab's two, kept)
	for i := range 5 {
		day([]string{desk, hall, desk, hall, desk}[i], people[3+i%5], date(100), 3_600_000, old)
	}
	day(lab, people[0], date(100), 1_800_000, `{"programs":[{"program":"C:\\scope.exe","ms":1800000}]}`)
	day(lab, people[1], date(100), 1_800_000, `{"programs":[{"program":"C:\\scope.exe","ms":1800000}]}`)
	exec(`INSERT INTO activity_power (company_id, computer_id, day, rev, received_at, power) VALUES ($1, $2, $3::date, 1, now(), '{"sleeps":7,"slept_ms":600000}')`,
		acme, desk, date(100))
	// 101 days back: six in the office, on the hall (kept; the site's none), and a seventh with no active time (only
	// its network): not counted
	for i := range 6 {
		day(hall, people[i], date(101), 3_600_000, word)
	}
	day(hall, people[6], date(101), 0, `{"network":[{"program":"C:\\bg.exe","sent_bytes":1000,"recv_bytes":0}]}`)
	// 120 days back: four in the office, none kept; 400 back: five, kept (the retention's 730 days) but past the 366
	for i := range 4 {
		day(desk, people[i], date(120), 3_600_000, word)
	}
	for i := range 5 {
		day(hall, people[i], date(400), 3_600_000, word)
	}
	// 102 back: five on the desk, one of them with no active time (only its network): not five people's, none kept
	for i := range 5 {
		day(desk, people[i], date(102), int64(min(i, 1))*3_600_000, word)
	}

	// The retention: the sums kept, the days gone
	if err := (&retention.Keeper{Store: e.panel.Store, State: statements.NewestStateTx}).Run(ctx, now); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM activity_days WHERE company_id = $1 AND day < $2::date`, acme, date(90)); n != 0 {
		t.Fatal("the old days stay:", n)
	}
	for _, c := range []struct {
		kind, place, day string
		people           int
	}{{"unit", "office", date(100), 5}, {"site", hq, date(100), 5}, {"unit", "office", date(101), 6}, {"unit", "office", date(400), 5}} {
		if n := count(`SELECT count(*) FROM activity_sums WHERE company_id = $1 AND kind = $2 AND place = $3 AND day = $4::date AND people = $5`,
			acme, c.kind, c.place, c.day, c.people); n != 1 {
			t.Fatalf("not kept: %v", c)
		}
	}
	if n := count(`SELECT count(*) FROM activity_sums WHERE company_id = $1`, acme); n != 4 {
		t.Fatal("kept:", n)
	}
	if n := count(`SELECT count(*) FROM activity_sums WHERE company_id = $1 AND sums::text LIKE '%Secret page%'`, acme); n != 0 {
		t.Fatal("a page title kept")
	}

	// The office's period with today and 100 and 101 days back: the three summed, the kept days' people as at most six
	// a day; one entry naming today's five, none of the kept days' others
	office := "/c/" + acme + "/statistics/unit/OFFICE"
	if code, _ := owner.get(office + "?from=" + date(130) + "&to=" + date(0)); code != http.StatusOK ||
		!strings.Contains(owner.last, "People: 5 · computers with days: 2 · days: 5") ||
		!strings.Contains(owner.last, "Earlier dates from the sums kept (each of at least 5 people, with its computers as they were then and no names): 2 · at most 6 people a day · days: 12") ||
		!strings.Contains(owner.last, "Active in the period: 16:00") || !strings.Contains(owner.last, "Word <code>C:\\word.exe</code></td><td>10:00") ||
		!strings.Contains(owner.last, "<code>C:\\old.exe</code></td><td>3:25") || !strings.Contains(owner.last, `<td class="muted">Others</td><td>2:35`) ||
		!strings.Contains(owner.last, "<td><code>C:\\word.exe</code></td><td>21</td>") || !strings.Contains(owner.last, "<td>HP</td><td>16</td><td>42</td>") ||
		!strings.Contains(owner.last, "<td>21.0</td>") || !strings.Contains(owner.last, "<td>1</td><td>7</td><td>0</td><td>0:10</td>") ||
		!strings.Contains(owner.last, "<title>9:00 16:00</title>") ||
		strings.Contains(owner.last, "Secret page") || !strings.Contains(owner.last, `min="`+date(365)+`"`) {
		t.Fatalf("the office: %d %.10000s", code, owner.last)
	}
	if views("") != 1 || views(`"unit":"Office"`) != 1 {
		t.Fatal("the office's entry:", views(""))
	}
	for i, id := range people {
		if want := map[bool]int{true: 1, false: 0}[i < 5]; views(`"`+id+`"`) != want {
			t.Fatalf("person %d named %d times", i, views(`"`+id+`"`))
		}
	}
	// The kept day alone: no entry; the lab's of two none kept; the site's kept
	if owner.get(office + "?from=" + date(100) + "&to=" + date(100)); views("") != 1 || strings.Contains(owner.last, "naming everyone") ||
		!strings.Contains(owner.last, "at most 5 people a day") || strings.Contains(owner.last, "People: ") {
		t.Fatalf("the kept day: %d %.10000s", views(""), owner.last)
	}
	if owner.get("/c/" + acme + "/statistics/unit/Lab?from=" + date(100) + "&to=" + date(100)); !strings.Contains(owner.last, "No days in the period.") {
		t.Fatalf("the lab's two: %.10000s", owner.last)
	}
	if owner.get("/c/" + acme + "/statistics/site/" + hq + "?from=" + date(100) + "&to=" + date(100)); !strings.Contains(owner.last, "at most 5 people a day") ||
		!strings.Contains(owner.last, "<code>C:\\scope.exe</code></td><td>1:00") {
		t.Fatalf("the site's: %.10000s", owner.last)
	}
	// A person with "statistics" over the office and the lab: the site theirs, its kept day too. The lab moved out of
	// the site and no longer theirs: the site (the desk alone now) theirs, its kept day, of the lab's too, not
	hqDay := "/c/" + acme + "/statistics/site/" + hq + "?from=" + date(100) + "&to=" + date(100)
	if err := statements.SetMemberRights(ctx, e.panel.Store, me, acme, personID, statements.MemberRights{
		Rights: []string{statements.RightStatistics}, Groups: []string{"Office", "Lab"}}); err != nil {
		t.Fatal(err)
	}
	if code, _ := person.get(hqDay); code != http.StatusOK || !strings.Contains(person.last, "at most 5 people a day") {
		t.Fatalf("a person's site: %d %.10000s", code, person.last)
	}
	exec(`UPDATE records SET site_id = NULL WHERE company_id = $1 AND computer_id = $2`, acme, lab)
	if err := statements.SetMemberRights(ctx, e.panel.Store, me, acme, personID, statements.MemberRights{
		Rights: []string{statements.RightStatistics}, Groups: []string{"Office"}}); err != nil {
		t.Fatal(err)
	}
	if code, _ := person.get(hqDay); code != http.StatusOK || strings.Contains(person.last, "at most 5 people a day") ||
		!strings.Contains(person.last, "1 earlier dates kept not shown: a computer they were summed of isn&#39;t yours now.") {
		t.Fatalf("a person's site, the lab not theirs: %d %.10000s", code, person.last)
	}
	if owner.get(hqDay); !strings.Contains(owner.last, "at most 5 people a day") || strings.Contains(owner.last, "not shown") {
		t.Fatalf("the site's, an administrator's: %.10000s", owner.last)
	}
	// The period: 366 dates back at most, within the sums' retention
	for from, want := range map[string]int{date(365): http.StatusOK, date(366): http.StatusBadRequest} {
		if code, _ := owner.get(office + "?from=" + from + "&to=" + date(0)); code != want {
			t.Fatalf("from %s: %d", from, code)
		}
	}
	exec(`INSERT INTO retention_periods (company_id, kind, days, set_at) VALUES ($1, 'activity_sums', 120, now())`, acme)
	for from, want := range map[string]int{date(120): http.StatusOK, date(121): http.StatusBadRequest} {
		if code, _ := owner.get(office + "?from=" + from + "&to=" + date(0)); code != want {
			t.Fatalf("from %s, 120 days kept: %d", from, code)
		}
	}
	// The sums go after their period: the next day's retention deletes those before its 120 days
	if err := (&retention.Keeper{Store: e.panel.Store, State: statements.NewestStateTx}).Run(ctx, now.Add(retention.Day)); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM activity_sums WHERE company_id = $1`, acme); n != 3 {
		t.Fatal("after the period:", n)
	}
	if n := count(`SELECT count(*) FROM activity_sums WHERE company_id = $1 AND day < $2::date`, acme, date(119)); n != 0 {
		t.Fatal("kept past the period:", n)
	}
	// Keeping failing (here the state): the days go at their time even so, with no sums
	for i := range 5 {
		day(desk, people[i], date(95), 3_600_000, word)
	}
	failing := func(context.Context, pgx.Tx, string) (*verify.State, error) { return nil, errors.New("no state") }
	if err := (&retention.Keeper{Store: e.panel.Store, State: failing}).Run(ctx, now.Add(2*retention.Day)); err != nil {
		t.Fatal(err)
	}
	if count(`SELECT count(*) FROM activity_days WHERE company_id = $1 AND day = $2::date`, acme, date(95)) != 0 ||
		count(`SELECT count(*) FROM activity_sums WHERE company_id = $1 AND day = $2::date`, acme, date(95)) != 0 {
		t.Fatal("keeping failed: the days stay, or sums kept")
	}
	// The owner's least of 1 day and the company's 30: the days still kept are read even so (91 dates); the sums
	// past the days none kept, those kept deleted
	exec(`INSERT INTO retention_limits (kind, least_days, most_days, set_at) VALUES ('activity_sums', 1, 1825, now())`)
	exec(`UPDATE retention_periods SET days = 30 WHERE company_id = $1 AND kind = 'activity_sums'`, acme)
	for from, want := range map[string]int{date(90): http.StatusOK, date(91): http.StatusBadRequest} {
		if code, _ := owner.get(office + "?from=" + from + "&to=" + date(0)); code != want {
			t.Fatalf("from %s, 30 days kept: %d", from, code)
		}
	}
	for i := range 5 {
		day(desk, people[i], date(94), 3_600_000, word)
	}
	if err := (&retention.Keeper{Store: e.panel.Store, State: statements.NewestStateTx}).Run(ctx, now.Add(3*retention.Day)); err != nil {
		t.Fatal(err)
	}
	if count(`SELECT count(*) FROM activity_days WHERE company_id = $1 AND day = $2::date`, acme, date(94)) != 0 ||
		count(`SELECT count(*) FROM activity_sums WHERE company_id = $1`, acme) != 0 {
		t.Fatal("30 days: sums kept")
	}
	// The retention's page names the kind
	owner.get("/c/" + acme + "/retention")
	if !strings.Contains(owner.last, "statistics sums kept past the 90 days") {
		t.Fatalf("the retention's page: %.8000s", owner.last)
	}
}
