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

	"github.com/lechup/wmanager/server/internal/activity"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The statistics of use in the panel (v1.5, part 44c-3): an administrator sees all the people with days and each
// one's page, the days and their sums in a period; a person with the right "statistics" those days on the computers
// of their units only (the other computers' days, and people with none there, not found); a person with "data" alone
// nothing of them; each opening of a person's page an entry in the audit log (activity.view, whose and the period),
// one not shown none; a period out of its bounds refused.
func TestStatisticsPages(t *testing.T) {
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
	desk, lab := strings.Repeat("d1", 32), strings.Repeat("d2", 32)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	views := func() int {
		t.Helper()
		var n int
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"activity.view"%'`, acme).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $3, '\x00', 'DESK-07', 5), ($2, $3, '\x01', 'LAB-01', 5)`, desk, lab, acme)
	now := e.clock.now()
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, now)
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: now.UTC().Truncate(time.Second),
		Company: hex.EncodeToString(h[:]), Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: desk, Name: "DESK-07"}, {ID: lab, Name: "LAB-01"}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	// Two employees: Jan on both computers, Ewa on the lab's only
	var jan, ewa string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, created_at) VALUES ($1, 'Jan Kowalski', now()) RETURNING replace(id::text, '-', '')`, acme).Scan(&jan); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, created_at) VALUES ($1, 'Ewa Nowak', now()) RETURNING replace(id::text, '-', '')`, acme).Scan(&ewa)
	}); err != nil {
		t.Fatal(err)
	}
	today := now.UTC().Format(time.DateOnly)
	yesterday := now.UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	hours := make([]int64, 24)
	hours[9] = 3_600_000
	day := func(pc, emp, date string, active int64, sums string) {
		t.Helper()
		exec(`INSERT INTO activity_days (company_id, computer_id, employee_id, day, rev, received_at, active_ms, not_gathered_ms, hours_ms, sums)
		      VALUES ($1, $2, $3::uuid, $4::date, 1, now(), $5, 0, $6, $7::jsonb)`, acme, pc, emp, date, active, hours, sums)
	}
	day(desk, jan, today, 3_600_000, `{"programs":[{"program":"C:\\Windows\\notepad.exe","name":"Notepad","kind":"","app":"","ms":3600000}],
		"titles":[{"browser":"msedge","title":"Mail","ms":60000}],"prints":[{"printer":"HP-2","jobs":1,"pages":3}],
		"network":[{"program":"c:\\a.exe","sent_bytes":2500000,"recv_bytes":0}],"started":[{"program":"C:\\a.exe","windows":false,"count":4}]}`)
	day(lab, jan, yesterday, 7_200_000, `{"programs":[{"program":"C:\\lab\\scope.exe","name":"","kind":"","app":"","ms":7200000}]}`)
	day(lab, ewa, today, 60_000, `{"programs":[{"program":"","name":"","kind":"store","app":"Calc.App","ms":60000}]}`)

	// An administrator: both people, Jan's page whole, one entry
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, `href="/c/`+acme+`/statistics"`) {
		t.Fatalf("no link: %.8000s", owner.last)
	}
	owner.get("/c/" + acme + "/statistics")
	if !strings.Contains(owner.last, ">Jan Kowalski</a>") || !strings.Contains(owner.last, ">Ewa Nowak</a>") || !strings.Contains(owner.last, "<td>2</td><td>"+today+"</td>") ||
		strings.Contains(owner.last, "3:00") {
		t.Fatalf("the list (no time in it): %.8000s", owner.last)
	}
	if views() != 0 {
		t.Fatal("the list is an entry")
	}
	janPage := "/c/" + acme + "/statistics/" + jan
	if code, _ := owner.get(janPage); code != http.StatusOK || !strings.Contains(owner.last, "Active in the period: 3:00") ||
		!strings.Contains(owner.last, "DESK-07") || !strings.Contains(owner.last, "LAB-01") || !strings.Contains(owner.last, `C:\lab\scope.exe`) ||
		!strings.Contains(owner.last, "Notepad <code>C:\\Windows\\notepad.exe</code>") || !strings.Contains(owner.last, "<td>Mail</td>") ||
		!strings.Contains(owner.last, "<td>HP-2</td><td>1</td><td>3</td>") || !strings.Contains(owner.last, "<td>2.5</td>") ||
		!strings.Contains(owner.last, "The employee&#39;s form") || !strings.Contains(owner.last, `<rect x="180" y="0" width="16" height="60"`) {
		t.Fatalf("Jan's page: %d %.8000s", code, owner.last)
	}
	if views() != 1 {
		t.Fatal("no entry:", views())
	}
	// The link to the employee's form leads to it
	form := regexp.MustCompile(`href="(/c/[^"]+/employee/[^"]+)"`).FindStringSubmatch(owner.last)
	if form == nil {
		t.Fatal("no link to the form")
	}
	if code, _ := owner.get(form[1]); code != http.StatusOK || !strings.Contains(owner.last, "Jan Kowalski") {
		t.Fatalf("the form: %d %s", code, form[1])
	}
	// The list's form of the id (a UUID) too; one computer; a store app's kind
	owner.get("/c/" + acme + "/statistics/" + jan[:8] + "-" + jan[8:12] + "-" + jan[12:16] + "-" + jan[16:20] + "-" + jan[20:] + "?from=" + yesterday + "&to=" + today + "&computer=" + lab)
	if !strings.Contains(owner.last, "Active in the period: 2:00") || strings.Contains(owner.last, "notepad") {
		t.Fatalf("one computer: %.8000s", owner.last)
	}
	owner.get("/c/" + acme + "/statistics/" + ewa)
	if !strings.Contains(owner.last, "A Store app") || !strings.Contains(owner.last, "Calc.App") {
		t.Fatalf("Ewa's: %.8000s", owner.last)
	}
	if views() != 3 {
		t.Fatal("entries:", views())
	}
	// A period out of its bounds, an unknown employee, a computer not the company's: refused, no entry
	for _, q := range []string{"?from=" + today + "&to=" + yesterday, "?from=2020-01-01&to=" + today, "?from=" + today + "&to=2999-01-01", "?from=x&to=" + today,
		"?from=0000-01-01&to=0000-01-02"} {
		if code, _ := owner.get(janPage + q); code != http.StatusBadRequest {
			t.Fatalf("%s: %d", q, code)
		}
	}
	if code, _ := owner.get("/c/" + acme + "/statistics/" + strings.Repeat("ab", 16)); code != http.StatusNotFound {
		t.Fatal("an unknown employee:", code)
	}
	if code, _ := owner.get(janPage + "?from=" + today + "&to=" + today + "&computer=" + strings.Repeat("ee", 32)); code != http.StatusNotFound {
		t.Fatal("another computer:", code)
	}
	if views() != 3 {
		t.Fatal("a refusal is an entry:", views())
	}

	// A computer removed: its days the administrator's to choose still
	exec(`DELETE FROM computers WHERE id = $1`, lab)
	owner.get(janPage + "?from=" + yesterday + "&to=" + today + "&computer=" + lab)
	if !strings.Contains(owner.last, "Active in the period: 2:00") || !strings.Contains(owner.last, "d2d2d2d2 (removed)") {
		t.Fatalf("a removed computer: %.8000s", owner.last)
	}
	if views() != 4 {
		t.Fatal("entries:", views())
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $2, '\x01', 'LAB-01', 5)`, lab, acme)

	// A person with "data" alone: nothing of the statistics
	if err := statements.SetMemberRights(ctx, e.panel.Store, me, acme, personID, statements.MemberRights{
		Rights: []string{statements.RightData}, Computers: []string{desk, lab}}); err != nil {
		t.Fatal(err)
	}
	person.get("/c/" + acme)
	if strings.Contains(person.last, "/statistics") {
		t.Fatalf("a link with data alone: %.8000s", person.last)
	}
	if code, _ := person.get("/c/" + acme + "/statistics"); code != http.StatusNotFound {
		t.Fatal("the list with data alone:", code)
	}
	if code, _ := person.get(janPage); code != http.StatusNotFound {
		t.Fatal("a page with data alone:", code)
	}
	// With "statistics" alone over the desk (no data: no computers listed): the link, Jan's days there only; Ewa not found
	if err := statements.SetMemberRights(ctx, e.panel.Store, me, acme, personID, statements.MemberRights{
		Rights: []string{statements.RightStatistics}, Computers: []string{desk}}); err != nil {
		t.Fatal(err)
	}
	person.get("/c/" + acme)
	if !strings.Contains(person.last, `href="/c/`+acme+`/statistics"`) {
		t.Fatalf("no link with statistics alone: %.8000s", person.last)
	}
	person.get("/c/" + acme + "/statistics")
	if !strings.Contains(person.last, ">Jan Kowalski</a>") || strings.Contains(person.last, "Ewa") || !strings.Contains(person.last, "<td>1</td><td>"+today+"</td>") {
		t.Fatalf("a person's list: %.8000s", person.last)
	}
	if code, _ := person.get(janPage + "?from=" + yesterday + "&to=" + today); code != http.StatusOK || !strings.Contains(person.last, "Active in the period: 1:00") ||
		strings.Contains(person.last, "LAB-01") || strings.Contains(person.last, "scope.exe") || strings.Contains(person.last, "The employee&#39;s form") {
		t.Fatalf("a person's view: %d %.8000s", code, person.last)
	}
	if code, _ := person.get("/c/" + acme + "/statistics/" + ewa); code != http.StatusNotFound {
		t.Fatal("Ewa, with no day on the desk:", code)
	}
	if code, _ := person.get(janPage + "?from=" + today + "&to=" + today + "&computer=" + lab); code != http.StatusNotFound {
		t.Fatal("the lab, not in their units:", code)
	}
	if views() != 5 {
		t.Fatal("entries:", views())
	}
	// Each right over its own groups (an SSO sign-in's): said on the person's form, before its saving gives them all
	owner.get("/c/" + acme + "/member/" + personID)
	if strings.Contains(owner.last, "each right over its own groups") {
		t.Fatalf("said for the form's own: %.8000s", owner.last)
	}
	exec(`UPDATE member_rights SET groups = '{desks,labs}', rights = '{data,statistics}', right_groups = '{"data": ["desks", "labs"], "statistics": ["desks"]}'
	      WHERE account_id = $1 AND company_id = $2`, personID, acme)
	owner.get("/c/" + acme + "/member/" + personID)
	if !strings.Contains(owner.last, "Their SSO sign-in gave each right over its own groups:") ||
		!strings.Contains(owner.last, "<li>Seeing the statistics of use: the days people spent on the computers: desks</li>") ||
		!strings.Contains(owner.last, "<li>Seeing the data: the inventory, and the jobs&#39; and actions&#39; runs: desks, labs</li>") {
		t.Fatalf("the form, rights per group: %.8000s", owner.last)
	}
	// A save refused: said still
	if code, _ := owner.post("/c/"+acme+"/member/"+personID, url.Values{"rights": {"statistics"}, "groups": {"bad group!"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "Their SSO sign-in gave each right over its own groups:") {
		t.Fatalf("a save refused: %d %.8000s", code, owner.last)
	}
	// The entry names whose and the period, never the statistics; the company's page lists it
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "activity.view") || strings.Contains(owner.last, "notepad") {
		t.Fatalf("the audit log: %.8000s", owner.last)
	}

	// A computer's page (44c-4a): each person's time and programs on it, the most active first, an entry for each one
	// shown (naming the computer); its power and batteries, the computer's own
	exec(`INSERT INTO activity_power (company_id, computer_id, day, rev, received_at, power) VALUES ($1, $2, $3::date, 1, now(), $4::jsonb)`, acme, lab, today,
		`{"sleeps":2,"hibernations":1,"slept_ms":5400000,"on_mains_ms":3600000,"on_battery_ms":1800000,"batteries":[{"name":"BAT0","design_mwh":50000,"full_mwh":40000,"cycles":120}]}`)
	before2 := now.UTC().AddDate(0, 0, -2).Format(time.DateOnly)
	exec(`INSERT INTO activity_power (company_id, computer_id, day, rev, received_at, power) VALUES ($1, $2, $3::date, 1, now(), $4::jsonb)`, acme, lab, before2,
		`{"sleeps":7,"hibernations":0,"slept_ms":0,"on_mains_ms":0,"on_battery_ms":0,"batteries":[{"name":"OLD1","design_mwh":50000,"full_mwh":50000,"cycles":1}]}`)
	day(desk, jan, yesterday, 60_000, `{}`) // the desk: Jan's two days, one person
	labPage := "/c/" + acme + "/computer/" + lab + "/statistics"
	owner.get(janPage)
	if !strings.Contains(owner.last, `<a href="/c/`+acme+`/computer/`+desk+`/statistics?from=`) {
		t.Fatalf("no link from a day to its computer: %.8000s", owner.last)
	}
	owner.get("/c/" + acme + "/statistics")
	if !strings.Contains(owner.last, `<a href="`+labPage+`">LAB-01</a></td><td>2</td><td>`+today+`</td>`) ||
		!strings.Contains(owner.last, `<a href="/c/`+acme+`/computer/`+desk+`/statistics">DESK-07</a></td><td>1</td>`) {
		t.Fatalf("the list's computers: %.8000s", owner.last)
	}
	owner.get("/c/" + acme + "/computer/" + lab)
	if !strings.Contains(owner.last, `href="`+labPage+`"`) {
		t.Fatalf("no link on the computer's page: %.8000s", owner.last)
	}
	onLab := func() int {
		t.Helper()
		var n int
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"activity.view"%'
			                         AND convert_from(entry, 'UTF8') LIKE '%"computer":"'||$2||'"%' AND convert_from(entry, 'UTF8') LIKE '%"page":"computer"%'`, acme, lab).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before, labBefore := views(), onLab()
	if code, _ := owner.get(labPage + "?from=" + yesterday + "&to=" + today); code != http.StatusOK ||
		!strings.Contains(owner.last, ">Jan Kowalski</a></td><td>1</td><td>2:00</td><td>0:00</td>") || !strings.Contains(owner.last, `<code>C:\lab\scope.exe</code> 2:00`) ||
		!strings.Contains(owner.last, ">Ewa Nowak</a></td><td>1</td><td>0:01</td>") || !strings.Contains(owner.last, "Calc.App</span> 0:01") ||
		strings.Index(owner.last, "Jan Kowalski") > strings.Index(owner.last, "Ewa Nowak") ||
		!strings.Contains(owner.last, "<td>"+today+"</td><td>2</td><td>1</td><td>1:30</td><td>1:00</td><td>0:30</td>") ||
		!strings.Contains(owner.last, "<td>BAT0</td><td>50000</td><td>40000</td><td>20%</td><td>120</td>") ||
		!strings.Contains(owner.last, `href="/c/`+acme+`/statistics/`+jan+`?from=`+yesterday+`&amp;to=`+today+`&amp;computer=`+lab+`"`) ||
		strings.Contains(owner.last, "OLD1") || strings.Contains(owner.last, "<td>7</td>") {
		t.Fatalf("the lab's page: %d %.8000s", code, owner.last)
	}
	if views() != before+2 || onLab() != labBefore+2 {
		t.Fatal("an entry for each one shown, naming the computer:", views()-before, onLab()-labBefore)
	}
	// One person's day only; a period with no person's: no entry, the power still
	before = views()
	owner.get(labPage + "?from=" + today + "&to=" + today)
	if views() != before+1 || strings.Contains(owner.last, "Jan Kowalski") || !strings.Contains(owner.last, "BAT0") {
		t.Fatalf("Ewa's day only: %d %.8000s", views()-before, owner.last)
	}
	owner.get(labPage + "?from=" + before2 + "&to=" + before2)
	if views() != before+1 || !strings.Contains(owner.last, "<td>"+before2+"</td><td>7</td>") || !strings.Contains(owner.last, "OLD1") ||
		!strings.Contains(owner.last, "No days in the period.") {
		t.Fatalf("the power alone: %d %.8000s", views()-before, owner.last)
	}
	// Past ComputerPrograms programs, the rest summed as others
	day(lab, jan, today, 1_680_000, `{"programs":[{"program":"C:\\p1.exe","ms":420000},{"program":"C:\\p2.exe","ms":360000},{"program":"C:\\p3.exe","ms":300000},
		{"program":"C:\\p4.exe","ms":240000},{"program":"C:\\p5.exe","ms":180000},{"program":"C:\\p6.exe","ms":120000}],"other_programs_ms":60000}`)
	owner.get(labPage + "?from=" + yesterday + "&to=" + today)
	if !strings.Contains(owner.last, `<code>C:\p4.exe</code> 0:04`) || strings.Contains(owner.last, "p5.exe") ||
		!strings.Contains(owner.last, `<span class="muted">Others</span> 0:06`) {
		t.Fatalf("the programs past the most: %.8000s", owner.last)
	}
	// Each day's first ComputerDayPrograms only: a program 11th on two days, more than any other in the period, not
	// among the most; the rest of the active time the others
	d3, d4 := now.UTC().AddDate(0, 0, -3).Format(time.DateOnly), now.UTC().AddDate(0, 0, -4).Format(time.DateOnly)
	for _, d := range []string{d3, d4} {
		var programs []string
		for i := range activity.ComputerDayPrograms {
			programs = append(programs, `{"program":"C:\\`+d+`-`+string(rune('a'+i))+`.exe","ms":600000}`)
		}
		programs = append(programs, `{"program":"C:\\eleventh.exe","ms":540000}`)
		day(desk, jan, d, int64(activity.ComputerDayPrograms)*600_000+540_000, `{"programs":[`+strings.Join(programs, ",")+`]}`)
	}
	owner.get("/c/" + acme + "/computer/" + desk + "/statistics?from=" + d4 + "&to=" + d3)
	if strings.Contains(owner.last, "eleventh") || !strings.Contains(owner.last, `<code>C:\`+d4+`-a.exe</code> 0:10`) ||
		!strings.Contains(owner.last, `<span class="muted">Others</span> 2:48`) {
		t.Fatalf("each day's first programs: %.8000s", owner.last)
	}
	// Programs past the active time (a computer's odd day): no others below none
	day(lab, ewa, d3, 1000, `{"programs":[{"program":"C:\\odd.exe","ms":60000}]}`)
	owner.get(labPage + "?from=" + d3 + "&to=" + d3)
	if !strings.Contains(owner.last, `<code>C:\odd.exe</code> 0:01`) || strings.Contains(owner.last, "Others") {
		t.Fatalf("others below none: %.8000s", owner.last)
	}
	// Bad periods refused, no entry; a computer not the company's not found
	before = views()
	if code, _ := owner.get(labPage + "?from=" + today + "&to=" + yesterday); code != http.StatusBadRequest {
		t.Fatal("a bad period:", code)
	}
	if code, _ := owner.get("/c/" + acme + "/computer/" + strings.Repeat("ee", 32) + "/statistics"); code != http.StatusNotFound {
		t.Fatal("another computer:", code)
	}
	if views() != before {
		t.Fatal("a refusal is an entry")
	}
	// A person with "statistics" over the desk: its page (Jan only), the lab's not found; no link without the right
	if code, _ := person.get(labPage); code != http.StatusNotFound {
		t.Fatal("the lab, not in their units:", code)
	}
	person.get("/c/" + acme + "/computer/" + desk)
	if !strings.Contains(person.last, `href="/c/`+acme+`/computer/`+desk+`/statistics"`) {
		t.Fatalf("no link for statistics over the desk: %.8000s", person.last)
	}
	if code, _ := person.get("/c/" + acme + "/computer/" + desk + "/statistics"); code != http.StatusOK || !strings.Contains(person.last, "Jan Kowalski") ||
		strings.Contains(person.last, "Ewa") {
		t.Fatalf("the desk's page: %d %.8000s", code, person.last)
	}
	exec(`UPDATE member_rights SET rights = '{data}', right_groups = '{"data": ["desks", "labs"]}' WHERE account_id = $1 AND company_id = $2`, personID, acme)
	person.get("/c/" + acme + "/computer/" + desk)
	if strings.Contains(person.last, "/statistics") {
		t.Fatalf("a link without the right: %.8000s", person.last)
	}
	// Past ComputerPeople people: the most active shown, the rest counted
	exec(`WITH e AS (INSERT INTO employees (company_id, name, created_at) SELECT $1, 'P' || g, now() FROM generate_series(1, $3) g RETURNING id)
	      INSERT INTO activity_days (company_id, computer_id, employee_id, day, rev, received_at, active_ms, not_gathered_ms, hours_ms, sums)
	      SELECT $1, $2, e.id, $4::date, 1, now(), 120000, 0, $5, '{}'::jsonb FROM e`, acme, lab, activity.ComputerPeople, today, hours)
	before = views()
	owner.get(labPage + "?from=" + yesterday + "&to=" + today)
	if views() != before+activity.ComputerPeople || !strings.Contains(owner.last, "Jan Kowalski") || strings.Contains(owner.last, "Ewa Nowak") ||
		!strings.Contains(owner.last, "2 more people with days in the period are not shown.") {
		t.Fatalf("past the people: %d %.3000s", views()-before, owner.last)
	}
}
