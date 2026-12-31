package web

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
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

// The sums of a unit's and a site's computers (v1.5, part 44c-4b-1): their computers as the newest state's groups and
// the records' sites are now; the days summed with no names, each list from each person's day's first ones, the
// programs' others the rest of the active time, the power summed; each view one entry naming everyone in the sum
// (decided 2026-12-31), none for no one; an administrator sees all, a person with "statistics" a unit or site whose
// every computer is theirs only.
func TestStatisticsSums(t *testing.T) {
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
	desk, hall, lab, far := strings.Repeat("d1", 32), strings.Repeat("d2", 32), strings.Repeat("d3", 32), strings.Repeat("d4", 32)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	views := func(like string) int {
		t.Helper()
		var n int
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"activity.view"%'
			                         AND convert_from(entry, 'UTF8') LIKE $2`, acme, "%"+like+"%").Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $5, '\x00', 'DESK', 5), ($2, $5, '\x01', 'HALL', 5),
	      ($3, $5, '\x02', 'LAB', 5), ($4, $5, '\x03', 'FAR', 5)`, desk, hall, lab, far, acme)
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
			{ID: hall, Name: "HALL", Groups: []string{"office"}}, {ID: lab, Name: "LAB", Groups: []string{"Lab"}}, {ID: far, Name: "FAR", Groups: []string{"Far"}},
			{ID: strings.Repeat("d5", 32), Name: "GHOST", Groups: []string{"Office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	// The site HQ: the desk and the lab (two units)
	var hq string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO sites (company_id, name) VALUES ($1, 'HQ') RETURNING id::text`, acme).Scan(&hq)
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO records (company_id, computer_id, site_id, set_at) VALUES ($1, $2, $4, now()), ($1, $3, $4, now())`, acme, desk, lab, hq)
	// A record of HQ naming a computer now another company's: not the site's
	other := strings.Repeat("d6", 32)
	exec(`WITH c AS (INSERT INTO companies (name) VALUES ('Other') RETURNING id)
	      INSERT INTO computers (id, company_id, public_key, name, state_level) SELECT $1, c.id, '\x06', 'ELSEWHERE', 5 FROM c`, other)
	exec(`INSERT INTO records (company_id, computer_id, site_id, set_at) VALUES ($1, $2, $3, now())`, acme, other, hq)
	// Six employees: five on the office's computers, one on the lab's
	var people []string
	for i := range 6 {
		var id string
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, created_at) VALUES ($1, $2, now()) RETURNING replace(id::text, '-', '')`,
				acme, fmt.Sprintf("Person %d", i)).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		people = append(people, id)
	}
	today := now.UTC().Format(time.DateOnly)
	yesterday := now.UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	day := func(pc, emp, date string, active int64, sums string) {
		t.Helper()
		hours := make([]int64, 24)
		hours[10] = active
		exec(`INSERT INTO activity_days (company_id, computer_id, employee_id, day, rev, received_at, active_ms, not_gathered_ms, hours_ms, sums)
		      VALUES ($1, $2, $3::uuid, $4::date, 1, now(), $5, 1000, $6, $7::jsonb)`, acme, pc, emp, date, active, hours, sums)
	}
	for i := range 5 {
		pc := desk
		if i%2 == 1 {
			pc = hall
		}
		day(pc, people[i], today, 3_600_000, `{"programs":[{"program":"C:\\word.exe","name":"Word","ms":3000000}],"titles":[{"browser":"msedge","title":"Secret page","ms":60000}],
			"started":[{"program":"C:\\word.exe","windows":false,"count":2}],"prints":[{"printer":"HP","jobs":1,"pages":3}],
			"network":[{"program":"C:\\Word.exe","sent_bytes":1000000,"recv_bytes":0}]}`)
	}
	day(lab, people[5], yesterday, 1_800_000, `{"programs":[{"program":"C:\\scope.exe","ms":1800000}],"network":[{"program":"c:\\word.exe","sent_bytes":500000,"recv_bytes":0}]}`)
	exec(`INSERT INTO activity_power (company_id, computer_id, day, rev, received_at, power) VALUES ($1, $2, $4::date, 1, now(), '{"sleeps":1,"slept_ms":600000}'),
	      ($1, $3, $4::date, 1, now(), '{"sleeps":2,"hibernations":1,"on_battery_ms":60000}'), ($1, $5, $4::date, 1, now(), '{"sleeps":40}')`, acme, desk, hall, today, lab)

	// An administrator: the units and the site listed
	owner.get("/c/" + acme + "/statistics")
	for _, want := range []string{`/statistics/unit/Office">Office</a></td><td>2</td>`, `/statistics/unit/Lab">Lab</a></td><td>1</td>`,
		`/statistics/site/` + hq + `">HQ</a></td><td>2</td>`} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the list, %s: %.8000s", want, owner.last)
		}
	}
	// The office: five people, no entry; the programs' others the rest of the active time; no page title; the
	// network's programs by name in any case; the power summed
	office := "/c/" + acme + "/statistics/unit/Office"
	if code, _ := owner.get(office); code != http.StatusOK || !strings.Contains(owner.last, "People: 5 · computers with days: 2 · days: 5") ||
		!strings.Contains(owner.last, "Active in the period: 5:00") || !strings.Contains(owner.last, "Word <code>C:\\word.exe</code></td><td>4:10") ||
		!strings.Contains(owner.last, `<td class="muted">Others</td><td>0:50`) || strings.Contains(owner.last, "Secret page") ||
		!strings.Contains(owner.last, "<td>HP</td><td>5</td><td>15</td>") || !strings.Contains(owner.last, "<td>10</td>") ||
		!strings.Contains(owner.last, "<td>5.0</td>") || !strings.Contains(owner.last, "<td>2</td><td>3</td><td>1</td><td>0:10</td><td>0:00</td><td>0:01</td>") ||
		!strings.Contains(owner.last, "naming everyone in its days of the last 90 days") || !strings.Contains(owner.last, `<rect x="200" y="0" width="16" height="60"`) {
		t.Fatalf("the office: %d %.8000s", code, owner.last)
	}
	// One entry naming all five
	if views("") != 1 || views(`"unit":"Office"`) != 1 || views(`"page":"unit"`) != 1 {
		t.Fatal("the office's entry:", views(""))
	}
	for _, id := range people[:5] {
		if views(`"`+id+`"`) != 1 {
			t.Fatal("the office's entry doesn't name", id)
		}
	}
	// The lab: one person, one entry naming them and the unit; its name in any case
	if code, _ := owner.get("/c/" + acme + "/statistics/unit/lab?from=" + yesterday + "&to=" + today); code != http.StatusOK ||
		!strings.Contains(owner.last, "People: 1") || !strings.Contains(owner.last, "<code>C:\\scope.exe</code></td><td>0:30") {
		t.Fatalf("the lab: %d %.8000s", code, owner.last)
	}
	if views(`"employees":["`+people[5]+`"]`) != 1 || views(`"unit":"Lab"`) != 1 || views("") != 2 {
		t.Fatal("the lab's entry:", views(""))
	}
	// The site: the desk's and the lab's days, the network's word.exe from both in one; four people, entries
	if code, _ := owner.get("/c/" + acme + "/statistics/site/" + hq + "?from=" + yesterday + "&to=" + today); code != http.StatusOK ||
		!strings.Contains(owner.last, "People: 4 · computers with days: 2 · days: 4") || !strings.Contains(owner.last, "<td>3.5</td>") {
		t.Fatalf("the site: %d %.8000s", code, owner.last)
	}
	if views(`"site":"`+hq+`"`) != 1 || views(`"page":"site"`) != 1 || views(`"`+people[5]+`"`) != 2 || views(`"`+people[0]+`"`) != 2 {
		t.Fatal("the site's entry:", views(`"site":"`+hq+`"`))
	}
	// Today only: the desk's three, the lab's day of yesterday not; the lab's power not the office's
	if owner.get("/c/" + acme + "/statistics/site/" + hq + "?from=" + today + "&to=" + today); !strings.Contains(owner.last, "People: 3 · computers with days: 1 · days: 3") {
		t.Fatalf("the site today: %.8000s", owner.last)
	}
	// A period with no days: no entry, nothing summed
	before := views("")
	owner.get(office + "?from=" + yesterday + "&to=" + yesterday)
	if views("") != before || !strings.Contains(owner.last, "No days in the period.") || strings.Contains(owner.last, "naming everyone") {
		t.Fatalf("no days: %.8000s", owner.last)
	}
	// Refused: a bad period, an unknown unit or site; no entry
	for path, want := range map[string]int{office + "?from=" + today + "&to=" + yesterday: http.StatusBadRequest,
		"/c/" + acme + "/statistics/unit/Nowhere": http.StatusNotFound, "/c/" + acme + "/statistics/site/" + strings.Repeat("0", 8): http.StatusNotFound,
		"/c/" + acme + "/statistics/unit/Lab?from=" + today + "&to=" + yesterday: http.StatusBadRequest} {
		if code, _ := owner.get(path); code != want {
			t.Fatalf("%s: %d", path, code)
		}
	}
	if views("") != before {
		t.Fatal("a refusal is an entry")
	}

	// Each person's day's first SumDayRows of each list only: one 21st on two days, more than any other, left out
	for i, date := range []string{yesterday, today} {
		var programs, started, prints, network []string
		for j := range activity.SumDayRows {
			programs = append(programs, fmt.Sprintf(`{"program":"C:\\p%d-%d.exe","ms":100000}`, i, j))
			started = append(started, fmt.Sprintf(`{"program":"C:\\s%d-%d.exe","count":10}`, i, j))
			prints = append(prints, fmt.Sprintf(`{"printer":"P%d-%d","jobs":1,"pages":10}`, i, j))
			network = append(network, fmt.Sprintf(`{"program":"C:\\n%d-%d.exe","sent_bytes":10000000,"recv_bytes":0}`, i, j))
		}
		programs = append(programs, `{"program":"C:\\late.exe","ms":90000}`)
		started = append(started, `{"program":"C:\\late.exe","count":9}`)
		prints = append(prints, `{"printer":"Late","jobs":1,"pages":9}`)
		network = append(network, `{"program":"C:\\late.exe","sent_bytes":9000000,"recv_bytes":0}`)
		day(far, people[0], date, int64(activity.SumDayRows)*100_000+90_000, `{"programs":[`+strings.Join(programs, ",")+`],"started":[`+strings.Join(started, ",")+
			`],"prints":[`+strings.Join(prints, ",")+`],"network":[`+strings.Join(network, ",")+`]}`)
	}
	owner.get("/c/" + acme + "/statistics/unit/Far?from=" + yesterday + "&to=" + today)
	if strings.Contains(owner.last, "late.exe") || strings.Contains(owner.last, "Late") || !strings.Contains(owner.last, `C:\p0-0.exe`) {
		t.Fatalf("each day's first ones: %.8000s", owner.last)
	}

	// A network's sum past an int64 (a computer's days of the same program in many cases): shown at its most
	d3 := now.UTC().AddDate(0, 0, -3).Format(time.DateOnly)
	day(far, people[1], d3, 1000, `{"network":[{"program":"C:\\huge.exe","sent_bytes":5000000000000000000,"recv_bytes":0},
		{"program":"c:\\HUGE.exe","sent_bytes":5000000000000000000,"recv_bytes":0}]}`)
	if code, _ := owner.get("/c/" + acme + "/statistics/unit/Far?from=" + d3 + "&to=" + d3); code != http.StatusOK || !strings.Contains(owner.last, "<td>9223372036854.8</td>") {
		t.Fatalf("past an int64: %d %.8000s", code, owner.last)
	}

	// A person with "statistics" over the office: its sums only (the lab's and the site's, with the lab not theirs, not)
	if err := statements.SetMemberRights(ctx, e.panel.Store, me, acme, personID, statements.MemberRights{
		Rights: []string{statements.RightStatistics}, Groups: []string{"Office"}}); err != nil {
		t.Fatal(err)
	}
	person.get("/c/" + acme + "/statistics")
	if !strings.Contains(person.last, ">Office</a>") || strings.Contains(person.last, ">Lab</a>") || strings.Contains(person.last, ">HQ</a>") {
		t.Fatalf("a person's list: %.8000s", person.last)
	}
	if code, _ := person.get(office); code != http.StatusOK || !strings.Contains(person.last, "People: 5") {
		t.Fatalf("a person's office: %d", code)
	}
	for _, path := range []string{"/c/" + acme + "/statistics/unit/Lab", "/c/" + acme + "/statistics/site/" + hq} {
		if code, _ := person.get(path); code != http.StatusNotFound {
			t.Fatalf("%s, not theirs: %d", path, code)
		}
	}
	// The site's every computer theirs (the lab's unit too): its sums
	if err := statements.SetMemberRights(ctx, e.panel.Store, me, acme, personID, statements.MemberRights{
		Rights: []string{statements.RightStatistics}, Groups: []string{"Office"}, Computers: []string{lab}}); err != nil {
		t.Fatal(err)
	}
	if code, _ := person.get("/c/" + acme + "/statistics/site/" + hq); code != http.StatusOK {
		t.Fatalf("the site, all theirs: %d", code)
	}
	// "data" alone: none of it
	if err := statements.SetMemberRights(ctx, e.panel.Store, me, acme, personID, statements.MemberRights{
		Rights: []string{statements.RightData}, Groups: []string{"Office", "Lab"}}); err != nil {
		t.Fatal(err)
	}
	if code, _ := person.get(office); code != http.StatusNotFound {
		t.Fatal("data alone:", code)
	}
}
