package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The export of a person's statistics (v1.5, part 44c-4c): the period their page shows, as it shows it, a ZIP of
// CSV files, a formula's value quoted; one activity.export entry, none for a refusal; a person with "statistics" over
// a unit the days on its computers only.
func TestStatisticsExport(t *testing.T) {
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
	desk, lab := strings.Repeat("f1", 32), strings.Repeat("f2", 32)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	entries := func(action string) int {
		t.Helper()
		var n int
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE $2`, acme, `%"`+action+`"%`).Scan(&n)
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
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: desk, Name: "DESK-07", Groups: []string{"Office"}}, {ID: lab, Name: "LAB-01", Groups: []string{"Lab"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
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
	day := func(pc, date string, active int64, sums string, emp ...string) {
		t.Helper()
		hours := make([]int64, 24)
		hours[9] = active
		who := jan
		if len(emp) > 0 {
			who = emp[0]
		}
		exec(`INSERT INTO activity_days (company_id, computer_id, employee_id, day, rev, received_at, active_ms, not_gathered_ms, hours_ms, sums)
		      VALUES ($1, $2, $3::uuid, $4::date, 1, now(), $5, 1500, $6, $7::jsonb)`, acme, pc, who, date, active, hours, sums)
	}
	day(desk, today, 3_600_000, `{"programs":[{"program":"C:\\Windows\\notepad.exe","name":"Notepad","ms":3000000}],"other_programs_ms":600000,
		"titles":[{"browser":"msedge","title":"=HYPERLINK(\"http://x\")","ms":60000}],"prints":[{"printer":"HP-2","jobs":1,"pages":3}],
		"network":[{"program":"c:\\a.exe","sent_bytes":2500000,"recv_bytes":7}],"started":[{"program":"C:\\a.exe","windows":true,"count":4}],
		"other_titles_ms":30000,"other_started":2,"other_prints":{"printer":"","jobs":1,"pages":5},"other_network":{"program":"","sent_bytes":10,"recv_bytes":20}}`)
	day(lab, yesterday, 7_200_000, `{"programs":[{"program":"C:\\lab\\scope.exe","ms":7200000}]}`)
	day(lab, today, 60_000, `{"other_prints":{"printer":"","jobs":0,"pages":4}}`, ewa)

	files := func(body string) map[string][][]string {
		t.Helper()
		z, err := zip.NewReader(bytes.NewReader([]byte(body)), int64(len(body)))
		if err != nil {
			t.Fatalf("not a ZIP: %v %.300q", err, body)
		}
		out := map[string][][]string{}
		for _, f := range z.File {
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(r)
			r.Close()
			if !bytes.HasPrefix(b, []byte("\ufeff")) {
				t.Fatalf("%s: no UTF-8 mark", f.Name)
			}
			rows, err := csv.NewReader(bytes.NewReader(b[3:])).ReadAll()
			if err != nil {
				t.Fatalf("%s: %v", f.Name, err)
			}
			out[f.Name] = rows
		}
		return out
	}
	period := "?from=" + yesterday + "&to=" + today
	export := "/c/" + acme + "/statistics/export/" + jan + period

	// The page links it; the export: each file, one entry, no view's
	owner.get("/c/" + acme + "/statistics/" + jan + period)
	if !strings.Contains(owner.last, `href="/c/`+acme+`/statistics/export/`+jan+`?from=`+yesterday+`&amp;to=`+today+`" download>Export the period (ZIP of CSV files)</a>`) {
		t.Fatalf("no link: %.8000s", owner.last)
	}
	views := entries("activity.view")
	code, body := owner.get(export)
	if code != http.StatusOK {
		t.Fatalf("the export: %d %.2000s", code, body)
	}
	f := files(body)
	if len(f) != 8 {
		t.Fatalf("the files: %v", f)
	}
	want := map[string][][]string{
		"person.csv": {{"name", "employee_id", "from", "to", "computer_id", "computer"}, {"Jan Kowalski", strings.Join([]string{jan[:8], jan[8:12], jan[12:16], jan[16:20], jan[20:]}, "-"), yesterday, today, "", ""}},
		"programs.csv": {{"row", "program", "name", "kind", "app", "seconds"}, {"listed", `C:\lab\scope.exe`, "", "", "", "7200"},
			{"listed", `C:\Windows\notepad.exe`, "Notepad", "", "", "3000"}, {"others", "", "", "", "", "600"}},
		"titles.csv":  {{"row", "browser", "title", "seconds"}, {"listed", "msedge", `'=HYPERLINK("http://x")`, "60"}, {"others", "", "", "30"}},
		"started.csv": {{"row", "program", "windows", "count"}, {"listed", `C:\a.exe`, "true", "4"}, {"others", "", "", "2"}},
		"prints.csv":  {{"row", "printer", "jobs", "pages"}, {"listed", "HP-2", "1", "3"}, {"others", "", "1", "5"}},
		"network.csv": {{"row", "program", "sent_bytes", "received_bytes"}, {"listed", `c:\a.exe`, "2500000", "7"}, {"others", "", "10", "20"}},
	}
	for name, rows := range want {
		if got := f[name]; len(got) != len(rows) || strings.Join(flat(got), "|") != strings.Join(flat(rows), "|") {
			t.Fatalf("%s: %q", name, got)
		}
	}
	if d := f["days.csv"]; strings.Join(flat(d), "|") != "date,computer_id,computer,active_seconds,not_gathered_seconds|"+
		today+","+desk+",DESK-07,3600,2|"+yesterday+","+lab+",LAB-01,7200,2" {
		t.Fatalf("days.csv: %q", d)
	}
	// The hours as the page's bars: the period's, not each day's
	if hs := f["hours.csv"]; len(hs) != 25 || strings.Join(hs[0], ",") != "hour,active_seconds" || strings.Join(hs[1], ",") != "0,0" ||
		strings.Join(hs[10], ",") != "9,10800" || strings.Join(hs[24], ",") != "23,0" {
		t.Fatalf("hours.csv: %q", hs)
	}
	if entries("activity.export") != 1 || entries("activity.view") != views || entries(`employee":"`+jan) != views+1 {
		t.Fatal("the entries:", entries("activity.export"), entries("activity.view"))
	}
	// One computer: the page's link names it; its days only, named
	owner.get("/c/" + acme + "/statistics/" + jan + period + "&computer=" + lab)
	if !strings.Contains(owner.last, `/statistics/export/`+jan+`?from=`+yesterday+`&amp;to=`+today+`&amp;computer=`+lab+`" download>`) {
		t.Fatalf("no link of the computer: %.8000s", owner.last)
	}
	_, body = owner.get(export + "&computer=" + lab)
	if f := files(body); len(f["days.csv"]) != 2 || f["person.csv"][1][4] != lab || f["person.csv"][1][5] != "LAB-01" || len(f["titles.csv"]) != 1 {
		t.Fatalf("one computer: %q", f)
	}
	// A computer with no days in the period: named still, its sums empty
	_, body = owner.get("/c/" + acme + "/statistics/export/" + jan + "?from=" + today + "&to=" + today + "&computer=" + lab)
	if f := files(body); len(f["days.csv"]) != 1 || f["person.csv"][1][5] != "LAB-01" || len(f["programs.csv"]) != 1 {
		t.Fatalf("no days there: %q", f)
	}
	// Others printed with pages only: on the page as in the export
	owner.get("/c/" + acme + "/statistics/" + ewa)
	if !strings.Contains(owner.last, `<tr><td class="muted">Others</td><td>0</td><td>4</td></tr>`) {
		t.Fatalf("Ewa's prints: %.8000s", owner.last)
	}
	if _, body := owner.get("/c/" + acme + "/statistics/export/" + ewa); strings.Join(flat(files(body)["prints.csv"]), "|") != "row,printer,jobs,pages|others,,0,4" {
		t.Fatalf("Ewa's export: %q", files(body)["prints.csv"])
	}
	// HEAD: nothing given, no entry
	n := entries("activity.export")
	if req, _ := http.NewRequest(http.MethodHead, e.srv.URL+export, nil); req != nil {
		if code, _ := owner.do(req); code != http.StatusMethodNotAllowed {
			t.Fatal("HEAD:", code)
		}
	}
	// Refused: a bad period, an unknown person, a computer not the company's; no entry
	for path, want := range map[string]int{"/c/" + acme + "/statistics/export/" + jan + "?from=" + today + "&to=" + yesterday: http.StatusBadRequest,
		"/c/" + acme + "/statistics/export/" + strings.Repeat("0", 32): http.StatusNotFound,
		export + "&computer=" + strings.Repeat("ee", 32):               http.StatusNotFound} {
		if code, _ := owner.get(path); code != want {
			t.Fatalf("%s: %d", path, code)
		}
	}
	if entries("activity.export") != n {
		t.Fatal("a refusal is an entry")
	}
	// A person with "statistics" over the office: the desk's days only; "data" alone: none
	if code, _ := person.get(export); code != http.StatusNotFound {
		t.Fatal("no right:", code)
	}
	if err := statements.SetMemberRights(ctx, e.panel.Store, me, acme, personID, statements.MemberRights{
		Rights: []string{statements.RightStatistics}, Groups: []string{"Office"}}); err != nil {
		t.Fatal(err)
	}
	code, body = person.get(export)
	if f := files(body); code != http.StatusOK || len(f["days.csv"]) != 2 || f["days.csv"][1][1] != desk || strings.Contains(strings.Join(flat(f["programs.csv"]), "|"), "scope.exe") {
		t.Fatalf("a person's: %d %q", code, f)
	}
	if code, _ := person.get(export + "&computer=" + lab); code != http.StatusNotFound {
		t.Fatal("a computer not theirs:", code)
	}
	if entries("activity.export") != n+1 {
		t.Fatal("a person's entry:", entries("activity.export"))
	}
}

// flat is a CSV's rows as one list.
func flat(rows [][]string) []string {
	var out []string
	for _, r := range rows {
		out = append(out, strings.Join(r, ","))
	}
	return out
}
