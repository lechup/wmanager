package app

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/verify"
)

// withState is a world whose first state, signed by Anna, has OFFICE-03 (office) and OFFICE-07 (office, finance)
// and the secret wifi.
func withState(t *testing.T) (*world, verify.Computer, verify.Computer) {
	w := setup(t)
	o3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	o7 := verify.Computer{ID: computerID("OFFICE-07"), Name: "OFFICE-07", Groups: []string{"office", "finance"}}
	w.srv.Draft(w.anna.account, w.company, "state", draft([]verify.Computer{o3, o7}, map[string]string{}, "wifi"))
	w.anna.secrets = []string{"pw", "pw"}
	w.anna.must("1\n"+typedID(o3.ID)+"\n"+typedID(o7.ID)+"\nyes\n", "sign", "Acme")
	return w, o3, o7
}

func jobDraftOf(script string, computers, groups []string, secrets ...string) map[string]any {
	if secrets == nil {
		secrets = []string{}
	}
	return map[string]any{"computers": computers, "groups": groups, "script": script, "run_as": "system",
		"secrets": secrets, "valid_for": 86400, "limit": 600}
}

// A job's groups become their computers as the state has them everywhere a group counts (verify.State.ViewOf): the
// default groups and a computer's own, regardless of case. A group no computer has is still refused.
func TestJobGroupsAsTheStateHasThem(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	o1 := verify.Computer{ID: computerID("OFFICE-01"), Name: "OFFICE-01", Groups: []string{"Finance"}}
	o2 := verify.Computer{ID: computerID("OFFICE-02"), Name: "OFFICE-02", Groups: []string{"finance"}}
	o3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	d := draft([]verify.Computer{o1, o2, o3}, map[string]string{})
	d["default"] = []string{"all"}
	srv.Draft(w.anna.account, acme, "state", d)
	w.anna.must("1\n"+typedID(o1.ID)+"\n"+typedID(o2.ID)+"\n"+typedID(o3.ID)+"\nyes\n", "sign", "Acme")
	script := srv.File(w.anna.account, acme, []byte("Write-Output 'x'\n"))
	computersOf := func(out string) []string {
		for _, l := range strings.Split(out, "\n") {
			if _, names, ok := strings.Cut(l, "Computers ("); ok {
				_, names, _ = strings.Cut(names, "): ")
				list := strings.Split(names, ", ")
				slices.Sort(list)
				return list
			}
		}
		return nil
	}
	for group, want := range map[string][]string{
		"finance": {"OFFICE-01", "OFFICE-02"},
		"FINANCE": {"OFFICE-01", "OFFICE-02"},
		"all":     {"OFFICE-01", "OFFICE-02", "OFFICE-03"},
		"Office":  {"OFFICE-03"},
	} {
		srv.Draft(w.anna.account, acme, "job", jobDraftOf(script, []string{}, []string{group}))
		if got := computersOf(w.anna.must("1\nyes\n", "sign", "Acme")); !slices.Equal(got, want) {
			t.Errorf("the group %s: %v, want %v", group, got, want)
		}
	}
	srv.Draft(w.anna.account, acme, "job", jobDraftOf(script, []string{}, []string{"lab"}))
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "No computer of the state verified here is in the group lab") {
		t.Fatalf("a group no computer has: %v", err)
	}
}

func TestJobsAndStops(t *testing.T) {
	w, o3, o7 := withState(t)
	srv, acme := w.srv, w.company
	script := srv.File(w.anna.account, acme, []byte("Restart-Service Spooler\nWrite-Output 'done\u202e'\n"))
	srv.Draft(w.anna.account, acme, "job", jobDraftOf(script, []string{}, []string{"finance"}, "wifi"))
	out := w.anna.must("1\nyes\n", "sign", "Acme")
	for _, want := range []string{"Computers (1): OFFICE-07", "from the groups finance", "Runs as SYSTEM", "Secrets it may use: wifi",
		"The script (2 lines):", "1 | Restart-Service Spooler", "2 | Write-Output 'done<U+202E>'", "is signed and with the server"} {
		if !strings.Contains(out, want) {
			t.Errorf("the job doesn't show %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "OFFICE-03") {
		t.Errorf("a computer outside the group:\n%s", out)
	}

	// A job by computer and group together.
	srv.Draft(w.anna.account, acme, "job", jobDraftOf(script, []string{o3.ID}, []string{"finance"}))
	if out := w.anna.must("1\nyes\n", "sign", "Acme"); !strings.Contains(out, "Computers (2): ") {
		t.Fatalf("by computer and group: %s", out)
	}

	// The stop of the first job, on OFFICE-07.
	js, err := jobsOf(t, w)
	if err != nil {
		t.Fatal(err)
	}
	var first *verify.Job
	for _, j := range js {
		if len(j.Computers) == 1 {
			first = j
		}
	}
	srv.Draft(w.anna.account, acme, "stop", map[string]any{"job": first.ID, "computers": []string{o7.ID}})
	out = w.anna.must("1\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "Stop job "+first.ID) || !strings.Contains(out, "by Anna, which runs") ||
		!strings.Contains(out, "Computers (1): OFFICE-07") || !strings.Contains(out, "The stop of job") {
		t.Fatalf("the stop: %s", out)
	}
	// A stop on a computer the job doesn't run on.
	srv.Draft(w.anna.account, acme, "stop", map[string]any{"job": first.ID, "computers": []string{o3.ID}})
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "doesn't run on") {
		t.Fatalf("a stop on another computer: %v", err)
	}
}

// jobsOf is the jobs the server has, as Anna's wmanager-sign would see them.
func jobsOf(t *testing.T, w *world) ([]*verify.Job, error) {
	t.Helper()
	s, err := w.anna.session()
	if err != nil {
		return nil, err
	}
	signed, err := s.client.Jobs(t.Context(), w.company)
	if err != nil {
		return nil, err
	}
	var out []*verify.Job
	for _, js := range signed {
		j, err := verify.ParseJob(js.Statement)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, nil
}

func TestJobRefusals(t *testing.T) {
	w, o3, _ := withState(t)
	srv, acme := w.srv, w.company
	script := srv.File(w.anna.account, acme, []byte("Write-Output 'x'\n"))
	for name, c := range map[string]struct {
		draft map[string]any
		want  string
	}{
		"a computer not in the state": {jobDraftOf(script, []string{computerID("OFFICE-99")}, nil), "isn't in the state"},
		"an empty group":              {jobDraftOf(script, nil, []string{"nobody"}), "No computer of the state"},
		"a secret not in the state":   {jobDraftOf(script, []string{o3.ID}, nil, "vpn"), "The secret vpn"},
		"a script not here":           {jobDraftOf(strings.Repeat("ee", 32), []string{o3.ID}, nil), "couldn't be fetched"},
		"a script not text":           {jobDraftOf(srv.File(w.anna.account, acme, []byte{0, 1, 2}), []string{o3.ID}, nil), "isn't text"},
		"valid too long": {func() map[string]any {
			d := jobDraftOf(script, []string{o3.ID}, nil)
			d["valid_for"] = int64((8 * 24 * time.Hour).Seconds())
			return d
		}(), "7 days"},
		"an unknown member": {func() map[string]any {
			d := jobDraftOf(script, []string{o3.ID}, nil)
			d["expires"] = "2099-01-01T00:00:00Z"
			return d
		}(), "isn't one wmanager-sign reads"},
	} {
		srv.Draft(w.anna.account, acme, "job", c.draft)
		_, err := w.anna.run("1\nyes\n", "sign", "Acme")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		w.srv.ClearDrafts(w.company) // the refused draft stays waiting

	}
	// A script the server changes on the way.
	srv.Draft(w.anna.account, acme, "job", jobDraftOf(script, []string{o3.ID}, nil))
	w.anna.rewriteFile = func(b []byte) []byte { return append(b, '!') }
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "doesn't match its hash") {
		t.Fatalf("a changed script: %v", err)
	}
}

func TestSecretSet(t *testing.T) {
	w, _, _ := withState(t)
	w.anna.secrets = []string{"new pw", "new pw"}
	out := w.anna.must("yes\n", "secret", "set", "Acme", "wifi")
	if !strings.Contains(out, "State 2 (admin list 1) of Acme") || !strings.Contains(out, "~ wifi (a new value)") || !strings.Contains(out, "State 2 (admin list 1) of Acme is signed") {
		t.Fatalf("secret set: %s", out)
	}
	w.anna.secrets = []string{"vpn pw", "vpn pw"}
	if out := w.anna.must("yes\n", "secret", "set", "Acme", "vpn"); !strings.Contains(out, "+ vpn") {
		t.Fatalf("a new secret: %s", out)
	}
	w.anna.secrets = []string{"x", "x"}
	if _, err := w.anna.run("yes\n", "secret", "set", "Acme", "bad name"); err == nil || !strings.Contains(err.Error(), "isn't valid") {
		t.Fatalf("a bad name: %v", err)
	}
	if out := w.bob.must("", ""); !strings.Contains(out, "state 3") {
		t.Fatalf("Bob: %s", out)
	}
}

// A stop shows the job it stops only once the job's signature checks: a server can't have a running job stopped
// by showing another one in its place.
func TestStopShowsTheSignedJob(t *testing.T) {
	w, o3, o7 := withState(t)
	srv, acme := w.srv, w.company
	firmware := srv.File(w.anna.account, acme, []byte("Update-Firmware -Now\n"))
	harmless := srv.File(w.anna.account, acme, []byte("Write-Output 'hello'\n"))
	d := jobDraftOf(firmware, []string{o3.ID, o7.ID}, nil)
	d["run_as"] = "user"
	d["start_after"] = "2020-01-01T00:00:00Z"
	srv.Draft(w.anna.account, acme, "job", d)
	out := w.anna.must("1\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "Runs as the signed-in user") || !strings.Contains(out, "From 2020-01-01") {
		t.Fatalf("a job as the user, from the past: %s", out)
	}
	js, _ := jobsOf(t, w)
	id := js[0].ID

	// The server shows the job with a harmless script: the signature doesn't check, nothing is signed.
	w.anna.rewriteJob = func(j *verify.Signed) {
		job, _ := verify.ParseJob(j.Statement)
		job.Script = harmless
		j.Statement, _ = verify.Marshal(job)
	}
	srv.Draft(w.anna.account, acme, "stop", map[string]any{"job": id, "computers": []string{o3.ID}})
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "isn't one signed by an administrator") {
		t.Fatalf("a forged job behind a stop: %v", err)
	}
	w.anna.rewriteJob = nil
	out = w.anna.must("1\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "1 | Update-Firmware -Now") || !strings.Contains(out, "Runs as the signed-in user") ||
		!strings.Contains(out, "Computers (2): ") {
		t.Fatalf("the stop: %s", out)
	}
	// The same stop again.
	srv.Draft(w.anna.account, acme, "stop", map[string]any{"job": id, "computers": []string{o3.ID}})
	// (The test's clock stands still, so it is the same statement, byte for byte.)
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "here already") {
		t.Fatalf("the same stop again: %v", err)
	}
}

// A job signed by an administrator removed since can still be stopped.
func TestStopAJobOfARemovedAdmin(t *testing.T) {
	w, o3, _ := withState(t)
	srv, acme := w.srv, w.company
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	script := srv.File(w.bob.account, acme, []byte("Write-Output 'x'\n"))
	srv.Draft(w.bob.account, acme, "job", jobDraftOf(script, []string{o3.ID}, nil))
	w.bob.must("1\nyes\n", "sign", "Acme")
	js, _ := jobsOf(t, w)
	w.anna.must("2\nyes\nno\n", "admins", "remove", "Acme")
	srv.Draft(w.anna.account, acme, "stop", map[string]any{"job": js[0].ID, "computers": []string{o3.ID}})
	if out := w.anna.must("1\nyes\n", "sign", "Acme"); !strings.Contains(out, "by Bob, which runs") || !strings.Contains(out, "The stop of job") {
		t.Fatalf("stopping a removed admin's job: %s", out)
	}
}

// A script as the panel keeps it (Windows' line ends) or the library's (with its BOM): shown without them as letters;
// a line end that differs from the rest still shows.
func TestJobScriptShown(t *testing.T) {
	w, _, _ := withState(t)
	srv, acme := w.srv, w.company
	script := srv.File(w.anna.account, acme, []byte("\xef\xbb\xbfWrite-Output 'a'\r\nWrite-Output 'b'\r\n"))
	srv.Draft(w.anna.account, acme, "job", jobDraftOf(script, []string{}, []string{"finance"}))
	out := w.anna.must("1\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "1 | Write-Output 'a'\n") || !strings.Contains(out, "2 | Write-Output 'b'\n") ||
		strings.Contains(out, "<U+000D>") || strings.Contains(out, "<U+FEFF>") {
		t.Fatalf("a CRLF script with its BOM:\n%s", out)
	}
	mixed := srv.File(w.anna.account, acme, []byte("Write-Output 'a'\r\nWrite-Output 'b'\n"))
	srv.Draft(w.anna.account, acme, "job", jobDraftOf(mixed, []string{}, []string{"finance"}))
	if out := w.anna.must("1\nyes\n", "sign", "Acme"); !strings.Contains(out, "<U+000D>") {
		t.Fatalf("mixed line ends not shown:\n%s", out)
	}
}

// A job of a library item with values (v1.3, 31a): the item shown by its name and revision when its script is word for
// word this wmanager-sign's, else whole; its values in its script's order; values against its rules refused here.
func TestJobItemValues(t *testing.T) {
	w, o3, o7 := withEnrolled(t)
	srv, acme := w.srv, w.company
	srv.SetLevel(o3.ID, verify.JobValuesLevel)
	srv.SetLevel(o7.ID, verify.JobValuesLevel)
	it, ok := library.Find("bitlocker-new-key")
	if !ok {
		t.Fatal("no bitlocker-new-key")
	}
	item := func(script, name string, values map[string]string) map[string]any {
		d := jobDraftOf(script, []string{o3.ID}, []string{})
		d["valid_for"], d["item"] = 3600, name
		if values != nil {
			d["values"] = values
		}
		return d
	}
	srv.Draft(w.anna.account, acme, "job", item(srv.File(w.anna.account, acme, it.Text), "bitlocker-new-key", nil))
	out := w.anna.must("1\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "The library's bitlocker-new-key, revision 1, word for word") || strings.Contains(out, "The script (") ||
		!strings.Contains(out, "is signed and with the server") {
		t.Fatalf("the library's item: %s", out)
	}

	// Another script under an item's name: shown whole, with its values; the server refuses it
	rules := srv.File(w.anna.account, acme, []byte("# wmanager-job-value: account ^[a-z]{1,20}$\n# wmanager-job-value: full_name .{1,100}\nWrite-Output 1\n"))
	srv.Draft(w.anna.account, acme, "job", item(rules, "employee-join", map[string]string{"full_name": "Jan Kowalski", "account": "jkowalski"}))
	out, err := w.anna.run("1\nyes\n", "sign", "Acme")
	if err == nil || !strings.Contains(out, "isn't that item of this wmanager-sign: read it whole") || !strings.Contains(out, "The script (3 lines)") ||
		!strings.Contains(out, "(each reaches the script only as an environment variable):\n  account: jkowalski\n  full_name: Jan Kowalski\n") {
		t.Fatalf("another script: %v\n%s", err, out)
	}
	// Values against its rules, or a life longer than its script's: refused before anything is shown
	// (the drafts refused stay waiting, the newest last)
	srv.Draft(w.anna.account, acme, "job", item(rules, "employee-join", map[string]string{"full_name": "Jan", "account": "J K"}))
	if _, err := w.anna.run("2\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "rule") {
		t.Fatalf("a value against its rule: %v", err)
	}
	life := srv.File(w.anna.account, acme, []byte("# wmanager-job-life: 30m\nWrite-Output 1\n"))
	srv.Draft(w.anna.account, acme, "job", item(life, "employee-join", nil))
	if _, err := w.anna.run("3\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "its script allows 30m") {
		t.Fatalf("a life too long: %v", err)
	}
	// A value with a character that hides or reorders text: refused
	srv.Draft(w.anna.account, acme, "job", item(rules, "employee-join", map[string]string{"full_name": "Jan Kowalski\u202e", "account": "jk"}))
	if _, err := w.anna.run("4\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "printable") {
		t.Fatalf("a hidden character: %v", err)
	}
	// verify's words quote the server's script: a terminal's escape in a rule never reaches the screen as it is
	esc := srv.File(w.anna.account, acme, []byte("# wmanager-job-value: account x\x1b]52;c;aGk=\x07\nWrite-Output 1\n"))
	srv.Draft(w.anna.account, acme, "job", item(esc, "employee-join", map[string]string{"account": "y"}))
	out, err = w.anna.run("5\nyes\n", "sign", "Acme")
	if err == nil || !strings.Contains(err.Error(), "rule") || strings.ContainsAny(err.Error()+out, "\x1b\x07") {
		t.Fatalf("an escape in a rule: %q\n%q", err, out)
	}
}
