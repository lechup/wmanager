package library

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
)

func TestItems(t *testing.T) {
	items := Items()
	if len(items) < 5 {
		t.Fatalf("%d items", len(items))
	}
	names := map[string]bool{}
	for _, it := range items {
		if names[strings.ToLower(it.Name)] {
			t.Errorf("%s twice", it.Name)
		}
		names[strings.ToLower(it.Name)] = true
		if it.Revision < 1 || it.Summary == "" || it.Folder == "" || !bytes.HasPrefix(it.Text, []byte("\ufeff# wmanager library: ")) ||
			!bytes.HasSuffix(it.Text, []byte("\r\n")) || bytes.Contains(bytes.ReplaceAll(it.Text, []byte("\r\n"), nil), []byte("\n")) {
			t.Errorf("%s: %+v", it.Name, it)
		}
	}
	p, ok := Find("POWER")
	if !ok || p.Kind != "script" || p.Folder != "scripts" {
		t.Fatalf("power: %+v %v", p, ok)
	}
	if j, ok := Find("system-report"); !ok || j.Kind != "job" || j.Every != "daily" || j.Folder != "jobs/daily" {
		t.Fatalf("system-report: %+v", j)
	}
}

// Every item of the library's folder is built in (the embed patterns name its folders: one added needs naming).
func TestAllBuiltIn(t *testing.T) {
	in := map[string]bool{}
	for _, it := range Items() {
		in[it.Path] = true
	}
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".ps1") {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if _, _, _, ok := Header(raw); ok && !in["library/"+filepath.ToSlash(p)] {
			t.Errorf("%s isn't built in, or not in a folder Items reads", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestKindOf(t *testing.T) {
	for p, want := range map[string]string{
		"groups/office/scripts/10-power.ps1": "script", "groups/office/Scripts/10-power.PS1": "script",
		"groups/office/jobs/daily/x.ps1": "job", "groups/office/JOBS/Weekly/x.ps1": "job", "groups/office/jobs/monthly/x.ps1": "",
		"groups/office/logon/x.ps1": "logon", "groups/office/startup/x.ps1": "startup", "groups/office/events/x.ps1": "event",
		"groups/office/files/x.ps1": "", "groups/office/scripts/x.txt": "", "groups/office/scripts/a/x.ps1": "", "scripts/x.ps1": "",
	} {
		if got := KindOf(p); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

func TestHeaderAndCopy(t *testing.T) {
	name, rev, summary, ok := Header([]byte("\ufeff# wmanager library: power, revision 12\r\n# Power: the plan.\r\nrest"))
	if !ok || name != "power" || rev != 12 || summary != "Power: the plan." {
		t.Fatalf("%q %d %q %v", name, rev, summary, ok)
	}
	if _, _, _, ok := Header([]byte("# WMANAGER LIBRARY: power, revision 1")); !ok {
		t.Error("the first line in capitals not read, as the payload reads it")
	}
	for _, bad := range []string{"# wmanager library: a b, revision 1", "# wmanager library: power", "Write-Output 1"} {
		if _, _, _, ok := Header([]byte(bad)); ok {
			t.Errorf("%q read as an item", bad)
		}
	}
	if got := Copy([]byte("a\nb\r\nc")); string(got) != "\ufeffa\r\nb\r\nc\r\n" {
		t.Fatalf("%q", got)
	}
	if got := Copy([]byte("\ufeffa\r\n")); string(got) != "\ufeffa\r\n" {
		t.Fatalf("%q", got)
	}
}

// The library's actions, as the state lists them before their groups: each checks in a state.
func TestActions(t *testing.T) {
	want := map[string]bool{"restart": true, "defender-scan": true, "inventory-refresh": true, "update-now": true,
		"isolate": true, "release": true, "diagnostics": true, "install-windows-updates": true}
	for _, it := range Items() {
		if it.Kind != "action" {
			continue
		}
		a, err := ActionOf(it)
		if err != nil {
			t.Fatal(err)
		}
		delete(want, a.Name)
		a.Groups = []string{"office"}
		st := verify.State{Actions: []verify.Action{a}, Files: map[string]string{a.Script: strings.Repeat("a", 64)}}
		if err := verify.CheckActions(&st); err != nil {
			t.Errorf("%s: %v", a.Name, err)
		}
		if a.Name == "restart" && (len(a.Params) != 1 || *a.Params[0].Max != 240 || a.PerHour != 2 || a.Limit != 120) {
			t.Errorf("restart: %+v", a)
		}
		if a.Name == "defender-scan" && (len(a.Params) != 1 || strings.Join(a.Params[0].Choices, ",") != "quick,full") {
			t.Errorf("defender-scan: %+v", a)
		}
	}
	if len(want) != 0 {
		t.Fatalf("not in the library: %v", want)
	}
}

// Every item's job lines read (v1.3, 31a): a rule that doesn't compile would refuse each job of the item.
func TestJobRules(t *testing.T) {
	for _, it := range Items() {
		r, err := verify.ParseJobRules(it.Text)
		if err != nil {
			t.Errorf("%s: %v", it.Name, err)
		}
		if (len(r.Values) > 0 || r.Life > 0) && it.Kind != "once" {
			t.Errorf("%s: job lines in an item of kind %s", it.Name, it.Kind)
		}
		for _, v := range r.Values {
			if regexp.MustCompile(`\(\?[A-Za-z-]*i`).MatchString(v.Rule) {
				t.Errorf("%s: rule %s folds case (RE2 takes the Kelvin sign for k): name the letters", it.Name, v.Name)
			}
		}
	}
}

// employee-adopt takes an account's name as Windows takes local accounts' (spaces, letters of any language), as the
// account had it before wmanager, and none Windows refuses or a value's check would.
func TestEmployeeAdoptAccountRule(t *testing.T) {
	it, ok := Find("employee-adopt")
	if !ok {
		t.Fatal("no employee-adopt")
	}
	r, err := verify.ParseJobRules(it.Text)
	if err != nil {
		t.Fatal(err)
	}
	var account *verify.JobRule
	for i := range r.Values {
		if r.Values[i].Name == "account" {
			account = &r.Values[i]
		}
	}
	if account == nil || r.Life != 24*time.Hour {
		t.Fatalf("%+v", r)
	}
	for _, s := range []string{"Jan Kowalski", "Łukasz", "jan.kowalski", "a", "Zażółć gęślą", "x1234567890123456789", "o'brien"} {
		if err := account.Check(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
	for _, s := range []string{"", " jan", "jan ", "jan.", ".jan", `a\b`, "a/b", "a[b", "a]b", "a@b", "a,b", "a\"b", "a:b", "a*b",
		"a<b", "a|b", "x12345678901234567890"} {
		if err := account.Check(s); err == nil {
			t.Errorf("%q taken", s)
		}
	}
}

// employee-remove takes the same account names as employee-adopt: an adopted account can be removed.
func TestEmployeeRemoveAccountRule(t *testing.T) {
	rule := func(name string) string {
		it, ok := Find(name)
		if !ok {
			t.Fatalf("no %s", name)
		}
		r, err := verify.ParseJobRules(it.Text)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range r.Values {
			if v.Name == "account" {
				return v.Rule
			}
		}
		t.Fatalf("%s: no account value", name)
		return ""
	}
	if rule("employee-remove") != rule("employee-adopt") {
		t.Fatal("employee-remove's account rule differs from employee-adopt's")
	}
	if rule("employee-leave") != rule("employee-adopt") {
		t.Fatal("employee-leave's account rule differs from employee-adopt's")
	}
}

// employee-leave's share and leave date: a share's path or none, a date; never a local path, a step up or a switch.
func TestEmployeeLeaveRules(t *testing.T) {
	it, ok := Find("employee-leave")
	if !ok {
		t.Fatal("no employee-leave")
	}
	r, err := verify.ParseJobRules(it.Text)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]*verify.JobRule{}
	for i := range r.Values {
		rules[r.Values[i].Name] = &r.Values[i]
	}
	if len(rules) != 4 || rules["share"] == nil || rules["leave_date"] == nil || r.Life != 24*time.Hour {
		t.Fatalf("%+v", r)
	}
	check := func(name string, good, bad []string) {
		for _, s := range good {
			if err := rules[name].Check(s); err != nil {
				t.Errorf("%s %q refused: %v", name, s, err)
			}
		}
		for _, s := range bad {
			if err := rules[name].Check(s); err == nil {
				t.Errorf("%s %q taken", name, s)
			}
		}
	}
	check("share", []string{"", `\\fs01\leavers`, `\\fs01.corp.example\Leavers$\2026`, `\\127.0.0.1\wmci-leavers`, `\\nas\Dział IT\Odeszli`},
		[]string{`C:\leavers`, `\\fs01`, `\\fs01\`, `\\fs01\..\x`, `\\fs01\a\..`, `\\fs01\a\\b`, `\\fs01\a/b`, `//fs01/a`, `\\fs01\ a`,
			`\\fs01\a\.x`, `\\-fs\a`, `\\fs01\a b\`, `\\fs01\a"b`, `\\fs01\a*`, `\\fs01\a\b\c\d\e\f\g\h\i`, `/MOV`,
			`\\fs01.\a`, `\\fs01-\a`, "\\\\fs01\\\u00a0a", `\\fs01\` + strings.Repeat("x", 81), "\\\\fs01\\a\\\u00a0b",
			"\\\\fs01\\a\\b\vc", "\\\\fs01\\a\\b\u202ec", "\\\\fs01\\a\u200bb"})
	check("leave_date", []string{"2026-12-14", "2027-01-31", "2099-02-29"},
		[]string{"", "26-12-14", "2026-13-01", "2026-12-32", "2026-1-5", "2026-12-14x", "1999-12-31"})
}
