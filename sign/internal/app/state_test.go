package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/sign/internal/home"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

func computerID(name string) string {
	h := sha256.Sum256([]byte("computer " + name))
	return hex.EncodeToString(h[:])
}

// typedID is a new computer's id as an administrator types it: the fingerprint its installer showed.
func typedID(id string) string {
	b, _ := hex.DecodeString(id)
	return verify.Fingerprint([32]byte(b))
}

// draft is a state draft as the panel will make it.
func draft(computers []verify.Computer, files map[string]string, secrets ...string) map[string]any {
	if secrets == nil {
		secrets = []string{}
	}
	return map[string]any{"computers": computers, "files": files,
		"version": verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		"release": strings.Repeat("ab", 32), "secrets": secrets, "settings": verify.DefaultSettings()}
}

func TestStates(t *testing.T) {
	w := setup(t)
	w.anna.must("Bob\n"+w.bobKey+"\nyes\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv, acme := w.srv, w.company

	script := srv.File(w.anna.account, acme, []byte("Write-Output 'hello'\nWrite-Output 'evil\u202etxt'\n"))
	list := srv.File(w.anna.account, acme, []byte("7zip\n"))
	office3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{office3},
		map[string]string{"groups/office/hello.ps1": script, "groups/office/choco-reqs.txt": list}, "WifiOffice"))

	// Anna signs the first state: everything shown, the new computer's id typed, the secret's value typed twice.
	w.anna.secrets = []string{"the wifi password", "the wifi password"}
	out := w.anna.must("1\n"+typedID(office3.ID)+"\nyes\n", "sign", "Acme")
	for _, want := range []string{"State 1 (admin list 2) of Acme", "The first state", "+ OFFICE-03 (" + office3.ID[:8] + "), groups: office",
		"+ groups/office/hello.ps1 (2 lines)", "1 + Write-Output 'hello'", "2 + Write-Output 'evil<U+202E>txt'",
		"+ groups/office/choco-reqs.txt (1 lines)", "+ WifiOffice", "wmanager's version: v1.0.0",
		"wmanager's version v1.0.0 names no files", "Settings:",
		`update_time: "12:00"`, `debloat: {"remove_apps":true,"onedrive":true,"policies":true,"edge":true}`,
		"State 1 (admin list 2) of Acme is signed"} {
		if !strings.Contains(out, want) {
			t.Errorf("the first state doesn't show %q:\n%s", want, out)
		}
	}
	if strings.ContainsRune(out, 0x202e) {
		t.Error("a bidirectional override reached the screen")
	}
	if srv.Drafts(w.anna.account, acme) != 0 {
		t.Fatal("the draft still waits")
	}

	// Bob sees the new state, signed by Anna, in short.
	out = w.bob.must("", "")
	if !strings.Contains(out, "New state 1, signed by Anna") || !strings.Contains(out, "+ groups/office/hello.ps1") ||
		strings.Contains(out, "Write-Output") || !strings.Contains(out, "state 1, 0 waiting") {
		t.Fatalf("Bob's status: %s", out)
	}

	// Bob signs the next one: a line of the script changed, a computer replaced; the secret keeps its value.
	script2 := srv.File(w.bob.account, acme, []byte("Write-Output 'hello'\nWrite-Output 'bye'\n"))
	office7 := verify.Computer{ID: computerID("OFFICE-07"), Name: "OFFICE-07", Groups: []string{"office", "finance"}}
	srv.Draft(w.bob.account, acme, "state", draft([]verify.Computer{office7},
		map[string]string{"groups/office/hello.ps1": script2, "groups/office/choco-reqs.txt": list}, "WifiOffice"))
	out = w.bob.must("1\n"+strings.ToLower(strings.ReplaceAll(typedID(office7.ID), "-", " "))+"\nyes\n", "sign", "Acme")
	for _, want := range []string{"State 2 (admin list 2) of Acme", "+ OFFICE-07", "- OFFICE-03", "~ groups/office/hello.ps1 (+1 -1)",
		"2 - Write-Output 'evil<U+202E>txt'", "2 + Write-Output 'bye'", "State 2 (admin list 2) of Acme is signed"} {
		if !strings.Contains(out, want) {
			t.Errorf("the second state doesn't show %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "WifiOffice") || strings.Contains(out, "choco-reqs") || strings.Contains(out, "release") {
		t.Errorf("what doesn't change is shown as a change:\n%s", out)
	}
	if out := w.anna.must("", ""); !strings.Contains(out, "New state 2, signed by Bob") {
		t.Fatalf("Anna's status: %s", out)
	}

	// The default groups, a setting and a group's own version: each change shown, and only those; whatever
	// default_new holds is said to reach every computer enrolled.
	d := draft([]verify.Computer{office7}, map[string]string{"groups/office/hello.ps1": script2, "groups/office/choco-reqs.txt": list}, "WifiOffice")
	d["default"], d["default_new"] = []string{"all"}, []string{"new"}
	set := verify.DefaultSettings()
	set.UpdateTime = "13:30"
	set.RemoveAppx = append(set.RemoveAppx[1:], "Microsoft.Paint")
	set.Debloat.Edge = false
	d["settings"] = set
	d["version"] = verify.Version{Name: "v1.0.0", Files: map[string]string{},
		Groups: map[string]verify.GroupVersion{"pilot": {Name: "v1.1.0", Files: map[string]string{}}}}
	srv.Draft(w.anna.account, acme, "state", d)
	out = w.anna.must("1\nyes\n", "sign", "Acme")
	for _, want := range []string{"Groups of every computer listed, before its own: all",
		"Groups of a computer not listed yet (just enrolled): new", "reaches every computer enrolled", "Settings:",
		`update_time: "12:00" -> "13:30"`, "remove_appx: +Microsoft.Paint -MSTeams", "debloat.edge: true -> false",
		"The groups' own wmanager versions:", "+ pilot: v1.1.0", "wmanager's version v1.1.0 names no files"} {
		if !strings.Contains(out, want) {
			t.Errorf("the defaults' change doesn't show %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "update_days") || strings.Contains(out, "OFFICE-07") || strings.Contains(out, "wmanager's version: ") {
		t.Errorf("what doesn't change is shown as a change:\n%s", out)
	}

	// A person with no key isn't signed (TestPeopleKeys signs one with a key, its fingerprint typed)
	d["people"] = []verify.Person{{Name: "Ewa", Keys: []verify.Key{}, Groups: []string{}, Computers: []string{},
		Rights: []string{"jobs"}, Secrets: []string{}}}
	srv.Draft(w.anna.account, acme, "state", d)
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "1 to 20 keys") {
		t.Fatalf("a person with no key: %v", err)
	}
	delete(d, "people")

	// A new version of wmanager without files (the server doesn't keep its release): said, signed
	d["version"] = verify.Version{Name: "v1.1.0", Files: map[string]string{},
		Groups: map[string]verify.GroupVersion{"pilot": {Name: "v1.1.0", Files: map[string]string{}}}}
	srv.Draft(w.anna.account, acme, "state", d)
	out = w.anna.must("2\nyes\n", "sign", "Acme") // 1 is the draft with people, still waiting
	if !strings.Contains(out, "wmanager's version: v1.0.0 -> v1.1.0") || !strings.Contains(out, "wmanager's version v1.1.0 names no files") ||
		strings.Contains(out, "The release certificate the computers accept changes") {
		t.Fatalf("a new version: %s", out)
	}
}

// A new computer is taken only with its whole fingerprint typed (128 bits): a server that names a key of its own,
// whose id starts with the 8 characters the real computer's does, isn't signed with the start typed, nor with the
// real computer's fingerprint.
func TestNewComputerFingerprint(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	real := computerID("OFFICE-03") // the installer showed typedID(real)
	forged := verify.Computer{ID: real[:8] + computerID("the server's own key")[8:], Name: "OFFICE-03", Groups: []string{"office"}}
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{forged}, map[string]string{}))

	for _, typed := range []string{real[:8], strings.ToUpper(real[:8]), typedID(real), typedID(forged.ID)[:19], ""} {
		out, err := w.anna.run("1\n"+typed+"\nyes\n", "sign", "Acme")
		if err == nil || !strings.Contains(err.Error(), "isn't the one of the computer the draft names OFFICE-03") {
			t.Fatalf("%q typed: %v\n%s", typed, err, out)
		}
		if !strings.Contains(out, "+ OFFICE-03 ("+real[:8]+"), groups: office") || strings.Contains(out, typedID(forged.ID)) {
			t.Fatalf("the new computer as shown:\n%s", out)
		}
	}
	if srv.NewestState(acme) != nil || srv.Drafts(w.anna.account, acme) != 1 {
		t.Fatal("signed with a fingerprint not the draft id's")
	}
	// Its own fingerprint, typed with spaces and in lower case, signs.
	out := w.anna.must("1\n"+strings.ToLower(strings.ReplaceAll(typedID(forged.ID), "-", " "))+"\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "State 1 (admin list 1) of Acme is signed") || srv.NewestState(acme) == nil {
		t.Fatalf("the draft id's own fingerprint: %s", out)
	}
}

func TestStateRefusals(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	script := srv.File(w.anna.account, acme, []byte("Write-Output 'hello'\n"))
	office3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{office3}, map[string]string{"a.ps1": script}, "wifi"))

	// Another id's fingerprint: nothing signed.
	w.anna.secrets = []string{"v", "v"}
	if _, err := w.anna.run("1\n"+typedID(computerID("OFFICE-07"))+"\nyes\n", "sign", "Acme"); err == nil ||
		!strings.Contains(err.Error(), "isn't the one of the computer the draft names OFFICE-03") {
		t.Fatalf("a wrong id: %v", err)
	}
	// Two different values.
	w.anna.secrets = []string{"v", "w"}
	if _, err := w.anna.run("1\n"+typedID(office3.ID)+"\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "differ") {
		t.Fatalf("two values: %v", err)
	}
	// A file the server changed on the way: it doesn't match its hash, isn't shown, and nothing is signed.
	w.anna.rewriteFile = func(b []byte) []byte { return append(b, '!') }
	w.anna.secrets = []string{"v", "v"}
	if out, err := w.anna.run("1\n"+typedID(office3.ID)+"\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "Not every file") ||
		!strings.Contains(out, "doesn't match its hash") {
		t.Fatalf("a changed file: %v\n%s", err, out)
	}
	w.anna.rewriteFile = nil
	// The computers reporting a state the server doesn't show: what they have is unknown here, so nothing is signed.
	for _, reported := range []int64{41, 5000} {
		w.anna.rewriteState = func(_ **verify.Signed, r *int64) { *r = reported }
		if _, err := w.anna.run("1\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "newer than any known") {
			t.Fatalf("a reported state %d: %v", reported, err)
		}
	}
	w.anna.rewriteState = nil
	w.anna.secrets = []string{"v", "v"}
	if out := w.anna.must("1\n"+typedID(office3.ID)+"\nyes\n", "sign", "Acme"); !strings.Contains(out, "State 1 (admin list 1) of Acme is signed") {
		t.Fatalf("the state: %s", out)
	}
	if n := srv.Drafts(w.anna.account, acme); n != 0 {
		t.Fatalf("%d drafts", n)
	}

	// A file that isn't text, from the panel: shown by its size only, so not signed.
	blob := srv.File(w.anna.account, acme, []byte{0xff, 0xfe, 'W', 0, 'r', 0})
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{office3}, map[string]string{"a.ps1": script, "x.ps1": blob}, "wifi"))
	if out, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "Not every file") ||
		!strings.Contains(out, "x.ps1 (not text, 6 bytes)") {
		t.Fatalf("a file that isn't text: %v\n%s", err, out)
	}
	srv.ClearDrafts(acme)
	// A secret named twice.
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{office3}, map[string]string{"a.ps1": script}, "wifi", "vpn", "vpn"))
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "named twice") {
		t.Fatalf("a secret twice: %v", err)
	}
	srv.ClearDrafts(acme)

	// A draft naming a file the server doesn't have can't be shown, so isn't signed.
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{office3}, map[string]string{"a.ps1": strings.Repeat("ee", 32)}, "wifi"))
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "Not every file") {
		t.Fatalf("a missing file: %v", err)
	}

	// Another state with the serial held is an alarm.
	k := w.anna.dev.Key(verify.KeyID(mustCOSE(t, w.anna)))
	w.bob.must("", "")
	w.bob.rewriteState = func(st **verify.Signed, _ *int64) {
		s, err := verify.ParseState((*st).Statement)
		if err != nil {
			t.Fatal(err)
		}
		s.Files = map[string]string{}
		raw, _ := verify.Marshal(s)
		other, err := k.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		*st = &other
	}
	if _, err := w.bob.run("", ""); err == nil || !strings.Contains(err.Error(), "ALARM") {
		t.Fatalf("another state with the same serial: %v", err)
	}
	// A newer state signed by a key not in the list isn't taken.
	stranger, _ := softkey.New(verify.ES256)
	w.bob.rewriteState = func(st **verify.Signed, _ *int64) {
		s, _ := verify.ParseState((*st).Statement)
		s.Serial++
		raw, _ := verify.Marshal(s)
		other, _ := stranger.SignStatement(raw, softkey.Options{})
		*st = &other
	}
	if out := w.bob.must("", ""); !strings.Contains(out, "doesn't check") {
		t.Fatalf("a state by a stranger: %s", out)
	}
	if h, _, _ := w.bob.home.ByServer(srv.URL, acme); h == nil || home.Serial(h.State) != 1 {
		t.Fatal("a state by a stranger was kept")
	}
	// A person, not an administrator, can't sign.
	carol := newPerson(t, srv, srv.Person("carol@example.com", acme, "person"))
	carol.connect()
	carol.must(w.fp+"\n", "company", "trust", "Acme")
	if _, err := carol.run("1\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "not an administrator") {
		t.Fatalf("a person signs: %v", err)
	}
}

// A server that hides a newer state can't have it reverted unseen: the computers' report of it stops signing, and
// a state signed here is the base of the next one even when the server hides it.
func TestHiddenStates(t *testing.T) {
	w := setup(t)
	w.anna.must("Bob\n"+w.bobKey+"\nyes\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv, acme := w.srv, w.company
	stolen := verify.Computer{ID: computerID("STOLEN"), Name: "STOLEN", Groups: []string{"office"}}
	o3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	w.anna.must("1\n"+typedID(o3.ID)+"\n"+typedID(stolen.ID)+"\nyes\n", "sign", "Acme")
	var first *verify.Signed
	w.bob.rewriteState = func(st **verify.Signed, _ *int64) { first = *st }
	w.bob.must("", "")
	w.bob.rewriteState = nil
	// Bob removes STOLEN in state 2.
	srv.Draft(w.bob.account, acme, "state", draft([]verify.Computer{o3}, map[string]string{}))
	w.bob.must("1\nyes\n", "sign", "Acme")

	// The server shows Anna state 1 and reports 2, with a draft that brings STOLEN back.
	w.anna.rewriteState = func(st **verify.Signed, r *int64) { *st, *r = first, 2 }
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "report state 2") {
		t.Fatalf("a hidden state the computers report: %v", err)
	}
	srv.ClearDrafts(acme)
	w.anna.rewriteState = nil
	w.anna.must("", "") // Anna takes state 2

	// Anna signs state 3; the server keeps it but the answer is lost, then it shows her state 2.
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3}, map[string]string{"a.txt": srv.File(w.anna.account, acme, []byte("a\n"))}))
	w.anna.lose = true
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil {
		t.Fatal("a lost answer")
	}
	w.anna.lose = false
	w.anna.rewriteState = func(st **verify.Signed, _ *int64) {
		s, _ := verify.ParseState((*st).Statement)
		if s.Serial == 3 {
			*st = nil // hidden
		}
	}
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{"a.txt": srv.File(w.anna.account, acme, []byte("a\n"))}))
	out := w.anna.must("1\n"+typedID(stolen.ID)+"\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "State 4 (admin list 2) of Acme") || !strings.Contains(out, "+ STOLEN") || strings.Contains(out, "+ a.txt") {
		t.Fatalf("the next state after one hidden: %s", out)
	}
}

// A state signed by an administrator removed since doesn't stop the others signing.
func TestStateOfARemovedAdmin(t *testing.T) {
	w := setup(t)
	w.anna.must("Bob\n"+w.bobKey+"\nyes\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv, acme := w.srv, w.company
	o3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	srv.Draft(w.bob.account, acme, "state", draft([]verify.Computer{o3}, map[string]string{}))
	w.bob.must("1\n"+typedID(o3.ID)+"\nyes\n", "sign", "Acme")
	// Anna removes Bob before she has seen his state.
	w.anna.must("2\nyes\n", "admins", "remove", "Acme")
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3}, map[string]string{}))
	out := w.anna.must("1\n"+typedID(o3.ID)+"\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "signed by Bob, whose key is no longer in the admin list") || !strings.Contains(out, "State 1 (admin list 3) of Acme is signed") ||
		!strings.Contains(out, "computers that have state 1, signed by Bob, removed since") {
		t.Fatalf("after a removed admin's state: %s", out)
	}
	// Bob's state removed STOLEN; Anna's next draft brings it back: shown for the computers that have Bob's.
	stolen := verify.Computer{ID: computerID("STOLEN"), Name: "STOLEN", Groups: []string{"office"}}
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	if out := w.anna.must("1\n"+typedID(stolen.ID)+"\nyes\n", "sign", "Acme"); !strings.Contains(out, "+ STOLEN") {
		t.Fatalf("a computer brought back: %s", out)
	}
	// A state with the serial held but not signed by an admin is only said, not an alarm.
	stranger, _ := softkey.New(verify.ES256)
	w.anna.rewriteState = func(st **verify.Signed, _ *int64) {
		s, _ := verify.ParseState((*st).Statement)
		s.Files = map[string]string{}
		raw, _ := verify.Marshal(s)
		o, _ := stranger.SignStatement(raw, softkey.Options{})
		*st = &o
	}
	if out, err := w.anna.run("", ""); err != nil || !strings.Contains(out, "doesn't check") {
		t.Fatalf("a stranger's state with the serial held: %v\n%s", err, out)
	}
}

// A state signed here that the server refused, or whose answer was lost, and another administrator's with its
// serial: no alarm, and the next state is shown against both.
func TestStateSignedHereAndAnother(t *testing.T) {
	for _, how := range []string{"refused", "lost"} {
		t.Run(how, func(t *testing.T) {
			w := setup(t)
			w.anna.must("Bob\n"+w.bobKey+"\nyes\n", "admins", "add", "Acme")
			w.bob.must("", "")
			srv, acme := w.srv, w.company
			o3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
			o7 := verify.Computer{ID: computerID("OFFICE-07"), Name: "OFFICE-07", Groups: []string{"office"}}
			srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3}, map[string]string{}, "wifi"))
			w.anna.refuseOnly, w.anna.drop = how == "refused", how == "lost"
			w.anna.secrets = []string{"pw", "pw"}
			if _, err := w.anna.run("1\n"+typedID(o3.ID)+"\nyes\n", "sign", "Acme"); err == nil {
				t.Fatal("a state the server didn't get")
			}
			w.anna.refuseOnly, w.anna.drop = false, false
			srv.ClearDrafts(acme)
			srv.Draft(w.bob.account, acme, "state", draft([]verify.Computer{o7}, map[string]string{}))
			w.bob.must("1\n"+typedID(o7.ID)+"\nyes\n", "sign", "Acme")
			out := w.anna.must("", "")
			if !strings.Contains(out, "Both may be on computers") || strings.Contains(out, "ALARM") {
				t.Fatalf("after Bob's state: %s", out)
			}
			// Anna's next state keeps the secret her state named: its value never reached the server, so it is typed
			// again.
			srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3, o7}, map[string]string{}, "wifi"))
			w.anna.secrets = []string{"pw2", "pw2"}
			out = w.anna.must("1\n"+typedID(o3.ID)+"\nyes\n", "sign", "Acme")
			for _, want := range []string{"State 2 (admin list 2) of Acme", "+ OFFICE-03", "What it changes for the computers that have state 1 signed here",
				"+ OFFICE-07", "State 2 (admin list 2) of Acme is signed"} {
				if !strings.Contains(out, want) {
					t.Errorf("Anna's next state doesn't show %q:\n%s", want, out)
				}
			}
		})
	}
}

// A secret typed for a state that never reached the server is typed again for the next one.
func TestSecretValueLost(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	o3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3}, map[string]string{}, "wifi"))
	w.anna.drop = true
	w.anna.secrets = []string{"pw", "pw"}
	if _, err := w.anna.run("1\n"+typedID(o3.ID)+"\nyes\n", "sign", "Acme"); err == nil {
		t.Fatal("a dropped state")
	}
	w.anna.drop = false
	w.anna.secrets = []string{"pw", "pw"}
	out := w.anna.must("1\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "lacks the value of the secret wifi") || !strings.Contains(out, "~ wifi (a new value)") ||
		!strings.Contains(out, "State 2 (admin list 1) of Acme is signed") {
		t.Fatalf("the next state: %s", out)
	}
}

// The review's case: Anna's state has STOLEN, Bob's next removes it, Anna removes Bob before she sees it, and her
// next draft brings STOLEN back. It is shown for the computers that took Bob's.
func TestRemovedAdminsStateNotUndoneUnseen(t *testing.T) {
	w := setup(t)
	w.anna.must("Bob\n"+w.bobKey+"\nyes\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv, acme := w.srv, w.company
	o3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	stolen := verify.Computer{ID: computerID("STOLEN"), Name: "STOLEN", Groups: []string{"office"}}
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	w.anna.must("1\n"+typedID(o3.ID)+"\n"+typedID(stolen.ID)+"\nyes\n", "sign", "Acme")
	w.bob.must("", "")
	srv.Draft(w.bob.account, acme, "state", draft([]verify.Computer{o3}, map[string]string{}))
	w.bob.must("1\nyes\n", "sign", "Acme")
	w.anna.must("2\nyes\nno\n", "admins", "remove", "Acme")
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	out := w.anna.must("1\nyes\n", "sign", "Acme")
	i := strings.Index(out, "computers that have state 2, signed by Bob")
	if i < 0 || !strings.Contains(out[i:], "+ STOLEN") || !strings.Contains(out, "State 1 (admin list 3) of Acme is signed") {
		t.Fatalf("Bob's state undone unseen: %s", out)
	}
}

// After a new admin list, the state held is signed again under it, the same in all else: offered at once, or later
// with restate. Until then the server's newest state is under the earlier list, and that is said.
func TestRestate(t *testing.T) {
	w, _, _ := withState(t)
	out := w.anna.must("Bob\n"+w.bobKey+"\nyes\nyes\n", "admins", "add", "Acme")
	if !strings.Contains(out, "take no other state until one is signed under admin list 2") || !strings.Contains(out, "State 1 (admin list 2) of Acme is signed") {
		t.Fatalf("offered after the list: %s", out)
	}
	if st := w.srv.NewestState(w.company); st.Admins != 2 || st.Serial != 1 || len(st.Computers) != 2 {
		t.Fatalf("the state signed again: %+v", st)
	}
	if out := w.anna.must("", "restate", "Acme"); !strings.Contains(out, "signed under admin list 2 already") {
		t.Fatalf("restate with nothing to do: %s", out)
	}
	// Bob removed, the offer declined: the newest state is under list 2, and restate signs it again under list 3
	w.anna.must("2\nyes\nno\n", "admins", "remove", "Acme")
	if out := w.anna.must("", ""); !strings.Contains(out, "signed under admin list 2: the computers keep it") {
		t.Fatalf("the newest state under an earlier list: %s", out)
	}
	if out := w.anna.must("yes\n", "restate", "Acme"); !strings.Contains(out, "State 1 (admin list 3) of Acme is signed") {
		t.Fatalf("restate: %s", out)
	}
	if st := w.srv.NewestState(w.company); st.Admins != 3 || st.Serial != 1 {
		t.Fatalf("restated: %+v", st)
	}
}

// A state signed by an administrator removed since isn't signed again under the new list (it would reach the
// computers that never took it, unseen); its serials take none of the new list's.
func TestRestateNotAForeignState(t *testing.T) {
	w, o3, _ := withState(t)
	srv, acme := w.srv, w.company
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	stolen := verify.Computer{ID: computerID("STOLEN"), Name: "STOLEN", Groups: []string{"office"}}
	srv.Draft(w.bob.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	w.bob.must("1\n"+typedID(stolen.ID)+"\nyes\n", "sign", "Acme")
	srv.Draft(w.bob.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	w.bob.must("1\nyes\n", "sign", "Acme") // Bob's 2 under list 2
	w.anna.must("", "")                    // Anna has seen Bob's states
	out := w.anna.must("2\nyes\n", "admins", "remove", "Acme")
	if !strings.Contains(out, "was signed by Bob, whose key is no longer in the admin list: it isn't signed again") ||
		strings.Contains(out, "Sign the same state again") {
		t.Fatalf("offered a removed admin's state: %s", out)
	}
	if _, err := w.anna.run("", "restate", "Acme"); err == nil {
		t.Fatal("restate signed a removed admin's state")
	}
	// The next state from a draft repeating Bob's: the first under list 3, shown whole (not "nothing changes"
	// from Bob's), and lost on its way to the server
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	w.anna.drop = true
	if _, err := w.anna.run("1\n"+typedID(o3.ID)+"\n"+typedID(stolen.ID)+"\nyes\n", "sign", "Acme"); err == nil {
		t.Fatal("a state lost on its way")
	}
	w.anna.drop = false
	// The server behind, with Bob's state: it gets Anna's
	out = w.anna.must("", "")
	if !strings.Contains(out, "is behind") {
		t.Fatalf("the server behind with a removed admin's state: %s", out)
	}
	if st := srv.NewestState(acme); st.Admins != 3 || st.Serial != 1 || len(st.Computers) != 2 {
		t.Fatalf("the newest after the push: %+v", st)
	}
}

// After a removal, a draft is shown whole when the state held is a removed administrator's: what it changes from
// that state says nothing of what an administrator signed.
func TestNextAfterAForeignState(t *testing.T) {
	w, o3, _ := withState(t)
	srv, acme := w.srv, w.company
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	stolen := verify.Computer{ID: computerID("STOLEN"), Name: "STOLEN", Groups: []string{"office"}}
	srv.Draft(w.bob.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	w.bob.must("1\n"+typedID(stolen.ID)+"\nyes\n", "sign", "Acme")
	w.anna.must("", "")
	w.anna.must("2\nyes\n", "admins", "remove", "Acme")
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	out := w.anna.must("1\n"+typedID(o3.ID)+"\n"+typedID(stolen.ID)+"\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "is shown whole, not as changes from it") || !strings.Contains(out, "+ STOLEN") ||
		strings.Contains(out, "Nothing changes") || !strings.Contains(out, "State 1 (admin list 3) of Acme is signed") {
		t.Fatalf("a draft after a removed admin's state: %s", out)
	}
}

// Nor a job: its computers would come from the groups of a removed administrator's state.
func TestNoJobOnAForeignState(t *testing.T) {
	w, o3, _ := withState(t)
	srv, acme := w.srv, w.company
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	stolen := verify.Computer{ID: computerID("STOLEN"), Name: "STOLEN", Groups: []string{"office"}}
	srv.Draft(w.bob.account, acme, "state", draft([]verify.Computer{o3, stolen}, map[string]string{}))
	w.bob.must("1\n"+typedID(stolen.ID)+"\nyes\n", "sign", "Acme")
	w.anna.must("", "")
	w.anna.must("2\nyes\n", "admins", "remove", "Acme")
	script := srv.File(w.anna.account, acme, []byte("Write-Output 'x'\n"))
	srv.Draft(w.anna.account, acme, "job", jobDraftOf(script, []string{}, []string{"office"}))
	out, err := w.anna.run("1\nyes\n", "sign", "Acme")
	if err == nil || !strings.Contains(err.Error(), "nothing is added to it") {
		t.Fatalf("a job on a removed admin's state: %v\n%s", err, out)
	}
}

// A copy of a library item is shown as its changes from the item of this wmanager-sign's own release; of another
// revision, whole, said so.
func TestLibraryCopy(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	power, ok := library.Find("power")
	if !ok {
		t.Fatal("no power in the library")
	}
	lines := strings.Split(string(power.Text), "\r\n")
	changed := strings.Join(append(append([]string{}, lines[:5]...), append([]string{"$changed = 'a setting'"}, lines[5:]...)...), "\r\n")
	copied := srv.File(w.anna.account, acme, []byte(changed))
	other := strings.Replace(string(power.Text), fmt.Sprintf("revision %d", power.Revision), fmt.Sprintf("revision %d", power.Revision+1), 1)
	otherCopy := srv.File(w.anna.account, acme, []byte(other))
	srv.Draft(w.anna.account, acme, "state", draft(nil, map[string]string{"groups/office/scripts/10-power.ps1": copied}))
	out := w.anna.must("1\nyes\n", "sign", "Acme")
	for _, want := range []string{
		fmt.Sprintf("+ groups/office/scripts/10-power.ps1 (a copy of the library's power, revision %d: its changes from it) (+1 -0)", power.Revision),
		"6 + $changed = 'a setting'",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q:\n%.3000s", want, out)
		}
	}
	// The copy's lines the library has aren't shown one by one, and CRLF isn't shown as a character
	if strings.Count(out, "\n    ") > 8 || strings.Contains(out, "<U+000D>") {
		t.Errorf("the library's lines shown:\n%.3000s", out)
	}
	srv.Draft(w.anna.account, acme, "state", draft(nil, map[string]string{"groups/office/scripts/10-power.ps1": copied,
		"groups/office/scripts/20-power-next.ps1": otherCopy}))
	out = w.anna.must("1\nyes\n", "sign", "Acme")
	if want := fmt.Sprintf("(the library's power, revision %d; this wmanager-sign has revision %d: shown whole)", power.Revision+1, power.Revision); !strings.Contains(out, want) {
		t.Errorf("no %q:\n%.3000s", want, out)
	}

	// What a copy can't hide: a folder that runs it as another kind (a sign-in script among the startup ones runs
	// as SYSTEM), its line ends, its BOM, its first line in capitals, a lone CR
	drive, _ := library.Find("network-drive")
	lf := strings.ReplaceAll(changed, "\r\n", "\n")
	noBOM := strings.TrimPrefix(string(power.Text), "\ufeff") + "Write-Output '\u2014'\r\n"
	caps := strings.Replace(string(power.Text), "# wmanager library: ", "# WMANAGER LIBRARY: ", 1)
	cr := "\ufeffWrite-Output 'a'\r\nWrite-Output 'b'\rRemove-Item C:\\x\r\n"
	srv.Draft(w.anna.account, acme, "state", draft(nil, map[string]string{
		"groups/office/scripts/10-power.ps1": srv.File(w.anna.account, acme, []byte(lf)), "groups/office/scripts/20-power-next.ps1": otherCopy,
		"groups/office/startup/network-drive.ps1": srv.File(w.anna.account, acme, drive.Text),
		"groups/office/scripts/30-nobom.ps1":      srv.File(w.anna.account, acme, []byte(noBOM)),
		"groups/office/scripts/40-caps.ps1":       srv.File(w.anna.account, acme, []byte(caps)),
		"groups/office/scripts/50-cr.ps1":         srv.File(w.anna.account, acme, []byte(cr))}))
	out = w.anna.must("1\nyes\n", "sign", "Acme")
	n := len(strings.Split(strings.TrimSuffix(changed, "\r\n"), "\r\n"))
	for _, want := range []string{
		fmt.Sprintf("~ groups/office/scripts/10-power.ps1 (+%d -%d)", n, n), "(the line ends change: CRLF before, LF now;",
		fmt.Sprintf("+ groups/office/startup/network-drive.ps1 (the library's network-drive, revision %d, isn't run from this folder (it goes in logon): shown whole)", drive.Revision),
		"30-nobom.ps1 (a copy of the library's power", "No BOM and not plain ASCII", "1 - <U+FEFF># wmanager library: power",
		"40-caps.ps1 (a copy of the library's power", "1 + <U+FEFF># WMANAGER LIBRARY: power",
		"2 + Write-Output 'b'<U+000D>Remove-Item C:\\x",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q:\n%.6000s", want, out)
		}
	}
}

// A person's new key is signed only with its fingerprint typed, read from the person's own wmanager-sign: not shown
// before it is, refused when it isn't the key's, asked once (a key the person had stays without it).
func TestPeopleKeys(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	ewa, _ := softkey.New(verify.ES256)
	fp := verify.Fingerprint(sha256.Sum256(ewa.COSEKey()))
	person := func(name string, keys ...verify.Key) map[string]any {
		return map[string]any{"name": name, "keys": keys, "groups": []string{"office"}, "computers": []string{},
			"rights": []string{"jobs"}, "secrets": []string{}}
	}
	withPeople := func(people ...map[string]any) map[string]any {
		d := draft(nil, map[string]string{})
		d["people"] = people
		return d
	}
	srv.Draft(w.anna.account, acme, "state", withPeople(person("Ewa", ewa.ListKey())))
	out, err := w.anna.run("1\n0000-0000-0000-0000-0000-0000-0000-0000\nyes\n", "sign", "Acme")
	if err == nil || !strings.Contains(err.Error(), "isn't the one of the key the draft gives Ewa") {
		t.Fatalf("a wrong fingerprint signed: %v\n%s", err, out)
	}
	if strings.Contains(out, fp) {
		t.Fatalf("the new key's fingerprint shown before it is typed:\n%s", out)
	}
	if !strings.Contains(out, "+ Ewa: ") || !strings.Contains(out, "a key not in the state held (not shown: its fingerprint is typed to sign it)") {
		t.Fatalf("the person isn't shown:\n%s", out)
	}
	out = w.anna.must("1\n"+strings.ToLower(fp)+"\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "Ewa gets a new key: type its fingerprint") || !strings.Contains(out, "is signed") {
		t.Fatalf("signed with the fingerprint typed:\n%s", out)
	}
	// Changed, the key kept: no fingerprint asked, the key shown; another person with an administrator's name
	// refused before anything is typed
	p := person("Ewa", ewa.ListKey())
	p["groups"] = []string{"office", "finance"}
	srv.Draft(w.anna.account, acme, "state", withPeople(p))
	out = w.anna.must("1\nyes\n", "sign", "Acme")
	if strings.Contains(out, "gets a new key") || !strings.Contains(out, "~ Ewa: ") || !strings.Contains(out, fp) {
		t.Fatalf("a key kept:\n%s", out)
	}
	other, _ := softkey.New(verify.ES256)
	srv.Draft(w.anna.account, acme, "state", withPeople(p, person("Anna", other.ListKey())))
	if out, err := w.anna.run("1\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "an administrator's name") {
		t.Fatalf("a person with an administrator's name: %v\n%s", err, out)
	}
	// An administrator's key given to a person is refused too
	annaCOSE := mustCOSE(t, w.anna)
	srv.Draft(w.anna.account, acme, "state", withPeople(p, person("Zoe", verify.Key{ID: verify.KeyID(annaCOSE), COSE: annaCOSE})))
	// (the draft before, refused, still waits first)
	if out, err := w.anna.run("2\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "an administrator's key") {
		t.Fatalf("a person with an administrator's key: %v\n%s", err, out)
	}
}

// A key another administrator's state gave a person (one since removed: perhaps stolen) isn't shown by its
// fingerprint against that state either, before it is typed; a key moved from one person to another is asked again.
func TestPeopleKeysOtherStates(t *testing.T) {
	w := setup(t)
	w.anna.must("Bob\n"+w.bobKey+"\nyes\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv, acme := w.srv, w.company
	person := func(name string, keys ...verify.Key) map[string]any {
		return map[string]any{"name": name, "keys": keys, "groups": []string{"office"}, "computers": []string{},
			"rights": []string{"jobs"}, "secrets": []string{}}
	}
	withPeople := func(people ...map[string]any) map[string]any {
		d := draft(nil, map[string]string{})
		d["people"] = people
		return d
	}
	k, _ := softkey.New(verify.ES256)
	fp := verify.Fingerprint(sha256.Sum256(k.COSEKey()))
	srv.Draft(w.bob.account, acme, "state", withPeople(person("Ewa", k.ListKey())))
	w.bob.must("1\n"+fp+"\nyes\n", "sign", "Acme")
	w.anna.must("2\nyes\n", "admins", "remove", "Acme")
	srv.Draft(w.anna.account, acme, "state", withPeople(person("Ewa", k.ListKey())))
	out := w.anna.must("1\n"+fp+"\nyes\n", "sign", "Acme")
	i := strings.Index(out, "gets a new key")
	if i < 0 || strings.Contains(out[:i], fp) {
		t.Fatalf("the key's fingerprint shown before it is typed (or not asked):\n%s", out)
	}
	// Moved to Jan: asked again for him
	k2, _ := softkey.New(verify.ES256)
	srv.Draft(w.anna.account, acme, "state", withPeople(person("Ewa", k2.ListKey()), person("Jan", k.ListKey())))
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil {
		t.Fatal("a key moved to another person signed without its fingerprint typed")
	}
}

// An administrator added while a person of the state held has their name is refused: no state could be signed.
func TestAdminWhoIsAPerson(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	k, _ := softkey.New(verify.ES256)
	fp := verify.Fingerprint(sha256.Sum256(k.COSEKey()))
	d := draft(nil, map[string]string{})
	d["people"] = []map[string]any{{"name": "Bob", "keys": []verify.Key{k.ListKey()}, "groups": []string{"office"},
		"computers": []string{}, "rights": []string{"jobs"}, "secrets": []string{}}}
	srv.Draft(w.anna.account, acme, "state", d)
	w.anna.must("1\n"+fp+"\nyes\n", "sign", "Acme")
	if _, err := w.anna.run("Bob\n"+w.bobKey+"\nyes\n", "admins", "add", "Acme"); err == nil ||
		!strings.Contains(err.Error(), "take them out of the people") {
		t.Fatalf("an administrator who is a person: %v", err)
	}
}

// A person taken out of the people in a newer state another administrator signed may be made an administrator: the
// older state signed here no longer counts.
func TestAdminOnceAPerson(t *testing.T) {
	w := setup(t)
	w.anna.must("Bob\n"+w.bobKey+"\nyes\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv, acme := w.srv, w.company
	k, _ := softkey.New(verify.ES256)
	fp := verify.Fingerprint(sha256.Sum256(k.COSEKey()))
	d := draft(nil, map[string]string{})
	d["people"] = []map[string]any{{"name": "Carl", "keys": []verify.Key{k.ListKey()}, "groups": []string{"office"},
		"computers": []string{}, "rights": []string{"jobs"}, "secrets": []string{}}}
	srv.Draft(w.anna.account, acme, "state", d)
	w.anna.must("1\n"+fp+"\nyes\n", "sign", "Acme")
	w.bob.must("", "")
	srv.Draft(w.bob.account, acme, "state", draft(nil, map[string]string{}))
	w.bob.must("1\nyes\n", "sign", "Acme")
	w.anna.must("", "") // Anna takes Bob's state 2, without Carl
	carl := newPerson(t, srv, srv.Person("carl@example.com", acme, "admin"))
	carl.connect()
	if _, err := w.anna.run("Carl\n"+carl.newKey()+"\nyes\nyes\n", "admins", "add", "Acme"); err != nil { // the list, then the state signed again under it
		t.Fatalf("an administrator no longer a person, the state signed here older: %v", err)
	}
}

// An action approved in advance in a state: shown whole (who it runs as, its groups, its parameters' bounds, its runs
// an hour, its time limit and its script) before it is signed, and in the state signed.
func TestStateActions(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	script := srv.File(w.anna.account, acme, []byte("shutdown.exe /r /t 0\n"))
	office3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	d := draft([]verify.Computer{office3}, map[string]string{"actions/restart.ps1": script})
	lo, hi := int64(0), int64(60)
	d["actions"] = []verify.Action{{Name: "restart", Script: "actions/restart.ps1", Groups: []string{"office"}, RunAs: "system",
		Params: []verify.ActionParam{{Name: "delay", Min: &lo, Max: &hi}}, PerHour: 2, Limit: 120}}
	srv.Draft(w.anna.account, acme, "state", d)
	out := w.anna.must("1\n"+typedID(office3.ID)+"\nyes\n", "sign", "Acme")
	for _, want := range []string{"Actions approved in advance", "+ restart, as SYSTEM, on the groups office, parameters delay 0..60, 2 runs an hour at most, a limit of 2m0s; its script actions/restart.ps1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the action isn't shown %q:\n%s", want, out)
		}
	}
	if st := srv.NewestState(acme); st == nil || len(st.Actions) != 1 || st.Actions[0].PerHour != 2 {
		t.Fatalf("the state signed: %+v", st)
	}
}

// The maintenance (v1.1) signed as the draft has it, and shown before: the restart's rule and a group's window.
func TestStateMaintenance(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	office3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	d := draft([]verify.Computer{office3}, map[string]string{})
	m := verify.DefaultMaintenance()
	m.Windows["office"] = verify.Window{Days: []string{"Friday"}, Start: "22:00", End: "02:00"}
	d["maintenance"] = m
	srv.Draft(w.anna.account, acme, "state", d)
	out := w.anna.must("1\n"+typedID(office3.ID)+"\nyes\n", "sign", "Acme")
	for _, want := range []string{"Maintenance (v1.1): the windows, the restart and Windows' updates", "restart: true", "install_updates: true", "+ office: Friday 22:00-02:00"} {
		if !strings.Contains(out, want) {
			t.Fatalf("not shown %q:\n%s", want, out)
		}
	}
	st := srv.NewestState(acme)
	if st == nil || st.Maintenance == nil || !st.Maintenance.Restart || st.Maintenance.Windows["office"].Start != "22:00" {
		t.Fatalf("the state signed: %+v", st)
	}
}

// The audit log's period (v1.3, 26b) signed as the draft has it, and shown before.
func TestStateAuditKeep(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	office3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	d := draft([]verify.Computer{office3}, map[string]string{})
	d["audit_keep"] = 800
	srv.Draft(w.anna.account, acme, "state", d)
	out := w.anna.must("1\n"+typedID(office3.ID)+"\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "The audit log's period, in days (0: kept whole; the server may cut older entries off its start): 800") {
		t.Fatalf("not shown:\n%s", out)
	}
	if st := srv.NewestState(acme); st == nil || st.AuditKeep != 800 {
		t.Fatalf("the state signed: %+v", st)
	}
}

// The state's level 5 (v1.4) signed as the draft has it, and shown before: a network with its site, subnet, router
// and work, a computer's MAC address, the wake action with the groups it may wake; a network's work changed, then the
// network taken out.
func TestStateNetworks(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	office3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}, MAC: "00:16:3e:77:01:02"}
	d := draft([]verify.Computer{office3}, map[string]string{})
	network := verify.Network{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Name: "Kraków, office", Site: "Kraków",
		Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01", Discovery: true, Wake: true}
	d["networks"] = []verify.Network{network}
	d["actions"] = []verify.Action{{Name: verify.WakeAction, Groups: []string{"office"}, RunAs: "system", Targets: []string{"office"},
		Params: []verify.ActionParam{{Name: verify.ParamComputer, Kind: verify.ParamComputer}}, PerHour: 10, Limit: 60}}
	srv.Draft(w.anna.account, acme, "state", d)
	out := w.anna.must("1\n"+typedID(office3.ID)+"\nyes\n", "sign", "Acme")
	for _, want := range []string{"+ OFFICE-03 (" + office3.ID[:8] + "), groups: office, MAC 00:16:3e:77:01:02",
		"Networks (where the computers do network work, and which):",
		"+ \"Krak<U+00F3>w, office\" at \"Krak<U+00F3>w\": 192.168.10.0/24 behind the router 00:16:3e:77:00:01; work: discovery, waking computers; SNMP secrets: \u2014",
		"+ wake, as SYSTEM, sent by the computers of the groups office, wakes a computer of the groups office, 10 runs an hour at most, a limit of 1m0s; the agent's own code"} {
		if !strings.Contains(out, want) {
			t.Fatalf("not shown %q:\n%s", want, out)
		}
	}
	st := srv.NewestState(acme)
	if st == nil || len(st.Networks) != 1 || st.Networks[0].ID != network.ID || st.Networks[0].Subnet != network.Subnet ||
		!st.Networks[0].Wake || st.Networks[0].Monitoring || st.Computers[0].MAC != office3.MAC || st.Action(verify.WakeAction) == nil {
		t.Fatalf("the state signed: %+v", st)
	}

	// The network's work changed, then the network taken out
	network.Monitoring = true
	d["networks"] = []verify.Network{network}
	srv.Draft(w.anna.account, acme, "state", d)
	out = w.anna.must("1\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "~ \"Krak<U+00F3>w, office\" at \"Krak<U+00F3>w\": 192.168.10.0/24 behind the router 00:16:3e:77:00:01; work: discovery, monitoring, waking computers") ||
		!strings.Contains(out, "before: \"Krak<U+00F3>w, office\" at \"Krak<U+00F3>w\": 192.168.10.0/24 behind the router 00:16:3e:77:00:01; work: discovery, waking computers") {
		t.Fatalf("the work changed not shown:\n%s", out)
	}
	delete(d, "networks")
	d["computers"] = []verify.Computer{{ID: office3.ID, Name: office3.Name, Groups: office3.Groups}}
	srv.Draft(w.anna.account, acme, "state", d)
	out = w.anna.must("1\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "- \"Krak<U+00F3>w, office\" at \"Krak<U+00F3>w\"") ||
		!strings.Contains(out, "~ OFFICE-03 -> OFFICE-03 ("+office3.ID[:8]+"), groups: office, MAC \u2014") {
		t.Fatalf("the network taken out, the MAC address removed, not shown:\n%s", out)
	}
	if st := srv.NewestState(acme); st == nil || st.Networks != nil {
		t.Fatalf("the state signed: %+v", st)
	}
}

// The state's activity member (v1.5, 44e) signed as the draft has it but for its announced day, this program's own:
// today when gathering turns on, kept while it stays on (days later), whatever the server's draft says; shown with
// what it was before, each notice readable, and the computers that start or stop gathering; a start less than 14
// days after it refused; turned off, on again anew, then taken out.
func TestStateActivity(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	office3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	laptop4 := verify.Computer{ID: computerID("LAPTOP-04"), Name: "LAPTOP-04", Groups: []string{"laptops"}}
	d := draft([]verify.Computer{office3, laptop4}, map[string]string{})
	day := func(n int) string { return srv.Now().Local().AddDate(0, 0, n).Format(verify.DayLayout) }
	first := day(0)
	activity := verify.Activity{On: true, Announced: "2020-01-01", Start: day(14), LeftOut: []string{"laptops"},
		Notice: []verify.ActivityNotice{{Lang: "pl", Title: "Statystyki pracy", Text: "Od dnia startu zbieramy czas pracy.\n\nSzczegóły w regulaminie <U+0021>."},
			{Lang: "en", Title: "Work statistics", Text: "The computers count active time."}}}
	d["activity"] = activity
	srv.Draft(w.anna.account, acme, "state", d)
	out := w.anna.must("1\n"+typedID(office3.ID)+"\n"+typedID(laptop4.ID)+"\nyes\n", "sign", "Acme")
	for _, want := range []string{"Statistics of the computers' use (v1.5)",
		"on: announced " + first + ", gathered from " + day(14),
		"turned on anew: each computer shows this notice first and gathers only 14 days after it",
		"groups left out: laptops", "+ [pl] Statystyki pracy", "    Od dnia startu zbieramy czas pracy.",
		"    Szczegóły w regulaminie <U+003C>U+0021>.", "+ [en] Work statistics", "    The computers count active time.",
		"computers that start gathering: OFFICE-03"} {
		if !strings.Contains(out, want) {
			t.Fatalf("not shown %q:\n%s", want, out)
		}
	}
	st := srv.NewestState(acme)
	if st == nil || !st.ActivityOn() || st.Activity.Announced != first || st.Activity.Start != day(14) || len(st.Activity.Notice) != 2 {
		t.Fatalf("the state signed: %+v", st.Activity)
	}
	// Days later, kept on: a later start, the laptops no longer left out, a notice changed, the server's draft naming
	// another announced day: the state held's kept, and what changed shown with what it was
	srv.Advance(72 * time.Hour)
	w.anna.connect() // the connection ended meanwhile
	activity.Start, activity.Announced, activity.LeftOut = day(20), day(-30), []string{}
	activity.Notice = []verify.ActivityNotice{activity.Notice[0], {Lang: "de", Title: "Arbeitsstatistik", Text: "Die Computer zählen die aktive Zeit."}}
	d["activity"] = activity
	srv.Draft(w.anna.account, acme, "state", d)
	out = w.anna.must("1\nyes\n", "sign", "Acme")
	for _, want := range []string{"on: announced " + first + ", gathered from " + day(20),
		"    before: on: announced " + first + ", gathered from " + day(11), "groups left out: —", "    before: laptops",
		"= [pl] Statystyki pracy (unchanged)", "+ [de] Arbeitsstatistik", "    Die Computer zählen die aktive Zeit.",
		"- [en] Work statistics", "computers that start gathering: LAPTOP-04"} {
		if !strings.Contains(out, want) {
			t.Fatalf("kept on, not shown %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "turned on anew") || strings.Contains(out, "Od dnia startu") {
		t.Fatalf("kept on, shown anew or an unchanged notice whole:\n%s", out)
	}
	if st := srv.NewestState(acme); st.Activity.Announced != first || st.Activity.Start != day(20) {
		t.Fatalf("kept on: %+v", st.Activity)
	}
	// The laptop moved into a group left out, the member unchanged: it stops gathering, shown
	activity.LeftOut = []string{"laptops"}
	d["activity"] = activity
	srv.Draft(w.anna.account, acme, "state", d)
	if out := w.anna.must("1\nyes\n", "sign", "Acme"); !strings.Contains(out, "computers that stop gathering: LAPTOP-04") {
		t.Fatalf("a group left out:\n%s", out)
	}
	// The laptop taken off the list: not listed, it gathers by default_new's groups (none left out), shown
	d["computers"] = []verify.Computer{office3}
	srv.Draft(w.anna.account, acme, "state", d)
	if out := w.anna.must("1\nyes\n", "sign", "Acme"); !strings.Contains(out, "computers that start gathering: LAPTOP-04") {
		t.Fatalf("taken off the list:\n%s", out)
	}
	// Turned off, then on again days later: announced anew, that day
	activity.On = false
	d["activity"] = activity
	srv.Draft(w.anna.account, acme, "state", d)
	if out := w.anna.must("1\nyes\n", "sign", "Acme"); !strings.Contains(out, "off: nothing gathered") ||
		!strings.Contains(out, "computers that stop gathering: OFFICE-03") {
		t.Fatalf("off:\n%s", out)
	}
	if st := srv.NewestState(acme); st.ActivityOn() || st.Activity.Announced != "" {
		t.Fatalf("off: %+v", st.Activity)
	}
	srv.Advance(48 * time.Hour)
	w.anna.connect() // the connection ended meanwhile
	activity.On, activity.Start = true, day(14)
	d["activity"] = activity
	srv.Draft(w.anna.account, acme, "state", d)
	if out := w.anna.must("1\nyes\n", "sign", "Acme"); !strings.Contains(out, "turned on anew") ||
		!strings.Contains(out, "on: announced "+day(0)+", gathered from "+day(14)) {
		t.Fatalf("on again:\n%s", out)
	}
	if st := srv.NewestState(acme); st.Activity.Announced != day(0) || day(0) == first || !st.ActivityOn() {
		t.Fatalf("on again: %+v", st.Activity)
	}
	// Taken out: shown as none
	delete(d, "activity")
	srv.Draft(w.anna.account, acme, "state", d)
	if out := w.anna.must("1\nyes\n", "sign", "Acme"); !strings.Contains(out, "none (no statistics)") {
		t.Fatalf("taken out:\n%s", out)
	}
	if st := srv.NewestState(acme); st.Activity != nil {
		t.Fatalf("taken out: %+v", st.Activity)
	}
	// A start less than 14 days after the day it is announced: refused (the draft left, the last here)
	activity.Start = day(13)
	d["activity"] = activity
	srv.Draft(w.anna.account, acme, "state", d)
	if _, err := w.anna.run("1\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "less than 14 days after it was announced") {
		t.Fatalf("13 days: %v", err)
	}
}

// A state's version checked before it is signed (stage 6d, decided 2026-12-01): its files against its release's
// SHA256SUMS fetched from the releases (GitHub's; here a test's), signed with the release certificate the state
// names; a file the release doesn't name so, another certificate's release, or one that can't be fetched: not signed.
func TestStateVersionChecked(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wmanager release"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	cert, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	hash := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	zip, agentExe := []byte("PK the payload"), []byte("MZ the agent")
	sums := fmt.Sprintf("%s  wmanager-v2.0.0.zip\n%s  wmanager-agent.exe\n%s  release-certificate.cer\n", hash(zip), hash(agentExe), hash(cert))
	d := sha256.Sum256([]byte(sums))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, d[:])
	files := map[string][]byte{"SHA256SUMS": []byte(sums), "SHA256SUMS.sig": sig, "release-certificate.cer": cert}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if b, ok := files[strings.TrimPrefix(r.URL.Path, "/releases/v2.0.0/")]; ok && strings.HasPrefix(r.URL.Path, "/releases/v2.0.0/") {
			rw.Write(b)
			return
		}
		http.NotFound(rw, r)
	}))
	defer ts.Close()
	w.anna.releases, w.anna.releasesHTTP = ts.URL+"/releases", ts.Client()
	certHash := hash(cert)
	state := func(name, release string, versionFiles map[string]string) {
		dr := draft(nil, map[string]string{})
		dr["version"] = verify.Version{Name: name, Files: versionFiles}
		dr["release"] = release
		srv.Draft(w.anna.account, acme, "state", dr)
	}
	good := map[string]string{"wmanager-v2.0.0.zip": hash(zip), "wmanager-agent.exe": hash(agentExe)}
	for name, c := range map[string]struct {
		version, release string
		files            map[string]string
		want             string
	}{
		"a file not as its release names it": {"v2.0.0", certHash, map[string]string{"wmanager-agent.exe": strings.Repeat("0", 64)}, "names wmanager-agent.exe with another SHA-256"},
		"another certificate's release":      {"v2.0.0", strings.Repeat("ab", 32), good, "isn't the one the state names"},
		"a release not there":                {"v3.0.0", certHash, map[string]string{"wmanager-v3.0.0.zip": hash(zip)}, "can't be checked against its signed release"},
	} {
		state(c.version, c.release, c.files)
		out, err := w.anna.run("1\nyes\n", "sign", "Acme")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		srv.ClearDrafts(acme)
	}
	if st := srv.NewestState(acme); st != nil {
		t.Fatal("a state signed with a version not checked")
	}
	state("v2.0.0", certHash, good)
	out := w.anna.must("1\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "checked against their releases' SHA256SUMS on GitHub") || !strings.Contains(out, "is signed") {
		t.Fatalf("the version checked:\n%s", out)
	}
	if st := srv.NewestState(acme); st == nil || st.Version.Files["wmanager-agent.exe"] != hash(agentExe) {
		t.Fatalf("the state signed: %+v", st)
	}
}

// The maintenance's changes as wmanager-sign shows them: added (from none), changed, a window added, changed and
// removed, removed; all of it with whole.
func TestMaintenanceChanges(t *testing.T) {
	w := func(days []string, start, end string) verify.Window {
		return verify.Window{Days: days, Start: start, End: end}
	}
	def := verify.DefaultMaintenance()
	if got := maintenanceChanges(nil, nil, false); got != nil {
		t.Fatalf("none: %q", got)
	}
	if got := maintenanceChanges(nil, def, false); !slices.Equal(got, []string{"restart: none -> true", "notice_minutes: none -> 15",
		"deadline_days: none -> 3", "install_updates: none -> true", "update_drivers: none -> false"}) {
		t.Fatalf("added: %q", got)
	}
	next := &verify.Maintenance{Restart: false, NoticeMinutes: 15, DeadlineDays: 5, InstallUpdates: true, UpdateDrivers: true, Windows: map[string]verify.Window{
		"office": w([]string{"Friday"}, "22:00", "02:00"), "lab": w([]string{"Monday"}, "18:00", "20:00")}}
	old := &verify.Maintenance{Restart: true, NoticeMinutes: 15, DeadlineDays: 3, InstallUpdates: true, Windows: map[string]verify.Window{
		"office": w([]string{"Friday"}, "21:00", "02:00"), "gone": w([]string{"Sunday"}, "01:00", "02:00")}}
	if got := maintenanceChanges(old, next, false); !slices.Equal(got, []string{"restart: true -> false", "deadline_days: 3 -> 5", "update_drivers: false -> true",
		"+ lab: Monday 18:00-20:00", "~ office: Friday 21:00-02:00 -> Friday 22:00-02:00", "- gone"}) {
		t.Fatalf("changed: %q", got)
	}
	if got := maintenanceChanges(def, nil, false); !slices.Equal(got, []string{"restart: true -> none", "notice_minutes: 15 -> none",
		"deadline_days: 3 -> none", "install_updates: true -> none", "update_drivers: false -> none"}) {
		t.Fatalf("removed: %q", got)
	}
	if got := maintenanceChanges(next, next, true); len(got) != 7 {
		t.Fatalf("whole: %q", got)
	}
}

// A setting written only when set (a mirror's install script's SHA-256) is shown added and taken out, as any other.
func TestSettingChangesLeftOut(t *testing.T) {
	old, next := verify.DefaultSettings(), verify.DefaultSettings()
	next.ChocolateyInstallSHA256 = strings.Repeat("ab", 32)
	h := `"` + strings.Repeat("ab", 32) + `"`
	if lines, ok := settingChanges(old, next, false); !ok || !slices.Equal(lines, []string{"chocolatey_install_sha256: - -> " + h}) {
		t.Fatalf("added: %q", lines)
	}
	if lines, ok := settingChanges(next, old, false); !ok || !slices.Equal(lines, []string{"chocolatey_install_sha256: " + h + " -> -"}) {
		t.Fatalf("taken out: %q", lines)
	}
	if lines, _ := settingChanges(next, old, true); slices.ContainsFunc(lines, func(l string) bool {
		return strings.HasPrefix(l, "chocolatey_install_sha256")
	}) {
		t.Fatalf("shown whole, one the new settings leave out: %q", lines)
	}
}
