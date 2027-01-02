package secondfactor

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseRequest(t *testing.T) {
	r, err := ParseRequest([]byte("1\tlogon\temp1\tOFFICE-01\t123 456\n"))
	if err != nil || r != (Request{ScenarioLogon, "emp1", "OFFICE-01", "123 456"}) {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err := ParseRequest([]byte("1\tcredui\tjan@example.com\t\t\n")); err != nil || r.Domain != "" || r.Code != "" {
		t.Errorf("no domain nor code: %+v %v", r, err)
	}
	if _, err := ParseRequest([]byte("1\tplap\tą" + strings.Repeat("a", maxUser-1) + "\t\t\n")); err != nil {
		t.Errorf("the longest user: %v", err)
	}
	for name, line := range map[string]string{
		"no line's end":       "1\tlogon\temp1\t.\t123456",
		"two lines":           "1\tlogon\temp1\t.\t123456\n\n",
		"four parts":          "1\tlogon\temp1\t123456\n",
		"six parts":           "1\tlogon\temp1\t.\t123456\tx\n",
		"another version":     "2\tlogon\temp1\t.\t123456\n",
		"another scenario":    "1\tlogin\temp1\t.\t123456\n",
		"no user":             "1\tlogon\t\t.\t123456\n",
		"a carriage return":   "1\tlogon\temp1\t.\t123456\r\n",
		"a control character": "1\tlogon\temp\x001\t.\t123456\n",
		"DEL":                 "1\tlogon\temp1\t.\t12345\x7f\n",
		"not UTF-8":           "1\tlogon\temp\xff\t.\t123456\n",
		"a long user":         "1\tlogon\t" + strings.Repeat("a", maxUser+1) + "\t.\t1\n",
		"a long domain":       "1\tlogon\temp1\t" + strings.Repeat("d", maxDomain+1) + "\t1\n",
		"a long code":         "1\tlogon\temp1\t.\t" + strings.Repeat("1", maxCode+1) + "\n",
		"too long":            "1\tlogon\temp1\t.\t" + strings.Repeat("1", MaxRequest) + "\n",
	} {
		if _, err := ParseRequest([]byte(line)); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReplyLine(t *testing.T) {
	if got := string(Reply{OK: true, Why: whyChecked}.Line()); got != "ok\n" {
		t.Errorf("ok: %q", got)
	}
	if got := string(Reply{Why: WhyWrongCode, Message: "The code\tisn't\nright."}.Line()); got != "no\twrong-code\tThe code isn't right.\n" {
		t.Errorf("no: %q", got)
	}
	long := Reply{Why: WhyFailed, Message: strings.Repeat("ż", maxMessage+10)}.Line()
	if got := string(long); got != "no\tfailed\t"+strings.Repeat("ż", maxMessage)+"\n" {
		t.Errorf("a long message: %q", got)
	}
}

// RFC 6238's test values for SHA-1 (its secret, the last six of its eight digits).
func TestTOTP(t *testing.T) {
	secret := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := TOTP(secret, at/30); got != want {
			t.Errorf("at %d: %s, not %s", at, got, want)
		}
	}
}

func TestCheck(t *testing.T) {
	const (
		emp1   = "S-1-5-21-1-2-3-1001"
		emp2   = "S-1-5-21-1-2-3-1002"
		other  = "S-1-5-21-1-2-3-1003" // a local account not covered
		broken = "S-1-5-21-1-2-3-1004" // whether covered not read
		sealed = "S-1-5-21-1-2-3-1005" // covered, its factor not unsealed
	)
	secret := []byte("12345678901234567890")
	now := time.Unix(1_800_000_000, 0)
	dir := t.TempDir()
	var words, unsealed []string
	c := &Checker{
		Resolve: func(user, domain string) (Account, error) {
			switch strings.ToLower(user) {
			case "emp1":
				return Account{emp1, true}, nil
			case "emp2":
				return Account{emp2, true}, nil
			case "other":
				return Account{other, true}, nil
			case "broken":
				return Account{broken, true}, nil
			case "sealed":
				return Account{sealed, true}, nil
			}
			return Account{}, errors.New("not found")
		},
		Covered: func(sid string) (bool, error) {
			switch sid {
			case emp1, emp2, sealed:
				return true, nil
			case broken:
				return false, errors.New("the state not read")
			}
			return false, nil
		},
		Factor: func(sid string) (Factor, error) {
			unsealed = append(unsealed, sid)
			switch sid {
			case emp1, emp2:
				return Factor{TOTP: secret}, nil
			}
			return Factor{}, errors.New("not unsealed")
		},
		Steps: &Steps{Path: filepath.Join(dir, StepsFile)},
		Words: func(key string) string { words = append(words, key); return "message of " + key },
		Now:   func() time.Time { return now },
		Log:   slog.New(slog.DiscardHandler),
	}
	system, own, another := Asker{systemSID}, Asker{emp1}, Asker{other}
	code := func(d int64) string { return TOTP(secret, now.Unix()/30+d) }
	ask := func(a Asker, scenario, user, code string) Reply {
		return c.Check(a, []byte("1\t"+scenario+"\t"+user+"\tOFFICE-01\t"+code+"\n"))
	}
	for i, x := range []struct {
		who      Asker
		scenario string
		user     string
		code     string
		ok       bool
		why      string
	}{
		{system, ScenarioLogon, "nobody", "", false, WhyNotCovered},                        // no such account, where SYSTEM asks
		{another, ScenarioCredUI, "nobody", "", true, whyUnchecked},                        // a program's prompt: passed unchecked
		{system, ScenarioLogon, "other", "", false, WhyNotCovered},                         // not covered, the sign-in screen
		{system, ScenarioCredUI, "other", "", false, WhyNotCovered},                        // not covered, UAC's prompt
		{another, ScenarioCredUI, "other", "", true, whyUnchecked},                         // not covered, a program's prompt
		{system, ScenarioLogon, "broken", code(0), false, WhyFailed},                       // whether covered not read
		{system, ScenarioLogon, "sealed", code(0), false, WhyFailed},                       // its factor not unsealed
		{system, ScenarioLogon, "emp1", "", false, WhyNoCode},                              // no code
		{system, ScenarioLogon, "emp1", "12345", false, WhyWrongCode},                      // not six digits
		{system, ScenarioLogon, "emp1", code(2), false, WhyWrongCode},                      // two steps ahead
		{system, ScenarioLogon, "emp1", code(-2), false, WhyWrongCode},                     // two steps behind
		{another, ScenarioCredUI, "emp1", code(0), false, WhyOtherAccount},                 // another account's program
		{system, ScenarioLogon, "EMP1", code(-1), true, whyChecked},                        // a step behind
		{system, ScenarioUnlock, "emp1", code(-1), false, WhyUsedBefore},                   // taken once
		{own, ScenarioCredUI, "emp1", code(0), true, whyChecked},                           // its own program's prompt
		{system, ScenarioLogon, "emp1", code(0), false, WhyUsedBefore},                     // taken
		{system, ScenarioLogon, "emp1", code(-1), false, WhyUsedBefore},                    // older than the last taken
		{system, ScenarioLogon, "emp2", code(0)[:3] + " " + code(0)[3:], true, whyChecked}, // another's steps apart; a space
	} {
		got := ask(x.who, x.scenario, x.user, x.code)
		if got.OK != x.ok || got.Why != x.why {
			t.Errorf("%d: %s asks %s for %s: %+v, not %v %s", i, x.who.SID, x.scenario, x.user, got, x.ok, x.why)
		}
		if !got.OK && got.Message != "message of 2fa."+strings.ReplaceAll(x.why, "-", "_") {
			t.Errorf("%d: the message %q", i, got.Message)
		}
	}
	// Another account's program: refused before the account's secret is unsealed
	unsealed = nil
	if got := ask(another, ScenarioCredUI, "emp2", code(1)); got.Why != WhyOtherAccount || len(unsealed) != 0 {
		t.Errorf("another account's program: %+v, unsealed %v", got, unsealed)
	}
	if got := c.Check(system, []byte("nonsense\n")); got.OK || got.Why != WhyRequest {
		t.Errorf("not a request: %+v", got)
	}

	// The steps kept on disk: a new agent refuses the codes taken
	c.Steps = &Steps{Path: filepath.Join(dir, StepsFile)}
	if got := ask(system, ScenarioLogon, "emp1", code(0)); got.Why != WhyUsedBefore {
		t.Errorf("after a restart: %+v", got)
	}
	now = now.Add(30 * time.Second)
	if got := ask(system, ScenarioLogon, "emp1", code(0)); !got.OK {
		t.Errorf("the next step: %+v", got)
	}
	// A file that can't be read, or written, refuses: fail closed
	os.WriteFile(filepath.Join(dir, StepsFile), []byte(`{"not a SID": 1}`), 0o600)
	c.Steps = &Steps{Path: filepath.Join(dir, StepsFile)}
	now = now.Add(30 * time.Second)
	if got := ask(system, ScenarioLogon, "emp1", code(0)); got.OK || got.Why != WhyFailed {
		t.Errorf("a file not read: %+v", got)
	}
	c.Steps = &Steps{Path: filepath.Join(dir, "missing", StepsFile)}
	if got := ask(system, ScenarioLogon, "emp1", code(0)); got.OK || got.Why != WhyFailed {
		t.Errorf("a file not written: %+v", got)
	}
}

func TestStepsBounded(t *testing.T) {
	s := &Steps{Path: filepath.Join(t.TempDir(), StepsFile)}
	for i := range maxAccounts {
		if err := s.Take("S-1-5-21-9-"+strconv.Itoa(i), 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Take("S-1-5-21-9-99999", 1); err == nil {
		t.Error("more accounts than kept")
	}
	if err := s.Take("S-1-5-21-9-0", 2); err != nil {
		t.Errorf("one kept already: %v", err)
	}
	if err := s.Take("emp1", 2); err == nil {
		t.Error("not a SID, kept")
	}
}

// countHandler counts the log's lines by message.
type countHandler struct {
	mu *sync.Mutex
	n  map[string]int
}

func (h countHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h countHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.n[r.Message]++
	return nil
}
func (h countHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h countHandler) WithGroup(string) slog.Handler      { return h }

// The log: every ask of SYSTEM's, at most askerLogs a minute of another asker's, the first past them told.
func TestCheckLogsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	h := countHandler{&sync.Mutex{}, map[string]int{}}
	c := &Checker{
		Resolve: func(user, domain string) (Account, error) { return Account{"S-1-5-21-1-2-3-1003", true}, nil },
		Covered: func(string) (bool, error) { return false, nil },
		Factor:  func(string) (Factor, error) { return Factor{}, errors.New("not covered") },
		Words:   func(key string) string { return key },
		Now:     func() time.Time { return now },
		Log:     slog.New(h),
	}
	prog, system := Asker{"S-1-5-21-1-2-3-1003"}, Asker{systemSID}
	for range 30 {
		c.Check(prog, []byte("1\tcredui\tother\t.\t\n"))
		c.Check(prog, []byte("nonsense\n"))
		c.Check(system, []byte("1\tlogon\tother\t.\t\n"))
	}
	if got := h.n["second factor: passed"] + h.n["second factor: a request refused"]; got != askerLogs {
		t.Errorf("a program's asks logged %d times, not %d", got, askerLogs)
	}
	if h.n["second factor: more asks of this asker not logged this minute"] != 1 {
		t.Errorf("the bound told %d times", h.n["second factor: more asks of this asker not logged this minute"])
	}
	if h.n["second factor: refused"] != 30 {
		t.Errorf("SYSTEM's asks logged %d times, not 30", h.n["second factor: refused"])
	}
	before := h.n["second factor: passed"]
	now = now.Add(time.Minute)
	c.Check(prog, []byte("1\tcredui\tother\t.\t\n"))
	if h.n["second factor: passed"] != before+1 {
		t.Error("the next minute's ask not logged")
	}
}

func TestLocalName(t *testing.T) {
	names := []string{"OFFICE-01", "office-01.example.com"}
	for _, x := range []struct {
		user, domain string
		joined       bool
		want         string
	}{
		{`emp1`, `OFFICE-01`, false, "emp1"},
		{`emp1`, ``, false, "emp1"},
		{`.\emp1`, ``, false, "emp1"},
		{`office-01\emp1`, ``, false, "emp1"},
		{`OTHERHOST\emp1`, ``, false, "emp1"}, // off a domain, Windows takes it as the local emp1 (trial 64)
		{`localhost\emp1`, ``, false, "emp1"},
		{`emp1@example.com`, ``, false, "emp1"},
		{`emp1`, `OFFICE-01`, true, "emp1"},
		{`OFFICE-01.example.com\emp1`, ``, true, "emp1"},
		{`.\emp1`, ``, true, "emp1"},
		{`emp1`, `EXAMPLE`, true, ""}, // a bare name on a computer of a domain: the domain's
		{`emp1`, ``, true, ""},
		{`EXAMPLE\emp1`, ``, true, ""},
		{`emp1@example.com`, ``, true, ""},
		{`MicrosoftAccount\jan@outlook.com`, ``, false, ""},
		{`jan@outlook.com`, `MicrosoftAccount`, false, ""}, // the domain given apart
		{`jan@contoso.com`, `AzureAD`, false, ""},
		{`jan`, `microsoftaccount`, false, ""},
		{`AzureAD\jan`, ``, false, ""},
		{`.\`, ``, false, ""},
		{`a\b\c`, ``, false, ""},
		{`@example.com`, ``, false, ""},
	} {
		got, ok := LocalName(x.user, x.domain, names, x.joined)
		if got != x.want || ok != (x.want != "") {
			t.Errorf("%q in %q (joined %v): %q %v", x.user, x.domain, x.joined, got, ok)
		}
	}
}
