// Package secondfactor is the agent's side of the second factor at Windows' sign-in (v1.5, requirement 45, part 45b;
// docs/v1.5.md "The provider and the agent", docs/agent.md "The second factor"): what the provider wmanager-cp.dll
// asks through the agent's pipe, who asks, the account it names and the code it gives, checked for that account. It
// makes no Windows call: winagent serves the pipe, reads the asking side's token and looks the account up.
//
// The provider holds no secret and decides nothing: it passes the password provider's serialization on only when the
// agent answers "ok". A covered account is asked for its factor wherever it signs in; every other account is refused
// where SYSTEM asks (the sign-in screen, UAC's prompt), and passed unchecked in a program's own prompt, which a program
// of another account can't use to spend a covered account's tries (decided 2026-12-26 and 2026-12-29).
package secondfactor

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The agent's pipes the provider asks through, SYSTEM's, their first instances the agent's, under the prefix only the
// administrators (SYSTEM among them) can make pipes in (Windows' ProtectedPrefix\Administrators), so no signed-in
// account takes their names while the agent isn't serving: PipeSystem for the sign-in, the unlock, UAC's prompt and a
// PLAP (LogonUI and consent.exe, SYSTEM's alone, so no signed-in account's program can keep it busy), PipePrograms for
// a program's prompt (the signed-in accounts').
const (
	PipeSystem   = `\\.\pipe\ProtectedPrefix\Administrators\wmanager-2fa`
	PipePrograms = `\\.\pipe\ProtectedPrefix\Administrators\wmanager-2fa-programs`
)

// Protocol is the version of the request's form; MaxRequest its longest line, in bytes.
const (
	Protocol   = "1"
	MaxRequest = 2048
)

// The scenarios the provider tells (Windows' CREDENTIAL_PROVIDER_USAGE_SCENARIO): the sign-in, the unlock, a
// password's change, a credential prompt (UAC's or a program's), the network's sign-in before the session (PLAP).
const (
	ScenarioLogon          = "logon"
	ScenarioUnlock         = "unlock"
	ScenarioChangePassword = "change-password"
	ScenarioCredUI         = "credui"
	ScenarioPLAP           = "plap"
)

var scenarios = []string{ScenarioLogon, ScenarioUnlock, ScenarioChangePassword, ScenarioCredUI, ScenarioPLAP}

// Request is what the provider asks: the scenario, the account as the password provider's serialization names it
// (its user and domain, as Windows' CredUnPackAuthenticationBuffer gives them) and the code typed. It carries no
// password.
type Request struct {
	Scenario string
	User     string
	Domain   string
	Code     string
}

// The longest of a request's parts, in characters (Windows' own: CREDUI_MAX_USERNAME_LENGTH, a domain's name; a code
// with room for a recovery code's dashes and spaces).
const (
	maxUser   = 513
	maxDomain = 256
	maxCode   = 64
)

// ErrRequest is a request not of the form: "1", the scenario, the user, the domain, the code, tab-separated, UTF-8, one
// line ended by "\n", no control characters.
var ErrRequest = errors.New("not a request of the second factor")

// ParseRequest reads the provider's line strictly.
func ParseRequest(line []byte) (Request, error) {
	if len(line) > MaxRequest || !bytes.HasSuffix(line, []byte("\n")) {
		return Request{}, fmt.Errorf("%w: no line of at most %d bytes", ErrRequest, MaxRequest)
	}
	s := string(line[:len(line)-1])
	if !utf8.ValidString(s) {
		return Request{}, fmt.Errorf("%w: not UTF-8", ErrRequest)
	}
	parts := strings.Split(s, "\t")
	if len(parts) != 5 || parts[0] != Protocol {
		return Request{}, fmt.Errorf("%w: not 5 parts of version %s", ErrRequest, Protocol)
	}
	for _, p := range parts {
		if strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return Request{}, fmt.Errorf("%w: a control character", ErrRequest)
		}
	}
	r := Request{Scenario: parts[1], User: parts[2], Domain: parts[3], Code: parts[4]}
	switch {
	case !contains(scenarios, r.Scenario):
		return Request{}, fmt.Errorf("%w: no scenario %.20q", ErrRequest, r.Scenario)
	case r.User == "" || utf8.RuneCountInString(r.User) > maxUser:
		return Request{}, fmt.Errorf("%w: no user, or a longer one than Windows takes", ErrRequest)
	case utf8.RuneCountInString(r.Domain) > maxDomain:
		return Request{}, fmt.Errorf("%w: a longer domain than Windows takes", ErrRequest)
	case utf8.RuneCountInString(r.Code) > maxCode:
		return Request{}, fmt.Errorf("%w: a code longer than %d characters", ErrRequest, maxCode)
	}
	return r, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Why a request is refused: what the provider's reply names, for the agent's log and the provider's; the person
// reads the message beside it.
const (
	WhyRequest      = "bad-request"   // not of the form
	WhyNotCovered   = "not-covered"   // an account the second factor doesn't cover, where SYSTEM asks
	WhyOtherAccount = "other-account" // a covered account named in another account's program, counted nowhere
	WhyNoCode       = "no-code"       // no code typed
	WhyWrongCode    = "wrong-code"    // not the account's code now
	WhyUsedBefore   = "used-before"   // the account's code of now or before, taken already
	WhyFailed       = "failed"        // the agent couldn't check (its record not kept): refused, as with no agent
	whyUnchecked    = "unchecked"     // (ok) an account not covered, in a program's own prompt
	whyChecked      = "checked"       // (ok) the account's code right
	maxMessage      = 200             // the longest message, in characters
	replyOK         = "ok"            // the reply that lets the sign-in go on
	replyNo         = "no"            // any other
	systemSID       = "S-1-5-18"      // LocalSystem
	stepSeconds     = 30              // TOTP's step (RFC 6238)
	stepsEachWay    = 1               // the steps before and after now a code is taken for
	totpDigits      = 6               // TOTP's code
)

// Reply is the agent's answer: OK, or refused with why and a message for the person, in the computer's language.
type Reply struct {
	OK      bool
	Why     string
	Message string
}

// Line is the reply as the provider reads it: "ok\n", or "no\t<why>\t<message>\n", the message on one line.
func (r Reply) Line() []byte {
	if r.OK {
		return []byte(replyOK + "\n")
	}
	msg := strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return ' '
		}
		return c
	}, r.Message)
	if utf8.RuneCountInString(msg) > maxMessage {
		msg = string([]rune(msg)[:maxMessage])
	}
	return []byte(replyNo + "\t" + r.Why + "\t" + msg + "\n")
}

// Asker is who asks, read from the pipe's other side's token: SYSTEM (LogonUI, UAC's consent.exe) or a signed-in
// account's program (Windows' credential prompt runs the provider in CredentialUIBroker.exe as that account).
type Asker struct {
	SID string
}

// System says whether SYSTEM asks.
func (a Asker) System() bool { return a.SID == systemSID }

// Account is an account as the agent found it: its SID, and whether it is one of this computer's own (v1.5 covers
// only those: a domain's, Entra ID's or a Microsoft account isn't).
type Account struct {
	SID   string
	Local bool
}

// Factor is what an account signs in with besides its password. v1.5's first: a TOTP secret (RFC 6238, SHA-1, six
// digits, 30 seconds), unsealed on this computer; the keys and cards come in part 45e.
type Factor struct {
	TOTP []byte
}

// Checker answers the provider's requests.
type Checker struct {
	// Resolve finds the account a request names, as Windows reads the name on this computer (a bare name on a
	// computer of a domain is the domain's, .\name and the computer's own name this computer's): an error is an
	// account not found.
	Resolve func(user, domain string) (Account, error)
	// Covered tells whether the second factor covers an account here, by its SID; Factor gives a covered account's
	// factor (its secret unsealed), asked only once who asks may have it checked. Part 45c gives them from the signed
	// state.
	Covered func(sid string) (bool, error)
	Factor  func(sid string) (Factor, error)
	// Steps keeps each account's last step taken, so a code is taken once.
	Steps *Steps
	// Words gives the person's message for a key (console's "2fa.*"), in the computer's language.
	Words func(key string) string
	Now   func() time.Time
	Log   *slog.Logger

	mu sync.Mutex

	logMu     sync.Mutex
	logMinute int64
	logCount  map[string]int
}

// askerLogs is how many asks of one asker not SYSTEM are logged a minute: any program of a signed-in account can ask
// at will, and the log is kept to a size (the review of 45b-1); every ask of SYSTEM's, a sign-in's, is logged.
const askerLogs = 20

// logged tells whether an ask of a's is logged, the first past the minute's bound telling so.
func (c *Checker) logged(a Asker) bool {
	if a.System() {
		return true
	}
	c.logMu.Lock()
	defer c.logMu.Unlock()
	if m := c.Now().Unix() / 60; m != c.logMinute || c.logCount == nil {
		c.logMinute, c.logCount = m, map[string]int{}
	}
	c.logCount[a.SID]++
	n := c.logCount[a.SID]
	if n == askerLogs+1 {
		c.Log.Warn("second factor: more asks of this asker not logged this minute", "asker", a.SID)
	}
	return n <= askerLogs
}

// Check answers a request the asker sent, fail closed: an error anywhere refuses.
func (c *Checker) Check(a Asker, line []byte) Reply {
	r, err := ParseRequest(line)
	if err != nil {
		if c.logged(a) {
			c.Log.Warn("second factor: a request refused", "asker", a.SID, "err", err)
		}
		return c.no(WhyRequest)
	}
	rep, account := c.check(a, r)
	attrs := []any{"asker", a.SID, "scenario", r.Scenario, "account", account, "why", rep.Why}
	switch {
	case !c.logged(a):
	case rep.OK:
		c.Log.Info("second factor: passed", attrs...)
	default:
		c.Log.Warn("second factor: refused", attrs...)
	}
	return rep
}

// check is the decision, with the account's SID for the log ("" none found).
func (c *Checker) check(a Asker, r Request) (Reply, string) {
	acc, err := c.Resolve(r.User, r.Domain)
	if err != nil {
		if a.System() {
			return c.no(WhyNotCovered), ""
		}
		return Reply{OK: true, Why: whyUnchecked}, ""
	}
	covered, err := c.Covered(acc.SID)
	switch {
	case err != nil:
		c.Log.Error("second factor: whether the account is covered not read", "account", acc.SID, "err", err)
		return c.no(WhyFailed), acc.SID
	case !covered && a.System():
		return c.no(WhyNotCovered), acc.SID
	case !covered:
		return Reply{OK: true, Why: whyUnchecked}, acc.SID
	case !a.System() && a.SID != acc.SID:
		return c.no(WhyOtherAccount), acc.SID // before its factor is unsealed
	}
	code := strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, r.Code)
	if code == "" {
		return c.no(WhyNoCode), acc.SID
	}
	f, err := c.Factor(acc.SID)
	if err != nil {
		c.Log.Error("second factor: the account's factor not read", "account", acc.SID, "err", err)
		return c.no(WhyFailed), acc.SID
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	why := c.totp(acc.SID, f.TOTP, code, c.Now())
	if why != whyChecked {
		return c.no(why), acc.SID
	}
	return Reply{OK: true, Why: whyChecked}, acc.SID
}

// totp checks a code against the secret for the steps around now, each step taken once (the account's last kept).
func (c *Checker) totp(sid string, secret []byte, code string, now time.Time) string {
	if len(secret) == 0 || len(code) != totpDigits {
		return WhyWrongCode
	}
	step := now.Unix() / stepSeconds
	for d := int64(-stepsEachWay); d <= stepsEachWay; d++ {
		if !equal(TOTP(secret, step+d), code) {
			continue
		}
		last, err := c.Steps.Last(sid)
		if err != nil {
			c.Log.Error("second factor: the steps taken not read", "err", err)
			return WhyFailed
		}
		if step+d <= last {
			return WhyUsedBefore
		}
		if err := c.Steps.Take(sid, step+d); err != nil {
			c.Log.Error("second factor: the step taken not kept", "err", err)
			return WhyFailed
		}
		return whyChecked
	}
	return WhyWrongCode
}

// no is a refusal with its message.
func (c *Checker) no(why string) Reply {
	return Reply{Why: why, Message: c.Words("2fa." + strings.ReplaceAll(why, "-", "_"))}
}

// LocalName is the name of this computer's own account a request names, as Windows reads it (trials 61 and 64; decided
// 2026-12-26): `.\name`, the computer's own name before the backslash, or a bare name; off a domain, any host's name
// before it and a UPN's part before the @ too, as Windows takes another host's `HOST\name` with a local account's
// password as that local account. On a computer of a domain a bare name, another host's and a UPN are the domain's
// (wmanager's own domain, 2.1); a Microsoft account's or Entra ID's never this computer's. computers are this
// computer's names (NetBIOS, DNS).
func LocalName(user, domain string, computers []string, joined bool) (string, bool) {
	if strings.EqualFold(domain, "MicrosoftAccount") || strings.EqualFold(domain, "AzureAD") {
		return "", false // a Microsoft or Entra account's UPN, its domain given apart (the review of 45b-1)
	}
	host, name, upn := domain, user, false
	if h, n, ok := strings.Cut(user, `\`); ok {
		host, name = h, n
	} else if n, _, ok := strings.Cut(user, "@"); ok {
		host, name, upn = "", n, true
	}
	if name == "" || strings.ContainsAny(name, `\@/`) {
		return "", false
	}
	if strings.EqualFold(host, "MicrosoftAccount") || strings.EqualFold(host, "AzureAD") {
		return "", false
	}
	if !upn && host == "." {
		return name, true
	}
	for _, c := range computers {
		if !upn && c != "" && strings.EqualFold(host, c) {
			return name, true
		}
	}
	if joined {
		return "", false
	}
	return name, true
}
