// Package compliance is a company's compliance report (v1.2, requirement 14; decided 2026-12-05, docs/v1.2.md "14 A
// compliance report per company"): fixed checks of each computer, with the company's thresholds, from what the
// computers reported as the server holds it (a hacked server can show false values, as anything in the panel).
package compliance

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/inventory"
)

// The checks, in the report's order.
const (
	BitLocker  = "bitlocker"   // BitLocker on the system drive, its recovery key on the server
	Firewall   = "firewall"    // the firewall on in every profile
	Antivirus  = "antivirus"   // Defender in real time with signatures new enough, or another antivirus on and up to date
	Updates    = "updates"     // no security update waiting longer than the threshold
	SecureBoot = "secure_boot" // Secure Boot on
	TPM        = "tpm"         // a TPM
	Windows    = "windows"     // a Windows version its edition still has updates for
	Admins     = "admins"      // only the allowed local administrators
	Contact    = "contact"     // a contact within the threshold
)

// Checks are the checks in their order.
var Checks = []string{BitLocker, Firewall, Antivirus, Updates, SecureBoot, TPM, Windows, Admins, Contact}

// A check's result.
const (
	OK      = "ok"
	Fail    = "fail"
	Unknown = "unknown" // the computer hasn't reported what it needs (or the setting it needs isn't set)
)

// Settings are a company's: the checks on, their thresholds, the local administrators allowed (a name with its
// domain or computer, DOMAIN\name, matches that account; a name alone matches it on any computer or domain: the
// built-in "Administrator" on each computer), and whether its Windows 10 computers have the extended security
// updates.
type Settings struct {
	Checks        []string
	SignatureDays int // Defender's signatures at most this old
	UpdateDays    int // a security update waiting at most this long
	ContactDays   int // a contact within this many days
	Admins        []string
	Win10ESU      bool
	Monthly       bool      // the monthly report made, kept and sent to the alert addresses
	SetAt         time.Time // zero: the defaults
}

// Defaults are the settings of a company that set none: every check on, the thresholds of docs/v1.2.md, no local
// administrators allowed yet (that check unknown until the company says which).
func Defaults() Settings {
	return Settings{Checks: slices.Clone(Checks), SignatureDays: 3, UpdateDays: 14, ContactDays: 7, Admins: []string{}}
}

// ErrBadSettings is settings out of their ranges, or a check there isn't.
var ErrBadSettings = errors.New("compliance: days within their ranges, known checks, at most 100 administrators of 256 characters")

// On says whether the check is on.
func (s Settings) On(check string) bool { return slices.Contains(s.Checks, check) }

// Check checks the settings' ranges and checks, and puts the checks in their order, each once, the administrators
// trimmed and each once.
func (s *Settings) Check() error {
	in := func(v, lo, hi int) bool { return v >= lo && v <= hi }
	if !in(s.SignatureDays, 1, 30) || !in(s.UpdateDays, 1, 90) || !in(s.ContactDays, 1, 90) {
		return ErrBadSettings
	}
	for _, c := range s.Checks {
		if !slices.Contains(Checks, c) {
			return ErrBadSettings
		}
	}
	checks := []string{}
	for _, c := range Checks {
		if slices.Contains(s.Checks, c) {
			checks = append(checks, c)
		}
	}
	s.Checks = checks
	admins := []string{}
	for _, a := range s.Admins {
		a = strings.TrimSpace(a)
		if a == "" || slices.ContainsFunc(admins, func(x string) bool { return strings.EqualFold(x, a) }) {
			continue
		}
		if len([]rune(a)) > 256 || strings.ContainsFunc(a, func(r rune) bool { return r < ' ' }) {
			return ErrBadSettings
		}
		admins = append(admins, a)
	}
	if len(admins) > 100 {
		return ErrBadSettings
	}
	s.Admins = admins
	return nil
}

// Facts are what the server holds of a computer for its checks: its newest report (nil before its first), its last
// contact (or enrollment), the recovery keys the server holds of it (their protectors' ids), and its updates
// waiting.
type Facts struct {
	Inventory   map[string]any
	Now         map[string]any
	LastContact time.Time
	KeysHeld    []string
	Waits       []inventory.Wait
}

// Result is a check's result for a computer: ok, fail or unknown, why (a reason's key, for its words) and the values
// the words name.
type Result struct {
	Check  string
	Status string
	Reason string
	Args   []string
}

func section(m map[string]any, name string) (map[string]any, bool) {
	v, ok := m[name].(map[string]any)
	return v, ok
}

// Evaluate is the computer's result of each check on, in their order, by the settings and the support table, now.
func Evaluate(set Settings, f Facts, sp Support, now time.Time) []Result {
	var out []Result
	for _, c := range Checks {
		if set.On(c) {
			r := evaluate(c, set, f, sp, now)
			r.Check = c
			out = append(out, r)
		}
	}
	return out
}

func ok(reason string, args ...string) Result { return Result{Status: OK, Reason: reason, Args: args} }
func fail(reason string, args ...string) Result {
	return Result{Status: Fail, Reason: reason, Args: args}
}
func unknown(reason string, args ...string) Result {
	return Result{Status: Unknown, Reason: reason, Args: args}
}

func evaluate(check string, set Settings, f Facts, sp Support, now time.Time) Result {
	date := func(t time.Time) string { return t.UTC().Format(time.DateOnly) }
	if check == Contact {
		if f.LastContact.IsZero() || now.Sub(f.LastContact) > time.Duration(set.ContactDays)*24*time.Hour {
			return fail("old", date(f.LastContact))
		}
		return ok("")
	}
	if f.Inventory == nil {
		return unknown("noreport")
	}
	switch check {
	case BitLocker:
		drives, there := section(f.Inventory, "bitlocker")
		if !there {
			return unknown("notread")
		}
		for _, letter := range sortedKeys(drives) { // the first system drive by its letter
			d, _ := drives[letter].(map[string]any)
			if d["type"] != "system" {
				continue
			}
			if d["protection"] != "on" {
				return fail("off", letter)
			}
			protectors, _ := d["protectors"].(map[string]any)
			named := 0
			for id, kind := range protectors {
				if kind == "recovery password" {
					named++
					if !slices.Contains(f.KeysHeld, agentproto.NormalProtector(id)) { // held in upper case
						return fail("nokey", letter)
					}
				}
			}
			if named == 0 {
				return fail("nokey", letter)
			}
			return ok("", letter)
		}
		return unknown("nodrive")
	case Firewall:
		sec, _ := section(f.Inventory, "security")
		profiles, there := section(sec, "firewall")
		if !there || len(profiles) == 0 {
			return unknown("notread")
		}
		var off []string
		for _, name := range sortedKeys(profiles) {
			if on, isBool := profiles[name].(bool); !isBool || !on {
				off = append(off, name)
			}
		}
		if len(off) > 0 {
			return fail("off", strings.Join(off, ", "))
		}
		return ok("")
	case Antivirus:
		return antivirus(set, f)
	case Updates:
		upd, _ := section(f.Now, "updates")
		_, read := upd["waiting"].(map[string]any)
		var late []inventory.Wait
		for _, w := range f.Waits {
			if w.Kind == "security" && now.Sub(w.FirstSeen) > time.Duration(set.UpdateDays)*24*time.Hour {
				late = append(late, w)
			}
		}
		if len(late) > 0 {
			oldest := late[0].FirstSeen
			for _, w := range late {
				if w.FirstSeen.Before(oldest) {
					oldest = w.FirstSeen
				}
			}
			return fail("waiting", strconv.Itoa(len(late)), date(oldest))
		}
		if !read {
			return unknown("notread")
		}
		return ok("")
	case SecureBoot:
		sec, _ := section(f.Inventory, "security")
		switch sec["secure_boot"] {
		case "on":
			return ok("")
		case "off":
			return fail("off")
		case "unsupported":
			return fail("unsupported")
		}
		return unknown("notread")
	case TPM:
		sec, _ := section(f.Inventory, "security")
		present, isBool := sec["tpm_present"].(bool)
		switch {
		case !isBool:
			return unknown("notread")
		case !present:
			return fail("none")
		}
		return ok("")
	case Windows:
		sys, _ := section(f.Inventory, "system")
		build, _ := sys["build"].(string)
		edition, _ := sys["edition"].(string)
		if build == "" {
			return unknown("notread")
		}
		until, name, known := sp.Until(build, edition, set.Win10ESU)
		if !known {
			return unknown("notintable", build, edition)
		}
		if !now.Before(until.AddDate(0, 0, 1)) { // its last updates come on that day
			return fail("ended", name, date(until))
		}
		return ok("until", name, date(until))
	case Admins:
		if len(set.Admins) == 0 {
			return unknown("notset")
		}
		list, isList := f.Inventory["local_admins"].([]any)
		if !isList {
			return unknown("notread")
		}
		var others []string
		for _, v := range list {
			name, _ := v.(string)
			if !allowed(name, set.Admins) {
				others = append(others, name)
			}
		}
		if len(others) > 0 {
			return fail("others", strings.Join(others, ", "))
		}
		return ok("")
	}
	return unknown("")
}

// antivirus: Defender, when it is the antivirus (its mode normal), in real time with signatures new enough; else
// another Security Center reports on and up to date.
func antivirus(set Settings, f Facts) Result {
	def, there := section(f.Inventory, "defender")
	if !there {
		return unknown("notread")
	}
	// Normal: Defender is the antivirus; no mode (an older platform's) with its real-time state: Defender too
	mode, _ := def["mode"].(string)
	if _, rt := def["realtime"].(bool); strings.EqualFold(mode, "Normal") || mode == "" && rt {
		if rt, _ := def["realtime"].(bool); !rt {
			return fail("defender_off")
		}
		now, _ := section(f.Now, "defender")
		age, isNum := now["signature_age_days"].(float64)
		switch {
		case !isNum:
			return unknown("notread")
		case age > float64(set.SignatureDays):
			return fail("old", strconv.FormatFloat(age, 'f', -1, 64))
		}
		return ok("defender")
	}
	list, isMap := def["antivirus"].(map[string]any) // by name (lib\Inventory.ps1)
	if !isMap {
		return unknown("notread")
	}
	var seen []string
	for _, name := range sortedKeys(list) {
		if isDefender(name) {
			continue // not in normal mode: passive, another is the antivirus
		}
		av, _ := list[name].(map[string]any)
		on, _ := av["on"].(bool)
		upToDate, _ := av["up_to_date"].(bool)
		if on && upToDate {
			return ok("other", name)
		}
		seen = append(seen, name)
	}
	if len(seen) > 0 {
		return fail("other_off", strings.Join(seen, ", "))
	}
	return fail("none")
}

// isDefender says whether Security Center's antivirus is Microsoft's own (not another's with "Defender" in its name,
// as Bitdefender).
func isDefender(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "windows defender", "microsoft defender", "microsoft defender antivirus", "windows defender antivirus":
		return true
	}
	return false
}

// allowed says whether a local administrator, as the inventory lists them (PC\name, DOMAIN\name, WORKGROUP\PC\name
// as Windows names some local accounts, a SID as Entra ID's roles), is one of those allowed: a name alone matches
// the member's last part, DOMAIN\name its last two.
func allowed(member string, list []string) bool {
	parts := strings.Split(member, `\`)
	last := parts[len(parts)-1]
	lastTwo := last
	if len(parts) > 1 {
		lastTwo = parts[len(parts)-2] + `\` + last
	}
	for _, a := range list {
		if strings.Contains(a, `\`) {
			if strings.EqualFold(a, lastTwo) {
				return true
			}
		} else if strings.EqualFold(a, last) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
