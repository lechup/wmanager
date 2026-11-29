// Package scriptlines reads the comment lines of a group's scripts as today's payload does (lib/Groups.ps1:
// Get-WmScriptSecretNames, Get-WmScriptRunAs, Get-WmJobAt, Get-WmEventSpecs), so that the panel shows what a script
// will do before anything is signed:
//
//	# wmanager-secrets: ShareUser, SharePassword
//	# wmanager-run-as: user
//	# wmanager-at: Mon-Fri 18:00
//	# wmanager-event: network            (or: <log> <event id> [<provider>])
//	# wmanager-event-gap: 10
//
// The lines are found as the payload finds them (anywhere in the file, the name regardless of case); one with
// anything but ASCII in it is refused here, where the payload's culture could read it otherwise, and so is a file
// that isn't UTF-8 (one in UTF-16, which the payload's ReadAllText reads by its BOM). The cases both must agree on
// are in tests/fixtures/script-lines.json.
package scriptlines

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Error is a line the payload refuses (Kind is the end of its message key, managed.<kind>), or, not_ascii, one
// the panel refuses.
type Error struct {
	Kind  string
	Value string
}

func (e *Error) Error() string {
	if e.Value == "" {
		return strings.ReplaceAll(e.Kind, "_", " ")
	}
	return fmt.Sprintf("%s: %q", strings.ReplaceAll(e.Kind, "_", " "), e.Value)
}

// Kinds are the kinds of Error.
var Kinds = []string{"secret_name_bad", "run_as_twice", "run_as_bad", "at_twice", "at_hourly", "at_bad", "at_weekly_day",
	"event_none", "event_bad", "event_twice", "event_gap_twice", "event_gap_bad", "not_ascii", "not_utf8"}

// White space as .NET's \s takes it: \t to \r, U+0085 and the separators (Z).
const space = `[\t\n\v\f\r\x{85}\p{Z}]`

// line is a comment line's pattern: its name regardless of case. RE2 folds a long s to an s, .NET doesn't; a line
// with one is refused anyway (not ASCII).
func line(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)^` + space + `*#` + space + `*` + regexp.QuoteMeta(name) + space + `*:(.*)$`)
}

var (
	secretsLine = line("wmanager-secrets")
	runAsLine   = line("wmanager-run-as")
	atLine      = line("wmanager-at")
	eventLine   = line("wmanager-event")
	gapLine     = line("wmanager-event-gap")
	newline     = regexp.MustCompile(`\r?\n`)
)

// values are the values of the lines of a pattern, trimmed, in order.
func values(text string, re *regexp.Regexp) ([]string, error) {
	if !utf8.ValidString(text) {
		return nil, &Error{Kind: "not_utf8"}
	}
	var out []string
	for _, l := range newline.Split(strings.TrimPrefix(text, "\ufeff"), -1) {
		m := re.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		for _, r := range l {
			if r > 0x7e || r < 0x20 && r != '\t' && r != '\r' {
				return nil, &Error{Kind: "not_ascii", Value: l}
			}
		}
		out = append(out, strings.TrimSpace(m[1]))
	}
	return out, nil
}

var secretName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)

// Secrets is the secrets a script names, each once (regardless of case), as first written.
func Secrets(text string) ([]string, error) {
	vs, err := values(text, secretsLine)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, v := range vs {
		for _, n := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r >= '\t' && r <= '\r' }) {
			if !secretName.MatchString(n) {
				return nil, &Error{Kind: "secret_name_bad", Value: n}
			}
			seen := false
			for _, o := range out {
				seen = seen || strings.EqualFold(o, n)
			}
			if !seen {
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// RunAs is who a script or job runs as: system (without the line) or user.
func RunAs(text string) (string, error) {
	vs, err := values(text, runAsLine)
	switch {
	case err != nil:
		return "", err
	case len(vs) == 0:
		return "system", nil
	case len(vs) > 1:
		return "", &Error{Kind: "run_as_twice"}
	}
	v := strings.ToLower(vs[0])
	if v != "user" && v != "system" {
		return "", &Error{Kind: "run_as_bad", Value: vs[0]}
	}
	return v, nil
}

// At is the time a daily or weekly job declares.
type At struct {
	Time string   `json:"time"` // HH:mm
	Days []string `json:"days"` // full English names, Monday first
	Text string   `json:"text"` // as written
}

// Days are the days of the week, as At names them.
var Days = []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}

var atValue = regexp.MustCompile(`^(?:(.*\S)\s+)?([0-9]{1,2}:[0-9]{2})$`)

// JobAt is the time a job of the folder every (hourly, daily, weekly) declares, nil without the line.
func JobAt(text, every string) (*At, error) {
	every = strings.ToLower(every) // the folder, found regardless of case
	vs, err := values(text, atLine)
	switch {
	case err != nil:
		return nil, err
	case len(vs) == 0:
		return nil, nil
	case len(vs) > 1:
		return nil, &Error{Kind: "at_twice"}
	case every == "hourly":
		return nil, &Error{Kind: "at_hourly"}
	}
	at := vs[0]
	m := atValue.FindStringSubmatch(at)
	if m == nil {
		return nil, &Error{Kind: "at_bad", Value: at}
	}
	// .NET's "H:mm": the hour 0 to 23 in one or two digits, the minutes in two
	hm := strings.SplitN(m[2], ":", 2)
	h, err1 := strconv.Atoi(hm[0])
	mi, err2 := strconv.Atoi(hm[1])
	if err1 != nil || err2 != nil || h > 23 || mi > 59 {
		return nil, &Error{Kind: "at_bad", Value: at}
	}
	days := Days
	if m[1] != "" {
		if days = dayList(m[1]); len(days) == 0 {
			return nil, &Error{Kind: "at_bad", Value: at}
		}
	}
	if every == "weekly" && (m[1] == "" || len(days) != 1) {
		return nil, &Error{Kind: "at_weekly_day", Value: at}
	}
	return &At{Time: fmt.Sprintf("%02d:%02d", h, mi), Days: days, Text: at}, nil
}

// dayList reads days as ConvertFrom-WmDayList: Mon or Monday (any case, any start of 3 letters or more), a list
// (Mon,Wed) or a range (Mon-Fri, Fri-Mon over the weekend), as full names, Monday first; nil for anything else.
func dayList(text string) []string {
	var pick [7]bool
	for _, part := range strings.Split(text, ",") {
		ends := strings.Split(strings.TrimSpace(part), "-")
		if len(ends) > 2 {
			return nil
		}
		var at []int
		for _, e := range ends {
			e = strings.ToLower(strings.TrimSpace(e))
			i := -1
			if len(e) >= 3 {
				for j, d := range Days {
					if strings.ToLower(d[:3]) == e[:3] {
						i = j
					}
				}
			}
			if i < 0 || !strings.HasPrefix(strings.ToLower(Days[i]), e) {
				return nil
			}
			at = append(at, i)
		}
		for i := at[0]; ; i = (i + 1) % 7 {
			pick[i] = true
			if i == at[len(at)-1] {
				break
			}
		}
	}
	var out []string
	for i, p := range pick {
		if p {
			out = append(out, Days[i])
		}
	}
	return out
}

// Event is one event an event script names: a ready name (Name), or a log, an event id and maybe a provider.
type Event struct {
	Text     string `json:"text"`
	Name     string `json:"name"`
	Log      string `json:"log"`
	ID       int    `json:"id"`
	Provider string `json:"provider"`
}

// Events is what an event script names: its events, and the shortest time between its runs, in minutes.
type Events struct {
	Events []Event `json:"events"`
	Gap    int     `json:"gap"`
}

// EventNames are the ready names of events: a network connected, back from sleep, a session locked or unlocked.
var EventNames = []string{"network", "wake", "lock", "unlock"}

var (
	eventValue = regexp.MustCompile(`^(?:"([^"'<>&]+)"|([^\s"'<>&]+))\s+([0-9]{1,5})(?:\s+([^"'<>&]+))?$`)
	gapValue   = regexp.MustCompile(`^[0-9]{1,4}$`)
)

// EventSpecs is what an event script names (at least one event, each once; a gap of 5 minutes without its line).
func EventSpecs(text string) (*Events, error) {
	es, err := values(text, eventLine)
	if err != nil {
		return nil, err
	}
	gaps, err := values(text, gapLine)
	if err != nil {
		return nil, err
	}
	if len(es) == 0 {
		return nil, &Error{Kind: "event_none"}
	}
	out := &Events{Events: []Event{}, Gap: 5}
	seen := map[string]bool{}
	for _, e := range es {
		var ev Event
		var key string
		lower := strings.ToLower(e)
		switch m := eventValue.FindStringSubmatch(e); {
		case isName(lower):
			ev, key = Event{Text: e, Name: lower}, lower
		case m != nil:
			id, _ := strconv.Atoi(m[3])
			if id > 65535 {
				return nil, &Error{Kind: "event_bad", Value: e}
			}
			log := m[2]
			if m[1] != "" {
				log = strings.TrimSpace(m[1])
			}
			ev = Event{Text: e, Log: log, ID: id, Provider: strings.TrimSpace(m[4])}
			key = strings.ToLower(fmt.Sprintf("%s|%d|%s", ev.Log, ev.ID, ev.Provider))
		default:
			return nil, &Error{Kind: "event_bad", Value: e}
		}
		if seen[key] {
			return nil, &Error{Kind: "event_twice", Value: e}
		}
		seen[key] = true
		out.Events = append(out.Events, ev)
	}
	switch {
	case len(gaps) > 1:
		return nil, &Error{Kind: "event_gap_twice"}
	case len(gaps) == 1:
		g, err := strconv.Atoi(gaps[0])
		if !gapValue.MatchString(gaps[0]) || err != nil || g > 1440 {
			return nil, &Error{Kind: "event_gap_bad", Value: gaps[0]}
		}
		out.Gap = g
	}
	return out, nil
}

func isName(lower string) bool {
	for _, n := range EventNames {
		if n == lower {
			return true
		}
	}
	return false
}
