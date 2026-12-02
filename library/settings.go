package library

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// An item's settings (v1.1, requirements 39 and 40: the panel's forms): the lines between "# --- Settings" and the
// next line of dashes, each `$Name = value  # comment`, the value a PowerShell literal ('text', $true, $false or a
// number). A form writes a group's copy as the library's item with its settings' values and its secrets line set, so
// a copy written by hand otherwise (another line changed) is told apart: WithSettings of the item gives another text.

// Setting is a line of the settings: its variable's name, its value as PowerShell writes it, and its comment.
type Setting struct {
	Name, Value, Comment string
}

var (
	settingLine = regexp.MustCompile(`^\$([A-Za-z][A-Za-z0-9]*)(\s*=\s*)(.*)$`)
	secretsLine = regexp.MustCompile(`(?i)^\s*#\s*wmanager-secrets\s*:`)
)

// ErrNoSettings is a text whose settings don't read.
var ErrNoSettings = errors.New("library: the settings don't read")

// lines are a text's lines without their ends (CRLF or LF), the BOM left out.
func lines(text []byte) []string {
	return regexp.MustCompile(`\r?\n`).Split(strings.TrimPrefix(string(text), "\ufeff"), -1)
}

// block is where the settings are: the first line in them and the line after the last.
func block(ls []string) (int, int, bool) {
	start := -1
	for i, l := range ls {
		switch {
		case start < 0 && strings.HasPrefix(l, "# --- Settings"):
			start = i + 1
		case start >= 0 && strings.HasPrefix(l, "# ---"):
			return start, i, true
		}
	}
	return 0, 0, false
}

// literal reads a PowerShell literal at the start of s: its text and what follows it.
func literal(s string) (string, string, bool) {
	if strings.HasPrefix(s, "'") {
		for i := 1; i < len(s); i++ {
			if s[i] != '\'' {
				continue
			}
			if i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			return s[:i+1], s[i+1:], true
		}
		return "", "", false
	}
	end := strings.IndexAny(s, " \t")
	if end < 0 {
		end = len(s)
	}
	v := s[:end]
	if !regexp.MustCompile(`^(\$true|\$false|-?[0-9]+)$`).MatchString(v) {
		return "", "", false
	}
	return v, s[end:], true
}

// parse reads a settings line: the setting, and where its value starts and its comment does (-1: none).
func parse(l string) (Setting, int, int, bool) {
	m := settingLine.FindStringSubmatchIndex(l)
	if m == nil {
		return Setting{}, 0, 0, false
	}
	name, start := l[m[2]:m[3]], m[6]
	v, rest, ok := literal(l[start:])
	if !ok {
		return Setting{}, 0, 0, false
	}
	at := -1
	if t := strings.TrimLeft(rest, " \t"); t != "" {
		if !strings.HasPrefix(t, "#") {
			return Setting{}, 0, 0, false
		}
		at = len(l) - len(t)
	}
	s := Setting{Name: name, Value: v}
	if at >= 0 {
		s.Comment = strings.TrimSpace(l[at+1:])
	}
	return s, start, at, true
}

// Settings are a text's settings, in order.
func Settings(text []byte) ([]Setting, error) {
	ls := lines(text)
	from, to, ok := block(ls)
	if !ok {
		return nil, ErrNoSettings
	}
	var out []Setting
	for _, l := range ls[from:to] {
		if strings.TrimSpace(l) == "" || strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		s, _, _, ok := parse(l)
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrNoSettings, l)
		}
		out = append(out, s)
	}
	return out, nil
}

// SecretNames are the names of a text's wmanager-secrets lines, in order.
func SecretNames(text []byte) []string {
	var out []string
	for _, l := range lines(text) {
		if loc := secretsLine.FindStringIndex(l); loc != nil {
			for _, n := range regexp.MustCompile(`[,\s]+`).Split(strings.TrimSpace(l[loc[1]:]), -1) {
				if n != "" {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

// WithSettings is an item's text (as Copy writes it) with values for its settings (by name, as literals: Quote,
// Bool) and its secrets line naming secrets (none: no line). The comments stay where they were (one space after a
// longer value). A setting the item hasn't, or a secrets line it hasn't, is an error.
func WithSettings(text []byte, values map[string]string, secrets []string) ([]byte, error) {
	ls := lines(text)
	from, to, ok := block(ls)
	if !ok {
		return nil, ErrNoSettings
	}
	left := map[string]bool{}
	for n := range values {
		left[n] = true
	}
	for i := from; i < to; i++ {
		s, start, at, ok := parse(ls[i])
		if !ok {
			continue
		}
		v, set := values[s.Name]
		if !set {
			continue
		}
		delete(left, s.Name)
		l := ls[i][:start] + v
		if at >= 0 {
			l += strings.Repeat(" ", max(1, at-len(l))) + ls[i][at:]
		}
		ls[i] = l
	}
	if len(left) > 0 {
		return nil, fmt.Errorf("library: no setting %v", left)
	}
	out := ls[:0:0]
	found := false
	for _, l := range ls {
		if secretsLine.MatchString(l) {
			found = true
			if len(secrets) > 0 {
				out = append(out, "# wmanager-secrets: "+strings.Join(secrets, ", "))
			}
			continue
		}
		out = append(out, l)
	}
	if !found && len(secrets) > 0 {
		return nil, errors.New("library: the item has no secrets line")
	}
	return Copy([]byte(strings.Join(out, "\n"))), nil
}

// Quote is a text as a PowerShell literal ('...', a quote doubled).
func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// Unquote is the text of a literal Quote writes ("", false for another).
func Unquote(lit string) (string, bool) {
	if len(lit) < 2 || lit[0] != '\'' || lit[len(lit)-1] != '\'' {
		return "", false
	}
	inner := lit[1 : len(lit)-1]
	if strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
		return "", false
	}
	return strings.ReplaceAll(inner, "''", "'"), true
}

// Bool is a yes or no as a PowerShell literal.
func Bool(b bool) string {
	if b {
		return "$true"
	}
	return "$false"
}
