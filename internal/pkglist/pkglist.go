// Package pkglist reads a package list (choco-reqs.txt) as today's payload does (ConvertFrom-WmRequirements and
// Merge-WmRequirements in lib/Groups.ps1), so that the panel shows what a computer will install before anything is
// signed. Each line is `name[@version|@latest] [!noupdate] [!signer="Publisher"] [| choco arguments]`, and # starts
// a comment at the start of a line or after white space. The cases both implementations must agree on are in
// tests/fixtures/package-lists.json.
package pkglist

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Package is one line of a list.
type Package struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"` // "" for the latest
	Pinned   bool     `json:"pinned"`
	NoUpdate bool     `json:"noupdate"`
	Signer   string   `json:"signer"` // "" for none
	Args     []string `json:"args"`   // after |, each without its outer double quotes
	Line     int      `json:"line"`
}

// Error is a line the payload refuses, which refuses the whole list. Kind is the end of today's message key
// (choco.line_<kind>): bad_signer, no_package, bad_name, bad_version, unknown_option, duplicate; and bad_text for
// a list that isn't UTF-8, which the panel never saves (the payload would read it otherwise).
type Error struct {
	Line  int
	Kind  string
	Value string // the name, version or option concerned
	First int    // for a duplicate, the line of the first
}

// Kinds are the kinds of Error.
var Kinds = []string{"bad_signer", "no_package", "bad_name", "bad_version", "unknown_option", "duplicate", "bad_text"}

func (e *Error) Error() string {
	switch e.Kind {
	case "duplicate":
		return fmt.Sprintf("line %d: package %q appears a second time (first in line %d)", e.Line, e.Value, e.First)
	case "bad_signer":
		return fmt.Sprintf("line %d: !signer needs the publisher, once", e.Line)
	case "no_package":
		return fmt.Sprintf("line %d: no package", e.Line)
	case "bad_text":
		return fmt.Sprintf("line %d: not UTF-8 text", e.Line)
	default:
		return fmt.Sprintf("line %d: %s %q", e.Line, strings.ReplaceAll(e.Kind, "_", " "), e.Value)
	}
}

// White space as .NET's \s and String.Trim take it: \t to \r, U+0085 and the separators (Z).
const space = `\t\n\v\f\r\x{85}\p{Z}`

var (
	comment   = regexp.MustCompile(`(^|[` + space + `])#.*$`)
	spaces    = regexp.MustCompile(`[` + space + `]+`)
	name      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	version   = regexp.MustCompile(`^[0-9][0-9A-Za-z.+-]*$`)
	latest    = regexp.MustCompile(`^[Ll][Aa][Tt][Ee][Ss][Tt]$`) // in ASCII: no long s, no Kelvin sign
	noupdate  = regexp.MustCompile(`^![Nn][Oo][Uu][Pp][Dd][Aa][Tt][Ee]$`)
	signerOpt = regexp.MustCompile(`^![Ss][Ii][Gg][Nn][Ee][Rr]`)
	argument  = regexp.MustCompile(`"[^"]*"|'[^']*'|[^` + space + `]+`)
	signerArg = regexp.MustCompile(`^(?:"([^"]*)"|'([^']*)'|([^` + space + `"']+))`)
)

func isSpace(r rune) bool { return r == 0x85 || unicode.Is(unicode.Z, r) || r >= '\t' && r <= '\r' }

func trim(s string) string { return strings.TrimFunc(s, isSpace) }

// Parse reads a list. An empty list, or one of comments only, has no packages. Everything is matched as it is,
// case-sensitively and ordinally, as the payload does too: a letter that only looks like another is no match.
func Parse(text string) ([]Package, error) {
	out := []Package{}
	seen := map[string]int{}
	if !utf8.ValidString(text) {
		line := 1 + strings.Count(text[:invalidAt(text)], "\n")
		return nil, &Error{Line: line, Kind: "bad_text"}
	}
	text = strings.TrimLeft(text, "\ufeff") // a BOM, from a file fetched over HTTP
	for i, raw := range regexp.MustCompile(`\r?\n`).Split(text, -1) {
		n := i + 1
		line := trim(comment.ReplaceAllString(raw, ""))
		if line == "" {
			continue
		}
		extra := ""
		if p := strings.IndexByte(line, '|'); p >= 0 {
			extra, line = trim(line[p+1:]), trim(line[:p])
		}
		signer, rest, err := takeSigner(line, n)
		if err != nil {
			return nil, err
		}
		line = rest
		var tokens []string
		for _, t := range spaces.Split(line, -1) {
			if t != "" {
				tokens = append(tokens, t)
			}
		}
		if len(tokens) == 0 {
			return nil, &Error{Line: n, Kind: "no_package"}
		}
		p := Package{Name: tokens[0], Signer: signer, Line: n, Args: []string{}}
		if at := strings.IndexByte(tokens[0], '@'); at >= 0 {
			p.Name, p.Version = tokens[0][:at], tokens[0][at+1:]
		}
		if !name.MatchString(p.Name) {
			return nil, &Error{Line: n, Kind: "bad_name", Value: p.Name}
		}
		switch {
		case p.Version == "" || latest.MatchString(p.Version):
			p.Version = ""
		case version.MatchString(p.Version):
			p.Pinned = true
		default:
			return nil, &Error{Line: n, Kind: "bad_version", Value: p.Version}
		}
		for _, flag := range tokens[1:] {
			switch { // regardless of case, in ASCII
			case noupdate.MatchString(flag):
				p.NoUpdate = true
			case signerOpt.MatchString(flag): // a quote not closed, or !signer given twice
				return nil, &Error{Line: n, Kind: "bad_signer"}
			default:
				return nil, &Error{Line: n, Kind: "unknown_option", Value: flag}
			}
		}
		key := strings.ToLower(p.Name) // ASCII only, as the name is
		if first, ok := seen[key]; ok {
			return nil, &Error{Line: n, Kind: "duplicate", Value: p.Name, First: first}
		}
		seen[key] = n
		for _, a := range argument.FindAllString(extra, -1) {
			if len(a) >= 2 && a[0] == '"' && a[len(a)-1] == '"' {
				a = a[1 : len(a)-1]
			}
			p.Args = append(p.Args, a)
		}
		out = append(out, p)
	}
	return out, nil
}

// takeSigner takes !signer="Publisher" (or 'Publisher', or a name without spaces) out of a line, as today's
// pattern (?:^|\s)!signer=(?:"..."|'...'|plain)(?=\s|$) does: one at most, at the line's start or after white space,
// followed by white space or the line's end.
func takeSigner(line string, n int) (string, string, error) {
	type match struct{ start, end int }
	var found []match
	var value string
	for i := 0; i < len(line); {
		j := strings.Index(line[i:], "!signer=")
		if j < 0 {
			break
		}
		at := i + j
		start := at // the white space before is part of the match
		if at > 0 {
			r := lastRune(line[:at])
			if !isSpace(r) {
				i = at + 1
				continue
			}
			start = at - len(string(r))
		}
		m := signerArg.FindStringSubmatch(line[at+len("!signer="):])
		if m == nil {
			i = at + 1
			continue
		}
		end := at + len("!signer=") + len(m[0])
		if end < len(line) && !isSpace(firstRune(line[end:])) {
			i = at + 1
			continue
		}
		found = append(found, match{start, end})
		value = m[1] + m[2] + m[3]
		i = end
	}
	switch {
	case len(found) > 1:
		return "", "", &Error{Line: n, Kind: "bad_signer"}
	case len(found) == 0:
		return "", line, nil
	}
	value = trim(value)
	if value == "" {
		return "", "", &Error{Line: n, Kind: "bad_signer"}
	}
	return value, trim(line[:found[0].start] + line[found[0].end:]), nil
}

// invalidAt is where s stops being UTF-8.
func invalidAt(s string) int {
	for i, r := range s {
		if r == utf8.RuneError {
			if _, size := utf8.DecodeRuneInString(s[i:]); size == 1 {
				return i
			}
		}
	}
	return len(s)
}

func lastRune(s string) rune {
	r := []rune(s)
	return r[len(r)-1]
}

func firstRune(s string) rune {
	for _, r := range s {
		return r
	}
	return 0
}

// List is a package list to merge: the common list (Group false) or a group's, with its label for the notes.
type List struct {
	Label    string
	Group    bool
	Packages []Package
}

// Note is what merging says: a group's line replacing the common list's (Replaces), or two lists describing a
// package differently, the first winning (a conflict, which today's payload warns of).
type Note struct {
	Package  string
	From, By string // the list kept before, and the one that replaces it or differs
	Conflict bool
}

// Merge joins lists in order, the common list first, as today's Merge-WmRequirements: a group's line replaces the
// common list's for the same package (regardless of case); when two groups describe a package differently, the
// first wins. Packages keep the place of their first line.
func Merge(lists []List) ([]Package, []Note) {
	out := []Package{}
	var notes []Note
	at := map[string]int{}
	from := map[string]List{}
	for _, l := range lists {
		for _, p := range l.Packages {
			key := strings.ToLower(p.Name)
			i, ok := at[key]
			if !ok {
				at[key], from[key] = len(out), l
				out = append(out, p)
				continue
			}
			prev := from[key]
			takeOver := l.Group && !prev.Group
			if spec(out[i]) == spec(p) { // as they are: the payload compares them ordinally too
				if takeOver { // the package belongs to the group now: a later group that differs is the conflict
					from[key] = l
				}
				continue
			}
			if takeOver {
				notes = append(notes, Note{Package: p.Name, From: prev.Label, By: l.Label})
				out[i], from[key] = p, l
			} else {
				notes = append(notes, Note{Package: p.Name, From: prev.Label, By: l.Label, Conflict: true})
			}
		}
	}
	return out, notes
}

// spec is what tells two lines of a package apart (Get-WmRequirementSpec).
func spec(p Package) string {
	return fmt.Sprintf("%s|%t|%s|%s", p.Version, p.NoUpdate, p.Signer, strings.Join(p.Args, " "))
}
