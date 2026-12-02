package pkglist

import (
	"errors"
	"slices"
	"strings"
)

// ErrNotListed is a package the list doesn't name.
var ErrNotListed = errors.New("pkglist: the list doesn't name the package")

// ErrNoEdit is a line whose version can't be changed by itself (written in a way SetVersion doesn't follow): the
// list is edited by hand.
var ErrNoEdit = errors.New("pkglist: the package's line can't be changed by itself")

// SetVersion is the list with the version of a package changed (pinned to version), its line otherwise as it was:
// its options, its arguments, its comment, the other lines untouched (v1.1, requirement 32: "promote"). The change
// is checked by reading the list again: the package with the new version, everything else as before.
func SetVersion(text, name, v string) (string, error) {
	if !version.MatchString(v) {
		return "", &Error{Kind: "bad_version", Value: v}
	}
	before, err := Parse(text)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(before, func(p Package) bool { return strings.EqualFold(p.Name, name) })
	if i < 0 {
		return "", ErrNotListed
	}
	want := slices.Clone(before)
	want[i].Version, want[i].Pinned = v, true
	lines := strings.SplitAfter(text, "\n")
	at := before[i].Line - 1
	raw := lines[at]
	// The name's token: at the start of the line or after white space, the name as it is, then @, white space, | or
	// the end; each such place tried in turn, the first that reads as wanted taken (one inside a signer's quotes
	// wouldn't)
	for from := 0; from < len(raw); {
		j := strings.Index(raw[from:], before[i].Name)
		if j < 0 {
			break
		}
		start := from + j
		from = start + 1
		if start > 0 && !isSpace(lastRune(raw[:start])) && !(at == 0 && strings.Trim(raw[:start], "\ufeff") == "") {
			continue // not after white space, nor after the BOM the list may start with
		}
		end := start + len(before[i].Name)
		if end < len(raw) && raw[end] == '@' {
			for end < len(raw) && raw[end] != '|' && !isSpace(firstRune(raw[end:])) {
				end++
			}
		} else if end < len(raw) && raw[end] != '|' && !isSpace(firstRune(raw[end:])) {
			continue
		}
		edited := slices.Clone(lines)
		edited[at] = raw[:start] + before[i].Name + "@" + v + raw[end:]
		out := strings.Join(edited, "")
		if after, err := Parse(out); err == nil && same(after, want) {
			return out, nil
		}
	}
	return "", ErrNoEdit
}

// same says whether two lists read the same, line for line.
func same(a, b []Package) bool {
	return slices.EqualFunc(a, b, func(x, y Package) bool {
		return x.Name == y.Name && x.Line == y.Line && x.Pinned == y.Pinned && spec(x) == spec(y)
	})
}

// Line is the line of the list that names a package, without its line end ("" when none names it).
func Line(text, name string) string {
	got, err := Parse(text)
	if err != nil {
		return ""
	}
	i := slices.IndexFunc(got, func(p Package) bool { return strings.EqualFold(p.Name, name) })
	if i < 0 {
		return ""
	}
	return strings.TrimLeft(strings.TrimRight(strings.SplitAfter(text, "\n")[got[i].Line-1], "\r\n"), "\ufeff")
}

// ValidVersion says whether a version is one a list's line may pin (as the payload reads it).
func ValidVersion(v string) bool { return version.MatchString(v) }
