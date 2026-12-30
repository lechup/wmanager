package activity

import (
	_ "embed"
	"encoding/json"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The browsers' page titles (docs/v1.5.md, "The browsers' page titles", trial 54): for Edge, Chrome and Firefox only,
// the foreground window's title with the browser's own suffix taken off, at most 200 characters, never an address.
// A private window is left out, and so is any window not told to be a normal one: the rule fails closed.

// MaxTitle is the longest page title kept, in characters.
const MaxTitle = 200

// The browsers whose page titles are gathered, by their program's file name
const (
	Edge    = "msedge.exe"
	Chrome  = "chrome.exe"
	Firefox = "firefox.exe"
)

// Window is what the helper reads of the foreground window of a browser.
type Window struct {
	Program string // its process's file, its path
	Title   string // its title
	AppID   string // its AppUserModel ID, from the window's property store ("" none)
}

// Page is what a browser's window gives: its page title, or the name of a site opened as an app (its title left
// out); both empty when the window is left out (a private one, one not told to be normal) or isn't a browser's.
type Page struct {
	Title string
	App   string
}

// IsBrowser says whether a program's file is one of the browsers whose page titles are gathered.
func IsBrowser(program string) bool {
	switch strings.ToLower(baseName(program)) {
	case Edge, Chrome, Firefox:
		return true
	}
	return false
}

// PageOf gives the page of a browser's window. chromeTitles is whether Chrome's are gathered at all: only where the
// company turned Chrome's Incognito off by its policy, as nothing tells an Incognito window (decided 2026-12-24).
// edgeProfiles are the names of Edge's profiles of the session's account, as Edge puts the profile's name in its
// titles.
func PageOf(w Window, chromeTitles bool, edgeProfiles []string) Page {
	id := w.AppID
	if id == "" || strings.ContainsFunc(id, unicode.IsControl) { // a bubble, a dialog: not a page's window
		return Page{}
	}
	switch strings.ToLower(baseName(w.Program)) {
	case Edge:
		if app, ok := siteApp(id, "MSEdge"); ok {
			return Page{App: app}
		}
		if !strings.EqualFold(id, "MSEdge") { // another channel's, an installed web app's: not tried
			return Page{}
		}
		return Page{Title: edgeTitle(w.Title, edgeProfiles)}
	case Chrome:
		if app, ok := siteApp(id, "Chrome"); ok {
			return Page{App: app}
		}
		if !chromeTitles || !strings.EqualFold(id, "Chrome") {
			return Page{}
		}
		return Page{Title: clean(cutProduct(w.Title, "Google Chrome"))}
	case Firefox:
		// Its ID is its installation's; a private window's has ";PrivateBrowsingAUMID" added, so any ID with a
		// part added is left out
		if strings.Contains(id, ";") {
			return Page{}
		}
		return Page{Title: clean(cutProduct(w.Title, "Mozilla Firefox"))}
	}
	return Page{}
}

// siteApp tells a site opened as an app (--app=<address>) by its AppUserModel ID, the browser's, a dot and the
// address: its name is the address's host alone (MSEdge.example.net_/ is example.net).
func siteApp(id, browser string) (string, bool) {
	prefix, rest, ok := strings.Cut(id, ".")
	if !ok || !strings.EqualFold(prefix, browser) || rest == "" {
		return "", false
	}
	host := rest
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	host = strings.TrimSuffix(host, "_")
	if host == "" || strings.ContainsFunc(host, func(r rune) bool { return r <= ' ' || r == ';' }) {
		return "", true // an app, its name not told: counted under the browser alone
	}
	return truncate(strings.ToLower(host), MaxTitle), true
}

// The separators the browsers put before their names, in each language (a hyphen, an en dash, an em dash, a colon)
var productSep = regexp.MustCompile(`\s*(?:[-–—:]|\s)\s*$`)

// cutProduct takes "<sep><product>" off a title's end; a title that is the product's name alone has no page.
func cutProduct(title, product string) string {
	t := strings.TrimSpace(strings.ReplaceAll(title, "\u200b", ""))
	if strings.EqualFold(t, product) {
		return ""
	}
	cut, ok := strings.CutSuffix(t, product)
	if !ok {
		return t
	}
	if loc := productSep.FindStringIndex(cut); loc != nil && loc[0] < len(cut) {
		return cut[:loc[0]]
	}
	return t
}

// clean makes a title fit to keep: control characters out, spaces trimmed, at most MaxTitle characters.
func clean(t string) string {
	t = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u200b' || r == utf8.RuneError {
			return -1
		}
		return r
	}, t)
	return truncate(strings.TrimSpace(t), MaxTitle)
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return strings.TrimSpace(string([]rune(s)[:n]))
}

// baseName is a Windows path's file name, on any system the tests run on.
func baseName(path string) string {
	return filepath.Base(strings.ReplaceAll(path, `\`, "/"))
}

// Edge's titles, from the texts of its languages (edge-titles.json, written by tools/edgetitles): "<page>[<and N
// more pages>]<join><profile><edge suffix>", or with a private mark in the profile's place. Whatever Edge's
// language, the texts of all of them are tried: their parts are long enough not to match another language's title.

//go:embed edge-titles.json
var edgeTitlesJSON []byte

type edgeTexts struct {
	suffixes []string         // "<sep>Microsoft Edge", the zero-width space taken out, longest first
	joins    []string         // the separators before the profile's name
	marks    []string         // the private and guest marks' "<sep>[...]", longest first
	more     []*regexp.Regexp // "<page> and N more pages" in each plural form, the page the first group
}

var edgeTitles = loadEdgeTitles()

func loadEdgeTitles() edgeTexts {
	var f struct {
		Locales map[string]struct {
			Join, Edge, InPrivate, Guest, More string
		} `json:"locales"`
	}
	if err := json.Unmarshal(edgeTitlesJSON, &f); err != nil {
		panic("activity: edge-titles.json: " + err.Error())
	}
	var e edgeTexts
	seen := map[string]bool{}
	add := func(list *[]string, s string) {
		s = strings.ReplaceAll(s, "\u200b", "")
		if s != "" && !seen[s] {
			seen[s] = true
			*list = append(*list, s)
		}
	}
	forms := map[string]bool{}
	for _, l := range f.Locales {
		add(&e.suffixes, strings.TrimPrefix(l.Edge, "$1"))
		add(&e.joins, strings.TrimSuffix(strings.TrimPrefix(l.Join, "$1"), "$2"))
		add(&e.marks, strings.TrimPrefix(l.InPrivate, "$1"))
		add(&e.marks, strings.TrimPrefix(l.Guest, "$1"))
		for _, form := range pluralForms(l.More) {
			forms[form] = true
		}
	}
	longestFirst := func(a, b string) int { return len(b) - len(a) }
	slices.SortFunc(e.suffixes, longestFirst)
	slices.SortFunc(e.marks, longestFirst)
	// After the count, the profile's part may follow: "<join><profile>", whatever the profile's name
	joins := make([]string, len(e.joins))
	for i, j := range e.joins {
		joins[i] = regexp.QuoteMeta(j)
	}
	profile := `(?:(?:` + strings.Join(joins, "|") + `).*)?`
	for _, form := range slices.Sorted(maps.Keys(forms)) {
		if re := moreRegexp(form, profile); re != nil {
			e.more = append(e.more, re)
		}
	}
	return e
}

// pluralForms gives the texts of an ICU plural's forms ("{1, plural, =1 {{0} and 1 more page} other {{0} and # more
// pages}}" gives "{0} and 1 more page" and "{0} and # more pages").
func pluralForms(icu string) []string {
	i := strings.Index(icu, "plural,")
	if i < 0 {
		return nil
	}
	var forms []string
	s := icu[i+len("plural,"):]
	for {
		open := strings.IndexByte(s, '{')
		if open < 0 {
			return forms
		}
		depth, end := 0, -1
		for j := open; j < len(s); j++ {
			switch s[j] {
			case '{':
				depth++
			case '}':
				depth--
			}
			if depth == 0 {
				end = j
				break
			}
		}
		if end < 0 {
			return forms
		}
		forms = append(forms, s[open+1:end])
		s = s[end+1:]
	}
}

// moreRegexp makes a plural form ("{0} i jeszcze # strona") a pattern of a title, its page the first group: the
// count any number, the form's last word any one (Edge's translations change it between versions: trial 54 saw "i
// jeszcze 2 strony" where Edge 159 has "strona"), and after it the profile's part (profile, a pattern).
func moreRegexp(form, profile string) *regexp.Regexp {
	before, after, ok := strings.Cut(form, "{0}")
	if !ok || before != "" || strings.Contains(after, "{") {
		return nil // every language has the page first; a form that doesn't is left out
	}
	at := regexp.MustCompile(`#|\d+`).FindStringIndex(after)
	if at == nil { // one more page in words ("and one more page"): the form as it is
		if strings.TrimSpace(after) == "" {
			return nil
		}
		return regexp.MustCompile(`^(.+?)` + regexp.QuoteMeta(after) + profile + `$`)
	}
	pre, post := after[:at[0]], after[at[1]:]
	if strings.TrimSpace(pre) == "" && strings.TrimSpace(post) == "" {
		return nil // a bare number: too easily a page's own
	}
	p := regexp.QuoteMeta(pre) + `\d+`
	if post != "" {
		words := strings.Fields(post)
		lead := post[:len(post)-len(strings.TrimLeft(post, " \u00a0"))]
		if len(words) > 1 {
			p += regexp.QuoteMeta(lead+strings.Join(words[:len(words)-1], " ")) + `[\s\x{00a0}\x{202f}]+\S+`
		} else {
			p += regexp.QuoteMeta(lead) + `\S+`
		}
	}
	re, err := regexp.Compile(`^(.+?)` + p + profile + `$`)
	if err != nil {
		return nil
	}
	return re
}

// edgeTitle is an Edge window's page title: its suffix off, a private or guest window left out ("").
func edgeTitle(title string, profiles []string) string {
	t := strings.TrimSpace(strings.ReplaceAll(title, "\u200b", ""))
	cut := false
	for _, s := range edgeTitles.suffixes {
		if rest, ok := strings.CutSuffix(t, s); ok {
			t, cut = rest, true
			break
		}
	}
	if !cut { // not a title Edge built: left out
		return ""
	}
	for _, m := range edgeTitles.marks {
		if strings.HasSuffix(t, m) {
			return ""
		}
	}
	if strings.HasSuffix(t, "]") { // a mark in square brackets no language listed has: left out
		return ""
	}
	for _, re := range edgeTitles.more { // the count of the other tabs, and the profile after it
		if m := re.FindStringSubmatch(t); m != nil {
			return clean(m[1])
		}
	}
profiles: // one tab: the profile's name alone, when it is one of the account's profiles
	for _, p := range profiles {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		for _, j := range edgeTitles.joins {
			if rest, ok := strings.CutSuffix(t, j+p); ok && rest != "" {
				t = rest
				break profiles
			}
		}
	}
	return clean(t)
}
