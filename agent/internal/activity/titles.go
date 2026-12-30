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
// A private window is left out, and so is any window not told to be a normal one: the rule fails closed. A title
// the browser didn't build (no suffix of its own: a tool's window, another browser on its engine) is left out too.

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
		if p, ok := browserApp(id, "MSEdge"); ok {
			return p
		}
		if !strings.EqualFold(id, "MSEdge") { // another channel's: not tried
			return Page{}
		}
		return Page{Title: edgeTitle(w.Title, edgeProfiles)}
	case Chrome:
		if p, ok := browserApp(id, "Chrome"); ok {
			return p
		}
		if !chromeTitles || !strings.EqualFold(id, "Chrome") {
			return Page{}
		}
		return Page{Title: cutProduct(w.Title, "Google Chrome")}
	case Firefox:
		// Its ID is its installation's; a private window's has ";PrivateBrowsingAUMID" added, so any ID with a
		// part added is left out
		if strings.Contains(id, ";") {
			return Page{}
		}
		return Page{Title: cutProduct(w.Title, "Mozilla Firefox")}
	}
	return Page{}
}

// The host of a site opened as an app, as Chromium writes it in the ID ("example.net", a port allowed)
var appHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)

// browserApp tells a window whose AppUserModel ID is the browser's with more after a dot: a site opened as an app
// (--app=<address>: the browser's, a dot, the address's host, "_" and its path, MSEdge.example.net_/), counted under
// its host alone; anything else so (another profile's window, an installed web app, not tried) is left out. ok is
// false for an ID that isn't of this kind.
func browserApp(id, browser string) (p Page, ok bool) {
	prefix, rest, found := strings.Cut(id, ".")
	if !found || !strings.EqualFold(prefix, browser) {
		return Page{}, false
	}
	host, _, found := strings.Cut(rest, "_/")
	if host = strings.ToLower(host); !found || !appHost.MatchString(host) || len(host) > MaxTitle {
		return Page{}, true
	}
	return Page{App: host}, true
}

// productSep is the separator a browser puts before its name, in each language (a hyphen, an en dash, an em dash,
// a colon): a space alone isn't one ("Navigation privée de Mozilla Firefox" isn't a page's title)
var productSep = regexp.MustCompile(`\s*[-–—:]\s*$`)

// cutProduct takes "<sep><product>" off a title's end; a title without it the browser didn't build, and a title
// that is the product's name alone has no page: both give "".
func cutProduct(title, product string) string {
	t := strings.TrimSpace(strings.ReplaceAll(title, "\u200b", ""))
	cut, ok := strings.CutSuffix(t, product)
	if !ok {
		return ""
	}
	loc := productSep.FindStringIndex(cut)
	if loc == nil {
		return ""
	}
	return clean(cut[:loc[0]])
}

// An address as a page's title: a page without a title of its own (a PDF, an image, a page loading) shows its
// address; and a local file's path. A word with a slash in it is taken for one, as a host without a dot is
// (intranet/wiki), so a one-word title such as "TCP/IP" is left out too: the rule fails closed.
var (
	addressScheme = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://`)
	addressOpaque = regexp.MustCompile(`(?i)^(?:data|blob|javascript|view-source|about|file|mailto|tel|ftp|chrome|edge|` +
		`chrome-extension|moz-extension|extension):`)
	addressBare = regexp.MustCompile(`^(?:www\.)?[^\s/]+\.\p{L}{2,}(?::\d+)?(?:[/?#]\S*)?$`)
	addressIP   = regexp.MustCompile(`^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]*\])(?::\d+)?(?:[/?#]\S*)?$`)
	addressHost = regexp.MustCompile(`^[^\s/]+:\d+(?:[/?#]\S*)?$`)
	addressPath = regexp.MustCompile(`(?i)^(?:[a-z]:[\\/]|\\\\|/)`)
)

func looksLikeAddress(t string) bool {
	if !strings.ContainsFunc(t, unicode.IsSpace) && strings.ContainsRune(t, '/') {
		return true
	}
	return addressScheme.MatchString(t) || addressOpaque.MatchString(t) || addressBare.MatchString(t) ||
		addressIP.MatchString(t) || addressHost.MatchString(t) || addressPath.MatchString(t)
}

// clean makes a title fit to keep: control characters out, spaces trimmed, at most MaxTitle characters; an address
// is left out ("").
func clean(t string) string {
	t = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u200b' || r == utf8.RuneError {
			return -1
		}
		return r
	}, t)
	if t = strings.TrimSpace(t); looksLikeAddress(t) {
		return ""
	}
	return truncate(t, MaxTitle)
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
	suffixes []string // "<sep>Microsoft Edge", the zero-width space taken out, longest first
	joins    []string // the separators before the profile's name
	marks    []string // the private and guest marks' "<sep>[...]", longest first
	// "<page> and N more pages" in each plural form, the page the first group: more at the title's end (the profile
	// already taken off), moreAny with any profile after it (its name not known)
	more, moreAny []*regexp.Regexp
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
	joins := make([]string, len(e.joins))
	for i, j := range e.joins {
		joins[i] = regexp.QuoteMeta(j)
	}
	anyProfile := `(?:(?:` + strings.Join(joins, "|") + `).*)?`
	for _, form := range slices.Sorted(maps.Keys(forms)) {
		if p := morePattern(form); p != "" {
			e.more = append(e.more, regexp.MustCompile(`^(.+?)`+p+`$`))
			e.moreAny = append(e.moreAny, regexp.MustCompile(`^(.+?)`+p+anyProfile+`$`))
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

var formCount = regexp.MustCompile(`#|\p{Nd}+`)

// morePattern makes a plural form ("{0} i jeszcze # strona") the pattern of what follows the page: the count any
// number in any script's digits, and each word after it with its ending free (Edge's translations change an ending
// between versions: trial 54 saw "i jeszcze 2 strony" where Edge 159 has "strona"), its stem kept so a page's own
// "and 3 more people" isn't taken for it. "" for a form that has no page first or nothing but a count.
func morePattern(form string) string {
	before, after, ok := strings.Cut(form, "{0}")
	if !ok || before != "" || strings.Contains(after, "{") || strings.TrimSpace(after) == "" {
		return "" // every language has the page first; a form that doesn't is left out
	}
	at := formCount.FindStringIndex(after)
	if at == nil { // one more page in words ("and one more page"): the form as it is
		return regexp.QuoteMeta(after)
	}
	pre, post := after[:at[0]], after[at[1]:]
	if strings.TrimSpace(pre) == "" && strings.TrimSpace(post) == "" {
		return "" // a bare number: too easily a page's own
	}
	p := regexp.QuoteMeta(pre) + `\p{Nd}+`
	for post != "" {
		space := len(post) - len(strings.TrimLeft(post, " \u00a0\u202f"))
		if space > 0 {
			p += `[\s\x{00a0}\x{202f}]+`
			post = post[space:]
			continue
		}
		word := post
		if i := strings.IndexAny(post, " \u00a0\u202f"); i >= 0 {
			word, post = post[:i], post[i:]
		} else {
			post = ""
		}
		p += wordPattern(word)
	}
	return p
}

// wordPattern is a word with its last two letters free (any up to four in their place): "strona" also matches
// "strony" and "stron", "pages" "page".
func wordPattern(w string) string {
	r := []rune(w)
	if len(r) <= 2 {
		return regexp.QuoteMeta(w)
	}
	return regexp.QuoteMeta(string(r[:len(r)-2])) + `[^\s\x{00a0}\x{202f}]{0,4}`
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
	// The profile's name, one of the account's: taken off, then the count of the other tabs at the end
	for _, p := range profiles {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		for _, j := range edgeTitles.joins {
			if rest, ok := strings.CutSuffix(t, j+p); ok && rest != "" {
				return clean(cutMore(rest, edgeTitles.more))
			}
		}
	}
	// Its name not known: the count of the other tabs with whatever profile after it; an address before any profile's
	// separator is left out, as the profile's part would hide it from clean's rule
	for _, j := range edgeTitles.joins {
		for i := strings.Index(t, j); i > 0; {
			if looksLikeAddress(strings.TrimSpace(t[:i])) {
				return ""
			}
			next := strings.Index(t[i+len(j):], j)
			if next < 0 {
				break
			}
			i += len(j) + next
		}
	}
	return clean(cutMore(t, edgeTitles.moreAny))
}

func cutMore(t string, res []*regexp.Regexp) string {
	for _, re := range res {
		if m := re.FindStringSubmatch(t); m != nil {
			return m[1]
		}
	}
	return t
}
