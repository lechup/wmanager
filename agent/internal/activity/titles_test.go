package activity

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const (
	edgeExe    = `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
	chromeExe  = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	firefoxExe = `C:\Program Files\Mozilla Firefox\firefox.exe`
	zw         = "\u200b" // the zero-width space inside Edge's "Microsoft Edge"
)

func TestPageOf(t *testing.T) {
	ff := "308046B0AF4A39CB"
	for _, c := range []struct {
		name     string
		w        Window
		chrome   bool
		profiles []string
		want     Page
	}{
		// Trial 54's windows, Edge 152 in Polish
		{"edge, two more tabs, its profile", Window{edgeExe, "Example Domain i jeszcze 2 strony — Profil 1 — Microsoft" + zw + " Edge", "MSEdge"}, false, []string{"Profil 1"}, Page{Title: "Example Domain"}},
		{"edge, the profile's name not known", Window{edgeExe, "Example Domain i jeszcze 2 strony — Profil 1 — Microsoft" + zw + " Edge", "MSEdge"}, false, nil, Page{Title: "Example Domain"}},
		{"edge, one tab", Window{edgeExe, "Example Domain — Profil 1 — Microsoft" + zw + " Edge", "MSEdge"}, false, []string{"Profil 1"}, Page{Title: "Example Domain"}},
		{"edge InPrivate", Window{edgeExe, "Example Domain — [InPrivate] — Microsoft" + zw + " Edge", "MSEdge"}, false, nil, Page{}},
		{"edge's site as an app", Window{edgeExe, "Example Domain", "MSEdge.example.net_/"}, false, nil, Page{App: "example.net"}},
		{"edge's bubble, no ID", Window{edgeExe, "Przetłumacz stronę z rosyjskiego?", ""}, false, nil, Page{}},
		{"firefox", Window{firefoxExe, "Example Domain — Mozilla Firefox", ff}, false, nil, Page{Title: "Example Domain"}},
		{"firefox private", Window{firefoxExe, "Example Domain — Mozilla Firefox — tryb prywatny", ff + ";PrivateBrowsingAUMID"}, false, nil, Page{}},
		{"chrome, Incognito not turned off", Window{chromeExe, "Example Domain - Google Chrome", "Chrome"}, false, nil, Page{}},
		{"chrome, Incognito turned off", Window{chromeExe, "Example Domain - Google Chrome", "Chrome"}, true, nil, Page{Title: "Example Domain"}},
		{"chrome's window of no page", Window{chromeExe, "Google Chrome", "Chrome"}, true, nil, Page{}},
		{"chrome's site as an app, a path", Window{chromeExe, "example.net_/", "Chrome.mail.example.net_/mail/u/0"}, false, nil, Page{App: "mail.example.net"}},
		// Edge 159's texts in other languages
		{"edge in English", Window{edgeExe, "Pricing and 3 more pages - Work - Microsoft" + zw + " Edge", "MSEdge"}, false, []string{"Work"}, Page{Title: "Pricing"}},
		{"edge in English, one more", Window{edgeExe, "Pricing and 1 more page - Personal - Microsoft" + zw + " Edge", "MSEdge"}, false, nil, Page{Title: "Pricing"}},
		{"edge in German", Window{edgeExe, "Preise und 4 weitere Seiten - Arbeit – Microsoft" + zw + " Edge", "MSEdge"}, false, nil, Page{Title: "Preise"}},
		{"edge in Spanish", Window{edgeExe, "Precios y 2 páginas más - Personal: Microsoft" + zw + " Edge", "MSEdge"}, false, nil, Page{Title: "Precios"}},
		{"edge in Russian", Window{edgeExe, "Цены и еще 5 страниц — Личный: Microsoft" + zw + " Edge", "MSEdge"}, false, nil, Page{Title: "Цены"}},
		{"edge in Lithuanian", Window{edgeExe, "Kainos ir dar 2 psl. - Asmeninis – „Microsoft" + zw + " Edge“", "MSEdge"}, false, nil, Page{Title: "Kainos"}},
		{"edge in Polish, many", Window{edgeExe, "Cennik i dodatkowe strony: 12 — Profil 1 — Microsoft" + zw + " Edge", "MSEdge"}, false, nil, Page{Title: "Cennik"}},
		{"edge's guest window in Czech", Window{edgeExe, "Ceník – [host] – Microsoft" + zw + " Edge", "MSEdge"}, false, nil, Page{}},
		{"edge, a mark no language has", Window{edgeExe, "Ceník - [Kiosk] - Microsoft" + zw + " Edge", "MSEdge"}, false, nil, Page{}},
		{"edge, a title it didn't build", Window{edgeExe, "Pobieranie", "MSEdge"}, false, nil, Page{}},
		{"edge beta, not tried", Window{edgeExe, "Pricing - Microsoft" + zw + " Edge Beta", "MSEdgeBeta"}, false, nil, Page{}},
		{"another program", Window{`C:\Windows\notepad.exe`, "list.txt - Notepad", "Microsoft.WindowsNotepad"}, true, nil, Page{}},
		{"a long title", Window{firefoxExe, strings.Repeat("ż", 300) + " — Mozilla Firefox", ff}, false, nil, Page{Title: strings.Repeat("ż", MaxTitle)}},
		{"control characters", Window{firefoxExe, "a\tb\x00c — Mozilla Firefox", ff}, false, nil, Page{Title: "abc"}},
		// Titles the browser didn't build: left out (the review of #300)
		{"firefox private, its own ID", Window{firefoxExe, "Example — Mozilla Firefox Private Browsing", ff}, false, nil, Page{}},
		{"tor browser", Window{firefoxExe, "Secret — Tor Browser", ff}, false, nil, Page{}},
		{"firefox's devtools", Window{firefoxExe, "Developer Tools — Example — https://example.net/a?token=1", ff}, false, nil, Page{}},
		{"chrome's devtools", Window{chromeExe, "DevTools - example.net/a?token=1", "Chrome"}, true, nil, Page{}},
		{"firefox alone", Window{firefoxExe, "Mozilla Firefox", ff}, false, nil, Page{}},
		// An address as a title
		{"chrome, a page without a title", Window{chromeExe, "example.net/a?token=1 - Google Chrome", "Chrome"}, true, nil, Page{}},
		{"edge, a pdf", Window{edgeExe, "https://example.net/r.pdf — Profil 1 — Microsoft" + zw + " Edge", "MSEdge"}, false, []string{"Profil 1"}, Page{}},
		{"firefox, a host and port", Window{firefoxExe, "localhost:8080/admin — Mozilla Firefox", ff}, false, nil, Page{}},
		{"firefox, a local file", Window{firefoxExe, `C:\Users\jan\umowa.pdf — Mozilla Firefox`, ff}, false, nil, Page{}},
		{"a title with a dot kept", Window{firefoxExe, "Go 1.27 is released — Mozilla Firefox", ff}, false, nil, Page{Title: "Go 1.27 is released"}},
		// The browser's ID with more after it: only a site as an app's form
		{"edge's second profile", Window{edgeExe, "Pricing - Microsoft" + zw + " Edge", "MSEdge.UserData.Profile1"}, false, nil, Page{}},
		{"chrome's second profile", Window{chromeExe, "Pricing - Google Chrome", "Chrome.UserData.Profile1"}, true, nil, Page{}},
		{"an installed web app", Window{edgeExe, "Outlook", "MSEdge._crx_abcdefghijklmnop"}, false, nil, Page{}},
		{"an app's path in its name", Window{edgeExe, "x", "MSEdge.example.net__secret_path"}, false, nil, Page{}},
		{"an app's address with a user", Window{edgeExe, "x", "MSEdge.user:pw@example.net_/"}, false, nil, Page{}},
		{"an app with a port", Window{chromeExe, "x", "Chrome.intranet.example:8443_/"}, false, nil, Page{App: "intranet.example:8443"}},
		// The count's words: a page's own "and 3 more people" kept
		{"edge, a page's own count", Window{edgeExe, "Kowalski i jeszcze 3 osoby - Facebook i jeszcze 2 strona — Profil 1 — Microsoft" + zw + " Edge", "MSEdge"}, false, []string{"Profil 1"}, Page{Title: "Kowalski i jeszcze 3 osoby - Facebook"}},
		{"edge, a page's own count, one tab", Window{edgeExe, "Kowalski i jeszcze 3 osoby - Facebook — Profil 1 — Microsoft" + zw + " Edge", "MSEdge"}, false, []string{"Profil 1"}, Page{Title: "Kowalski i jeszcze 3 osoby - Facebook"}},
		{"edge in English, a page's own count", Window{edgeExe, "Top 10 and 5 more things - Personal - Microsoft" + zw + " Edge", "MSEdge"}, false, []string{"Personal"}, Page{Title: "Top 10 and 5 more things"}},
		// The re-review of #300: a space alone isn't the browser's separator; other forms of an address
		{"firefox private in French, its normal ID", Window{firefoxExe, "Exemple — Navigation privée de Mozilla Firefox", ff}, false, nil, Page{}},
		{"firefox private in Spanish, its normal ID", Window{firefoxExe, "Ejemplo — Navegación privada de Mozilla Firefox", ff}, false, nil, Page{}},
		{"chrome's welcome", Window{chromeExe, "Welcome to Google Chrome", "Chrome"}, true, nil, Page{}},
		{"an IP address", Window{chromeExe, "192.168.1.1/admin?pw=x - Google Chrome", "Chrome"}, true, nil, Page{}},
		{"a host without a dot", Window{chromeExe, "intranet/wiki/Secret?id=5 - Google Chrome", "Chrome"}, true, nil, Page{}},
		{"a host in Cyrillic", Window{chromeExe, "пример.рф/путь?k=1 - Google Chrome", "Chrome"}, true, nil, Page{}},
		{"an IPv6 host", Window{chromeExe, "[::1]/a - Google Chrome", "Chrome"}, true, nil, Page{}},
		{"a data address", Window{chromeExe, "data:text/html,secret - Google Chrome", "Chrome"}, true, nil, Page{}},
		{"about:blank", Window{firefoxExe, "about:blank — Mozilla Firefox", ff}, false, nil, Page{}},
		{"edge, an address, a profile not known", Window{edgeExe, "example.net/a?token=1 - Profil 9 - Microsoft" + zw + " Edge", "MSEdge"}, false, []string{"Profil 1", "Work"}, Page{}},
		{"edge, a title, a profile not known", Window{edgeExe, "Pricing - Profil 9 - Microsoft" + zw + " Edge", "MSEdge"}, false, []string{"Profil 1"}, Page{Title: "Pricing - Profil 9"}},
		// Digits of another script: Persian's
		{"edge in Persian", Window{edgeExe, "قیمت و ۷ صفحه دیگر - Work - Microsoft" + zw + " Edge", "MSEdge"}, false, nil, Page{Title: "قیمت"}},
	} {
		if got := PageOf(c.w, c.chrome, c.profiles); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// Every language Edge has gives its texts to the rules: its suffix, its profile's separator, its marks and each of
// its plural forms with a number
func TestEdgeTitlesEveryLanguage(t *testing.T) {
	if len(edgeTitles.suffixes) < 5 || len(edgeTitles.joins) < 3 || len(edgeTitles.marks) < 40 || len(edgeTitles.more) < 80 {
		t.Fatalf("edge-titles.json gave %d suffixes, %d separators, %d marks, %d forms", len(edgeTitles.suffixes),
			len(edgeTitles.joins), len(edgeTitles.marks), len(edgeTitles.more))
	}
	var f struct {
		Locales map[string]struct{ Join, Edge, InPrivate, Guest, More string }
	}
	if err := json.Unmarshal(edgeTitlesJSON, &f); err != nil {
		t.Fatal(err)
	}
	for loc, l := range f.Locales {
		suffix := strings.TrimPrefix(l.Edge, "$1")
		join := strings.TrimSuffix(strings.TrimPrefix(l.Join, "$1"), "$2")
		for _, form := range pluralForms(l.More) {
			more := strings.Replace(strings.Replace(form, "{0}", "Pricing", 1), "#", "7", 1)
			title := more + join + "Profile 2" + suffix
			if got := PageOf(Window{edgeExe, title, "MSEdge"}, false, nil); got.Title != "Pricing" {
				t.Errorf("%s: %q gave %q", loc, title, got.Title)
			}
		}
		for _, mark := range []string{l.InPrivate, l.Guest} {
			title := strings.Replace(mark, "$1", "Pricing", 1) + suffix
			if got := PageOf(Window{edgeExe, title, "MSEdge"}, false, nil); got != (Page{}) {
				t.Errorf("%s: the private %q gave %+v", loc, title, got)
			}
			// each mark in the list itself, not only by the square brackets' rule
			m := strings.ReplaceAll(strings.TrimPrefix(mark, "$1"), zw, "")
			if !slices.Contains(edgeTitles.marks, m) {
				t.Errorf("%s: the mark %q not in the list", loc, m)
			}
		}
	}
}

func TestPluralForms(t *testing.T) {
	got := pluralForms("{1, plural,\n =1 {{0} and 1 more page}\n other {{0} and # more pages}}")
	if len(got) != 2 || got[0] != "{0} and 1 more page" || got[1] != "{0} and # more pages" {
		t.Errorf("%q", got)
	}
	if pluralForms("no plural") != nil {
		t.Error("a text without a plural gave forms")
	}
}

func TestIsBrowser(t *testing.T) {
	for p, want := range map[string]bool{edgeExe: true, `C:\X\CHROME.EXE`: true, firefoxExe: true,
		`C:\Windows\explorer.exe`: false, "": false} {
		if IsBrowser(p) != want {
			t.Errorf("%q: %v", p, !want)
		}
	}
}
