package activity

import (
	"encoding/json"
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
