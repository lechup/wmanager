package console

import (
	"bufio"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var verbRe = regexp.MustCompile(`%[sdvq]`)

// Every language has every message, with the same verbs in the same order.
func TestLanguages(t *testing.T) {
	en := catalogs["en"]
	for _, l := range Languages {
		c := catalogs[l]
		if c == nil {
			t.Errorf("no lang/%s.json", l)
			continue
		}
		for k, msg := range en {
			got, ok := c[k]
			if !ok {
				t.Errorf("%s: no %s", l, k)
				continue
			}
			if !slices.Equal(verbRe.FindAllString(got, -1), verbRe.FindAllString(msg, -1)) {
				t.Errorf("%s: %s has other verbs than English's: %q", l, k, got)
			}
		}
		for k := range c {
			if _, ok := en[k]; !ok {
				t.Errorf("%s: %s isn't English's", l, k)
			}
		}
	}
}

func TestLanguage(t *testing.T) {
	t.Setenv("WMANAGER_LANG", "")
	t.Setenv("LC_ALL", "pl_PL.UTF-8")
	if l := Language(""); runtime.GOOS != "windows" && l != "pl" { // Windows': its display language
		t.Errorf("from the locale: %s", l)
	}
	if l := Language("de-DE"); l != "de" {
		t.Errorf("from the flag: %s", l)
	}
	t.Setenv("WMANAGER_LANG", "cs")
	if l := Language(""); l != "cs" {
		t.Errorf("from WMANAGER_LANG: %s", l)
	}
	t.Setenv("WMANAGER_LANG", "xx")
	t.Setenv("LC_ALL", "ja_JP")
	if l := Language(""); runtime.GOOS != "windows" && l != "en" {
		t.Errorf("no language of wmanager's: %s", l)
	}
}

func TestAsk(t *testing.T) {
	var out strings.Builder
	c := &Console{In: bufio.NewReader(strings.NewReader("  wm.example.com \ntak\nlast")), Out: &out, Lang: "pl"}
	if a, err := c.Ask("ask.server"); err != nil || a != "wm.example.com" {
		t.Fatalf("%q %v", a, err)
	}
	if ok, err := c.Confirm("uninstall.confirm", "tak"); err != nil || !ok {
		t.Fatalf("the word for yes: %v %v", ok, err)
	}
	es := &Console{In: bufio.NewReader(strings.NewReader("si\n")), Out: &out, Lang: "es"}
	if ok, _ := es.Confirm("uninstall.confirm", "sí"); !ok {
		t.Fatal("sí typed as si")
	}
	if a, err := c.Ask("ask.token"); err != nil || a != "last" {
		t.Fatalf("a last line without its end: %q %v", a, err)
	}
	if _, err := c.Ask("ask.token"); err != ErrNoAnswer {
		t.Fatalf("no more input: %v", err)
	}
	if !strings.Contains(out.String(), "Adres serwera") {
		t.Errorf("not in Polish: %s", out.String())
	}
}
