package pkglist

import (
	"encoding/json/v2"
	"errors"
	"os"
	"reflect"
	"testing"
)

// The cases today's payload is tested against too (tests/PackageLists.Tests.ps1).
type fixtures struct {
	About string `json:"about"`
	Parse []struct {
		Name     string    `json:"name"`
		Text     string    `json:"text"`
		Packages []Package `json:"packages"`
		Error    *struct {
			Kind  string `json:"kind"`
			Line  int    `json:"line"`
			Value string `json:"value"` // when given
		} `json:"error"`
	} `json:"parse"`
	Merge []struct {
		Name  string `json:"name"`
		Lists []struct {
			Label string `json:"label"`
			Group bool   `json:"group"`
			Text  string `json:"text"`
		} `json:"lists"`
		Packages []Package `json:"packages"`
		Notes    []struct {
			Package  string `json:"package"`
			From     string `json:"from"`
			By       string `json:"by"`
			Conflict bool   `json:"conflict"`
		} `json:"notes"`
	} `json:"merge"`
}

func load(t *testing.T) fixtures {
	t.Helper()
	raw, err := os.ReadFile("../../tests/fixtures/package-lists.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixtures
	if err := json.Unmarshal(raw, &f, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	return f
}

// filled is a package as the fixtures leave it out: no arguments as none.
func filled(ps []Package) []Package {
	out := make([]Package, len(ps))
	for i, p := range ps {
		if p.Args == nil {
			p.Args = []string{}
		}
		out[i] = p
	}
	return out
}

func TestParse(t *testing.T) {
	f := load(t)
	if len(f.Parse) < 20 {
		t.Fatalf("only %d cases", len(f.Parse))
	}
	for _, c := range f.Parse {
		t.Run(c.Name, func(t *testing.T) {
			got, err := Parse(c.Text)
			if c.Error != nil {
				var e *Error
				if !errors.As(err, &e) || e.Kind != c.Error.Kind || e.Line != c.Error.Line ||
					c.Error.Value != "" && e.Value != c.Error.Value {
					t.Fatalf("want %s in line %d, got %v (%+v)", c.Error.Kind, c.Error.Line, err, got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if want := filled(c.Packages); !reflect.DeepEqual(got, want) {
				t.Fatalf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestMerge(t *testing.T) {
	for _, c := range load(t).Merge {
		t.Run(c.Name, func(t *testing.T) {
			var lists []List
			for _, l := range c.Lists {
				ps, err := Parse(l.Text)
				if err != nil {
					t.Fatal(err)
				}
				lists = append(lists, List{Label: l.Label, Group: l.Group, Packages: ps})
			}
			got, notes := Merge(lists)
			if want := filled(c.Packages); !reflect.DeepEqual(got, want) {
				t.Fatalf("got  %+v\nwant %+v", got, want)
			}
			if len(notes) != len(c.Notes) {
				t.Fatalf("notes %+v, want %+v", notes, c.Notes)
			}
			for i, n := range c.Notes {
				if want := (Note{Package: n.Package, From: n.From, By: n.By, Conflict: n.Conflict}); notes[i] != want {
					t.Fatalf("note %d: %+v, want %+v", i, notes[i], want)
				}
			}
		})
	}
}

// Text that isn't UTF-8 is refused, at its line: the payload would read it otherwise (JSON can't hold it).
func TestNotUTF8(t *testing.T) {
	var e *Error
	if _, err := Parse("vlc\n7zip | \xff"); !errors.As(err, &e) || e.Kind != "bad_text" || e.Line != 2 {
		t.Fatal(err)
	}
}

func TestErrorsRead(t *testing.T) {
	_, err := Parse("vlc\nVLC")
	if err == nil || err.Error() != `line 2: package "VLC" appears a second time (first in line 1)` {
		t.Fatal(err)
	}
}
