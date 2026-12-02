package library

import (
	"slices"
	"strings"
	"testing"

	"github.com/lechup/wmanager/internal/pkglist"
)

// Each package of the catalog: a line the payload reads, naming its own id once, of a kind there is; ids each once;
// the kinds in their order, by name within each; the requirement's packages there.
func TestPackages(t *testing.T) {
	seen := map[string]bool{}
	last, lastName := -1, ""
	for _, p := range Packages() {
		got, err := pkglist.Parse(p.Line + "\n")
		if err != nil || len(got) != 1 || got[0].Name != p.ID {
			t.Errorf("%s: %+v %v", p.ID, got, err)
		}
		if seen[strings.ToLower(p.ID)] {
			t.Errorf("%s twice", p.ID)
		}
		seen[strings.ToLower(p.ID)] = true
		k := slices.Index(Kinds, p.Kind)
		if k < 0 || k < last {
			t.Errorf("%s: kind %q out of order", p.ID, p.Kind)
		}
		if k == last && strings.ToLower(p.Name) < strings.ToLower(lastName) {
			t.Errorf("%s: not by name within its kind", p.ID)
		}
		last, lastName = k, p.Name
		if p.Name == "" {
			t.Errorf("%s has no name", p.ID)
		}
	}
	for _, want := range []string{"googlechrome", "libreoffice-fresh", "adobereader", "7zip", "vlc", "rustdesk", "notepadplusplus"} {
		if _, ok := PackageOf(want); !ok {
			t.Errorf("the requirement's %s missing", want)
		}
	}
	if _, ok := PackageOf("nothing"); ok {
		t.Error("a package not in the catalog")
	}
}
