package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The lists read: names cleaned, private ones and the IEEE's own blocks left out, a list that isn't one refused; the
// file written in order, MA-L's first.
func TestRun(t *testing.T) {
	dir := t.TempDir()
	defer func(l map[string]int) { leastEntries = l }(leastEntries)
	leastEntries = map[string]int{"MA-L": 3, "MA-M": 1, "MA-S": 1}
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("oui.csv", "Registry,Assignment,Organization Name,Organization Address\n"+
		"MA-L,008077,\"Brother  industries,\nLTD.\",\"Nagoya JP\"\n"+
		"MA-L,70b3d5,IEEE Registration Authority,445 Hoes Lane\n"+
		"MA-L,000000,XEROX CORPORATION,M/S 105-50C\n"+
		"MA-L,0050C2,Private,\n"+
		"MA-L,00163E,\"Xen\x07source, Inc."+strings.Repeat("x", 120)+"\",\n")
	write("mam.csv", "Registry,Assignment,Organization Name,Organization Address\nMA-M,0055DA0,\"Shinko Technos co.,ltd.\",JP\n")
	write("oui36.csv", "Registry,Assignment,Organization Name,Organization Address\nMA-S,70B3D5001,SOREDI touch systems GmbH,DE\n")
	out := filepath.Join(dir, "oui.txt")
	if err := run(dir, out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	want := []string{"000000\tXEROX CORPORATION", "00163E\tXen source, Inc." + strings.Repeat("x", MaxName-len("Xen source, Inc.")),
		"008077\tBrother industries, LTD.", "0055DA0\tShinko Technos co.,ltd.",
		"70B3D5001\tSOREDI touch systems GmbH"}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("written:\n%s", strings.Join(lines, "\n"))
	}

	// Another list's line, a prefix that isn't one, too few, not a list: refused, the file kept
	for name, bad := range map[string]string{
		"another":  "Registry,Assignment,Organization Name,Organization Address\nMA-L,0055DA0,Shinko,JP\n",
		"a prefix": "Registry,Assignment,Organization Name,Organization Address\nMA-M,0055DZ0,Shinko,JP\n",
		"too few":  "Registry,Assignment,Organization Name,Organization Address\n",
		"no list":  "<html>Forbidden</html>\n",
	} {
		write("mam.csv", bad)
		if err := run(dir, out); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	if after, _ := os.ReadFile(out); string(after) != string(b) {
		t.Fatal("the file changed")
	}
}
