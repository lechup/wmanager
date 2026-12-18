package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const header = "Registry,Assignment,Organization Name,Organization Address\n"

// The lists read: names cleaned, a prefix in a list twice given both names, private ones, the IEEE's own blocks and
// prefixes of local or group addresses left out, a list that isn't one refused; the file written in order, MA-L's
// first; a list that shrank refused unless forced.
func TestRun(t *testing.T) {
	dir := t.TempDir()
	saved := slices.Clone(lists)
	defer func() { lists = saved }()
	for i := range lists {
		lists[i].least = 1
	}
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("oui.csv", "\uFEFF"+header+
		"MA-L,008077,\"Brother  industries,\nLTD.\",\"Nagoya JP\"\n"+
		"MA-L,70b3d5,IEEE Registration Authority,445 Hoes Lane\n"+
		"MA-L,000000,XEROX CORPORATION,M/S 105-50C\n"+
		"MA-L,080030,ROYAL MELBOURNE INST OF TECH,AU\n"+
		"MA-L,080030,CERN,CH\n"+
		"MA-L,080030,CERN,CH\n"+
		"MA-L,0050C2,Private,\n"+
		"MA-L,02608C,3COM,US\n"+
		"MA-L,AB0000,DEC,US\n"+
		"MA-L,00163E,\"Xen\x07source, Inc.\xff"+strings.Repeat("x", 120)+"\",\n")
	write("mam.csv", header+"MA-M,0055DA0,\"Shinko Technos co.,ltd.\",JP\n")
	write("oui36.csv", header+"MA-S,70B3D5001,SOREDI touch systems GmbH,DE\n")
	write("iab.csv", header+"IAB,0050C2F71,RF Code,US\n")
	out := filepath.Join(dir, "oui.txt")
	if err := run(dir, out, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	xen := "Xen source, Inc.\uFFFD"
	want := []string{"000000\tXEROX CORPORATION", "00163E\t" + xen + strings.Repeat("x", MaxName-len([]rune(xen))),
		"008077\tBrother industries, LTD.", "080030\tCERN / ROYAL MELBOURNE INST OF TECH", "0055DA0\tShinko Technos co.,ltd.",
		"0050C2F71\tRF Code", "70B3D5001\tSOREDI touch systems GmbH"}
	if got := entries(string(b)); got != strings.Join(want, "\n") {
		t.Fatalf("written:\n%s", got)
	}

	// Another list's line, a prefix that isn't one, too few, not a list: refused, the file kept
	lists[1].least = 1
	for name, bad := range map[string]string{
		"another":  header + "MA-L,0055DA0,Shinko,JP\n",
		"a prefix": header + "MA-M,0055DZ0,Shinko,JP\n",
		"too few":  header,
		"no list":  "<html>Forbidden</html>\n",
	} {
		write("mam.csv", bad)
		if err := run(dir, out, false); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	if after, _ := os.ReadFile(out); string(after) != string(b) {
		t.Fatal("the file changed")
	}
	// A list that lost a prefix of four MA-L ones (more than 1 %): refused, unless forced
	write("mam.csv", header+"MA-M,0055DA0,\"Shinko Technos co.,ltd.\",JP\n")
	write("oui.csv", header+"MA-L,008077,Brother industries,JP\nMA-L,000000,XEROX,US\nMA-L,080030,CERN,CH\n")
	if err := run(dir, out, false); err == nil || !strings.Contains(err.Error(), "from 4 to 3") {
		t.Fatalf("shrunk: %v", err)
	}
	if err := run(dir, out, true); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(out); !strings.Contains(string(after), "000000\tXEROX\n") {
		t.Fatalf("forced:\n%s", after)
	}
}

// entries are a file's lines that aren't comments.
func entries(s string) string {
	var lines []string
	for _, l := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		if !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}
