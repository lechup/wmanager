package cpdll

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The CLSIDs here are the source's.
func TestCLSIDs(t *testing.T) {
	src, err := os.ReadFile("src/wmanager-cp.cpp")
	if err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{"CLSID_Provider": ProviderCLSID, "CLSID_Filter": FilterCLSID} {
		m := regexp.MustCompile(`// (\{[0-9a-f-]{36}\})\nstatic const CLSID ` + name + ` =`).FindSubmatch(src)
		if m == nil || string(m[1]) != id {
			t.Errorf("%s: the source's %q, not %s", name, m, id)
		}
		// the struct's numbers, as the comment above it
		hexes := strings.ReplaceAll(strings.Trim(id, "{}"), "-", "")
		re := regexp.MustCompile(`static const CLSID ` + name + ` = \{0x([0-9a-f]{8}), 0x([0-9a-f]{4}), 0x([0-9a-f]{4}), \{` +
			strings.Repeat(`0x([0-9a-f]{2}),? ?`, 8) + `\}\};`)
		n := re.FindSubmatch(src)
		if n == nil {
			t.Fatalf("%s: its struct not found", name)
		}
		var got string
		for _, p := range n[1:] {
			got += string(p)
		}
		if got != hexes {
			t.Errorf("%s: the struct %s, the comment %s", name, got, hexes)
		}
	}
	if Embedded() != (len(DLL()) > 0) || Embedded() != (SHA256() != "") {
		t.Error("Embedded, DLL and SHA256 disagree")
	}
}
