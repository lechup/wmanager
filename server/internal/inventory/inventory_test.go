package inventory

import (
	"slices"
	"strings"
	"testing"
)

// A report the server will never keep: refused before it costs more than its size.
func TestParse(t *testing.T) {
	ok := `{"version":1,"at":"2026-11-30T12:00:00Z","inventory":{"system":{"build":"26100"},"local_admins":["a","b"]},"now":{},"errors":{}}`
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	deep := `{"version":1,"inventory":` + strings.Repeat(`{"a":`, 7) + `1` + strings.Repeat(`}`, 7) + `}`
	for name, raw := range map[string]string{
		"another version":   `{"version":2,"inventory":{}}`,
		"no inventory":      `{"version":1}`,
		"too deep":          deep,
		"a NUL":             `{"version":1,"inventory":{"a":"x\u0000y"}}`,
		"a NUL in a name":   `{"version":1,"inventory":{"a\u0000":"x"}}`,
		"an empty name":     `{"version":1,"inventory":{"":"x"}}`,
		"a list of objects": `{"version":1,"inventory":{"a":[{}]}}`,
		"a long text":       `{"version":1,"inventory":{"a":"` + strings.Repeat("x", maxString+1) + `"}}`,
		"many values":       `{"version":1,"inventory":{"a":[` + strings.Repeat(`null,`, maxTokens) + `null]}}`,
		"too large":         `{"version":1,"inventory":{"a":"` + strings.Repeat("x", MaxSize) + `"}}`,
		"not JSON":          `{"version":1,`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestLeaves(t *testing.T) {
	g, err := Parse([]byte(`{"version":1,"inventory":{"b":{"y":1,"x":{}},"a":[1,2]}}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range Leaves(g.Inventory) {
		got = append(got, strings.Join(l.Path, "/"))
	}
	if !slices.Equal(got, []string{"a", "b/x", "b/y"}) {
		t.Fatal(got)
	}
}
