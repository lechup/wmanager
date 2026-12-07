package inventory

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// A report the server will never keep: refused before it costs more than its size.
func TestParse(t *testing.T) {
	ok := `{"version":1,"at":"2026-11-30T12:00:00Z","inventory":{"system":{"build":"26100"},"local_admins":["a","b"]},"now":{},"errors":{}}`
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	deep := `{"version":1,"inventory":` + strings.Repeat(`{"a":`, 7) + `1` + strings.Repeat(`}`, 7) + `}`
	for name, raw := range map[string]string{
		"another version": `{"version":2,"inventory":{}}`,
		"no inventory":    `{"version":1}`,
		"too deep":        deep,
		"many values":     `{"version":1,"inventory":{"a":[` + strings.Repeat(`null,`, maxTokens) + `null]}}`,
		"too large":       `{"version":1,"inventory":{"a":"` + strings.Repeat("x", MaxSize) + `"}}`,
		"not JSON":        `{"version":1,`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// What PostgreSQL wouldn't keep, or one odd value, is cleaned, and the rest of the report kept
	g, err := Parse([]byte(`{"version":1,"inventory":{"nul":"x\u0000y","a\u0000":"x","":"x","objects":[{}],"long":"` +
		strings.Repeat("ż", maxString) + `","` + strings.Repeat("n", maxKey+1) + `":"x","list":[` + strings.Repeat(`"x",`, maxArray) + `"x"],"kept":"yes"},` +
		`"errors":{"programs":"` + strings.Repeat("e", maxString+10) + `"}}`))
	if err != nil {
		t.Fatal(err)
	}
	inv := g.Inventory
	long, _ := inv["long"].(string)
	list, _ := inv["list"].([]any)
	if inv["nul"] != "xy" || len(inv) != 4 || inv["kept"] != "yes" || len(long) > maxString || !utf8.ValidString(long) ||
		len(list) != maxArray || len(g.Errors["programs"]) != maxString {
		t.Fatalf("cleaned: %d %v %d %d", len(inv), inv["nul"], len(long), len(list))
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

// The antivirus Security Center knows, by name with its state (v1.2, requirement 14): kept, as a list of objects
// isn't.
func TestParseAntivirus(t *testing.T) {
	g, err := Parse([]byte(`{"version":1,"inventory":{"defender":{"antivirus":{"Windows Defender":{"on":true,"up_to_date":true},` +
		`"Sophos":{"on":false,"up_to_date":null}},"as_list":[{"name":"x"}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	def := g.Inventory["defender"].(map[string]any)
	av, ok := def["antivirus"].(map[string]any)
	if !ok || av["Windows Defender"].(map[string]any)["on"] != true || av["Sophos"] == nil {
		t.Fatalf("the antivirus: %v", def)
	}
	if _, there := def["as_list"]; there {
		t.Fatal("a list of objects kept")
	}
}
