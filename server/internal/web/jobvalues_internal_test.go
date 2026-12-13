package web

import (
	"maps"
	"testing"
)

// parseJobValues: one a line, name=value, the spaces around each taken off; a line without "=", an empty name or a
// name twice refused.
func TestParseJobValues(t *testing.T) {
	got, ok := parseJobValues("account=jkowalski\r\n\n full_name = Jan Kowalski \nnote=a=b\n")
	if !ok || !maps.Equal(got, map[string]string{"account": "jkowalski", "full_name": "Jan Kowalski", "note": "a=b"}) {
		t.Fatalf("the values: %q %v", got, ok)
	}
	for _, text := range []string{"account", "=x", "a=1\na=2"} {
		if _, ok := parseJobValues(text); ok {
			t.Errorf("%q: taken", text)
		}
	}
}
