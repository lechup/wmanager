package agentapi

import (
	"net/url"
	"testing"
	"time"
)

// The poll's mark_after (v1.2, requirement 30): none said, 0, a time in any zone; anything else refused before the
// poll is reported.
func TestParseMarkAfter(t *testing.T) {
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for q, want := range map[string]*time.Time{"": nil, "mark_after=0": {}, "mark_after=2026-12-07T10:00:00Z": &at,
		"mark_after=2026-12-07T11:00:00%2B01:00": &at} {
		v, _ := url.ParseQuery(q)
		got, ok := parseMarkAfter(v)
		if !ok || (got == nil) != (want == nil) || (got != nil && !got.Equal(*want)) {
			t.Errorf("%q: %v %v", q, got, ok)
		}
	}
	for _, q := range []string{"mark_after=", "mark_after=yesterday", "mark_after=1733565600", "mark_after=2026-12-07"} {
		v, _ := url.ParseQuery(q)
		if _, ok := parseMarkAfter(v); ok {
			t.Errorf("%q taken", q)
		}
	}
}
