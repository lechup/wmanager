package inventory

import (
	"encoding/json/v2"
	"testing"
	"time"
)

// A report's issues: a disk Windows doesn't call healthy, one worn out, a battery under half, Windows not activated,
// a certificate expiring within 30 days or expired within them (named by its thumbprint without a subject), not one
// expired long ago; none from what is fine, missing, or a value of another kind.
func TestHealthOf(t *testing.T) {
	at := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	parse := func(s string) map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	inv := parse(`{"physical_disks": {"SSD (0)": {"health": "Healthy"}, "HDD (1)": {"health": "Warning"}, "X (2)": {"health": 3}},
		"activation": {"licensed": false},
		"certificates": {"AA": {"subject": "CN=vpn", "not_after": "2026-12-20T00:00:00Z"},
		                 "BB": {"subject": "CN=old", "not_after": "2026-11-15T00:00:00Z"},
		                 "B2": {"subject": "", "not_after": "2026-12-10T00:00:00Z"},
		                 "B3": {"subject": "CN=leftover", "not_after": "2025-01-01T00:00:00Z"},
		                 "CC": {"subject": "CN=fine", "not_after": "2027-06-01T00:00:00Z"},
		                 "DD": {"subject": "CN=odd", "not_after": "not a date"}}}`)
	now := parse(`{"physical_disks": {"SSD (0)": {"wear_pct": 93}, "HDD (1)": {"wear_pct": null}}, "battery": {"health_pct": 41}}`)
	got := HealthOf(inv, now, at)
	want := []Issue{{"disk", "HDD (1)", "Warning"}, {"wear", "SSD (0)", "93"}, {"battery", "", "41"}, {"activation", "", ""},
		{"expired", "CN=old", "2026-11-15"}, {"certificate", "B2", "2026-12-10"}, {"certificate", "CN=vpn", "2026-12-20"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, got[i], want[i])
		}
	}
	fine := HealthOf(parse(`{"activation": {"licensed": true}, "physical_disks": {"A": {"health": "Healthy"}}}`),
		parse(`{"battery": {"health_pct": 88}}`), at)
	if len(fine) != 0 || len(HealthOf(nil, nil, at)) != 0 || len(HealthOf(parse(`{"activation": "yes"}`), parse(`{"battery": "full"}`), at)) != 0 {
		t.Fatalf("issues of a fine report: %+v", fine)
	}
}
