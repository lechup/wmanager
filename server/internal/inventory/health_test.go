package inventory

import (
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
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

// A report's long texts are cut to MaxName bytes, at a character's start, two cut alike staying two; a short one is
// kept as it is.
func TestBounded(t *testing.T) {
	if Bounded("CN=vpn") != "CN=vpn" || Bounded(strings.Repeat("x", MaxName)) != strings.Repeat("x", MaxName) {
		t.Fatal("a short one changed")
	}
	long := strings.Repeat("ż", 2000) // 2 bytes each: a cut in the middle of one is moved back
	a, b := Bounded(long+"a"), Bounded(long+"b")
	if len(a) > MaxName || !utf8.ValidString(a) || !strings.HasPrefix(a, "żż") || !strings.Contains(a, "…") || a == b ||
		a != Bounded(long+"a") {
		t.Fatalf("%q %q", a, b)
	}
}

// Thousands of disks or certificates in a report are the first MaxDisks or MaxCertificates by what they are of, and
// one issue saying how many more; what they are of and a disk's health cut (Bounded).
func TestHealthOfMost(t *testing.T) {
	at := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	disks, worn, certs := map[string]any{}, map[string]any{}, map[string]any{}
	for i := range MaxDisks + 6 {
		disks[fmt.Sprintf("D%03d", i)] = map[string]any{"health": "Warning"}
		worn[fmt.Sprintf("D%03d", i)] = map[string]any{"wear_pct": 95.0}
	}
	disks["D000"] = map[string]any{"health": strings.Repeat("Unhealthy ", 400)}
	long := strings.Repeat("CN=", 1300)
	for i := range MaxCertificates + 5 {
		date := "2026-12-20T00:00:00Z"
		if i%2 == 0 {
			date = "2026-11-20T00:00:00Z" // expired: counted with the others
		}
		certs[fmt.Sprintf("T%03d", i)] = map[string]any{"subject": fmt.Sprintf("%s%03d", long, i), "not_after": date}
	}
	got := HealthOf(map[string]any{"physical_disks": disks, "certificates": certs}, map[string]any{"physical_disks": worn}, at)
	count := map[string]int{}
	var more []Issue
	for _, i := range got {
		count[i.Kind]++
		if strings.HasSuffix(i.Kind, "more") {
			more = append(more, i)
		}
		if len(i.Of) > MaxName || len(i.Value) > MaxName {
			t.Errorf("not cut: %d %d", len(i.Of), len(i.Value))
		}
	}
	if count["disk"] != MaxDisks || count["wear"] != MaxDisks || count["expired"]+count["certificate"] != MaxCertificates ||
		len(more) != 3 || more[0] != (Issue{"diskmore", "", "6"}) || more[1] != (Issue{"wearmore", "", "6"}) ||
		more[2] != (Issue{"certificatemore", "", "5"}) {
		t.Fatalf("%v %+v", count, more)
	}
	if got[0].Of != "D000" || got[MaxDisks-1].Of != fmt.Sprintf("D%03d", MaxDisks-1) || got[MaxDisks].Kind != "diskmore" {
		t.Fatalf("not the first by name: %+v %+v", got[0].Of, got[MaxDisks-1])
	}
	subjects := map[string]bool{}
	for _, i := range got {
		if i.Kind == "certificate" || i.Kind == "expired" {
			subjects[i.Of] = true
		}
	}
	if len(subjects) != MaxCertificates {
		t.Fatalf("subjects cut alike: %d", len(subjects))
	}
}
