package inventory

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Hardware health (requirement 37, docs/v1.1.md): what a computer's newest report says is wrong with its hardware or
// Windows. The values are the computer's own words, so none is taken to be of the kind it should be: a value of
// another kind is no issue (and no error).

// The thresholds.
const (
	BatteryMinPct   = 50 // a battery holding less than this of its design capacity
	WearMaxPct      = 90 // a disk worn this much or more
	CertificateDays = 30 // a certificate of the computer's expiring within this many days, or expired
)

// Issue is one thing wrong: its kind (disk, wear, battery, activation, certificate; expired for a certificate whose
// time has passed, within CertificateDays), what it is of (a disk's name, a certificate's subject or, without one,
// its thumbprint; "" for the computer), and its value (the disk's health, its wear in %, the battery's %, the
// certificate's expiry as a date).
type Issue struct {
	Kind, Of, Value string
}

// HealthOf is the issues of a report's inventory and its "now" part, the certificates' expiry compared with now; by
// kind, then by what they are of.
func HealthOf(inv, now map[string]any, at time.Time) []Issue {
	var out []Issue
	section := func(m map[string]any, name string) map[string]any { v, _ := m[name].(map[string]any); return v }
	number := func(v any) (float64, bool) { f, ok := v.(float64); return f, ok }
	for name, v := range section(inv, "physical_disks") {
		d, _ := v.(map[string]any)
		if h, ok := d["health"].(string); ok && h != "" && !strings.EqualFold(h, "Healthy") {
			out = append(out, Issue{"disk", name, h})
		}
	}
	for name, v := range section(now, "physical_disks") {
		d, _ := v.(map[string]any)
		if w, ok := number(d["wear_pct"]); ok && w >= WearMaxPct {
			out = append(out, Issue{"wear", name, fmt.Sprint(w)})
		}
	}
	if p, ok := number(section(now, "battery")["health_pct"]); ok && p > 0 && p < BatteryMinPct {
		out = append(out, Issue{"battery", "", fmt.Sprint(p)})
	}
	if l, ok := section(inv, "activation")["licensed"].(bool); ok && !l {
		out = append(out, Issue{"activation", "", ""})
	}
	for thumbprint, v := range section(inv, "certificates") {
		c, _ := v.(map[string]any)
		s, _ := c["not_after"].(string)
		t, err := time.Parse(time.RFC3339, s)
		// Expired long ago: a leftover, not news (the payload leaves those out too)
		if err != nil || !t.Before(at.AddDate(0, 0, CertificateDays)) || t.Before(at.AddDate(0, 0, -CertificateDays)) {
			continue
		}
		subject, _ := c["subject"].(string)
		if strings.TrimSpace(subject) == "" {
			subject = thumbprint
		}
		kind := "certificate"
		if t.Before(at) {
			kind = "expired"
		}
		out = append(out, Issue{kind, subject, t.UTC().Format("2006-01-02")})
	}
	kinds := []string{"disk", "wear", "battery", "activation", "expired", "certificate"}
	slices.SortFunc(out, func(a, b Issue) int {
		if k := slices.Index(kinds, a.Kind) - slices.Index(kinds, b.Kind); k != 0 {
			return k
		}
		if c := strings.Compare(a.Of, b.Of); c != 0 {
			return c
		}
		return strings.Compare(a.Value, b.Value)
	})
	return out
}
