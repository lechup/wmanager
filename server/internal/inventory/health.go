package inventory

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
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

// The most issues of a kind HealthOf gives: a report is the computer's own, and thousands of disks or certificates in
// it would only bury what is wrong elsewhere (each issue is an alert, docs/server.md#alerts). Past them, one issue
// says how many more (its kind's "more": diskmore, wearmore, certificatemore).
const (
	MaxDisks        = 64 // disks not healthy; and disks worn
	MaxCertificates = 50 // certificates expiring or expired, together
)

// MaxName is the most bytes of what an issue is of and of its value (Bounded): a report's texts may be far longer,
// and an alert's subject is in indexes of the database, whose rows have a limit.
const MaxName = 200

// Bounded is a text of a report at most MaxName bytes: a longer one is cut at a character's start and ends with "…"
// and 8 hex digits of the whole one's SHA-256, so two cut alike stay two.
func Bounded(s string) string {
	if len(s) <= MaxName {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	n := MaxName - len("…") - 8
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…" + hex.EncodeToString(sum[:4])
}

// Issue is one thing wrong: its kind (disk, wear, battery, activation, certificate; expired for a certificate whose
// time has passed, within CertificateDays; a kind's "more" past its most), what it is of (a disk's name, a
// certificate's subject or, without one, its thumbprint, each Bounded; "" for the computer and for a "more"), and its
// value (the disk's health, its wear in %, the battery's %, the certificate's expiry as a date; how many more).
type Issue struct {
	Kind, Of, Value string
}

// healthKinds are the kinds of issues in their order.
var healthKinds = []string{"disk", "diskmore", "wear", "wearmore", "battery", "activation", "expired", "certificate",
	"certificatemore"}

// most is the first n of the issues by what they are of (so the same ones each time), and past them one of the kind
// more saying how many more.
func most(issues []Issue, n int, more string) []Issue {
	slices.SortFunc(issues, func(a, b Issue) int {
		return cmp.Or(strings.Compare(a.Of, b.Of), strings.Compare(a.Value, b.Value), strings.Compare(a.Kind, b.Kind))
	})
	if len(issues) <= n {
		return issues
	}
	return append(issues[:n:n], Issue{more, "", strconv.Itoa(len(issues) - n)})
}

// HealthOf is the issues of a report's inventory and its "now" part, the certificates' expiry compared with now; by
// kind, then by what they are of; of the disks and the certificates at most MaxDisks and MaxCertificates (most).
func HealthOf(inv, now map[string]any, at time.Time) []Issue {
	var out, disks, worn, certs []Issue
	section := func(m map[string]any, name string) map[string]any { v, _ := m[name].(map[string]any); return v }
	number := func(v any) (float64, bool) { f, ok := v.(float64); return f, ok }
	for name, v := range section(inv, "physical_disks") {
		d, _ := v.(map[string]any)
		if h, ok := d["health"].(string); ok && h != "" && !strings.EqualFold(h, "Healthy") {
			disks = append(disks, Issue{"disk", Bounded(name), Bounded(h)})
		}
	}
	for name, v := range section(now, "physical_disks") {
		d, _ := v.(map[string]any)
		if w, ok := number(d["wear_pct"]); ok && w >= WearMaxPct {
			worn = append(worn, Issue{"wear", Bounded(name), fmt.Sprint(w)})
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
		certs = append(certs, Issue{kind, Bounded(subject), t.UTC().Format("2006-01-02")})
	}
	out = append(out, most(disks, MaxDisks, "diskmore")...)
	out = append(out, most(worn, MaxDisks, "wearmore")...)
	out = append(out, most(certs, MaxCertificates, "certificatemore")...)
	slices.SortFunc(out, func(a, b Issue) int {
		return cmp.Or(slices.Index(healthKinds, a.Kind)-slices.Index(healthKinds, b.Kind), strings.Compare(a.Of, b.Of),
			strings.Compare(a.Value, b.Value))
	})
	return out
}
