package app

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/sign/internal/api"
	"github.com/lechup/wmanager/verify"
)

var auditRe = regexp.MustCompile(`audit log: entry (\d+):([0-9a-f]{64}), (\d+) new`)

func auditOf(t *testing.T, out string) (seq, fresh int, hash string) {
	t.Helper()
	m := auditRe.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no audit line: %s", out)
	}
	seq, _ = strconv.Atoi(m[1])
	fresh, _ = strconv.Atoi(m[3])
	return seq, fresh, m[2]
}

func TestAuditHead(t *testing.T) {
	w := setup(t)
	first, _, _ := auditOf(t, w.anna.must("", ""))
	if first < 1 {
		t.Fatalf("audit head %d", first)
	}
	if seq, fresh, _ := auditOf(t, w.anna.must("", "")); seq != first || fresh != 0 {
		t.Fatalf("again: %d, %d new", seq, fresh)
	}
	w.anna.must("Bob\n"+w.bobKey+"\nyes\n", "admins", "add", "Acme")
	seq, fresh, hash := auditOf(t, w.anna.must("", ""))
	if seq <= first || fresh != seq-first {
		t.Fatalf("after a list: %d, %d new (from %d)", seq, fresh, first)
	}

	broken := func(p *person, want string) string {
		t.Helper()
		out, err := p.run("", "")
		if !errors.Is(err, ErrAuditBroken) || !strings.Contains(out, want) {
			t.Fatalf("want %q and a broken log: %v\n%s", want, err, out)
		}
		return out
	}
	// A server restored from an older backup: the history ends before the entry seen.
	w.anna.rewriteAudit = func(after string, e [][]byte) [][]byte {
		if after == "0" && len(e) > 1 {
			return e[:1]
		}
		return nil
	}
	if out := broken(w.anna, "no longer leads to entry "+strconv.Itoa(seq)+":"+hash); !strings.Contains(out, "audit accept Acme") {
		t.Fatalf("the warning doesn't say how to go on: %s", out)
	}
	// An entry long before the one seen, changed.
	w.anna.rewriteAudit = func(after string, e [][]byte) [][]byte {
		if after == "0" && len(e) > 0 {
			e[0] = bytes.Replace(e[0], []byte(`"seq":1`), []byte(`"seq":1 `), 1)
		}
		return e
	}
	broken(w.anna, "is not the one you saw")
	w.anna.rewriteAudit = nil
	if again, fresh, _ := auditOf(t, w.anna.must("", "")); again != seq || fresh != 0 {
		t.Fatalf("Anna after the lies: %d, %d new", again, fresh)
	}

	// A history with an entry taken out, seen by Bob for the first time.
	w.bob.rewriteAudit = func(after string, e [][]byte) [][]byte {
		if after == "0" && len(e) > 2 {
			return append(e[:1], e[2:]...)
		}
		return e
	}
	broken(w.bob, "doesn't link")
	w.bob.rewriteAudit = nil
	if bs, _, _ := auditOf(t, w.bob.must("", "")); bs != seq {
		t.Fatalf("Bob's head %d, Anna's %d", bs, seq)
	}

	// After a restore the administrator takes the log as it is now, explicitly.
	w.anna.rewriteAudit = func(after string, e [][]byte) [][]byte {
		if after == "0" && len(e) > 1 {
			return e[:1]
		}
		return nil
	}
	broken(w.anna, "WARNING")
	if out := w.anna.must("yes\n", "audit", "accept", "Acme"); !strings.Contains(out, "The newest entry you saw: "+strconv.Itoa(seq)) ||
		!strings.Contains(out, "is taken as it is now (1:") {
		t.Fatalf("audit accept: %s", out)
	}
	if s, _, _ := auditOf(t, w.anna.must("", "")); s != 1 {
		t.Fatalf("after accepting: entry %d", s)
	}
}

// A long audit log is read page by page, and linked whole.
func TestAuditLongLog(t *testing.T) {
	w := setup(t)
	chain := "company:" + w.company
	var raws [][]byte
	var prev [32]byte
	for i := 1; i <= 2500; i++ {
		raw := []byte(fmt.Sprintf(`{"seq":%d,"at":"2026-11-28T12:00:00Z","chain":%q,"actor":"system","action":"test"}`, i, chain))
		raws = append(raws, raw)
		prev = link(prev, raw)
	}
	w.anna.rewriteAudit = func(after string, _ [][]byte) [][]byte {
		n, _ := strconv.Atoi(after)
		if n >= len(raws) {
			return nil
		}
		return raws[n:min(n+1000, len(raws))]
	}
	seq, fresh, hash := auditOf(t, w.anna.must("", ""))
	if seq != 2500 || fresh != 2500 || hash != hex.EncodeToString(prev[:]) {
		t.Fatalf("a long log: %d, %d new, %s", seq, fresh, hash)
	}
}

// shiftAudit moves the times the person saw the audit log's entries by d, as if seen then.
func shiftAudit(t *testing.T, p *person, d time.Duration) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(p.home.Dir, "companies", "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("the company's file: %v %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	shift := func(h any) {
		m := h.(map[string]any)
		at, err := time.Parse(time.RFC3339Nano, m["at"].(string))
		if err != nil {
			t.Fatal(err)
		}
		m["at"] = at.Add(d).Format(time.RFC3339Nano)
	}
	for _, h := range c["audits"].(map[string]any) {
		shift(h)
	}
	for _, hs := range c["audit_seen"].(map[string]any) {
		for _, h := range hs.([]any) {
			shift(h)
		}
	}
	if raw, err = json.Marshal(c); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files[0], raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// stripAudit takes the times off the entries the person saw, and their list, as a home of before v1.3 has them.
func stripAudit(t *testing.T, p *person) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(p.home.Dir, "companies", "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("the company's file: %v %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	for _, h := range c["audits"].(map[string]any) {
		delete(h.(map[string]any), "at")
	}
	delete(c, "audit_seen")
	if raw, err = json.Marshal(c); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files[0], raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A log cut at its start (v1.3, 26b) is linked from its anchor; a cut is judged by the period the newest state signs
// and the entries seen within it, each by when it was seen: none passing one seen less than the period ago (a day's
// leeway), none of a log kept whole, none standing on an entry with another hash, none taking the newest entry. A cut
// taken once isn't judged again; the first time a log is seen, nothing judges its cut; an entry seen before v1.3 counts
// as seen now.
func TestAuditCut(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	office3 := verify.Computer{ID: computerID("OFFICE-03"), Name: "OFFICE-03", Groups: []string{"office"}}
	d := draft([]verify.Computer{office3}, map[string]string{})
	d["audit_keep"] = 730
	srv.Draft(w.anna.account, acme, "state", d)
	w.anna.must("1\n"+typedID(office3.ID)+"\nyes\n", "sign", "Acme")
	seen, _, _ := auditOf(t, w.anna.must("", ""))
	srv.AuditEntries(acme, 5)
	newest, _, _ := auditOf(t, w.anna.must("", ""))
	broken := func(want string) {
		t.Helper()
		if out, err := w.anna.run("", ""); !errors.Is(err, ErrAuditBroken) || !strings.Contains(out, want) {
			t.Fatalf("want %q and a broken log: %v\n%s", want, err, out)
		}
	}

	// Entries before the one seen, cut: fine, linked from the anchor, the cut entries not counted as new
	if a := srv.CutAudit(acme, int64(seen-1), 800, 730); a != int64(seen-1) {
		t.Fatalf("the cut: %d", a)
	}
	out := w.anna.must("", "")
	if s, fresh, _ := auditOf(t, out); s != newest+1 || fresh != 1 || !strings.Contains(out, fmt.Sprintf("linked from entry %d", seen-1)) {
		t.Fatalf("after a cut before the entry seen: %d, %d new\n%s", s, fresh, out)
	}
	_, _, hash := auditOf(t, out)

	// A server that says its newest entry was cut too (hiding what follows): broken
	w.anna.rewriteAnchor = func(a **api.AuditAnchor) { *a = &api.AuditAnchor{Seq: int64(newest + 1), Hash: hash} }
	w.anna.rewriteAudit = func(after string, e [][]byte) [][]byte { return nil }
	broken(fmt.Sprintf("it was cut up to entry %d, its newest", newest+1))
	w.anna.rewriteAnchor, w.anna.rewriteAudit = nil, nil

	// A cut past the entry Anna saw today: broken
	srv.AuditEntries(acme, 1)
	srv.CutAudit(acme, int64(newest), 800, 730)
	broken(fmt.Sprintf("entries up to %d were cut off its start, past entry %d seen here on", newest, seen))
	// Seen 728.5 days ago: within the period but for the day's leeway, still broken; 729.5 days ago: allowed
	shiftAudit(t, w.anna, -(728*24+12)*time.Hour)
	broken("less than the signed period of 730 days ago")
	shiftAudit(t, w.anna, -24*time.Hour)
	if s, _, _ := auditOf(t, w.anna.must("", "")); s != newest+3 {
		t.Fatalf("a cut past entries seen long ago: %d", s)
	}

	// The anchor taken, with another hash: broken; one that isn't one: broken
	w.anna.rewriteAnchor = func(a **api.AuditAnchor) {
		if *a != nil {
			(*a).Hash = strings.Repeat("0", 64)
		}
	}
	broken(fmt.Sprintf("the last entry cut off its start, %d, is not the one you saw", newest))
	w.anna.rewriteAnchor = func(a **api.AuditAnchor) {
		if *a != nil {
			(*a).Hash = "zz"
		}
	}
	broken("its anchor (the last entry cut off its start) isn't one")
	w.anna.rewriteAnchor = nil

	// An entry seen before v1.3 (no time) counts as seen now: a cut past it is broken
	s, _, _ := auditOf(t, w.anna.must("", ""))
	stripAudit(t, w.anna)
	srv.AuditEntries(acme, 2)
	srv.CutAudit(acme, int64(s+1), 800, 730)
	broken(fmt.Sprintf("past entry %d seen here on", s))
	if out := w.anna.must("yes\n", "audit", "accept", "Acme"); !strings.Contains(out, fmt.Sprintf("was cut up to entry %d", s+1)) {
		t.Fatalf("audit accept shows the anchor: %s", out)
	}

	// The next state keeps the log whole: a new cut is broken, the one taken before isn't
	delete(d, "audit_keep")
	srv.Draft(w.anna.account, acme, "state", d)
	w.anna.must("1\nyes\n", "sign", "Acme")
	s, _, _ = auditOf(t, w.anna.must("", ""))
	srv.AuditEntries(acme, 2)
	srv.CutAudit(acme, int64(s), 800, 730)
	broken(fmt.Sprintf("entries up to %d were cut off its start, but the state you signed keeps the log whole", s))
	// Bob sees the log for the first time, cut while kept whole: nothing here judges it
	if out := w.bob.must("", ""); !strings.Contains(out, fmt.Sprintf("linked from entry %d", s)) {
		t.Fatalf("Bob's first look: %s", out)
	}
	// Taken as it is now, once its administrator knows why
	if out := w.anna.must("yes\n", "audit", "accept", "Acme"); !strings.Contains(out, "is taken as it is now") {
		t.Fatalf("audit accept: %s", out)
	}
	auditOf(t, w.anna.must("", ""))
}
