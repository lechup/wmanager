package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
)

// The BIOS update's state as the server is given it (v1.4, part 33d-3c-2): where the mark stands from the record,
// the version fetched or installed, the outcome as it is (a NUL left out, a long one cut at a character's boundary).
func TestBIOSUpdateRecordState(t *testing.T) {
	at := time.Date(2026, 12, 23, 2, 10, 0, 0, time.FixedZone("CET", 3600))
	fetched := &BIOSUpdate{Version: "1.41.0"}
	marked := BIOSUpdateRecord{MarkedAt: at, Outcome: "marked: in the next maintenance window", OutcomeAt: at}
	for name, x := range map[string]struct {
		rec            BIOSUpdateRecord
		state, version string
	}{
		"none":          {BIOSUpdateRecord{}, "none", ""},
		"marked":        {marked, "marked", ""},
		"fetched":       {BIOSUpdateRecord{MarkedAt: at, Fetched: fetched}, "fetched", "1.41.0"},
		"later":         {BIOSUpdateRecord{MarkedAt: at, Fetched: fetched, FetchedAt: at, TriedAt: at}, "later", "1.41.0"},
		"fetched again": {BIOSUpdateRecord{MarkedAt: at, Fetched: fetched, FetchedAt: at.Add(time.Hour), TriedAt: at}, "fetched", "1.41.0"},
		"not fetched":   {BIOSUpdateRecord{MarkedAt: at, TriedAt: at}, "marked", ""},
		"restart-first": {BIOSUpdateRecord{MarkedAt: at, Fetched: fetched, TriedAt: at, WindowsFirstAt: at}, "restart-first", "1.41.0"},
		"restarted for it": {BIOSUpdateRecord{MarkedAt: at, Fetched: fetched, TriedAt: at, WindowsFirstAt: at,
			WindowsRestartAt: at.Add(time.Minute)}, "later", "1.41.0"},
		"later after it": {BIOSUpdateRecord{MarkedAt: at, Fetched: fetched, TriedAt: at.Add(24 * time.Hour), WindowsFirstAt: at},
			"later", "1.41.0"},
		"installing":      {BIOSUpdateRecord{MarkedAt: at, Fetched: fetched, InstallingAt: at}, "restarting", "1.41.0"},
		"installed":       {BIOSUpdateRecord{MarkedAt: at, Fetched: fetched, FlashedAt: at, Flashed: "1.41.0"}, "restarting", "1.41.0"},
		"failed":          {BIOSUpdateRecord{MarkedAt: at, Fetched: fetched, FlashedAt: at}, "restarting", "1.41.0"},
		"restarted after": {BIOSUpdateRecord{Ended: "installed", Installed: "1.41.0", Outcome: "x", OutcomeAt: at}, "installed", "1.41.0"},
		"dropped":         {BIOSUpdateRecord{Ended: "dropped", Outcome: "cleared", OutcomeAt: at}, "dropped", ""},
		"an older record": {BIOSUpdateRecord{Outcome: "installed 1.41.0, the computer restarted after it", OutcomeAt: at}, "installed", ""},
		"an older drop":   {BIOSUpdateRecord{Outcome: "its maker's catalog lists none newer than 1.41.0", OutcomeAt: at}, "dropped", ""},
		"an older taken": {BIOSUpdateRecord{Outcome: "taken as restarted after 2 restarts started for it (Windows' start not " +
			"told apart): installed 1.41.0, the computer restarted after it", OutcomeAt: at}, "installed", ""},
	} {
		s := x.rec.State()
		if s.State != x.state || s.Version != x.version || !s.Valid() {
			t.Errorf("%s: %+v", name, s)
		}
	}
	if s := marked.State(); s.Outcome != marked.Outcome || s.OutcomeAt != "2026-12-23T01:10:00Z" {
		t.Errorf("its outcome: %+v", s)
	}
	long := BIOSUpdateRecord{Outcome: "a\x00b" + strings.Repeat("é", agentproto.MaxBIOSUpdateOutcome), OutcomeAt: at,
		Fetched: &BIOSUpdate{Version: strings.Repeat("v", 300)}, MarkedAt: at}
	if s := long.State(); !s.Valid() || !strings.HasPrefix(s.Outcome, "abé") || !strings.HasSuffix(s.Outcome, "…") ||
		len(s.Outcome) > agentproto.MaxBIOSUpdateOutcome || len(s.Version) > agentproto.MaxFirmwareText {
		t.Errorf("a long one: %d %d %q", len(s.Outcome), len(s.Version), s.Outcome[:8])
	}
}

// The service's rounds give the server the state when it changed (part 33d-3c-2): nothing without a record; once at
// the start, again only changed (the command's mark too, read from the record); not reached, tried again
// BIOSUpdateRetry later; refused, not again until it changes.
func TestBIOSUpdateShip(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	co := newCompany(t, srv, "Acme")
	a := biosAgent(t, co)
	posts := &counting{next: srv.Client.Transport, end: "/bios-update"}
	a.Client.HTTP.Transport = posts
	round := func() {
		srv.Advance(time.Second) // the same request at the same time is a replay
		a.shipBIOSUpdate(ctx)
	}
	round()
	if posts.count() != 0 || srv.BIOSUpdate(co.admin, co.id, a.Identity.Computer) != nil {
		t.Fatal("given without a record")
	}
	if _, err := a.MarkBIOSUpdate(false); err != nil {
		t.Fatal(err)
	}
	round()
	round()
	u := srv.BIOSUpdate(co.admin, co.id, a.Identity.Computer)
	if posts.count() != 1 || u == nil || u.State != "marked" || u.Outcome != "marked: in the next maintenance window" {
		t.Fatalf("marked: %d %+v", posts.count(), u)
	}
	// Changed, the server not reached: tried again a minute later
	posts.fail = true
	if _, err := a.MarkBIOSUpdate(true); err != nil {
		t.Fatal(err)
	}
	round()
	round()
	if posts.count() != 2 {
		t.Fatalf("not reached: %d", posts.count())
	}
	posts.fail = false
	srv.Advance(BIOSUpdateRetry)
	round()
	if u := srv.BIOSUpdate(co.admin, co.id, a.Identity.Computer); posts.count() != 3 || u.Outcome != "marked: at once" {
		t.Fatalf("given again: %d %+v", posts.count(), u)
	}
	// Refused: not again until it changes; the agent started again, given once
	posts.refuse = true
	rec := a.BIOSUpdateStatus()
	if err := a.dropBIOSMark(&rec, "cleared"); err != nil {
		t.Fatal(err)
	}
	if err := write(a.Dir, BIOSUpdateFile, rec); err != nil {
		t.Fatal(err)
	}
	round()
	round()
	if posts.count() != 4 {
		t.Fatalf("refused: %d", posts.count())
	}
	posts.refuse = false
	a.biosUpdateTold = ""
	round()
	if u := srv.BIOSUpdate(co.admin, co.id, a.Identity.Computer); posts.count() != 5 || u.State != "dropped" || u.Outcome != "cleared" {
		t.Fatalf("started again: %d %+v", posts.count(), u)
	}
}

// A BIOS update fetched that waits for mains power is recorded once a window it passes so (part 33d-3c-2): in its
// window, or from its job's at once to the first window after; not outside them, nor in a window its install was
// tried in (which said why).
func TestRestarterBIOSOffMains(t *testing.T) {
	friday := verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"} // 2026-12-04 is a Friday
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, warsaw) }
	f := &fakeRestart{now: at(4, 17, 0), m: &verify.ComputerMaintenance{NoticeMinutes: 15, DeadlineDays: 3, Window: friday}}
	r := newRestarter(t, f)
	said := 0
	r.BIOSOffMains = func() { said++ }
	f.bios = BIOSUpdateWait{OffMains: true}
	r.Step()
	if said != 0 {
		t.Fatal("said outside the window")
	}
	for _, now := range []time.Time{at(4, 18, 1), at(4, 18, 30), at(4, 21, 59)} {
		f.now = now
		r.Step()
	}
	if said != 1 {
		t.Fatalf("in the window: %d", said)
	}
	f.now = at(11, 18, 1)
	r.Step()
	if said != 2 {
		t.Fatalf("the next window: %d", said)
	}
	f.now, f.bios = at(18, 18, 30), BIOSUpdateWait{OffMains: true, Tried: at(18, 18, 10)}
	r.Step()
	if said != 2 {
		t.Fatal("said in a window its install was tried in")
	}
	f.now, f.bios = at(19, 10, 1), BIOSUpdateWait{OffMains: true, At: at(19, 10, 0)}
	r.Step()
	f.now = at(19, 12, 0)
	r.Step()
	if said != 3 || len(f.shown) != 0 || len(f.restarted) != 0 {
		t.Fatalf("at once: %d %+v %q", said, f.shown, f.restarted)
	}
}
