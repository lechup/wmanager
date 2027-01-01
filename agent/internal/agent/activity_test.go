package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/activity"
	"github.com/lechup/wmanager/server/servertest"
)

// The statistics' days to the server (v1.5, part 44c-2): a date over given, the day before only from 02:00, today's
// not; each day once, again whole when it changed (the server's in its place); a day the server refuses not given
// again unless it changes; one of an employee not on the list answered and not given again; the days given kept
// across a restart.
func TestActivitySend(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	a.Identity.EnrolledAt = time.Now().AddDate(0, 0, -7)
	anna := srv.Employee(acme.id, "Anna")
	a.ActivityDir = filepath.Join(t.TempDir(), "activity")
	st := activity.Store{Dir: a.ActivityDir}
	now := time.Now().Local()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	date := func(back int) string { return midnight.AddDate(0, 0, -back).Format(time.DateOnly) }
	clock := midnight.Add(time.Hour) // 01:00
	a.Clock = func() time.Time { return clock }
	save := func(back int, days ...activity.Day) {
		t.Helper()
		for i := range days {
			days[i].Date = date(back)
		}
		if err := st.Save(date(back), days); err != nil {
			t.Fatal(err)
		}
	}
	person := func(active int64) activity.Day {
		return activity.Day{Employee: anna, ActiveMs: active, Programs: []activity.ProgramTime{{Program: `C:\a.exe`, Ms: active}},
			Marks: map[string]int64{"Security": 7}}
	}
	save(3, person(1000), activity.Day{Employee: activity.Computer, Power: &activity.Power{Sleeps: 2}})
	save(1, person(2000))
	save(0, person(3000))
	round := func(at time.Time) {
		t.Helper()
		clock = at
		a.activityAt = time.Time{}
		a.shipActivity(ctx)
	}
	round(midnight.Add(time.Hour))
	got := srv.ActivityDays(pc)
	if len(got) != 2 || got[date(3)+" "+anna] != 1000 || got[date(3)] != 2 {
		t.Fatalf("at 01:00: %v", got)
	}
	round(midnight.Add(2*time.Hour + time.Minute))
	if got = srv.ActivityDays(pc); len(got) != 3 || got[date(1)+" "+anna] != 2000 {
		t.Fatalf("at 02:01: %v", got)
	}
	// Not given again unchanged: no rev used
	revNow := func(ag *Agent) int64 {
		t.Helper()
		var k activityKept
		if err := read(ag.Dir, ActivityFile, &k); err != nil {
			t.Fatal(err)
		}
		return k.Rev
	}
	rev := revNow(a)
	round(midnight.Add(3 * time.Hour))
	if revNow(a) != rev {
		t.Fatal("given again unchanged")
	}
	// No answer (a call cut): the round ends, the day given at the next
	save(1, person(2400))
	cut, cancel := context.WithCancel(ctx)
	cancel()
	clock, a.activityAt = midnight.Add(3*time.Hour+5*time.Minute), time.Time{}
	a.shipActivity(cut)
	if got = srv.ActivityDays(pc); got[date(1)+" "+anna] != 2000 {
		t.Fatalf("a cut call: %v", got)
	}
	round(midnight.Add(3*time.Hour + 10*time.Minute))
	if got = srv.ActivityDays(pc); got[date(1)+" "+anna] != 2400 {
		t.Fatalf("after a cut call: %v", got)
	}
	// Not looked at again within 10 minutes
	save(1, person(2450))
	clock = midnight.Add(3*time.Hour + 15*time.Minute)
	a.shipActivity(ctx)
	if got = srv.ActivityDays(pc); got[date(1)+" "+anna] != 2400 {
		t.Fatalf("within 10 minutes: %v", got)
	}
	// Changed (a late source): given again whole, the server's in its place; across a restart too
	save(1, person(2500))
	if err := write(a.Dir, ActivityNoticeFile, noticeKept{Announced: "2027-01-01"}); err != nil {
		t.Fatal(err)
	}
	b, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	if k := b.noticeNow.Load(); k == nil || k.Announced != "2027-01-01" { // (v1.5, part 44e-3a)
		t.Fatal("the statistics' notice kept isn't read at the load")
	}
	b.Client.HTTP.Transport, b.Log, b.ActivityDir = a.Client.HTTP.Transport, a.Log, a.ActivityDir
	b.Identity.EnrolledAt = a.Identity.EnrolledAt
	round2 := func(at time.Time) {
		t.Helper()
		clock = at
		b.Clock = a.Clock
		b.activityAt = time.Time{}
		b.shipActivity(ctx)
	}
	round2(midnight.Add(4 * time.Hour))
	if got = srv.ActivityDays(pc); got[date(1)+" "+anna] != 2500 || len(got) != 3 {
		t.Fatalf("changed: %v", got)
	}
	// The clock set back: the day changed again still given after the one before
	save(1, person(2700))
	round2(midnight.Add(3*time.Hour + 30*time.Minute))
	if got = srv.ActivityDays(pc); got[date(1)+" "+anna] != 2700 {
		t.Fatalf("the clock set back: %v", got)
	}
	// A day the server refuses (a computer's own without its power): not given again unless it changes; one of an
	// employee not on the list answered, not given again
	save(2, activity.Day{Employee: activity.Computer}, activity.Day{Employee: "0123456789abcdef0123456789abcdef", ActiveMs: 5})
	round2(midnight.Add(5 * time.Hour))
	before := srv.ActivityReceived(pc)
	var k activityKept
	if err := read(b.Dir, ActivityFile, &k); err != nil || len(k.Sent[date(2)]) != 2 {
		t.Fatalf("the refused one kept as given: %+v %v", k, err)
	}
	rev = k.Rev
	round2(midnight.Add(6 * time.Hour))
	if err := read(b.Dir, ActivityFile, &k); err != nil || k.Rev != rev || srv.ActivityReceived(pc) != before {
		t.Fatal("given again:", k.Rev, rev)
	}
	// A rev left ahead by a clock that was: from now again, the day taken
	k.Rev = clock.Add(400 * 24 * time.Hour).UnixMilli()
	if err := write(b.Dir, ActivityFile, &k); err != nil {
		t.Fatal(err)
	}
	save(1, person(2600))
	round2(midnight.Add(6*time.Hour + 30*time.Minute))
	if got = srv.ActivityDays(pc); got[date(1)+" "+anna] != 2600 {
		t.Fatalf("after a rev ahead: %v", got)
	}
	// A date before the enrollment isn't given
	b.Identity.EnrolledAt = midnight.Add(-12 * time.Hour)
	save(2, person(7))
	round2(midnight.Add(6*time.Hour + 45*time.Minute))
	if got = srv.ActivityDays(pc); got[date(2)+" "+anna] != 0 {
		t.Fatalf("a date before the enrollment given: %v", got)
	}
	b.Identity.EnrolledAt = a.Identity.EnrolledAt
	// A date no longer kept: its hashes go
	if err := os.Remove(filepath.Join(a.ActivityDir, "activity-"+date(3)+".json")); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.Dates(); len(ds) != 3 {
		t.Fatal("dates:", ds)
	}
	round2(midnight.Add(7 * time.Hour))
	k = activityKept{}
	if err := read(b.Dir, ActivityFile, &k); err != nil || k.Sent[date(3)] != nil || len(k.Sent) != 2 {
		t.Fatal("a date gone kept:", k.Sent)
	}
	// The server's clock ahead with the computer's, both set right since: the revs after the latest answered
	save(1, person(2800))
	round2(midnight.Add(10 * time.Hour))
	save(1, person(2900))
	round2(midnight.Add(7*time.Hour + 15*time.Minute))
	if got = srv.ActivityDays(pc); got[date(1)+" "+anna] != 2900 {
		t.Fatalf("after the clocks ahead: %v", got)
	}
	// A round past its time gives no more (the polls not kept waiting)
	defer func(f time.Duration) { ActivityFor = f }(ActivityFor)
	ActivityFor = -time.Second
	save(1, person(3100))
	round2(midnight.Add(7*time.Hour + 30*time.Minute))
	if got = srv.ActivityDays(pc); got[date(1)+" "+anna] != 2900 {
		t.Fatalf("past its time: %v", got)
	}
}
