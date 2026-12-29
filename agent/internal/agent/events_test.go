package agent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
)

// A computer's security events on the server (v1.2, requirement 29): kept once by their record; at most 600 an hour,
// the rest (new to the server) counted by kind with those the computer dropped; the stretches lost kept; a send given
// again (its answer lost) counting nothing twice; a send with one event not in form refused whole; the new events
// passed to Loki after the answer, at the time the server took them (their own in the line), a Loki down refusing
// nothing.
func TestSecurityEventsSend(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	var mu sync.Mutex
	var pushed []string
	down := false
	loki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if down {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		pushed = append(pushed, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer loki.Close()
	srv.SetLoki(loki.URL)
	now := srv.Now()
	ev := func(rec int64, kind string) agentproto.SecurityEvent {
		e := agentproto.SecurityEvent{Kind: kind, At: now.Add(-30 * 24 * time.Hour), Log: "Security", ID: 4625, Record: rec,
			Fields: map[string]string{"account": "anna", "logon_type": "2", "status": "0xc000006d", "sub_status": "0xc000006a"}}
		switch kind {
		case agentproto.EventAdmins:
			e.ID, e.Fields = 4732, map[string]string{"action": "added", "member": `OFFICE-03\anna`, "member_sid": "S-1-5-21-1-2-3-1001", "by": `OFFICE-03\tester`}
		case agentproto.EventLogCleared:
			e.Log, e.ID, e.Fields = "System", 104, map[string]string{"log": "Application", "by": `OFFICE-03\tester`}
		}
		return e
	}
	send := func(id string, evs []agentproto.SecurityEvent, dropped map[string]int, lost []agentproto.LostEvents) (int, map[string]int) {
		t.Helper()
		kept, dr, err := a.Client.SendEvents(ctx, fmt.Sprintf("%032x", id), evs, dropped, lost)
		if err != nil {
			t.Fatal(err)
		}
		return kept, dr
	}
	first := []agentproto.SecurityEvent{ev(1, agentproto.EventAdmins), ev(2, agentproto.EventSignInFailed)}
	gap := []agentproto.LostEvents{{Log: "Security", From: 100, To: 900}}
	if kept, dr := send("1", first, map[string]int{agentproto.EventSignInFailed: 5}, gap); kept != 2 || dr[agentproto.EventSignInFailed] != 5 {
		t.Fatalf("the send: %d %v", kept, dr)
	}
	// Given again, its answer lost: nothing counted twice
	if kept, dr := send("1", first, map[string]int{agentproto.EventSignInFailed: 5}, gap); kept != 0 || dr[agentproto.EventSignInFailed] != 0 {
		t.Fatalf("given again: %d %v", kept, dr)
	}
	// Loki got the two, at the time the server took them, their own in the line, labelled by the server
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(pushed)
		mu.Unlock()
		if n >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	if len(pushed) != 1 || !strings.Contains(pushed[0], `"job":"security-events"`) || !strings.Contains(pushed[0], `"host":"office-03"`) ||
		!strings.Contains(pushed[0], `"computer":"`+pc+`"`) || !strings.Contains(pushed[0], fmt.Sprint(now.Truncate(time.Second).Unix())[:6]) {
		t.Fatalf("pushed: %q", pushed)
	}
	var batch struct {
		Streams []struct {
			Values [][2]string `json:"values"`
		} `json:"streams"`
	}
	if err := json.Unmarshal([]byte(pushed[0]), &batch); err != nil || len(batch.Streams) != 2 ||
		!strings.HasPrefix(batch.Streams[0].Values[0][0], fmt.Sprint(now.Unix())[:8]) || !strings.Contains(batch.Streams[0].Values[0][1], `"at":"`) {
		t.Fatalf("the batch: %+v %v", batch, err)
	}
	down = true // the next ones refused by Loki: kept here all the same
	mu.Unlock()
	// A log cleared (added 2026-12-07), from the System log
	if kept, dr := send("c1", []agentproto.SecurityEvent{ev(3, agentproto.EventLogCleared)}, map[string]int{agentproto.EventLogCleared: 1}, nil); kept != 1 ||
		dr[agentproto.EventLogCleared] != 1 {
		t.Fatalf("a log cleared: %d %v", kept, dr)
	}
	// Over 600 an hour: the rest counted; given again, those kept not counted
	var many []agentproto.SecurityEvent
	for i := range agentproto.MaxEventsBatch {
		many = append(many, ev(int64(10+i), agentproto.EventSignInFailed))
	}
	if kept, _ := send("2", many, nil, nil); kept != agentproto.MaxEventsBatch {
		t.Fatalf("500: %d", kept)
	}
	more := many[:0:0]
	for i := range 200 {
		more = append(more, ev(int64(1000+i), agentproto.EventSignInFailed))
	}
	kept, dr := send("3", more, nil, nil)
	if want := agentproto.MaxEventsHour - agentproto.MaxEventsBatch - 3; kept != want || dr[agentproto.EventSignInFailed] != 200-want {
		t.Fatalf("over the hour's limit: %d %v", kept, dr)
	}
	if kept, dr := send("4", append(many[:10:10], more[:5]...), nil, nil); kept != 0 || dr[agentproto.EventSignInFailed] != 0 {
		t.Fatalf("kept ones given again over the limit: %d %v", kept, dr)
	}
	evs, drops, gaps := srv.SecurityEvents(pc)
	if len(evs) != agentproto.MaxEventsHour || evs[1] != "admins" || drops["signin_failed"] != 5+200-kept ||
		strings.Join(gaps, ",") != "Security 100-900" {
		t.Fatalf("kept: %d events, %v, %v", len(evs), drops, gaps)
	}
	// Refused whole: a field not in form (its value not said back), a send's id not one, a stretch past the records
	bad := ev(5000, agentproto.EventSignInFailed)
	bad.Fields["password"] = "hunter2"
	for name, try := range map[string]func() error{
		"a field": func() error {
			_, _, err := a.Client.SendEvents(ctx, fmt.Sprintf("%032x", 5), []agentproto.SecurityEvent{ev(5001, agentproto.EventAdmins), bad}, nil, nil)
			return err
		},
		"a send's id": func() error {
			_, _, err := a.Client.SendEvents(ctx, "x", []agentproto.SecurityEvent{ev(5001, agentproto.EventAdmins)}, nil, nil)
			return err
		},
		"a stretch": func() error {
			_, _, err := a.Client.SendEvents(ctx, fmt.Sprintf("%032x", 6), nil, nil,
				[]agentproto.LostEvents{{Log: "Security", From: 1, To: agentproto.MaxRecord + 1}})
			return err
		},
	} {
		if err := try(); client.Status(err) != http.StatusBadRequest || strings.Contains(fmt.Sprint(err), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if evs, _, _ := srv.SecurityEvents(pc); evs[5001] != "" {
		t.Fatal("a refused send kept in part")
	}
}

// The agent's security events (v1.2, requirement 29): the first read only sets the bookmarks; the events after them
// given, the bookmarks moved only once the server took them; at most once EventsEvery; a send not answered given
// again as it was (its id, events, counts, stretches; no read meanwhile), over the hour's limit counted once; a log
// made anew starting an epoch of its own, said as a stretch to the old one's end; the events that couldn't be read or
// aren't in form counted.
func TestShipEvents(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	now := srv.Now()
	var asked []map[string]int64
	next := EventsRead{Bookmarks: map[string]int64{"Security": 100, "System": 7}}
	a.ReadEvents = func(_ context.Context, b map[string]int64, max int) (EventsRead, error) {
		c := map[string]int64{}
		for k, v := range b {
			c[k] = v
		}
		asked = append(asked, c)
		return next, nil
	}
	ship := func() {
		t.Helper()
		a.eventsAt = time.Time{}
		a.shipEvents(ctx)
	}
	kept := func() eventsKept {
		t.Helper()
		var k eventsKept
		if err := read(a.Dir, EventsFile, &k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	server := a.Client.Server
	down := func() { a.Client.Server = "https://127.0.0.1:1" }
	up := func() { a.Client.Server = server }
	ev := func(rec int64) agentproto.SecurityEvent {
		return agentproto.SecurityEvent{Kind: agentproto.EventSignInFailed, At: now.Add(-time.Minute), Log: "Security", ID: 4625, Record: rec,
			Fields: map[string]string{"account": "anna\x07", "logon_type": "2"}}
	}
	ship()
	if len(asked) != 1 || len(asked[0]) != 0 || kept().Bookmarks["Security"] != 100 {
		t.Fatalf("the first read: %v %+v", asked, kept())
	}
	// The events after them, a field cleaned
	next = EventsRead{Events: []agentproto.SecurityEvent{ev(101), ev(102)}, Bookmarks: map[string]int64{"Security": 102, "System": 7}}
	ship()
	if asked[1]["Security"] != 100 {
		t.Fatalf("the bookmarks asked with: %v", asked[1])
	}
	if evs, _, _ := srv.SecurityEvents(pc); len(evs) != 2 || kept().Bookmarks["Security"] != 102 {
		t.Fatalf("given: %v %+v", evs, kept())
	}
	// At most once EventsEvery
	a.shipEvents(ctx)
	if len(asked) != 2 {
		t.Fatal("read again within EventsEvery")
	}

	// The server not answering, over the hour's limit: the bookmarks stay, the send kept as it was; given again with
	// no read meanwhile, its events, counts and stretches once
	k := kept()
	k.Sent = agentproto.MaxEventsHour - 1
	if err := write(a.Dir, EventsFile, &k); err != nil {
		t.Fatal(err)
	}
	next = EventsRead{Events: []agentproto.SecurityEvent{ev(103), ev(104), ev(105)}, Bookmarks: map[string]int64{"Security": 105, "System": 9},
		Lost: []agentproto.LostEvents{{Log: "System", From: 8, To: 8}}}
	down()
	ship()
	p := kept().Pending
	if kept().Bookmarks["Security"] != 102 || p == nil || len(p.Events) != 1 || p.Dropped["signin_failed"] != 2 || len(p.Lost) != 1 {
		t.Fatalf("after a send not answered: %+v", kept())
	}
	id := p.Send
	next = EventsRead{Events: []agentproto.SecurityEvent{ev(106)}, Bookmarks: map[string]int64{"Security": 106, "System": 9}}
	ship() // still down
	if len(asked) != 3 || kept().Pending.Send != id {
		t.Fatalf("read while a send is pending: %d reads, %+v", len(asked), kept().Pending)
	}
	up()
	ship()
	k = kept()
	if len(asked) != 3 || k.Pending != nil || k.Bookmarks["Security"] != 105 || k.Sent != agentproto.MaxEventsHour {
		t.Fatalf("given again: %d reads, %+v", len(asked), k)
	}
	evs, drops, gaps := srv.SecurityEvents(pc)
	if len(evs) != 3 || evs[103] == "" || drops["signin_failed"] != 2 || strings.Join(gaps, ",") != "System 8-8" {
		t.Fatalf("given once: %v %v %v", evs, drops, gaps)
	}

	// The Security log made anew: its records numbered from 1, given past the old epoch; the stretch to the old one's end; one
	// event that couldn't be read and one not in form counted
	k.Sent, k.Hour = 0, time.Time{}
	if err := write(a.Dir, EventsFile, &k); err != nil {
		t.Fatal(err)
	}
	future := ev(3)
	future.At = now.Add(time.Hour)
	next = EventsRead{Events: []agentproto.SecurityEvent{ev(2), future}, Bookmarks: map[string]int64{"Security": 3, "System": 9},
		Renumbered: []string{"Security"}, Unread: map[string]int{"usb": 1, "nonsense": 4}}
	ship()
	if asked[3]["Security"] != 105 {
		t.Fatalf("asked with: %v", asked[3])
	}
	k = kept()
	if k.Epochs["Security"] != 1 || k.Bookmarks["Security"] != 3 || k.Pending != nil {
		t.Fatalf("after the log made anew: %+v", k)
	}
	evs, drops, gaps = srv.SecurityEvents(pc)
	end := agentproto.RecordOf(1, 0) - 1
	if evs[agentproto.RecordOf(1, 2)] != "signin_failed" || len(evs) != 4 || drops["usb"] != 1 || drops["signin_failed"] != 3 ||
		gaps[len(gaps)-1] != fmt.Sprintf("Security 106-%d", end) || !(agentproto.LostEvents{Log: "Security", From: 106, To: end}).Renumbered() {
		t.Fatalf("after the log made anew: %v %v %v", evs, drops, gaps)
	}
	// The next read asks from the bookmark of the new epoch, its events past it
	next = EventsRead{Events: []agentproto.SecurityEvent{ev(4)}, Bookmarks: map[string]int64{"Security": 4, "System": 9}}
	ship()
	if evs, _, _ := srv.SecurityEvents(pc); asked[4]["Security"] != 3 || evs[agentproto.RecordOf(1, 4)] == "" {
		t.Fatalf("the new epoch: %v %v", asked[4], evs)
	}
}

// A send of the security events the server refuses for good (400, 413; the review of 2026-12-29): dropped, its
// events and counts told as dropped with the next send (once: a send that carried them and is refused too carries
// none), the bookmarks moved past it and the logs read again. A send refused (400) has its events checked again by
// the server's clock and is given again at once: one read while the clock was wrong (two years back) counted instead,
// the rest given, the send's id kept. Not before it is given: the agent's clock wrong now drops nothing.
func TestShipEventsRefused(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	now := srv.Now()
	reads := 0
	next := EventsRead{Bookmarks: map[string]int64{"Security": 100}}
	a.ReadEvents = func(context.Context, map[string]int64, int) (EventsRead, error) {
		reads++
		return next, nil
	}
	ship := func() {
		t.Helper()
		a.eventsAt = time.Time{}
		a.shipEvents(ctx)
	}
	kept := func() eventsKept {
		t.Helper()
		var k eventsKept
		if err := read(a.Dir, EventsFile, &k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	pend := func(p eventsPending) {
		t.Helper()
		k := kept()
		k.Pending = &p
		if err := write(a.Dir, EventsFile, &k); err != nil {
			t.Fatal(err)
		}
	}
	server := a.Client.Server
	ev := func(rec int64, at time.Time) agentproto.SecurityEvent {
		return agentproto.SecurityEvent{Kind: agentproto.EventSignInFailed, At: at, Log: "Security", ID: 4625, Record: rec,
			Fields: map[string]string{"account": "anna", "logon_type": "2"}}
	}
	ship() // the first read: the bookmarks only

	// Read while the clock was two years back, given once it is right: not answered, kept as it was; refused, that
	// event counted and the other given at once, the id the same
	id := strings.Repeat("a1", 16)
	pend(eventsPending{Send: id, Events: []agentproto.SecurityEvent{ev(101, now.Add(-2*365*24*time.Hour)), ev(102, now.Add(-time.Minute))},
		Bookmarks: map[string]int64{"Security": 102}})
	a.Client.Server = "https://127.0.0.1:1"
	ship()
	if p := kept().Pending; p == nil || p.Send != id || len(p.Events) != 2 || p.Dropped["signin_failed"] != 0 {
		t.Fatalf("not answered: %+v", p)
	}
	a.Client.Server = server
	ship()
	evs, drops, _ := srv.SecurityEvents(pc)
	if k := kept(); len(evs) != 1 || evs[102] == "" || drops["signin_failed"] != 1 || k.Pending != nil || k.Bookmarks["Security"] != 102 {
		t.Fatalf("given: %v %v %+v", evs, drops, k)
	}

	// The agent's clock wrong now (two years ahead: a start before Windows set it), the server's right: given as it
	// is, nothing dropped by the agent's clock
	a.Clock = func() time.Time { return srv.Now().Add(2 * 365 * 24 * time.Hour) }
	pend(eventsPending{Send: strings.Repeat("d4", 16), Events: []agentproto.SecurityEvent{ev(105, now.Add(-time.Minute))},
		Bookmarks: map[string]int64{"Security": 102}})
	ship()
	a.Clock = nil
	evs, drops, _ = srv.SecurityEvents(pc)
	if k := kept(); evs[105] == "" || drops["signin_failed"] != 1 || k.Pending != nil {
		t.Fatalf("the agent's clock wrong: %v %v %+v", evs, drops, k)
	}

	// Refused for good (a count over what the server takes): dropped, its event and counts carried to the next send
	pend(eventsPending{Send: strings.Repeat("b2", 16), Events: []agentproto.SecurityEvent{ev(103, now.Add(-time.Minute))},
		Dropped: map[string]int{"usb": 2_000_000}, Bookmarks: map[string]int64{"Security": 103}})
	r := reads
	ship()
	if k := kept(); k.Pending != nil || k.Bookmarks["Security"] != 103 || k.Carry["signin_failed"] != 1 || k.Carry["usb"] != maxDropped ||
		reads != r {
		t.Fatalf("refused for good: %+v, %d reads", k, reads-r)
	}
	// The next round reads the logs again, from the bookmarks moved, and tells what was dropped
	next = EventsRead{Events: []agentproto.SecurityEvent{ev(104, now.Add(-time.Minute))}, Bookmarks: map[string]int64{"Security": 104}}
	ship()
	evs, drops, _ = srv.SecurityEvents(pc)
	if k := kept(); reads != r+1 || evs[103] != "" || evs[104] == "" || drops["signin_failed"] != 2 || drops["usb"] != maxDropped ||
		k.Pending != nil || k.Carry != nil || k.Bookmarks["Security"] != 104 {
		t.Fatalf("after it: %d reads, %v %v %+v", reads-r, evs, drops, k)
	}

	// One that carried counts and is refused too: nothing carried again
	pend(eventsPending{Send: strings.Repeat("c3", 16), Carried: true, Dropped: map[string]int{"usb": 2_000_000},
		Bookmarks: map[string]int64{"Security": 104}})
	ship()
	if k := kept(); k.Pending != nil || k.Carry != nil {
		t.Fatalf("a send that carried counts, refused: %+v", k)
	}
}

// The agent's refusals of signed statements (v1.3): a state, an admin list or a job that doesn't check, kept once a
// statement (the server offers a refused state at each poll; the state held offered again is none), given to the
// server first with the events read, and forgotten once it took them.
func TestRefusedSent(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	a.ReadEvents = func(_ context.Context, b map[string]int64, max int) (EventsRead, error) {
		return EventsRead{Bookmarks: map[string]int64{"Security": 1}}, nil
	}
	ship := func() {
		t.Helper()
		a.eventsAt = time.Time{}
		a.shipEvents(ctx)
	}
	queued := func() refusedKept {
		t.Helper()
		var k refusedKept
		if err := read(a.Dir, RefusedFile, &k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	bad := verify.Signed{Statement: []byte(`{"type":"state","serial":99}`), Key: "not-a-key"}
	for range 3 { // a poll each
		if _, err := a.take(&client.News{State: &bad}); !errors.Is(err, ErrRefused) {
			t.Fatalf("a bad state taken: %v", err)
		}
	}
	if a.Held.State != nil { // the state held, offered again, isn't a refusal
		held := *a.Held.State
		_, _ = a.take(&client.News{State: &held})
	}
	if _, _, why := a.checkJob(verify.Signed{Statement: []byte(`{"type":"job"}`), Key: "not-a-key"}); why == "" {
		t.Fatal("a bad job taken")
	}
	k := queued()
	// The job's statement has no id: a statement, not a job (no run's alert comes for it)
	if len(k.Queue) != 2 || k.Queue[0].Fields["what"] != RefusedState || k.Queue[1].Fields["what"] != RefusedStatement ||
		k.Queue[0].Fields["statement"] != statementHash(bad) || k.Queue[0].Fields["signer"] != "not-a-key" || k.Queue[0].Log != agentproto.AgentLog ||
		k.Queue[1].Record <= k.Queue[0].Record {
		t.Fatalf("the refusals kept: %+v", k)
	}
	ship()
	evs, _, _ := srv.SecurityEvents(pc)
	if len(evs) != 2 || evs[k.Queue[0].Record] != agentproto.EventRefused || len(queued().Queue) != 0 {
		t.Fatalf("given: %v, %+v", evs, queued())
	}
	// Seen once: offered again, no refusal more
	_, _ = a.take(&client.News{State: &bad})
	if len(queued().Queue) != 0 {
		t.Fatal("a refusal kept twice")
	}
}

// The refusals' edges: given while Windows' logs can't be read; numbered past an older file put back (a snapshot),
// none taken for one the server has; one whose time is far off the clock counted, not given again and again.
func TestRefusedEdges(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	a.ReadEvents = func(context.Context, map[string]int64, int) (EventsRead, error) {
		return EventsRead{}, errors.New("no PowerShell")
	}
	ship := func() {
		t.Helper()
		a.eventsAt = time.Time{}
		a.shipEvents(ctx)
	}
	bad := func(n int) verify.Signed {
		return verify.Signed{Statement: []byte(fmt.Sprintf(`{"type":"state","serial":%d}`, n)), Key: "not-a-key"}
	}
	a.noteRefused(RefusedState, bad(1), "x")
	ship()
	if evs, _, _ := srv.SecurityEvents(pc); len(evs) != 1 {
		t.Fatalf("while the logs can't be read: %v", evs)
	}
	// An older file put back
	var before refusedKept
	if err := read(a.Dir, RefusedFile, &before); err != nil {
		t.Fatal(err)
	}
	a.noteRefused(RefusedState, bad(2), "x")
	ship()
	if err := write(a.Dir, RefusedFile, &before); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	a.noteRefused(RefusedState, bad(3), "x")
	ship()
	if evs, _, _ := srv.SecurityEvents(pc); len(evs) != 3 {
		t.Fatalf("after an older file put back: %v", evs)
	}
	// Far off the clock: counted dropped, forgotten
	var k refusedKept
	if err := read(a.Dir, RefusedFile, &k); err != nil {
		t.Fatal(err)
	}
	k.Queue = append(k.Queue, agentproto.SecurityEvent{Kind: agentproto.EventRefused, At: time.Now().Add(time.Hour), Log: agentproto.AgentLog,
		ID: 1, Record: k.Next, Fields: map[string]string{"what": "state", "why": "x"}})
	k.Next++
	if err := write(a.Dir, RefusedFile, &k); err != nil {
		t.Fatal(err)
	}
	ship()
	evs, drops, _ := srv.SecurityEvents(pc)
	if err := read(a.Dir, RefusedFile, &k); err != nil || len(evs) != 3 || drops[agentproto.EventRefused] != 1 || len(k.Queue) != 0 {
		t.Fatalf("one far off the clock: %v %v %+v %v", evs, drops, k, err)
	}
}
