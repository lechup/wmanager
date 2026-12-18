package agent

import (
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
)

// A computer's outages (v1.4, part 38c): its polls that got no answer, while in signed networks, from the first to
// the last, given once a poll is answered; kept across a restart (which ends the one going on); a short one, or one
// with one failure, not told; dropped when the server doesn't take them.
func TestOutages(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	office, lab := "3fba6824-e7fc-4543-a054-3f16f66d0167", "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01"
	var mu sync.Mutex
	var sent [][]agentproto.Outage
	status := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Outages []agentproto.Outage `json:"outages"`
		}
		if r.URL.Path != "/api/agent/v1/outages" || json.UnmarshalRead(r.Body, &in) != nil || !agentproto.ValidOutages(in.Outages) {
			http.Error(w, `{"error": "no"}`, http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if status != http.StatusOK {
			http.Error(w, `{"error": "not now"}`, status)
			return
		}
		sent = append(sent, in.Outages)
		w.Write([]byte("{}"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	newAgent := func() *Agent {
		c := &client.Client{Server: srv.URL, Key: newKey(t), HTTP: srv.Client(), Now: func() time.Time { return now }}
		return &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: func() time.Time { return now }, Client: c, Dir: dir}
	}
	a := newAgent()
	in := func(ids ...string) {
		a.mu.Lock()
		a.networksNow = &agentproto.Now{Networks: []agentproto.InNetwork{}}
		for _, id := range ids {
			a.networksNow.Networks = append(a.networksNow.Networks, agentproto.InNetwork{ID: id, Cable: true})
		}
		a.mu.Unlock()
	}
	ctx := t.Context()
	// How a poll's error counts: a request not answered (as a server gone gives), unlike an answer or one not made
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	_, noAnswer := (&client.Client{Server: gone.URL, Key: newKey(t), HTTP: gone.Client()}).Secrets(ctx)
	untrusted := httptest.NewTLSServer(http.NotFoundHandler()) // as a firewall looking into HTTPS answers
	defer untrusted.Close()
	_, refusedTLS := (&client.Client{Server: untrusted.URL, Key: newKey(t), HTTP: &http.Client{}}).Secrets(ctx)
	if !unreached(noAnswer) || unreached(refusedTLS) || unreached(errors.New("signing the request: the TPM is busy")) ||
		unreached(&client.Error{Status: http.StatusBadGateway}) {
		t.Fatalf("no answer: %v; TLS: %v", noAnswer, refusedTLS)
	}
	fail := func(d time.Duration) {
		now = now.Add(d)
		a.notePoll(ctx, noAnswer)
	}
	in(office)
	fail(0)
	fail(10 * time.Second)
	fail(5 * time.Minute)
	a.shipOutages(ctx) // not while it goes on
	if len(sent) != 0 || a.outages.kept.Now == nil || a.outages.kept.Now.Fails != 3 {
		t.Fatalf("going on: %+v %v", a.outages.kept, sent)
	}
	// A refusal, as an answer: it ends; then given
	a.notePoll(ctx, &client.Error{Status: http.StatusBadGateway})
	a.shipOutages(ctx)
	if len(sent) != 1 || len(sent[0]) != 1 || sent[0][0].Fails != 3 || sent[0][0].To.Sub(sent[0][0].From) != 5*time.Minute+10*time.Second ||
		sent[0][0].Networks[0] != office || a.outages.kept.ToGive != nil {
		t.Fatalf("given: %v %+v", sent, a.outages.kept)
	}
	// Not told: a failure alone; one shorter than OutageLeast; none in no network; a key that doesn't sign
	fail(time.Hour)
	a.notePoll(ctx, nil)
	fail(time.Hour)
	fail(agentproto.OutageLeast - time.Second)
	a.notePoll(ctx, nil)
	in()
	fail(time.Hour)
	fail(10 * time.Minute)
	in(office)
	a.notePoll(ctx, errors.New("signing the request: the TPM is busy"))
	a.notePoll(ctx, refusedTLS)
	a.notePoll(ctx, nil)
	if a.outages.kept.ToGive != nil || a.outages.kept.Now != nil {
		t.Fatalf("told: %+v", a.outages.kept)
	}
	// Another network meanwhile (a laptop carried off): the one going on ends, another begins
	fail(time.Hour)
	fail(2 * time.Minute)
	in(office, lab)
	fail(time.Minute)
	fail(2 * time.Minute)
	// A restart: the one going on ends where it was; none given before a poll reaches the server; what the server
	// doesn't take is kept, given OutagesEvery later
	a = newAgent()
	in(office)
	mu.Lock()
	status = http.StatusServiceUnavailable
	mu.Unlock()
	a.shipOutages(ctx)
	if len(sent) != 1 || len(a.outages.kept.ToGive) != 2 || a.outages.kept.Now != nil {
		t.Fatalf("after a restart: %+v", a.outages.kept)
	}
	a.notePoll(ctx, nil)
	a.shipOutages(ctx)
	mu.Lock()
	status = http.StatusOK
	mu.Unlock()
	a.shipOutages(ctx)
	if len(sent) != 1 || len(a.outages.kept.ToGive) != 2 {
		t.Fatalf("given again at once: %v", sent)
	}
	now = now.Add(OutagesEvery)
	a.shipOutages(ctx)
	if len(sent) != 2 || len(sent[1]) != 2 || sent[1][0].Networks[0] != office || len(sent[1][0].Networks) != 1 ||
		len(sent[1][1].Networks) != 2 || sent[1][1].To.Sub(sent[1][1].From) != 2*time.Minute {
		t.Fatalf("given after: %v", sent)
	}
	// MaxOutages kept at most, the oldest dropped; a server that doesn't take them (404): dropped
	for range agentproto.MaxOutages + 3 {
		fail(time.Hour)
		fail(agentproto.OutageLeast)
		a.notePoll(ctx, &client.Error{Status: http.StatusTooManyRequests})
	}
	if len(a.outages.kept.ToGive) != agentproto.MaxOutages || !a.outages.kept.ToGive[agentproto.MaxOutages-1].To.Equal(now) {
		t.Fatalf("kept: %d", len(a.outages.kept.ToGive))
	}
	mu.Lock()
	status = http.StatusNotFound
	mu.Unlock()
	a.notePoll(ctx, nil)
	a.shipOutages(ctx)
	if a.outages.kept.ToGive != nil {
		t.Fatalf("not dropped: %d", len(a.outages.kept.ToGive))
	}
	if b := newAgent(); func() bool { b.loadOutages(); return b.outages.kept.ToGive != nil }() {
		t.Fatal("dropped, still in the file")
	}
	// A gap past OutageGap between failures (the computer asleep): the one going on ends, another begins
	fail(time.Hour)
	fail(time.Minute)
	fail(agentproto.OutageGap + time.Second)
	fail(time.Minute)
	if len(a.outages.kept.ToGive) != 1 || a.outages.kept.ToGive[0].Fails != 2 || a.outages.kept.ToGive[0].To.Sub(a.outages.kept.ToGive[0].From) != time.Minute ||
		a.outages.kept.Now == nil || a.outages.kept.Now.Fails != 2 {
		t.Fatalf("after a gap: %+v", a.outages.kept)
	}
}

// The wait after failures: twice as long each time, WaitMost at most, WaitInNetworks in signed networks.
func TestAfterFailure(t *testing.T) {
	if afterFailure(0, false) != WaitFirst || afterFailure(10, false) != WaitMost || afterFailure(0, true) != WaitFirst ||
		afterFailure(10, true) != WaitInNetworks {
		t.Fatal(afterFailure(10, false), afterFailure(10, true))
	}
	a := &Agent{}
	if a.inSignedNetworks() {
		t.Fatal("in networks with none told")
	}
	a.networksNow = &agentproto.Now{Networks: []agentproto.InNetwork{{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167"}}}
	if !a.inSignedNetworks() {
		t.Fatal("not in its network")
	}
}
