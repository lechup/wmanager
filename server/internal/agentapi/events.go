package agentapi

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/events"
	"github.com/lechup/wmanager/server/internal/loki"
)

// Security events (v1.2, requirement 29): a computer gives what it read from Windows' event logs; the server keeps
// it (events.Take) and passes the events new to it to the company's Loki, as its logs (best effort: they are kept here
// either way).

// EventsSend is what a computer gives: its send's id (32 hex, the same when given again), its events, the counts it
// dropped over its limit by kind, and the stretches of its logs it lost.
type EventsSend struct {
	Send    string                     `json:"send"`
	Events  []agentproto.SecurityEvent `json:"events"`
	Dropped map[string]int             `json:"dropped"`
	Lost    []agentproto.LostEvents    `json:"lost"`
}

// MaxEventsBody is the largest send (MaxEventsBatch events of a few fields each), MaxEventSends how many the server
// takes at once, for all its computers (each read whole before its signature is checked), and MaxEventTokens the most
// JSON tokens a send has (counted before it is read: many tiny events would cost far more than its size).
const (
	MaxEventsBody  = 1 << 20
	MaxEventSends  = 8
	MaxEventTokens = agentproto.MaxEventsBatch*40 + 1000
)

func (a *API) securityEvents(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	a.mu.Lock()
	if a.eventsOf[c.ID] { // one send of a computer at a time: the others don't wait in the server's places
		a.mu.Unlock()
		fail(w, http.StatusTooManyRequests, "the server is taking another send of this computer: ask again later")
		return
	}
	if a.eventsOf == nil {
		a.eventsOf = map[string]bool{}
	}
	a.eventsOf[c.ID] = true
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(a.eventsOf, c.ID); a.mu.Unlock() }()
	raw, err := io.ReadAll(r.Body) // read whole by signed, at most MaxEventsBody (Handler)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	if n, err := countTokens(raw); err != nil || n > MaxEventTokens {
		fail(w, http.StatusBadRequest, "not a send of security events this call takes")
		return
	}
	var in EventsSend
	if err := json.Unmarshal(raw, &in); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	now := a.Auth.Now()
	taken, err := events.Take(r.Context(), a.Store, c, in.Send, in.Events, in.Dropped, in.Lost, now)
	if errors.Is(err, events.ErrEvents) {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	if len(taken.Kept) > 0 {
		// After the answer, not in the server's places: a Loki slow to answer holds nobody up
		go a.pushEvents(context.WithoutCancel(r.Context()), c, taken.Kept, now)
	}
	out(w, http.StatusOK, struct {
		Kept    int            `json:"kept"`
		Dropped map[string]int `json:"dropped"`
	}{len(taken.Kept), taken.Dropped})
}

// pushEvents passes events to the company's Loki (its own, else the server's in its tenant), one line each, at the
// time the server took them (Loki refuses times long past: the event's own is in the line), its labels the server's
// (the computer from the signed request); a Loki that can't be reached is said in the server's log only.
func (a *API) pushEvents(ctx context.Context, c computers.Computer, evs []agentproto.SecurityEvent, now time.Time) {
	server := ""
	if a.LokiURL != nil {
		server = a.LokiURL()
	}
	target, ok, err := loki.TargetOf(ctx, a.Store, c.Company, server)
	if err != nil || !ok {
		return
	}
	streams := map[string]*logStream{}
	for i, e := range evs {
		st := streams[e.Kind]
		if st == nil {
			st = &logStream{Stream: map[string]string{"service_name": "wmanager", "job": "security-events", "kind": e.Kind,
				"host": strings.ToLower(c.Name), "computer": c.ID}}
			streams[e.Kind] = st
		}
		line, err := json.Marshal(map[string]any{"kind": e.Kind, "at": e.At.UTC(), "log": e.Log, "id": e.ID, "record": e.Record,
			"fields": e.Fields})
		if err != nil {
			continue
		}
		st.Values = append(st.Values, [2]string{strconv.FormatInt(now.UnixNano()+int64(i), 10), string(line)})
	}
	var batch logBatch
	for _, k := range slices.Sorted(maps.Keys(streams)) {
		batch.Streams = append(batch.Streams, *streams[k])
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return
	}
	var client *http.Client
	switch {
	case target.Tenant == "" && a.OwnLokiClient != nil:
		client = a.OwnLokiClient()
	case a.LokiClient != nil:
		client = a.LokiClient()
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := loki.Push(pctx, client, target, body); err != nil {
		a.Log.Warn("agent api: passing a computer's security events to Loki", "computer", c.ID, "err", err)
	}
}
