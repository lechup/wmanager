package agentapi

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/events"
	"github.com/lechup/wmanager/server/internal/loki"
)

// Security events (v1.2, requirement 29): a computer gives what it read from Windows' event logs; the server keeps
// it (events.Take) and passes the events new to it to the company's Loki, as its logs (best effort: they are kept here
// either way).

// EventsSend is what a computer gives: its events, the counts it dropped over its limit by kind, and the stretches of
// its logs it lost.
type EventsSend struct {
	Events  []agentproto.SecurityEvent `json:"events"`
	Dropped map[string]int             `json:"dropped"`
	Lost    []agentproto.LostEvents    `json:"lost"`
}

// MaxEventsBody is the largest send (MaxEventsBatch events of a few fields each), and MaxEventSends how many the
// server takes at once, for all its computers: each read whole before its signature is checked.
const (
	MaxEventsBody = 2 << 20
	MaxEventSends = 8
)

func (a *API) securityEvents(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	var in EventsSend
	if err := json.UnmarshalRead(r.Body, &in); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	taken, err := events.Take(r.Context(), a.Store, c, in.Events, in.Dropped, in.Lost, a.Auth.Now())
	if errors.Is(err, events.ErrEvents) {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	if len(taken.Kept) > 0 {
		a.pushEvents(r.Context(), c, taken.Kept)
	}
	out(w, http.StatusOK, struct {
		Kept    int            `json:"kept"`
		Dropped map[string]int `json:"dropped"`
	}{len(taken.Kept), taken.Dropped})
}

// pushEvents passes events to the company's Loki (its own, else the server's in its tenant), one line each, its
// labels the server's (the computer from the signed request); a Loki that can't be reached is said in the server's
// log only.
func (a *API) pushEvents(ctx context.Context, c computers.Computer, evs []agentproto.SecurityEvent) {
	server := ""
	if a.LokiURL != nil {
		server = a.LokiURL()
	}
	target, ok, err := loki.TargetOf(ctx, a.Store, c.Company, server)
	if err != nil || !ok {
		return
	}
	streams := map[string]*logStream{}
	for _, e := range evs {
		st := streams[e.Kind]
		if st == nil {
			st = &logStream{Stream: map[string]string{"service_name": "wmanager", "job": "security-events", "kind": e.Kind,
				"host": c.Name, "computer": c.ID}}
			streams[e.Kind] = st
		}
		line, err := json.Marshal(map[string]any{"kind": e.Kind, "log": e.Log, "id": e.ID, "record": e.Record, "fields": e.Fields})
		if err != nil {
			continue
		}
		st.Values = append(st.Values, [2]string{strconv.FormatInt(e.At.UnixNano(), 10), string(line)})
	}
	var batch logBatch
	for _, st := range streams {
		batch.Streams = append(batch.Streams, *st)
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
