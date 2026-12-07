package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/lechup/wmanager/internal/agentproto"
)

// Security events (v1.2, requirement 29; decided 2026-12-05, docs/v1.2.md "29 Security events"): the agent reads them
// from Windows' event logs (ReadEvents, its platform's), each log from its last record (a bookmark kept here; the
// first read starts from then, not the whole log), at most once a minute, and gives them to the server in batches:
// at most agentproto.MaxEventsHour an hour, the rest counted by kind. The bookmarks move only once the server took
// the send; a send not answered is given again with its id, its counts and stretches (the server counts it once).

// EventsFile is what the agent keeps of its security events: the bookmarks, the hour's count, the send pending.
const EventsFile = "events.json"

// EventsEvery is how often the logs are read at most; EventsReadFor how long a read may take.
var (
	EventsEvery   = time.Minute
	EventsReadFor = 2 * time.Minute
)

// EventsRead is what a read of the logs gives: the events after the bookmarks (at most the number asked for), the
// bookmarks after them (the newest record of a log read the first time, with none of its events), and the stretches
// lost (records rolled over since the bookmark).
type EventsRead struct {
	Events    []agentproto.SecurityEvent
	Bookmarks map[string]int64
	Lost      []agentproto.LostEvents
}

// eventsKept is EventsFile.
type eventsKept struct {
	Bookmarks map[string]int64 `json:"bookmarks"`
	Hour      time.Time        `json:"hour,omitzero"`
	Sent      int              `json:"sent,omitzero"`
	Pending   *eventsPending   `json:"pending,omitzero"`
}

// eventsPending is a send the server didn't answer: given again with the same id, counts and stretches.
type eventsPending struct {
	Send    string                  `json:"send"`
	Dropped map[string]int          `json:"dropped,omitzero"`
	Lost    []agentproto.LostEvents `json:"lost,omitzero"`
}

// shipEvents reads the security events after the bookmarks and gives them to the server, at most once EventsEvery.
func (a *Agent) shipEvents(ctx context.Context) {
	if a.ReadEvents == nil {
		return
	}
	now := a.now()
	if !a.eventsAt.IsZero() && now.Sub(a.eventsAt) < EventsEvery && !now.Before(a.eventsAt) {
		return
	}
	a.eventsAt = now
	var kept eventsKept
	if err := read(a.Dir, EventsFile, &kept); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.Log.Warn("the security events' bookmarks can't be read: read from now", "err", err)
		kept = eventsKept{}
	}
	if kept.Bookmarks == nil {
		kept.Bookmarks = map[string]int64{}
	}
	rctx, cancel := context.WithTimeout(ctx, EventsReadFor)
	got, err := a.ReadEvents(rctx, kept.Bookmarks, agentproto.MaxEventsBatch)
	cancel()
	if err != nil {
		a.Log.Warn("couldn't read the security events", "err", err)
		return
	}
	if hour := now.UTC().Truncate(time.Hour); !kept.Hour.Equal(hour) {
		kept.Hour, kept.Sent = hour, 0
	}
	// The send pending is given again as it was; a new one counts the events over the hour's limit
	pending := kept.Pending
	if pending == nil {
		b := make([]byte, 16)
		rand.Read(b)
		pending = &eventsPending{Send: hex.EncodeToString(b), Dropped: map[string]int{}, Lost: got.Lost}
	}
	var send []agentproto.SecurityEvent
	for _, e := range got.Events {
		e = cleanEvent(e)
		if err := agentproto.CheckEvent(e, now); err != nil {
			a.Log.Warn("a security event left out", "kind", e.Kind, "record", e.Record, "err", err)
			continue
		}
		if kept.Pending == nil && kept.Sent+len(send) >= agentproto.MaxEventsHour {
			pending.Dropped[e.Kind]++
			continue
		}
		send = append(send, e)
	}
	if len(send) == 0 && len(pending.Lost) == 0 && countsZero(pending.Dropped) {
		kept.Bookmarks, kept.Pending = got.Bookmarks, nil
		if err := write(a.Dir, EventsFile, &kept); err != nil {
			a.Log.Warn("couldn't keep the security events' bookmarks", "err", err)
		}
		return
	}
	kept.Pending = pending // kept before it is sent: a send not answered is given again with its id
	if err := write(a.Dir, EventsFile, &kept); err != nil {
		a.Log.Warn("couldn't keep the security events' send", "err", err)
		return
	}
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	n, _, err := a.Client.SendEvents(sctx, pending.Send, send, pending.Dropped, pending.Lost)
	cancel()
	if err != nil {
		a.Log.Warn("couldn't give the server the security events; again at the next round", "err", err)
		return
	}
	kept.Sent += len(send)
	kept.Bookmarks, kept.Pending = got.Bookmarks, nil
	if err := write(a.Dir, EventsFile, &kept); err != nil {
		a.Log.Warn("couldn't keep the security events' bookmarks", "err", err)
	}
	if n > 0 {
		a.Log.Info("security events given", "kept", n)
	}
}

func countsZero(m map[string]int) bool {
	for _, n := range m {
		if n != 0 {
			return false
		}
	}
	return true
}

// cleanEvent makes an event's fields one line each, of at most agentproto.MaxEventField characters: a control,
// formatting or separator character a space, the rest cut.
func cleanEvent(e agentproto.SecurityEvent) agentproto.SecurityEvent {
	fields := make(map[string]string, len(e.Fields))
	for k, v := range e.Fields {
		v = strings.ToValidUTF8(v, "?")
		v = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
				return ' '
			}
			return r
		}, v)
		v = strings.TrimSpace(v)
		if r := []rune(v); len(r) > agentproto.MaxEventField {
			v = string(r[:agentproto.MaxEventField])
		}
		fields[k] = v
	}
	e.Fields = fields
	return e
}
