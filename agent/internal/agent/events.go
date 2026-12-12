package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/lechup/wmanager/internal/agentproto"
)

// Security events (v1.2, requirement 29; decided 2026-12-05, docs/v1.2.md "29 Security events"): the agent reads them
// from Windows' event logs (ReadEvents, its platform's), each log from its last record (a bookmark kept here; the
// first read starts from then, not the whole log), at most once a minute, and gives them to the server in batches:
// at most agentproto.MaxEventsHour an hour, the rest counted by kind. A send is kept before it is given: one not
// answered is given again as it was, with its id (the server counts it once), and the logs aren't read meanwhile; the
// bookmarks move only once the server took it.

// EventsFile is what the agent keeps of its security events: the bookmarks, the hour's count, the send pending.
const EventsFile = "events.json"

// EventsEvery is how often the logs are read at most; EventsReadFor how long a read may take.
var (
	EventsEvery   = time.Minute
	EventsReadFor = 2 * time.Minute
)

// EventsRead is what a read of the logs gives: the events after the bookmarks (at most the number asked for), the
// bookmarks after them (the newest record of a log read the first time, with none of its events), the stretches lost
// (records rolled over, or cleared, since the bookmark), the logs numbered anew since (made anew: their newest record
// before the bookmark), and the events that couldn't be read, by kind.
type EventsRead struct {
	Events     []agentproto.SecurityEvent
	Bookmarks  map[string]int64
	Lost       []agentproto.LostEvents
	Renumbered []string
	Unread     map[string]int
}

// eventsKept is EventsFile. Epochs count each log's numberings anew: its records go to the server as
// agentproto.RecordOf(epoch, record), so those numbered anew aren't taken for ones it has.
type eventsKept struct {
	Bookmarks map[string]int64 `json:"bookmarks"`
	Epochs    map[string]int64 `json:"epochs,omitzero"`
	Hour      time.Time        `json:"hour,omitzero"`
	Sent      int              `json:"sent,omitzero"`
	Pending   *eventsPending   `json:"pending,omitzero"`
}

// eventsPending is a send the server didn't answer, given again as it was (its id, events, counts, stretches), and
// the bookmarks and epochs it moves to once the server takes it.
type eventsPending struct {
	Send string `json:"send"`
	// Refused is the last of the agent's refusals in it (RefusedFile's record), RefusedDropped those it counts dropped
	Refused        int64                      `json:"refused,omitzero"`
	RefusedDropped int                        `json:"refused_dropped,omitzero"`
	Events         []agentproto.SecurityEvent `json:"events,omitzero"`
	Dropped        map[string]int             `json:"dropped,omitzero"`
	Lost           []agentproto.LostEvents    `json:"lost,omitzero"`
	Bookmarks      map[string]int64           `json:"bookmarks"`
	Epochs         map[string]int64           `json:"epochs,omitzero"`
}

// shipEvents gives the server the send pending, else reads the security events after the bookmarks and gives them,
// at most once EventsEvery.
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
	if kept.Epochs == nil {
		kept.Epochs = map[string]int64{}
	}
	if hour := now.UTC().Truncate(time.Hour); !kept.Hour.Equal(hour) {
		kept.Hour, kept.Sent = hour, 0
	}
	if kept.Pending == nil {
		p, ok := a.readEvents(ctx, &kept, now)
		if !ok {
			return
		}
		if p == nil { // nothing to give: the bookmarks move
			if err := write(a.Dir, EventsFile, &kept); err != nil {
				a.Log.Warn("couldn't keep the security events' bookmarks", "err", err)
			}
			return
		}
		kept.Pending = p // kept before it is sent: a send not answered is given again as it was
		if err := write(a.Dir, EventsFile, &kept); err != nil {
			a.Log.Warn("couldn't keep the security events' send", "err", err)
			return
		}
	}
	p := kept.Pending
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	n, _, err := a.Client.SendEvents(sctx, p.Send, p.Events, p.Dropped, p.Lost)
	cancel()
	if err != nil {
		a.Log.Warn("couldn't give the server the security events; again at the next round", "err", err)
		return
	}
	kept.Sent += len(p.Events)
	kept.Bookmarks, kept.Epochs, kept.Pending = p.Bookmarks, p.Epochs, nil
	a.refusedGiven(p.Refused, p.RefusedDropped)
	if err := write(a.Dir, EventsFile, &kept); err != nil {
		a.Log.Warn("couldn't keep the security events' bookmarks", "err", err)
	}
	if n > 0 {
		a.Log.Info("security events given", "kept", n)
	}
}

// readEvents reads the events after the kept bookmarks: the send to give (nil: nothing to give, kept's bookmarks
// moved), false when the read failed. A log numbered anew since starts an epoch of its own, its stretch lost said from
// its bookmark to the old epoch's end (agentproto.LostEvents.Renumbered); an event left out (its form, the hour's limit, one that couldn't be read) is counted by kind.
func (a *Agent) readEvents(ctx context.Context, kept *eventsKept, now time.Time) (*eventsPending, bool) {
	refused, rdropped := a.refusedToGive(agentproto.MaxEventsBatch / 5) // the agent's own refusals, first
	rctx, cancel := context.WithTimeout(ctx, EventsReadFor)
	got, err := a.ReadEvents(rctx, kept.Bookmarks, agentproto.MaxEventsBatch-len(refused))
	cancel()
	if err != nil {
		a.Log.Warn("couldn't read the security events", "err", err)
		if len(refused) == 0 && rdropped == 0 {
			return nil, false
		}
		got = EventsRead{Bookmarks: maps.Clone(kept.Bookmarks)} // the agent's own refusals go all the same
	}
	b := make([]byte, 16)
	rand.Read(b)
	p := &eventsPending{Send: hex.EncodeToString(b), Dropped: map[string]int{}, Bookmarks: got.Bookmarks, Epochs: maps.Clone(kept.Epochs)}
	for _, log := range got.Renumbered {
		// Lost: the records after the bookmark to the epoch's end (how many there were, the log doesn't say)
		e := kept.Epochs[log]
		p.Lost = append(p.Lost, agentproto.LostEvents{Log: log, From: agentproto.RecordOf(e, kept.Bookmarks[log]+1),
			To: agentproto.RecordOf(e+1, 0) - 1})
		p.Epochs[log]++
		a.Log.Warn("a security events' log was made anew: its records numbered from 1", "log", log)
	}
	for _, l := range got.Lost {
		l.From, l.To = agentproto.RecordOf(p.Epochs[l.Log], l.From), agentproto.RecordOf(p.Epochs[l.Log], l.To)
		p.Lost = append(p.Lost, l)
	}
	for k, n := range got.Unread {
		if _, ok := agentproto.EventFields[k]; ok && n > 0 {
			p.Dropped[k] += n
		}
	}
	if rdropped > 0 {
		p.Dropped[agentproto.EventRefused] += rdropped
		p.RefusedDropped = rdropped
	}
	for _, e := range refused {
		if kept.Sent+len(p.Events) >= agentproto.MaxEventsHour {
			break // the hour's: the rest wait for the next
		}
		if err := agentproto.CheckEvent(e, now); err != nil { // its time far off the clock now, say: counted, forgotten
			a.Log.Warn("a refusal left out", "record", e.Record, "err", err)
			p.Dropped[agentproto.EventRefused]++
		} else {
			p.Events = append(p.Events, e)
		}
		p.Refused = e.Record
	}
	for _, e := range got.Events {
		e = cleanEvent(e)
		e.Record = agentproto.RecordOf(p.Epochs[e.Log], e.Record)
		if err := agentproto.CheckEvent(e, now); err != nil {
			a.Log.Warn("a security event left out", "kind", e.Kind, "record", e.Record, "err", err)
			if _, ok := agentproto.EventFields[e.Kind]; ok {
				p.Dropped[e.Kind]++
			}
			continue
		}
		if kept.Sent+len(p.Events) >= agentproto.MaxEventsHour {
			p.Dropped[e.Kind]++
			continue
		}
		p.Events = append(p.Events, e)
	}
	if len(p.Events) == 0 && len(p.Lost) == 0 && countsZero(p.Dropped) {
		kept.Bookmarks, kept.Epochs = got.Bookmarks, p.Epochs
		return nil, true
	}
	return p, true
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
