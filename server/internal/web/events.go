package web

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/events"
	"github.com/lechup/wmanager/server/internal/statements"
)

// The computers' security events in the panel (v1.2, requirement 29): the company's list, of the computers a person
// may see the data of (an administrator: all, removed ones' too), by computer and kind, page by page; and what wasn't
// kept or was lost.

// EventsShown is how many events a page lists; LossesShown how far back the events not kept and stretches lost go.
const (
	EventsShown = 100
	LossesShown = 30 * 24 * time.Hour
	// ComputerEvents is how many of its newest a computer's page shows
	ComputerEvents = 20
)

// EventKinds are the kinds of security events in the panel's order.
var EventKinds = []string{agentproto.EventAdmins, agentproto.EventSignInFailed, agentproto.EventLogCleared, agentproto.EventThreat,
	agentproto.EventRefused, agentproto.EventService, agentproto.EventUSB}

// EventsPage is the company's list of security events.
type EventsPage struct {
	Company   accounts.Company
	Computers []computers.Computer // those the person may see the data of, to choose one
	Computer  string               // chosen ("" all)
	Kind      string               // chosen ("" all)
	Kinds     []string
	Events    []events.Stored
	// OlderAt and OlderSeq are the next page's place (OlderAt "" for none)
	OlderAt  string
	OlderSeq int64
	Losses   []EventLoss
}

// EventLoss is what wasn't kept or was lost: of a computer (its name), events of a kind not kept in an hour
// (Dropped: how many), or a stretch of a log lost (From, To: records in its epoch), or the log made anew (Renumbered:
// its records after From lost).
type EventLoss struct {
	At           time.Time
	ComputerName string
	Dropped      bool
	Kind         string
	Count        int64
	Hour         string
	Renumbered   bool
	Log          string
	From, To     int64
}

func (s *Server) eventsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	q := r.URL.Query()
	p := EventsPage{Company: c, Kinds: EventKinds, Kind: q.Get("kind"), Computer: q.Get("computer")}
	if !slices.Contains(EventKinds, p.Kind) {
		p.Kind = ""
	}
	// The computers the person may see the data of, as they are now: a person's scope comes from the newest signed
	// state, which keeps a removed computer until the next; an administrator's are all (nil), removed ones' too
	names := map[string]string{}
	var scope []string
	if !sc.All {
		scope = []string{}
	}
	for _, pc := range list {
		if sc.May(statements.RightData, pc.ID) {
			p.Computers = append(p.Computers, pc)
			names[pc.ID] = pc.Name
			if !sc.All {
				scope = append(scope, pc.ID)
			}
		}
	}
	slices.SortFunc(p.Computers, func(a, b computers.Computer) int { return cmp.Compare(a.Name, b.Name) })
	if _, ok := names[p.Computer]; p.Computer != "" && !ok { // one of those listed to choose
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	f := events.Filter{Computers: scope, Computer: p.Computer, Kind: p.Kind, Limit: EventsShown + 1}
	if before := q.Get("before"); before != "" {
		at, err1 := time.Parse(time.RFC3339Nano, before)
		seq, err2 := strconv.ParseInt(q.Get("seq"), 10, 64)
		if err1 != nil || err2 != nil {
			s.fail(w, r, http.StatusBadRequest, "error.badinput")
			return
		}
		f.BeforeAt, f.BeforeSeq = at, seq
	}
	if p.Events, err = events.List(r.Context(), s.Store, ses.AccountID, c.ID, f); err != nil {
		s.internal(w, r, err)
		return
	}
	if len(p.Events) > EventsShown {
		p.Events = p.Events[:EventsShown]
		last := p.Events[len(p.Events)-1]
		p.OlderAt, p.OlderSeq = last.At.UTC().Format(time.RFC3339Nano), last.Seq
	}
	if p.Losses, err = s.eventLosses(r, ses, c.ID, scope, p.Computer, names); err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "events", &ses, Page{Data: p})
}

// eventLosses are the company's events not kept and stretches lost within LossesShown, of the computers listed (nil:
// all), or of one: the newest first.
func (s *Server) eventLosses(r *http.Request, ses auth.Session, companyID string, scope []string, computer string,
	names map[string]string) ([]EventLoss, error) {
	drops, gaps, err := events.Losses(r.Context(), s.Store, ses.AccountID, companyID, scope, computer,
		s.Auth.Now().Add(-LossesShown))
	if err != nil {
		return nil, err
	}
	name := func(id string) string { return cmp.Or(names[id], id[:min(8, len(id))]) }
	var out []EventLoss
	for _, d := range drops {
		out = append(out, EventLoss{At: d.Hour, ComputerName: name(d.Computer), Dropped: true, Kind: d.Kind, Count: d.Count,
			Hour: d.Hour.UTC().Format("2006-01-02 15:04 UTC")})
	}
	for _, g := range gaps {
		l := agentproto.LostEvents{Log: g.Log, From: g.First, To: g.Last}
		out = append(out, EventLoss{At: g.ReceivedAt, ComputerName: name(g.Computer), Renumbered: l.Renumbered(), Log: g.Log,
			From: g.First & recordMask, To: g.Last & recordMask})
	}
	slices.SortStableFunc(out, func(a, b EventLoss) int { return b.At.Compare(a.At) })
	return out, nil
}

// recordMask is a record's number in its log's epoch (agentproto.RecordOf).
const recordMask = 1<<agentproto.EpochShift - 1

// EventText is a security event in words, in a language of the panel: its kind's sentence from its fields.
func EventText(lang string, e events.Stored) string {
	f := e.Fields
	switch e.Kind {
	case agentproto.EventAdmins:
		action := f["action"]
		if action != "added" && action != "removed" {
			action = "changed"
		}
		return translate(lang, "events.admins."+action, f["member"], f["by"])
	case agentproto.EventSignInFailed:
		how := translate(lang, "events.logon."+f["logon_type"])
		if strings.HasPrefix(how, "events.") {
			how = translate(lang, "events.logon", f["logon_type"])
		}
		// The reason: its sub-status's, else its status's (a lockout's sub-status is 0x0), named when known
		why := ""
		for _, code := range []string{f["sub_status"], f["status"]} {
			if code = strings.ToLower(code); code == "" || code == "0x0" {
				continue
			}
			if why = translate(lang, "events.reason."+code); strings.HasPrefix(why, "events.") {
				why = code
			}
			break
		}
		if f["address"] == "" || f["address"] == "-" { // at the computer itself
			return translate(lang, "events.signinhere", f["account"], how, why)
		}
		return translate(lang, "events.signin", f["account"], how, f["address"], why)
	case agentproto.EventLogCleared:
		return translate(lang, "events.log_cleared", f["log"], f["by"])
	case agentproto.EventRefused:
		return translate(lang, "events.refused", refusedWhat(lang, f["what"]), orAsk(f["why"]), orAsk(f["signer"]))
	case agentproto.EventThreat:
		// Defender's ids named in the panel's language (its own names are Windows'): an id not known as it is
		named := func(what, id string) string {
			if s := translate(lang, "events."+what+"."+id); !strings.HasPrefix(s, "events.") {
				return s
			}
			return id
		}
		if e.ID == 1117 {
			return translate(lang, "events.threat.action", orAsk(f["threat"]), named("severity", orAsk(f["severity"])),
				DefenderPath(f["path"]), named("action", orAsk(f["action"])))
		}
		return translate(lang, "events.threat", orAsk(f["threat"]), named("severity", orAsk(f["severity"])), DefenderPath(f["path"]),
			orAsk(f["user"]))
	case agentproto.EventService:
		return translate(lang, "events.service", f["name"], f["program"], f["account"])
	case agentproto.EventUSB:
		drive := strings.TrimSpace(f["maker"] + " " + f["model"])
		if f["size"] == "0" {
			return translate(lang, "events.usbout", drive, f["serial"])
		}
		size := f["size"]
		if n, err := strconv.ParseFloat(size, 64); err == nil && n >= 1e9 {
			size = strconv.FormatFloat(n/1e9, 'f', 1, 64) + " GB"
		} else if err == nil && n > 0 {
			size = strconv.FormatFloat(n/1e6, 'f', 0, 64) + " MB"
		}
		return translate(lang, "events.usb", drive, f["serial"], size)
	}
	return e.Kind
}

// DefenderPath is a detection's path in words: each of its resources (Defender joins them with "; "), a file's without
// its "file:_", another's (behavior:_, process:_) as "behavior: ..."; "?" for none.
func DefenderPath(p string) string {
	var out []string
	for _, r := range strings.Split(p, ";") {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(r, "file:_"); ok {
			r = rest
		} else if kind, rest, ok := strings.Cut(r, ":_"); ok {
			r = kind + ": " + rest
		}
		out = append(out, r)
	}
	return orAsk(strings.Join(out, "; "))
}

// refusedWhat is what the agent refused (its "what"), in words: a kind not known as it is.
func refusedWhat(lang, what string) string {
	if s := translate(lang, "events.refusedwhat."+what); !strings.HasPrefix(s, "events.") {
		return s
	}
	return orAsk(what)
}

// orAsk is a field of the computer's words, "?" when it is empty.
func orAsk(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

// EventFieldsOf are an event's fields in its kind's order, as name=value.
func EventFieldsOf(e events.Stored) []string {
	var out []string
	for _, k := range agentproto.EventFields[e.Kind] {
		if v, ok := e.Fields[k]; ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}
