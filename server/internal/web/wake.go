package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	nets "github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// Waking a computer from its page (v1.4, part 17c, docs/v1.4.md "17 Wake-on-LAN"): for a person with "actions" over
// it, when the newest state's wake action may wake it and it doesn't poll now; the server picks the senders
// (statements.StartWake), and the page then shows what they did and waits for the computer's first poll.

// WakePart is a computer page's Wake-on-LAN section: nil when the person may not wake it, or the newest state's wake
// action may not (but to say why an ask was refused: Off).
type WakePart struct {
	Off   bool   // only the refusal's message: the action may no longer wake it
	Awake bool   // it polls now: nothing to wake
	NoMAC bool   // the newest state has no MAC address of it: it can't be woken
	Error string // why the last ask failed (a message key; "" none)
	Runs  []WakeRow
	// Asked is when it was last asked to wake (within the hour; zero none); Busy while a run of that ask waits or
	// runs (no button); Waiting while one of them may have woken it and it hasn't polled since; Unsent when none
	// sent it (refused, failed, expired, stopped); Polled when it polled after (zero: not yet)
	Asked                 time.Time
	Busy, Waiting, Unsent bool
	Polled                time.Time
	// Refresh reloads the page while waiting, MaxReloads times at most (Next the count; Stopped: no more)
	Refresh, Stopped bool
	Next             int
}

// WakeRow is a wake's run on a sender, with the sender's name; Hidden for a sender the person doesn't see
// (requirement 24: its name and output not shown).
type WakeRow struct {
	statements.ActionRun
	Name   string
	Hidden bool
}

// wakeErrors are the message keys of a wake asked that failed, by the ?wake= the page is sent back with.
var wakeErrors = []string{"wake.noaction", "wake.notarget", "wake.nomac", "wake.awake", "wake.busy", "wake.nonetwork",
	"wake.nosender"}

// wakePart is the computer page's Wake-on-LAN section, for the person (nil: none for them).
func (s *Server) wakePart(r *http.Request, ses auth.Session, c accounts.Company, pc computers.Computer, sc statements.Scope,
	list []computers.Computer) (*WakePart, error) {
	if !sc.May(statements.RightActions, pc.ID) {
		return nil, nil
	}
	e := r.URL.Query().Get("wake")
	if !slices.Contains(wakeErrors, e) {
		e = ""
	}
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		return nil, err
	}
	var a *verify.Action
	if st != nil {
		a = st.Action(verify.WakeAction)
	}
	if a == nil || !st.MayTarget(a, pc.ID) {
		if e != "" {
			return &WakePart{Off: true, Error: e}, nil
		}
		return nil, nil
	}
	now := s.Auth.Now()
	p := &WakePart{Awake: !pc.LastContact.IsZero() && !pc.LastContact.Before(now.Add(-nets.InWithin)), Error: e}
	// (MayTarget: the state lists it)
	if i := slices.IndexFunc(st.Computers, func(x verify.Computer) bool { return x.ID == pc.ID }); st.Computers[i].MAC == "" {
		p.NoMAC = true
	}
	runs, err := statements.WakeRunsOf(r.Context(), s.Store, ses.AccountID, c.ID, pc.ID, now)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, x := range list {
		names[x.ID] = x.Name
	}
	for _, ru := range runs {
		row := WakeRow{ActionRun: ru, Name: names[ru.Computer], Hidden: !sc.May(statements.RightData, ru.Computer)}
		if row.Hidden {
			row.Name, row.Output, row.Reason = "", "", ""
		}
		p.Runs = append(p.Runs, row)
	}
	if len(runs) > 0 {
		p.Asked = runs[0].RequestedAt // (newest first: the last ask's)
		sent := false
		for _, ru := range runs {
			if ru.ID != runs[0].ID {
				continue
			}
			switch ru.Status {
			case "waiting", "running":
				p.Busy, sent = true, true
			case "done":
				sent = true
			}
		}
		switch {
		case pc.LastContact.After(p.Asked):
			p.Polled = pc.LastContact
		case sent:
			p.Waiting = true
		default:
			p.Unsent = true
		}
	}
	if (e == "wake.awake" && p.Awake) || (e == "wake.nomac" && p.NoMAC) || (e == "wake.busy" && p.Busy) {
		p.Error = "" // (said already)
	}
	reloads, _ := strconv.Atoi(r.URL.Query().Get("r"))
	p.Refresh, p.Stopped, p.Next = p.Waiting && reloads < MaxReloads, p.Waiting && reloads >= MaxReloads, reloads+1
	return p, nil
}

// wakeComputer asks for a computer to be woken (statements.StartWake), and goes back to its page.
func (s *Server) wakeComputer(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	id := r.PathValue("computer")
	back := "/c/" + c.ID + "/computer/" + id
	_, _, err = statements.StartWake(r.Context(), s.Store, ses.AccountID, c.ID, id, s.Auth.Now())
	key := ""
	switch {
	case errors.Is(err, statements.ErrNoStateAction):
		key = "wake.noaction"
	case errors.Is(err, statements.ErrNotWakeTarget):
		key = "wake.notarget"
	case errors.Is(err, statements.ErrNoWakeMAC):
		key = "wake.nomac"
	case errors.Is(err, statements.ErrAwake):
		key = "wake.awake"
	case errors.Is(err, statements.ErrWaking):
		key = "wake.busy"
	case errors.Is(err, statements.ErrNoWakeNetwork):
		key = "wake.nonetwork"
	case errors.Is(err, statements.ErrNoSender):
		key = "wake.nosender"
	case errors.Is(err, statements.ErrNotAdmin), errors.Is(err, statements.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	default:
		s.Hub.Notify(c.ID) // the senders' polls: at once
	}
	if key != "" {
		back += "?wake=" + key
	}
	http.Redirect(w, r, back+"#wake", http.StatusSeeOther)
}
