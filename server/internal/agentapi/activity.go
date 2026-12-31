package agentapi

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/activity"
	"github.com/lechup/wmanager/server/internal/computers"
)

// The statistics of the computers' use (v1.5, requirement 44, part 44c-1): a computer gives each day it summed, one a
// call (agentproto.ActivitySend); the server keeps the one it made last (activity.Take). 400 for a day it will never
// take (the computer drops it), 429 for one to give again later (past the computer's hour), 200 with kept false for
// one it has a later of, or doesn't keep (too old, an employee not on the list: nothing to give again). A member the
// call doesn't know is left out, not refused: a newer agent's day kept by an older server.

// MaxActivitySends is how many calls the server takes at once, for all its computers (each read whole before its
// signature is checked, a day of 8 MB taking some 50 MB while taken).
const MaxActivitySends = 2

func (a *API) activityDay(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	// (one call of a computer at a time: upload)
	raw, err := io.ReadAll(r.Body) // read whole by signed, at most agentproto.MaxActivityBody (Handler)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	if n, err := countTokens(raw); err != nil || n > agentproto.MaxActivityTokens {
		fail(w, http.StatusBadRequest, "not a day of activity this call takes")
		return
	}
	var in agentproto.ActivitySend
	if err := json.Unmarshal(raw, &in); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	kept, err := activity.Take(r.Context(), a.Store, c.Company, c.ID, in, a.Auth.Now())
	if errors.Is(err, activity.ErrDay) {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if errors.Is(err, activity.ErrBusy) {
		fail(w, http.StatusTooManyRequests, err.Error())
		return
	}
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	out(w, http.StatusOK, struct {
		Kept bool `json:"kept"`
	}{kept})
}
