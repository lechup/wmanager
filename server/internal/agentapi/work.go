package agentapi

import (
	"encoding/json/v2"
	"errors"
	"net/http"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/work"
)

// The networks' work given back (v1.4): a discovery's result is at most agentproto.MaxDevices devices, each a few
// hundred bytes in JSON (a few KB at most: its names and texts' limits); a few taken at once, each read whole before its
// signature is checked.
const (
	MaxWorkBody  = 16 << 20
	MaxWorkSends = 4
)

// workDone takes what a computer gives back of a network's work handed to it (POST work/{id}): what it found, or why
// it didn't do it (the next computer then picked, the polls woken).
func (a *API) workDone(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	var in agentproto.WorkResult
	if err := json.UnmarshalRead(r.Body, &in); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	again, err := work.Took(r.Context(), a.Store, c.Company, c.ID, r.PathValue("id"), in, a.addr(r), a.Auth.Now())
	switch {
	case errors.Is(err, work.ErrNotGiven):
		fail(w, http.StatusNotFound, "no such work handed to this computer")
	case errors.Is(err, work.ErrResult):
		fail(w, http.StatusBadRequest, "not a result of this work")
	case err != nil:
		a.failErr(w, r, err)
	default:
		if again {
			a.Hub.Notify(c.Company) // another computer's poll picks it
		}
		out(w, http.StatusOK, struct{}{})
	}
}
