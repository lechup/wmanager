package agentapi

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
)

// biosUpdate keeps the BIOS update's state the computer's agent gives at each change (v1.4, part 33d-3c-2;
// agentproto.BIOSUpdateState): 400 for one not as an agent gives it.
func (a *API) biosUpdate(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	var in agentproto.BIOSUpdateState
	if err := json.Unmarshal(b, &in, json.RejectUnknownMembers(true)); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	switch err := computers.SetBIOSUpdate(r.Context(), a.Store, c, in, a.Auth.Now()); {
	case errors.Is(err, computers.ErrBIOSUpdate):
		fail(w, http.StatusBadRequest, err.Error())
	case err != nil:
		a.failErr(w, r, err)
	default:
		out(w, http.StatusOK, struct{}{})
	}
}
