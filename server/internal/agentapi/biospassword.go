package agentapi

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/records"
)

// biosPassword takes the computer's own BIOS password (v1.4, part 33c-2): a new one before it is set, the one the
// BIOS took, and gives the record's current one to an agent that holds none (agentproto.BIOSPasswordSend).
func (a *API) biosPassword(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	var in agentproto.BIOSPasswordSend
	if err := json.Unmarshal(b, &in, json.RejectUnknownMembers(true)); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	answer, err := records.TakeBIOSPassword(r.Context(), a.Store, c.Company, c.ID, in, a.Auth.Now())
	if errors.Is(err, records.ErrBIOSPassword) {
		fail(w, http.StatusBadRequest, err.Error())
		return
	} else if err != nil {
		a.failErr(w, r, err)
		return
	}
	out(w, http.StatusOK, answer)
}
