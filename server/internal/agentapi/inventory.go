package agentapi

import (
	"io"
	"net/http"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
)

// MaxReports is how many inventory reports the server takes at once, for all its computers: each read whole before
// its signature is checked.
const MaxReports = 8

// inventory takes the computer's daily report (requirement 12, docs/agent.md "The inventory"): the newest kept, and
// when each value changed. 400 for one the server will never take, so the computer doesn't give it again.
func (a *API) inventory(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	raw, err := io.ReadAll(r.Body) // read whole by signed, at most inventory.MaxSize (Handler)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	g, err := inventory.Parse(raw)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := inventory.Take(r.Context(), a.Store, c, g, a.Auth.Now()); err != nil {
		a.failErr(w, r, err)
		return
	}
	out(w, http.StatusOK, struct{}{})
}
