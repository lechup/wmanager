package agentapi

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
)

// MaxReports is how many inventory reports the server takes at once, for all its computers: each read whole before
// its signature is checked.
const MaxReports = 8

// inventory takes the computer's daily report (requirement 12, docs/agent.md "The inventory"): the newest kept, and
// when each value changed, at most one in inventory.Every. 400 for one the server will never take, so the computer
// doesn't give it again.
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
	every := time.Duration(0)
	if a.InventoryEvery != nil {
		every = a.InventoryEvery()
	}
	taken, err := inventory.Take(r.Context(), a.Store, c, g, a.Auth.Now(), every)
	if errors.Is(err, inventory.ErrTooLarge) {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	// One given sooner than the server takes them, or the same again: answered 200 with kept false, so the agent gives
	// it again once past the server's hour (an employee's account read again isn't lost for a day; v1.3), and no more
	out(w, http.StatusOK, struct {
		Kept bool `json:"kept"`
	}{taken})
}
