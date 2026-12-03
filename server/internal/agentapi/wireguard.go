package agentapi

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
)

// MaxWireGuardBody is the largest set of a computer's WireGuard keys: agentproto.MaxWireGuardKeys of them, each with
// its signature, with room.
const MaxWireGuardBody = 64 << 10

// wireguard takes the public keys of the computer's WireGuard tunnels, each signed with its key (decided 2026-12-03),
// in place of those it gave before: kept to be passed on to wmanager-sign, which checks them again. 400 for a set
// with a key that doesn't check, of which nothing is kept, so the computer doesn't give it again.
func (a *API) wireguard(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	var in struct {
		Keys []agentproto.WireGuardKey `json:"keys"`
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	if err := json.Unmarshal(b, &in, json.RejectUnknownMembers(true)); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	if err := inventory.TakeWireGuardKeys(r.Context(), a.Store, c, in.Keys, a.Auth.Now()); err != nil {
		if errors.Is(err, inventory.ErrWireGuardKeys) {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		a.failErr(w, r, err)
		return
	}
	out(w, http.StatusOK, struct{}{})
}
