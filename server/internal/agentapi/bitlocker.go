package agentapi

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
)

// MaxBitLockerBody is the largest set of a computer's recovery passwords: agentproto.MaxBitLockerKeys of them, with
// room.
const MaxBitLockerBody = 16 << 10

// bitlockerKeys takes the recovery passwords of the computer's fixed drives (v1.2, requirement 27), in place of those
// it gave before, and answers the ids the server holds of it. 400 for a set with one not in form, of which nothing is
// kept, so the computer doesn't give it again. Nothing of the body is ever logged.
func (a *API) bitlockerKeys(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	var in struct {
		Keys   []agentproto.BitLockerKey `json:"keys"`
		Unread []string                  `json:"unread"`  // drives whose keys couldn't be read: theirs kept
		ReadAt time.Time                 `json:"read_at"` // when the computer read them, by its clock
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
	held, err := inventory.TakeBitLockerKeys(r.Context(), a.Store, c, in.Keys, in.Unread, in.ReadAt, a.Auth.Now())
	if err != nil {
		if errors.Is(err, inventory.ErrBitLockerKeys) {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, inventory.ErrWiped) {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		a.failErr(w, r, err)
		return
	}
	out(w, http.StatusOK, struct {
		Held []string `json:"held"`
	}{held})
}
