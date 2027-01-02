package agentapi

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
)

// MaxSealKeysBody is the largest list of computers whose sealing keys are asked: agentproto.MaxSealKeys ids, with room.
const MaxSealKeysBody = 32 << 10

// sealKey takes the computer's sealing key, signed with its key (v1.5, part 45a-3), in place of the one it gave
// before: passed on to the company's computers, each of which checks it again. 400 for one that doesn't check, which
// isn't kept, so the computer doesn't give it again before it signs it anew.
func (a *API) sealKey(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	var in agentproto.SealKey
	b, err := io.ReadAll(r.Body)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	if err := json.Unmarshal(b, &in, json.RejectUnknownMembers(true)); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	if err := computers.TakeSealKey(r.Context(), a.Store, c, in, a.Auth.Now()); err != nil {
		if errors.Is(err, computers.ErrSealKey) {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		a.failErr(w, r, err)
		return
	}
	out(w, http.StatusOK, struct{}{})
}

// sealKeys answers the sealing keys of the company's computers of those ids that gave one (v1.5, part 45a-3), each
// with the computer's public key, for the computer to check and seal to: at most agentproto.MaxSealKeys of them. A
// lost computer gets none, and none is of a lost computer.
func (a *API) sealKeys(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	var in struct {
		Computers []string `json:"computers"`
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
	keys, err := computers.SealKeys(r.Context(), a.Store, c.Company, in.Computers, a.Auth.Now())
	if c.Lost != "" && err == nil { // a lost computer seals to none (v1.2, requirement 30)
		keys = []agentproto.SignedSealKey{}
	}
	if errors.Is(err, computers.ErrSealKeysAsked) {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	out(w, http.StatusOK, struct {
		Keys []agentproto.SignedSealKey `json:"keys"`
	}{keys})
}
