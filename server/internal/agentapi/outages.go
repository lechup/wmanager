package agentapi

import (
	"encoding/json/v2"
	"net/http"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/reach"
)

const (
	// MaxOutagesBody is the largest send of a computer's outages: agentproto.MaxOutages of them, each with up to
	// verify.MaxNetworks networks' ids.
	MaxOutagesBody = 256 << 10
	// MaxOutageSends is how many sends of outages the server takes at once (more: 429, the agent tells them 5
	// minutes later)
	MaxOutageSends = 4
)

// Outages is what a computer sends of the stretches it couldn't reach the server (v1.4, part 38c-2b).
type Outages struct {
	Outages []agentproto.Outage `json:"outages"`
}

// outages keeps the outages a computer tells once it reaches the server again (reach.Told): judged later, with what
// else reached the server meanwhile, whether its network's link was down. Their times are the computer's clock's: put
// on the server's by the offset of the time its request was signed with (checked by signed, RequestAge at most).
func (a *API) outages(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	now := a.Auth.Now()
	var offset time.Duration
	if _, at, _, ok := agentproto.ParseAuthorization(r.Header.Get("Authorization")); ok {
		if t, err := time.Parse(time.RFC3339Nano, at); err == nil {
			offset = now.Sub(t)
		}
	}
	var in Outages
	if err := json.UnmarshalRead(r.Body, &in); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	if !agentproto.ValidOutages(in.Outages) {
		fail(w, http.StatusBadRequest, "not outages a computer tells")
		return
	}
	if err := reach.Told(r.Context(), a.Store, c.Company, c.ID, in.Outages, offset, now); err != nil {
		a.failErr(w, r, err)
		return
	}
	out(w, http.StatusOK, struct{}{})
}
