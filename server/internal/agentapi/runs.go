package agentapi

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
)

// The runs of the signed jobs (stage 5a, docs/agent.md "Single jobs"): the computer tells when it starts one, its
// output as it comes (masked on the computer), and how it ended. What it tells is only shown.

// MaxOutputChunk is the most output a computer gives at once.
const MaxOutputChunk = 64 << 10

func (a *API) runFail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, statements.ErrNoRun) {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	a.failErr(w, r, err)
}

func (a *API) runStart(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	if err := statements.StartRun(r.Context(), a.Store, c.Company, c.ID, r.PathValue("job"), a.Auth.Now()); err != nil {
		a.runFail(w, r, err)
		return
	}
	out(w, http.StatusOK, struct{}{})
}

func (a *API) runOutput(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	b, err := io.ReadAll(io.LimitReader(r.Body, MaxOutputChunk+1))
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	if len(b) > MaxOutputChunk {
		fail(w, http.StatusRequestEntityTooLarge, "output in chunks of at most 64 KB")
		return
	}
	switch err := statements.RunOutput(r.Context(), a.Store, c.Company, c.ID, r.PathValue("job"), string(b)); {
	case errors.Is(err, statements.ErrOutputFull):
		fail(w, http.StatusRequestEntityTooLarge, "the server keeps no more of this run's output (1 MB)")
		return
	case err != nil:
		a.runFail(w, r, err)
		return
	}
	out(w, http.StatusOK, struct{}{})
}

func (a *API) runEnd(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	var e statements.RunEnd
	if err := json.UnmarshalRead(r.Body, &e); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	if err := statements.EndRun(r.Context(), a.Store, c.Company, c.ID, r.PathValue("job"), e, a.Auth.Now()); err != nil {
		a.runFail(w, r, err)
		return
	}
	out(w, http.StatusOK, struct{}{})
}
