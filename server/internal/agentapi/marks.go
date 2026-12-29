package agentapi

import (
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/http"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
)

// MarkStep is what a computer reports of its acting on one of its marks (v1.2, requirement 30): the mark's statement's
// hash (hex), the step (statements.MarkSteps), and what it says of it.
type MarkStep struct {
	Mark   string `json:"mark"`
	Step   string `json:"step"`
	Detail string `json:"detail"`
}

// markStep keeps a computer's step report (POST mark-step): 400 for one of an unknown step or of a mark not its, 429
// for one past the computer's statements.MaxMarkStepsHour.
func (a *API) markStep(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	var in MarkStep
	if err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 8<<10), &in); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	h, err := hex.DecodeString(in.Mark)
	if err != nil || len(h) != 32 {
		fail(w, http.StatusBadRequest, "mark is a statement's SHA-256 in hex")
		return
	}
	switch err := a.steps.Report(r.Context(), a.Store, c.Company, c.ID, [32]byte(h), in.Step, in.Detail, a.Auth.Now()); {
	case errors.Is(err, statements.ErrMarkStep):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, statements.ErrMarkStepsTooMany):
		fail(w, http.StatusTooManyRequests, err.Error())
	case err != nil:
		a.failErr(w, r, err)
	default:
		out(w, http.StatusOK, struct{}{})
	}
}
