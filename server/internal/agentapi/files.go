package agentapi

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
)

// MaxFileSends is how many parts of actions' files the server takes at once (each up to MaxActionFilePart in memory).
const MaxFileSends = 2

// fileSlot takes one of the server's MaxFileSends places for a part, before its body is read.
func (a *API) fileSlot(h http.HandlerFunc) http.HandlerFunc {
	return a.slot(&a.fileSends, MaxFileSends, "the server is taking other files: give it again later", h)
}

func (a *API) fileFail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, statements.ErrActionFile) {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	a.failErr(w, r, err)
}

// filePart takes part ?part=N of the file the computer's running run of an action left (the diagnostics bundle).
func (a *API) filePart(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	n, err := strconv.Atoi(r.URL.Query().Get("part"))
	if err != nil || n < 0 {
		fail(w, http.StatusBadRequest, "part is a number")
		return
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		fail(w, http.StatusBadRequest, "the part couldn't be read")
		return
	}
	if err := statements.PutActionFilePart(r.Context(), a.Store, c.Company, c.ID, r.PathValue("id"), n, data, a.Auth.Now()); err != nil {
		a.fileFail(w, r, err)
		return
	}
	out(w, http.StatusOK, struct{}{})
}

// FileEnd is the file's size and SHA-256, which the server checks against its parts.
type FileEnd struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func (a *API) fileEnd(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	var e FileEnd
	if err := json.UnmarshalRead(r.Body, &e); err != nil {
		fail(w, http.StatusBadRequest, "not the JSON this call takes")
		return
	}
	if err := statements.EndActionFile(r.Context(), a.Store, c.Company, c.ID, r.PathValue("id"), e.Size, e.SHA256); err != nil {
		a.fileFail(w, r, err)
		return
	}
	out(w, http.StatusOK, struct{}{})
}
