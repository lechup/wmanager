package agentapi

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/releases"
)

// release gives a file of a release the server keeps (stage 6c): the payload's ZIP or the agent, and SHA256SUMS, its
// signature and the release certificate the agent checks them with. The agent trusts none of it for coming from
// here: its signed state names the certificate and the files' hashes.
func (a *API) release(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	tag, name := r.PathValue("tag"), r.PathValue("name")
	if !releases.Tag.MatchString(tag) || !slices.Contains(append(releases.Files(tag), releases.Small...), name) {
		fail(w, http.StatusNotFound, "no such file of a release")
		return
	}
	began := false
	err := releases.WriteFile(r.Context(), a.Store, tag, name, func(size int64) {
		began = true
		// Each part is read from the database with the request's context, which the server's ReadTimeout passing
		// would end (net/http reads the connection meanwhile, to see it closed, until its read deadline): a client
		// gone still ends it, the server's WriteTimeout too
		_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(http.StatusOK)
	}, w)
	switch {
	case began: // written, or cut short
	case errors.Is(err, releases.ErrNoRelease):
		fail(w, http.StatusNotFound, "the server doesn't have this release")
	case err != nil:
		a.failErr(w, r, err)
	}
}
