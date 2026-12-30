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
	if !slices.Contains(releases.Small, name) { // one of the computer's and the server's places for releases
		release, ok := a.releaseSlot(c.ID)
		if !ok {
			fail(w, http.StatusTooManyRequests, "this computer, or the server, has releases' files being sent already")
			return
		}
		defer release()
	}
	began := false
	rc := http.NewResponseController(w)
	out := &paced{w: w, rc: rc}
	err := releases.WriteFile(r.Context(), a.Store, tag, name, func(size int64) {
		began = true
		// For as long as it takes, at least SendPace bytes (a part) in each SendIdle, as a file of the state: the
		// write deadline moved on after each part, the read deadline at its end, as each part is read from the
		// database with the request's context, which the server's ReadTimeout passing would end (net/http reads the
		// connection meanwhile, to see it closed, until its read deadline)
		out.until = time.Now().Add(sendFor(size))
		_ = rc.SetReadDeadline(out.until)
		out.more()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(http.StatusOK)
	}, out)
	switch {
	case began && err != nil: // cut short: why, in the server's log
		a.Log.Warn("agent api: a release's file cut short", "tag", tag, "name", name, "computer", c.ID, "sent", out.sent,
			"why", cutShort(err, out.until), "err", err)
	case began: // written whole
	case errors.Is(err, releases.ErrNoRelease):
		fail(w, http.StatusNotFound, "the server doesn't have this release")
	case err != nil:
		a.failErr(w, r, err)
	}
}
