// Package agentapi is the API wmanager-agent talks to (docs/agent.md): enrolling a computer with a token, its long
// poll for its company's admin lists and newest state, and the files of its groups in that state. Every request
// after enrolling is signed with the computer's key and checked here; what the computer acts on, it checks itself.
package agentapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/billing"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/notify"
	"github.com/lechup/wmanager/server/internal/reach"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/work"
	"github.com/lechup/wmanager/verify"
)

// Prefix is where the API lives.
const Prefix = agentproto.Prefix

// Limits.
const (
	MaxBody    = 16 << 10
	RequestAge = 5 * time.Minute
	PollFor    = 50 * time.Second
	// MaxPolls is how many polls one computer may have waiting at once.
	MaxPolls = 2
	// PollMargin is how much longer than its wait a poll's read deadline is (the news read after it, the answer).
	PollMargin = 30 * time.Second
	// FailedEnrolls is how many failed enrollments an address may have a minute (IPv6: its /64). Only failures
	// count: an office behind one address enrolls a room of computers, and its administrators' sign-ins have their
	// own limit.
	FailedEnrolls = 20
	// FailedUploads is how many uploads (a request with a body taking one of the server's places: logs, an
	// inventory...) an address may have a minute whose signature failed (or that was one taken already): past them
	// its uploads are refused before anything is read. Only those count, as for the enrollments: a body cut short
	// (a slow link, a computer gone to sleep) doesn't, so an office behind one address isn't held back by its own.
	FailedUploads = 20
)

// API is the agent API.
type API struct {
	Store      *store.Store
	Auth       *auth.Service // its clock, and its limit of attempts per address
	Log        *slog.Logger
	Hub        *notify.Hub
	ClientAddr func(*http.Request) string
	PublicURL  func() string
	// PollFor gives how long a poll waits for news (PollFor when nil or 0).
	PollFor func() time.Duration
	// FilesDir gives where the files added with wmanager-sign add-file are ("" for none).
	FilesDir func() string
	// Stop, when closed, ends the polls waiting, with nothing new: the server shuts down.
	Stop <-chan struct{}
	// InventoryEvery gives how often at most a computer's inventory is taken (inventory.Every when nil or 0).
	InventoryEvery func() time.Duration
	// LokiURL gives where the computers' logs go, each company in its tenant ("" passes none on: kept on them),
	// unless the company has its own Loki (loki.TargetOf).
	LokiURL func() string
	// LokiClient gives the client the logs go to Loki with (http.DefaultClient when it, or what it gives, is nil);
	// OwnLokiClient the one for a company's own Loki, an address its administrators gave (LokiClient's when nil)
	LokiClient    func() *http.Client
	OwnLokiClient func() *http.Client
	// Reach notes the networks the polls come from, by the minute (v1.4, part 38c-2b: none noted when nil)
	Reach *reach.Recorder

	mu          sync.Mutex
	seen        map[[32]byte]time.Time // requests taken (the computer and the digest of what it signed), for RequestAge
	swept       time.Time
	polls       map[string]int     // polls waiting, by computer
	helds       int                // states held being taken (POST held), on the whole server
	sends       map[string]int     // files being sent, by computer
	sending     int                // files being sent, on the whole server
	relSends    map[string]int     // releases' files being sent, by computer
	relSending  int                // releases' files being sent, on the whole server
	logSends    int                // batches of logs being taken, on the whole server
	eventSends  int                // sends of security events being taken, on the whole server
	fileSends   int                // parts of actions' files being taken, on the whole server
	uploading   map[string]bool    // the computers' uploads being taken, by kind and computer: one of each at a time
	reports     int                // inventory reports being taken, on the whole server
	secretsNow  int                // answers of the secrets being worked out, on the whole server
	workSends   int                // networks' work given back being taken, on the whole server
	outageSends int                // sends of outages being taken, on the whole server
	daySends    int                // days of activity being taken, on the whole server
	failed      map[string]*window // failed enrollments, by address
	badUploads  map[string]*window // uploads whose body or signature failed, by address
	failSwp     time.Time
	steps       statements.MarkStepLimit // the computers' step reports of their marks written to the audit log
}

type window struct {
	start time.Time
	n     int
}

// Handler is the API's routes.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+Prefix+"company", a.company)
	mux.HandleFunc("POST "+Prefix+"enroll", a.enroll)
	mux.HandleFunc("GET "+Prefix+"poll", a.signed(a.poll))
	mux.HandleFunc("GET "+Prefix+"files/{hash}", a.signed(a.file))
	mux.HandleFunc("GET "+Prefix+"secrets", a.signed(a.secrets))
	mux.HandleFunc("POST "+Prefix+"jobs/{job}/start", a.signed(a.runStart(statements.JobRuns, "job")))
	mux.HandleFunc("POST "+Prefix+"jobs/{job}/output", a.signed(a.runOutput(statements.JobRuns, "job")))
	mux.HandleFunc("POST "+Prefix+"jobs/{job}/end", a.signed(a.runEnd(statements.JobRuns, "job")))
	mux.HandleFunc("POST "+Prefix+"actions/{id}/start", a.signed(a.runStart(statements.ActionRuns, "id")))
	mux.HandleFunc("POST "+Prefix+"actions/{id}/output", a.signed(a.runOutput(statements.ActionRuns, "id")))
	mux.HandleFunc("POST "+Prefix+"actions/{id}/end", a.signed(a.runEnd(statements.ActionRuns, "id")))
	mux.HandleFunc("POST "+Prefix+"actions/{id}/file", a.upload(a.filePlace(), a.filePart))
	mux.HandleFunc("GET "+Prefix+"releases/{tag}/{name}", a.signed(a.release))
	mux.HandleFunc("POST "+Prefix+"actions/{id}/file/end", a.signed(a.fileEnd))
	mux.HandleFunc("POST "+Prefix+"logs", a.upload(a.logPlace(), a.logs))
	mux.HandleFunc("POST "+Prefix+"inventory", a.upload(place{"inventory reports", &a.reports, MaxReports,
		"the server is taking many computers' inventories: ask again later"}, a.inventory))
	mux.HandleFunc("POST "+Prefix+"wireguard", a.signed(a.wireguard))
	mux.HandleFunc("POST "+Prefix+"seal-key", a.signed(a.sealKey))
	mux.HandleFunc("POST "+Prefix+"seal-keys", a.signed(a.sealKeys))
	mux.HandleFunc("POST "+Prefix+"bitlocker-keys", a.signed(a.bitlockerKeys))
	mux.HandleFunc("POST "+Prefix+"bios-password", a.signed(a.biosPassword))
	mux.HandleFunc("POST "+Prefix+"bios-update", a.signed(a.biosUpdate))
	mux.HandleFunc("POST "+Prefix+"mark-step", a.signed(a.markStep))
	mux.HandleFunc("POST "+Prefix+"events", a.upload(place{"sends of security events", &a.eventSends, MaxEventSends,
		"the server is taking many computers' security events: ask again later"}, a.securityEvents))
	mux.HandleFunc("POST "+Prefix+"held", a.upload(a.heldPlace(), a.held))
	mux.HandleFunc("POST "+Prefix+"activity", a.upload(place{"days of activity", &a.daySends, MaxActivitySends,
		"the server is taking many computers' days of activity: ask again later"}, a.activityDay))
	mux.HandleFunc("POST "+Prefix+"outages", a.upload(place{"sends of outages", &a.outageSends, MaxOutageSends,
		"the server is taking many computers' outages: ask again later"}, a.outages))
	mux.HandleFunc("POST "+Prefix+"work/{id}", a.upload(place{"work results", &a.workSends, MaxWorkSends,
		"the server is taking many computers' work: ask again later"}, a.workDone))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, pattern := mux.Handler(r)
		if pattern == "" {
			fail(w, http.StatusNotFound, "no such call")
			return
		}
		limit := int64(MaxBody)
		if pattern == "POST "+Prefix+"held" { // a state, signed: as large as one may be, in JSON
			limit = int64(verify.MaxSize[verify.TypeState])*2 + MaxBody
		}
		if pattern == "POST "+Prefix+"logs" { // a batch of a run's lines
			limit = MaxLogBatch
		}
		if pattern == "POST "+Prefix+"inventory" { // a day's report
			limit = inventory.MaxSize
		}
		if pattern == "POST "+Prefix+"wireguard" { // the keys of a computer's tunnels, signed
			limit = MaxWireGuardBody
		}
		if pattern == "POST "+Prefix+"seal-keys" { // the ids of agentproto.MaxSealKeys computers
			limit = MaxSealKeysBody
		}
		if pattern == "POST "+Prefix+"bitlocker-keys" { // the recovery passwords of a computer's drives
			limit = MaxBitLockerBody
		}
		if pattern == "POST "+Prefix+"events" { // a send of security events
			limit = MaxEventsBody
		}
		if pattern == "POST "+Prefix+"activity" { // a day of activity
			limit = agentproto.MaxActivityBody
		}
		if pattern == "POST "+Prefix+"outages" { // the outages a computer kept
			limit = MaxOutagesBody
		}
		if pattern == "POST "+Prefix+"work/{id}" { // what a network's discovery found
			limit = MaxWorkBody
		}
		if pattern == "POST "+Prefix+"actions/{id}/file" { // a part of the file a run left
			limit = statements.MaxActionFilePart
		}
		if pattern == "POST "+Prefix+"jobs/{job}/output" || pattern == "POST "+Prefix+"actions/{id}/output" { // a chunk of a run's output
			limit = MaxOutputChunk
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		mux.ServeHTTP(w, r)
	})
}

func out(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.MarshalWrite(w, v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	out(w, status, struct {
		Error string `json:"error"`
	}{msg})
}

func (a *API) addr(r *http.Request) string {
	if a.ClientAddr != nil {
		return a.ClientAddr(r)
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (a *API) failErr(w http.ResponseWriter, r *http.Request, err error) {
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		fail(w, http.StatusRequestEntityTooLarge, "too large")
	case errors.Is(err, auth.ErrTooMany):
		fail(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, computers.ErrToken), errors.Is(err, computers.ErrProof):
		fail(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, computers.ErrKey), errors.Is(err, computers.ErrName):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, computers.ErrOtherCompany):
		fail(w, http.StatusConflict, err.Error())
	default:
		a.Log.Error("agent api", "path", r.URL.Path, "err", err)
		fail(w, http.StatusInternalServerError, "internal error")
	}
}

func (a *API) server() string {
	if a.PublicURL == nil {
		return ""
	}
	return strings.TrimSuffix(a.PublicURL(), "/")
}

// company is what a valid enrollment token enrolls in: the company's id, its name and its admin lists, for the
// person at the computer to check against the fingerprint before enrolling it. Failures count as enrollments' do.
func (a *API) company(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token     string `json:"token"`
		PublicKey []byte `json:"public_key"` // the computer's: a used-up token answers the computer it enrolled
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
	addr := a.addr(r)
	if !a.mayTry(addr) {
		a.failErr(w, r, auth.ErrTooMany)
		return
	}
	if a.server() == "" {
		fail(w, http.StatusServiceUnavailable, "enrolling needs WMANAGER_PUBLIC_URL")
		return
	}
	id, name, err := computers.TokenCompany(r.Context(), a.Store, in.Token, in.PublicKey, a.Auth.Now())
	if err != nil {
		if errors.Is(err, computers.ErrToken) {
			a.failedTry(addr)
			a.Log.Warn("agent api: a token refused", "address", addr)
		}
		a.failErr(w, r, err)
		return
	}
	lists, err := chains.After(r.Context(), a.Store, id, 0)
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	if lists == nil {
		lists = []verify.Signed{}
	}
	out(w, http.StatusOK, struct {
		Company string          `json:"company"`
		Name    string          `json:"name"`
		Lists   []verify.Signed `json:"lists"`
	}{id, name, lists})
}

// enroll takes a computer's key with an enrollment token.
func (a *API) enroll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token     string `json:"token"`
		PublicKey []byte `json:"public_key"`
		Name      string `json:"name"`
		Time      string `json:"time"` // as the proof signs it
		Proof     []byte `json:"proof"`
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
	addr := a.addr(r)
	if !a.mayTry(addr) {
		a.failErr(w, r, auth.ErrTooMany)
		return
	}
	if a.server() == "" {
		fail(w, http.StatusServiceUnavailable, "enrolling needs WMANAGER_PUBLIC_URL")
		return
	}
	c, err := computers.Enroll(r.Context(), a.Store, a.server(), in.Token, in.PublicKey, in.Name, in.Time, a.Auth.Now(), in.Proof)
	if err != nil {
		if errors.Is(err, computers.ErrToken) || errors.Is(err, computers.ErrProof) {
			a.failedTry(addr)
			a.Log.Warn("agent api: enrollment refused", "address", addr, "err", err)
		}
		a.failErr(w, r, err)
		return
	}
	out(w, http.StatusOK, struct {
		Computer string `json:"computer"`
		Company  string `json:"company"`
	}{c.ID, c.Company})
}

type signedHandler func(w http.ResponseWriter, r *http.Request, c computers.Computer)

// errSignature is a request whose signature doesn't check: one answer for every reason.
const errSignature = "the request's signature is not a computer's, or not of now"

// signed checks a request's signature: an enrolled computer's key, over this request, within RequestAge, once.
func (a *API) signed(h signedHandler) http.HandlerFunc { return a.check(nil, h) }

// place is a kind of upload's places on the server: counted in n (under mu), most at once, busy the answer when none
// is free.
type place struct {
	kind string
	n    *int
	most int
	busy string
}

// upload is signed for a request whose body takes one of the server's places (its read in memory, before its
// signature can be checked): taken once the computer is known, and only when no other upload of the kind of that
// computer's is under way, so that a computer's id (no secret) holds one of them, not all; an address whose uploads'
// signatures didn't check FailedUploads times this minute is refused before anything (429).
func (a *API) upload(p place, h signedHandler) http.HandlerFunc { return a.check(&p, h) }

// take takes the computer's place of the kind and one of the server's: false, and the answer, when either is taken.
func (a *API) take(p *place, computer string) (release func(), busy string, ok bool) {
	k := p.kind + "\x00" + computer
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.uploading[k] {
		return nil, "the server is taking other " + p.kind + " of this computer's: ask again later", false
	}
	if *p.n >= p.most {
		return nil, p.busy, false
	}
	if a.uploading == nil {
		a.uploading = map[string]bool{}
	}
	a.uploading[k] = true
	*p.n++
	return func() { a.mu.Lock(); delete(a.uploading, k); *p.n--; a.mu.Unlock() }, "", true
}

// check is signed, with an upload's place (p, nil for none).
func (a *API) check(p *place, h signedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		from := a.addr(r)
		if p != nil && !a.mayUpload(from) {
			fail(w, http.StatusTooManyRequests, "too many uploads from this address that weren't a computer's: ask again later")
			return
		}
		id, at, sig, ok := agentproto.ParseAuthorization(r.Header.Get("Authorization"))
		if !ok {
			fail(w, http.StatusUnauthorized, errSignature)
			return
		}
		t, err := time.Parse(time.RFC3339Nano, at)
		now := a.Auth.Now()
		if err != nil || t.Sub(now).Abs() > RequestAge {
			fail(w, http.StatusUnauthorized, errSignature)
			return
		}
		// The computer first: the body (a state, for POST held) is read only for one enrolled
		c, err := computers.Lookup(r.Context(), a.Store, id)
		if errors.Is(err, computers.ErrNoComputer) {
			fail(w, http.StatusUnauthorized, errSignature)
			return
		}
		if err != nil {
			a.failErr(w, r, err)
			return
		}
		if p != nil {
			release, busy, ok := a.take(p, c.ID)
			if !ok {
				fail(w, http.StatusTooManyRequests, busy)
				return
			}
			defer release() // (the handler's work too)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil { // (not counted: a slow link's, as well as one holding a place, which it holds once)
			a.failErr(w, r, err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body)) // what was signed, for the handler
		d := agentproto.RequestDigest(a.server(), r.Method, r.URL.RequestURI(), at, body)
		if a.server() == "" || !ecdsa.VerifyASN1(c.Key, d[:], sig) || !a.once(c.ID, d, now) {
			if p != nil && a.server() != "" {
				a.failedUpload(from)
			}
			fail(w, http.StatusUnauthorized, errSignature)
			return
		}
		// A closed company's computer is refused, told so (v1.3, requirement 26c): it keeps its last signed state, and
		// asks again in a while, the owner able to open the company again
		if c.Closed {
			fail(w, http.StatusForbidden, agentproto.CompanyClosed)
			return
		}
		if now.Sub(c.LastContact) >= computers.ContactEvery || !billing.Month(now).Equal(billing.Month(c.LastContact)) { // a new month counts
			if err := computers.Contact(r.Context(), a.Store, c.ID, a.addr(r), now); err != nil {
				a.Log.Error("agent api: last contact", "err", err)
			}
		}
		if c.Lost != "" { // where a lost computer is: the address of each of its requests (v1.2, requirement 30)
			if err := computers.NoteAddress(r.Context(), a.Store, c, a.addr(r), now); err != nil {
				a.Log.Error("agent api: a lost computer's address", "err", err)
			}
		}
		h(w, r, c)
	}
}

// once takes a request the first time it is seen within RequestAge: the same request can't be sent again. It goes
// by what was signed, not by the signature's bytes, of which ECDSA has two forms that verify. It is within one
// server process (the kit runs one).
func (a *API) once(id string, digest [32]byte, now time.Time) bool {
	h := sha256.Sum256(append([]byte(id), digest[:]...))
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen == nil {
		a.seen = map[[32]byte]time.Time{}
	}
	if now.Sub(a.swept) > RequestAge {
		for k, t := range a.seen {
			if now.Sub(t) > 2*RequestAge {
				delete(a.seen, k)
			}
		}
		a.swept = now
	}
	if _, ok := a.seen[h]; ok {
		return false
	}
	a.seen[h] = now
	return true
}

func addressKey(addr string) string {
	if ip := net.ParseIP(addr); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return addr
}

// mayTry says whether an address may try to enroll: fewer than FailedEnrolls failures this minute.
func (a *API) mayTry(addr string) bool { return a.fewer(&a.failed, addr, FailedEnrolls) }

// failedTry counts a failed enrollment of an address.
func (a *API) failedTry(addr string) { a.failure(&a.failed, addr) }

// mayUpload says whether an address may upload: fewer than FailedUploads failed uploads this minute.
func (a *API) mayUpload(addr string) bool { return a.fewer(&a.badUploads, addr, FailedUploads) }

// failedUpload counts a failed upload of an address.
func (a *API) failedUpload(addr string) { a.failure(&a.badUploads, addr) }

// fewer says whether an address has fewer than most failures this minute in the windows m; the windows past of
// either kind are dropped once a minute.
func (a *API) fewer(m *map[string]*window, addr string, most int) bool {
	now := a.Auth.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if now.Sub(a.failSwp) > time.Minute {
		for _, ws := range []map[string]*window{a.failed, a.badUploads} {
			maps.DeleteFunc(ws, func(_ string, w *window) bool { return now.Sub(w.start) > time.Minute })
		}
		a.failSwp = now
	}
	w := (*m)[addressKey(addr)]
	return w == nil || now.Sub(w.start) > time.Minute || w.n < most
}

// failure counts a failure of an address in the windows m.
func (a *API) failure(m *map[string]*window, addr string) {
	now := a.Auth.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if *m == nil {
		*m = map[string]*window{}
	}
	k := addressKey(addr)
	w := (*m)[k]
	if w == nil || now.Sub(w.start) > time.Minute {
		w = &window{start: now}
		(*m)[k] = w
	}
	w.n++
}

// pollSlot takes one of the computer's MaxPolls; release gives it back.
func (a *API) pollSlot(id string) (release func(), ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.polls == nil {
		a.polls = map[string]int{}
	}
	if a.polls[id] >= MaxPolls {
		return nil, false
	}
	a.polls[id]++
	return func() {
		a.mu.Lock()
		if a.polls[id]--; a.polls[id] <= 0 {
			delete(a.polls, id)
		}
		a.mu.Unlock()
	}, true
}

// news is what a poll answers: the admin lists after those held, a newer state, and whether the server asks for the
// state the computer holds (one it doesn't have: it counts once sent and checked, POST held).
type news struct {
	Lists    []verify.Signed `json:"lists"`
	State    *verify.Signed  `json:"state"`
	SendHeld bool            `json:"send_held,omitzero"`
	// Jobs are the signed jobs waiting for the computer, after the one it was handed last (the poll's "jobs"; only
	// for an agent that says it, which runs them)
	Jobs []statements.Delivery `json:"jobs,omitzero"`
	// Stops are the signed stops naming the computer, after the one handed last (the poll's "stops")
	Stops []statements.Delivery `json:"stops,omitzero"`
	// Actions are the runs of the actions approved in advance waiting for the computer, after the one handed last
	// (the poll's "actions")
	Actions []statements.ActionDelivery `json:"actions,omitzero"`
	// BitLockerHeld are the ids of the recovery keys the server holds of the computer (the poll's "bitlocker"; v1.2,
	// requirement 27): the agent gives its keys again when one it has is missing (after a backup was restored). Not
	// there when not asked for or not known.
	BitLockerHeld []string `json:"bitlocker_held,omitzero"`
	// BIOSPassword is the id of the computer's current BIOS password the server holds ("" none; the poll's "bios";
	// v1.4, part 33c-2): the agent gives its current one again when it differs (a backup restored). Not there when not
	// asked for or not known.
	BIOSPassword *string `json:"bios_password,omitzero"`
	// Mark is the computer's newest lost or found mark, signed after the one it received last (the poll's
	// "mark_after"; v1.2, requirement 30), unless it ended: only for an agent that says it, which acts on it
	Mark *verify.Signed `json:"mark,omitzero"`
	// Work is the networks' work picked for the computer, after the one handed last (the poll's "work"; v1.4): only
	// for an agent that says it, which does it
	Work []agentproto.Work `json:"work,omitzero"`
	Time time.Time         `json:"time"`
}

func (a *API) news(ctx context.Context, c computers.Computer, lists int, held verify.Position, jobsAfter, stopsAfter, actionsAfter,
	workAfter int64, markAfter *time.Time) (news, bool, error) {
	company := c.Company
	n := news{Lists: []verify.Signed{}}
	if workAfter >= 0 {
		// The networks' work: what fails here (a state that doesn't read, a lock given up) is logged, and the poll
		// goes on without it
		w, picked, err := work.Handed(ctx, a.Store, company, c.ID, workAfter, a.Auth.Now())
		if err != nil && ctx.Err() == nil {
			a.Log.Error("agent api: a computer's networks' work", "computer", c.ID, "err", err)
		}
		if err == nil {
			n.Work = w
		}
		if picked { // another computer's: its poll at once
			a.Hub.Notify(company)
		}
	}
	if markAfter != nil {
		var err error
		if n.Mark, err = statements.NewestMark(ctx, a.Store, company, c.ID, *markAfter); err != nil {
			return n, false, err
		}
	}
	if jobsAfter >= 0 {
		var err error
		if n.Jobs, err = statements.WaitingJobs(ctx, a.Store, company, c.ID, jobsAfter, a.Auth.Now()); err != nil {
			return n, false, err
		}
	}
	if actionsAfter >= 0 {
		var err error
		if n.Actions, err = statements.WaitingActions(ctx, a.Store, company, c.ID, actionsAfter, a.Auth.Now()); err != nil {
			return n, false, err
		}
	}
	if stopsAfter >= 0 {
		var err error
		if n.Stops, err = statements.WaitingStops(ctx, a.Store, company, c.ID, stopsAfter, a.Auth.Now()); err != nil {
			return n, false, err
		}
	}
	after, err := chains.After(ctx, a.Store, company, lists)
	if err != nil {
		return n, false, err
	}
	if after != nil {
		n.Lists = after
	}
	if n.State, err = statements.NewerThan(ctx, a.Store, company, held); err != nil {
		return n, false, err
	}
	return n, len(n.Lists) > 0 || n.State != nil || len(n.Jobs) > 0 || len(n.Stops) > 0 || len(n.Actions) > 0 || n.Mark != nil ||
		len(n.Work) > 0, nil
}

// parseMarkAfter reads the poll's mark_after: the signing time of the newest mark the agent received that checked
// ("0": none; RFC 3339), nil when not said (an agent before v1.2, which gets none); false for one that isn't either.
func parseMarkAfter(q url.Values) (*time.Time, bool) {
	if !q.Has("mark_after") {
		return nil, true
	}
	at := time.Time{}
	if v := q.Get("mark_after"); v != "0" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return nil, false
		}
		at = t
	}
	return &at, true
}

// poll answers at once with news for the computer's company, or after PollFor with nothing new.
func (a *API) poll(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	wait := PollFor
	if a.PollFor != nil && a.PollFor() > 0 {
		wait = a.PollFor()
	}
	// The wait outlives the server's ReadTimeout, whose passing ends the request's context (net/http reads the
	// connection meanwhile, to see it closed, until its read deadline): moved past the wait, as signapi's uploads do
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(wait + PollMargin))
	q := r.URL.Query()
	lists, err1 := strconv.Atoi(q.Get("lists"))
	admins, err2 := strconv.ParseInt(q.Get("admins"), 10, 64)
	serial, err3 := strconv.ParseInt(q.Get("serial"), 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || lists < 0 || admins < 0 || serial < 0 {
		fail(w, http.StatusBadRequest, "lists, admins and serial are numbers")
		return
	}
	held := verify.Position{Admins: admins, Serial: serial}
	jobsAfter := int64(-1) // an agent that doesn't say "jobs" runs none: it is handed none
	if q.Has("jobs") {
		if jobsAfter, err1 = strconv.ParseInt(q.Get("jobs"), 10, 64); err1 != nil || jobsAfter < 0 {
			fail(w, http.StatusBadRequest, "jobs is a number")
			return
		}
	}
	actionsAfter := int64(-1)
	if q.Has("actions") {
		if actionsAfter, err1 = strconv.ParseInt(q.Get("actions"), 10, 64); err1 != nil || actionsAfter < 0 {
			fail(w, http.StatusBadRequest, "actions is a number")
			return
		}
	}
	stopsAfter := int64(-1)
	if q.Has("stops") {
		if stopsAfter, err1 = strconv.ParseInt(q.Get("stops"), 10, 64); err1 != nil || stopsAfter < 0 {
			fail(w, http.StatusBadRequest, "stops is a number")
			return
		}
	}
	workAfter := int64(-1) // an agent before v1.4 does no network's work: it is handed none
	if q.Has("work") {
		if workAfter, err1 = strconv.ParseInt(q.Get("work"), 10, 64); err1 != nil || workAfter < 0 {
			fail(w, http.StatusBadRequest, "work is a number")
			return
		}
	}
	if (workAfter >= 0) != c.TakesWork { // an agent that does the networks' work (v1.4), picked for it
		if err := work.SetTakesWork(r.Context(), a.Store, c.ID, workAfter >= 0); err != nil {
			a.Log.Error("agent api: whether a computer takes networks' work", "err", err)
		}
	}
	markAfter, ok := parseMarkAfter(q)
	if !ok {
		fail(w, http.StatusBadRequest, "mark_after is a time (RFC 3339) or 0")
		return
	}
	if (markAfter != nil) != c.TakesMarks { // an agent of v1.2 (or one put back before it), for the panel
		if err := computers.SetTakesMarks(r.Context(), a.Store, c.ID, markAfter != nil); err != nil {
			a.Log.Error("agent api: whether a computer takes marks", "err", err)
		}
	}
	release, ok := a.pollSlot(c.ID)
	if !ok {
		fail(w, http.StatusTooManyRequests, "this computer has its polls waiting already")
		return
	}
	defer release()
	// A computer marked as being reset that asks an hour after the reset's start wasn't reset: the mark goes, its keys
	// asked for again (v1.3, requirement 31)
	if failed, err := statements.CheckReset(r.Context(), a.Store, c.Company, c.ID, c.ResetAt, a.Auth.Now()); err != nil {
		a.Log.Error("agent api: a computer's reset", "err", err)
	} else if failed {
		a.Log.Warn("agent api: a computer marked as being reset asked again: not reset", "computer", c.ID)
	}
	// What it holds (that statement's hash) and what its verified copy has: kept, the first counting only when
	// proven, the second only shown. A report that doesn't read is left out; the poll goes on.
	var heldHash []byte
	if h, err := hex.DecodeString(q.Get("held_hash")); err == nil && len(h) == 32 && hex.EncodeToString(h) == q.Get("held_hash") {
		heldHash = h
	}
	var applied *verify.Position
	if aa, as := q.Get("applied_admins"), q.Get("applied_serial"); aa != "" || as != "" {
		appliedAdmins, err1 := strconv.ParseInt(aa, 10, 64)
		appliedSerial, err2 := strconv.ParseInt(as, 10, 64)
		if err1 == nil && err2 == nil && appliedAdmins >= 0 && appliedSerial >= 0 {
			applied = &verify.Position{Admins: appliedAdmins, Serial: appliedSerial}
		}
	}
	// The level of the state's format it takes: none from an agent of v1.0 (1), so one put back to v1.0 (an old disk
	// image, a release reinstalled, an update rolled back) counts as one again
	level := 1
	if q.Has("level") {
		if l, err := strconv.Atoi(q.Get("level")); err == nil {
			level = l
		}
	}
	unproven := false
	if heldHash != nil || held.Serial == 0 { // an agent before it says nothing that can be proven: left as it was
		var err error
		if unproven, err = computers.Report(r.Context(), a.Store, c, held, heldHash, applied, level, a.Auth.Now()); err != nil {
			a.Log.Error("agent api: a computer's report", "err", err)
		}
	}
	// The signed networks it is in now (v1.4): none from an agent that doesn't tell them (one put back before v1.4 is in
	// none again); a list that doesn't read leaves what was kept
	if in, err := agentproto.ParseNetworks(q.Get("networks")); err != nil { // at each poll: not a warning
		a.Log.Debug("agent api: a computer's networks", "computer", c.ID, "err", err)
	} else {
		if err := computers.SetNetworksNow(r.Context(), a.Store, c, agentproto.Now{Networks: in, Mains: q.Get("mains") == "1"}); err != nil {
			a.Log.Error("agent api: a computer's networks", "err", err)
		}
		// The networks that reached the server this minute (part 38c-2b): over the internet when from a public address
		a.Reach.Note(c.Company, in, networks.PublicAddress(a.addr(r)), a.Auth.Now())
	}
	bitlocker, bios := q.Has("bitlocker"), q.Has("bios")
	answer := func(n news) {
		if bios {
			if id, said, err := records.HeldBIOSPassword(r.Context(), a.Store, c.ID); err != nil {
				a.Log.Error("agent api: a computer's BIOS password", "err", err) // not known: not said
			} else if said { // not of a computer marked lost
				n.BIOSPassword = &id
			}
		}
		if bitlocker {
			if held, err := inventory.HeldBitLockerKeys(r.Context(), a.Store, c.ID); err != nil {
				a.Log.Error("agent api: a computer's recovery keys", "err", err) // not known: not said
			} else if held != nil { // nil: a computer marked to be wiped, whose keys aren't asked for
				n.BitLockerHeld = append([]string{}, held...) // none is said too
			}
		}
		n.Time = a.Auth.Now().UTC()
		out(w, http.StatusOK, n)
	}
	wake, cancel := a.Hub.Subscribe(c.Company)
	defer cancel()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		n, any, err := a.news(r.Context(), c, lists, held, jobsAfter, stopsAfter, actionsAfter, workAfter, markAfter)
		if err != nil {
			a.failErr(w, r, err)
			return
		}
		n.SendHeld = unproven // with the answer, not at once: a state the server can't check isn't asked again and again
		if any {
			answer(n)
			return
		}
		select {
		case <-wake:
		case <-timer.C:
			answer(n)
			return
		case <-a.Stop:
			answer(n)
			return
		case <-r.Context().Done():
			return
		}
	}
}

// sendFor is the longest a file of size bytes goes to a computer: no longer than the agent waits for it
// (client.File), so that a computer reading slowly can't hold a place for days.
func sendFor(size int64) time.Duration {
	return 10*time.Minute + time.Duration(size/(64<<10))*time.Second
}

// paced is an answer whose write deadline is moved on after each write: SendIdle on, until at the latest. sent is
// what was written of it.
type paced struct {
	w     io.Writer
	rc    *http.ResponseController
	until time.Time
	sent  int64
}

// more moves the write deadline on.
func (p *paced) more() {
	next := time.Now().Add(SendIdle)
	if next.After(p.until) {
		next = p.until
	}
	_ = p.rc.SetWriteDeadline(next)
}

func (p *paced) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.sent += int64(n)
	if err == nil {
		p.more()
	}
	return n, err
}

// cutShort says why a file stopped being sent to a computer before its end (err: the write's, or the reading's of
// what is sent), for the server's log.
func cutShort(err error, until time.Time) string {
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded) && !time.Now().Before(until):
		return "longer than a file of its size may take"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "the computer didn't take a part within " + SendIdle.String()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "the request ended: the computer went away, or the server is stopping"
	default:
		return "the connection failed, or reading the file did"
	}
}

// A file goes to a computer for as long as it takes, at least SendPace bytes in each SendIdle: the server's write
// timeout is moved on while it does. A computer fetches MaxSends files at once (a release's too), the server sends
// MaxSending.
const (
	SendIdle   = time.Minute
	SendPace   = 1 << 20
	MaxSends   = 2
	MaxSending = 64
)

// A release's file (its ZIP, the agent) is sent as a file of the state is, in places of its own: a rollout has every
// computer fetch the same files within a few hours, which would hold up the state's files in theirs. SHA256SUMS, its
// signature and the certificate (releases.Small, a few KB each) take none.
const (
	MaxReleaseSends   = 2   // a computer's at once (it fetches one at a time)
	MaxReleaseSending = 128 // the server's
)

// sendSlot takes one of the computer's and the server's files being sent, or says there is none free.
func (a *API) sendSlot(id string) (release func(), ok bool) {
	return a.slot(&a.sends, &a.sending, MaxSends, MaxSending, id)
}

// releaseSlot takes one of the computer's and the server's releases' files being sent, or says there is none free.
func (a *API) releaseSlot(id string) (release func(), ok bool) {
	return a.slot(&a.relSends, &a.relSending, MaxReleaseSends, MaxReleaseSending, id)
}

// slot takes one of a computer's places (of most) in by and one of the server's (of all) in n.
func (a *API) slot(by *map[string]int, n *int, most, all int, id string) (release func(), ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if *by == nil {
		*by = map[string]int{}
	}
	if (*by)[id] >= most || *n >= all {
		return nil, false
	}
	(*by)[id]++
	*n++
	return func() {
		a.mu.Lock()
		*n--
		if (*by)[id]--; (*by)[id] <= 0 {
			delete(*by, id)
		}
		a.mu.Unlock()
	}, true
}

// file sends a computer a file of its company's newest state, by its hash, when its groups' files have it
// (statements.ComputerFile); anything else is "not found", the same for a file the server doesn't have.
func (a *API) file(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	want := r.PathValue("hash")
	h, err := hex.DecodeString(want)
	if err != nil || len(h) != 32 || hex.EncodeToString(h) != want {
		fail(w, http.StatusBadRequest, "a file is asked for by its SHA-256, in lower-case hex")
		return
	}
	release, ok := a.sendSlot(c.ID)
	if !ok {
		fail(w, http.StatusTooManyRequests, "this computer, or the server, has files being sent already")
		return
	}
	defer release()
	dir := ""
	if a.FilesDir != nil {
		dir = a.FilesDir()
	}
	f, size, err := statements.ComputerFile(r.Context(), a.Store, dir, c.Company, c.ID, c.Lost != "", [32]byte(h))
	switch {
	case errors.Is(err, statements.ErrNoFile):
		fail(w, http.StatusNotFound, "no such file for this computer")
		return
	case err != nil:
		a.failErr(w, r, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if r.Method == http.MethodHead { // the route's GET answers HEAD too: nothing read for it
		return
	}
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Now().Add(SendIdle))
	until := time.Now().Add(sendFor(size)) // and no longer
	buf := make([]byte, SendPace)
	var sent int64
	for {
		n, err := io.ReadFull(f, buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				if errors.Is(werr, http.ErrContentLength) { // longer on the disk than kept for it: damaged
					a.Log.Error("agent api: a file isn't the size kept for it", "hash", want, "size", size)
				} else {
					a.Log.Warn("agent api: a file cut short", "hash", want, "computer", c.ID, "sent", sent, "size", size,
						"why", cutShort(werr, until), "err", werr)
				}
				return
			}
			sent += int64(n)
			next := time.Now().Add(SendIdle)
			if next.After(until) {
				next = until
			}
			rc.SetWriteDeadline(next)
		}
		if err != nil { // io.EOF or io.ErrUnexpectedEOF at its end; anything else cuts the answer short
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				a.Log.Error("agent api: sending a file", "hash", want, "err", err)
			} else if sent != size {
				// A file on the disk that isn't the size kept for it: damaged; every computer refuses it
				a.Log.Error("agent api: a file isn't the size kept for it", "hash", want, "size", size, "sent", sent)
			}
			return
		}
	}
}

// Secrets is the answer to GET secrets: the values of the secrets the computer's scripts declare, each with its
// salt, for the computer to check against the hashes of the state it holds (stage 4b-3, docs/state.md).
type Secrets struct {
	Secrets []statements.Secret `json:"secrets"`
}

// MaxSecretAnswers is how many answers of the secrets the server works out at once (each reads the scripts of a
// computer's groups): a computer asks once for each state it applies.
const MaxSecretAnswers = 16

// secrets gives a computer the values of the secrets its scripts declare in the company's newest state.
func (a *API) secrets(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	a.mu.Lock()
	if a.secretsNow >= MaxSecretAnswers {
		a.mu.Unlock()
		fail(w, http.StatusTooManyRequests, "the server is giving many computers their secrets: ask again")
		return
	}
	a.secretsNow++
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.secretsNow--
		a.mu.Unlock()
	}()
	var list []statements.Secret
	var err error
	job, workID := r.URL.Query().Get("job"), r.URL.Query().Get("work")
	switch {
	case job != "" && workID != "":
		fail(w, http.StatusBadRequest, "a job's or a work's secrets, not both")
		return
	case c.Lost != "" && job != "": // a computer marked lost runs no job (v1.2, requirement 30)
		fail(w, http.StatusNotFound, "no such job of this computer's waiting or running")
		return
	case c.Lost != "" && workID != "": // nor reads devices over SNMP (v1.4): no work is picked for a lost computer, and
		// work picked before it was marked gets no secret
		fail(w, http.StatusNotFound, "no such work given to this computer")
		return
	case c.Lost != "": // nor gets the secrets' values: none, as when they are withheld
		out(w, http.StatusOK, Secrets{Secrets: []statements.Secret{}})
		return
	}
	switch {
	case job != "": // the secrets a job of the computer's names
		list, err = statements.JobSecrets(r.Context(), a.Store, c.Company, c.ID, job)
	case workID != "": // the SNMP secrets a monitoring given to it names (v1.4, part 38b-2)
		now := a.Auth.Now()
		list, err = statements.WorkSecrets(r.Context(), a.Store, c.Company, c.ID, workID, now, now.Add(-work.MonitorDoWait))
	default:
		list, err = statements.ComputerSecrets(r.Context(), a.Store, c.Company, c.ID)
	}
	switch {
	case errors.Is(err, statements.ErrNoRun) && workID != "":
		fail(w, http.StatusNotFound, "no such work given to this computer")
		return
	case errors.Is(err, statements.ErrNoRun):
		fail(w, http.StatusNotFound, "no such job of this computer's waiting or running")
		return
	}
	if err != nil {
		a.failErr(w, r, err)
		return
	}
	out(w, http.StatusOK, Secrets{Secrets: list})
}

// MaxHelds is how many states held the server takes at once (POST held, each as large as a state may be): a
// computer sends one only when asked, after a backup restored.
const MaxHelds = 4

// heldPlace is the server's MaxHelds places for a state held, taken before it is read.
func (a *API) heldPlace() place {
	return place{"states held", &a.helds, MaxHelds, "the server takes other states held now: try again later"}
}

// held takes the state a computer holds, signed, when the server asked for it (one it doesn't have: a backup
// restored after it was kept): checked against the company's chain, it proves what the computer reports.
func (a *API) held(w http.ResponseWriter, r *http.Request, c computers.Computer) {
	var signed verify.Signed
	if err := json.UnmarshalRead(r.Body, &signed); err != nil {
		a.failErr(w, r, err)
		return
	}
	switch err := computers.ProveHeld(r.Context(), a.Store, c, a.server(), signed); {
	case errors.Is(err, computers.ErrNotHeld):
		fail(w, http.StatusBadRequest, err.Error())
	case err != nil:
		a.failErr(w, r, err)
	default:
		out(w, http.StatusOK, struct{}{})
	}
}
