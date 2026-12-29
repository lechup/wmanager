// Package apiv1 is the API a company's tokens use (v1.3, requirement 22; docs/api.md): JSON under /api/v1/, each
// request with a token of the panel's page "API tokens" (Authorization: Bearer wmapi_...). A token reads what its
// rights and units allow, as the database lets it (store.Who.Token: only the tables it may read let it in), at most
// RatePerMinute requests a minute; it starts the actions it names and changes the records (writes.go), each change in
// the audit log as the token's. Its requests are counted, its reads not logged one by one.
package apiv1

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/apitokens"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// Prefix is where the API lives.
const Prefix = "/api/v1/"

// RatePerMinute is how many requests a token makes in a minute at most (decided 2026-12-09), counted by each server.
const RatePerMinute = 600

// FailsPerMinute is how many requests with a token the server doesn't know an address makes in a minute at most (an
// IPv6 address's /64), and how many a token it knows but doesn't take makes: one ended or of a closed company, and one
// from an address it may not come from (counted by that address: its client at the right one isn't held back). The
// rest are refused before the database is asked, as the panel's sign-ins are.
const FailsPerMinute = 30

// Page sizes of the lists: DefaultLimit unless ?limit= asks for another, at most MaxLimit.
const (
	DefaultLimit = 100
	MaxLimit     = 1000
)

// MaxBody is the largest request body.
const MaxBody = 64 << 10

// API is the API of the companies' tokens.
type API struct {
	Store *store.Store
	Log   *slog.Logger
	// ClientAddr gives the client's address (the panel's, which knows the trusted proxies).
	ClientAddr func(*http.Request) string
	// Now is the clock (time.Now when nil).
	Now func() time.Time

	mu      sync.Mutex
	windows map[string]window // a known token's hash -> its requests in the current minute
	fails   map[string]window // a client's address -> its requests with a token not known, in the current minute
	// refused: a known token's hash (and, for one from an address it may not come from, that address) -> its requests
	// not taken in the current minute
	refused map[string]window
	swept   int64 // the minute the windows past were last dropped
}

type window struct {
	minute int64
	n      int
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// request is what a handler gets: the token and its units.
type request struct {
	tok   apitokens.Token
	scope apitokens.Scope
}

func (q request) who() store.Who { return store.Who{Token: q.tok.ID} }

type handler func(w http.ResponseWriter, r *http.Request, q request)

// Handler is the API's routes, every answer JSON.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+Prefix+"token", a.authed("", false, a.token))
	mux.HandleFunc("GET "+Prefix+"computers", a.authed(apitokens.RightData, false, a.computers))
	mux.HandleFunc("GET "+Prefix+"computers/{computer}", a.authed(apitokens.RightData, false, a.computer))
	mux.HandleFunc("GET "+Prefix+"computers/{computer}/inventory", a.authed(apitokens.RightData, false, a.inventory))
	mux.HandleFunc("GET "+Prefix+"computers/{computer}/changes", a.authed(apitokens.RightData, false, a.changes))
	mux.HandleFunc("GET "+Prefix+"job-runs", a.authed(apitokens.RightData, false, a.jobRuns))
	mux.HandleFunc("GET "+Prefix+"action-runs", a.authed(apitokens.RightData, false, a.actionRuns))
	mux.HandleFunc("GET "+Prefix+"alerts", a.authed(apitokens.RightData, false, a.alerts))
	mux.HandleFunc("GET "+Prefix+"events", a.authed(apitokens.RightData, false, a.events))
	mux.HandleFunc("GET "+Prefix+"audit", a.authed(apitokens.RightData, true, a.audit))
	mux.HandleFunc("GET "+Prefix+"billing/{month}", a.authed(apitokens.RightData, true, a.billing))
	mux.HandleFunc("GET "+Prefix+"records", a.authed(apitokens.RightRecords, false, a.records))
	mux.HandleFunc("GET "+Prefix+"employees", a.authed(apitokens.RightRecords, true, a.employees))
	mux.HandleFunc("GET "+Prefix+"sites", a.authed(apitokens.RightRecords, true, a.sites))
	mux.HandleFunc("GET "+Prefix+"actions", a.authed(apitokens.RightActions, false, a.actions))
	// The writes (22b)
	mux.HandleFunc("POST "+Prefix+"actions/{action}/start", a.authed(apitokens.RightActions, false, a.startAction))
	mux.HandleFunc("POST "+Prefix+"records", a.authed(apitokens.RightRecords, false, a.saveRecord))
	mux.HandleFunc("PUT "+Prefix+"records/{id}", a.authed(apitokens.RightRecords, false, a.saveRecord))
	mux.HandleFunc("DELETE "+Prefix+"records/{id}", a.authed(apitokens.RightRecords, false, a.removeRecord))
	mux.HandleFunc("POST "+Prefix+"employees", a.authed(apitokens.RightRecords, true, a.saveEmployee))
	mux.HandleFunc("PUT "+Prefix+"employees/{id}", a.authed(apitokens.RightRecords, true, a.saveEmployee))
	mux.HandleFunc("DELETE "+Prefix+"employees/{id}", a.authed(apitokens.RightRecords, true, a.removeEmployee))
	mux.HandleFunc("POST "+Prefix+"sites", a.authed(apitokens.RightRecords, true, a.saveSite))
	mux.HandleFunc("PUT "+Prefix+"sites/{id}", a.authed(apitokens.RightRecords, true, a.saveSite))
	mux.HandleFunc("DELETE "+Prefix+"sites/{id}", a.authed(apitokens.RightRecords, true, a.removeSite))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if _, pattern := mux.Handler(r); pattern == "" {
			fail(w, http.StatusNotFound, "no such call")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		mux.ServeHTTP(w, r)
	})
}

func out(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.MarshalWrite(w, v, json.Deterministic(true))
}

type apiError struct {
	Error string `json:"error"`
}

func fail(w http.ResponseWriter, status int, msg string) { out(w, status, apiError{msg}) }

func (a *API) internal(w http.ResponseWriter, r *http.Request, err error) {
	if a.Log != nil {
		a.Log.Error("api", "path", r.URL.Path, "err", err)
	}
	fail(w, http.StatusInternalServerError, "the server failed; it is logged")
}

// authed authenticates the request's token, counts it, and gives the handler the token and its units; right is the
// right the call needs ("" none), all whether it needs all units too.
func (a *API) authed(right string, all bool, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || secret == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="wmanager"`)
			fail(w, http.StatusUnauthorized, "no token: Authorization: Bearer wmapi_...")
			return
		}
		addr, err := netip.ParseAddr(a.ClientAddr(r))
		if err != nil {
			fail(w, http.StatusForbidden, "the client's address isn't one")
			return
		}
		unknown := func() {
			w.Header().Set("WWW-Authenticate", `Bearer realm="wmanager", error="invalid_token"`)
			fail(w, http.StatusUnauthorized, apitokens.ErrUnknown.Error())
		}
		if len(secret) != apitokens.Length || !strings.HasPrefix(secret, apitokens.Prefix) { // no token's form: not counted
			unknown()
			return
		}
		now := a.now()
		// The limits first, so requests past them cost the database nothing: the address's tokens not known, the
		// token's not taken (anywhere, or from this address), the token's own (once known: a string that is no token
		// never enters its windows)
		from := addressKey(addr)
		hash := apitokens.Hash(secret)
		key := string(hash[:])
		here := key + from // (the hash's length is fixed)
		if wait, ok := a.mayTry(&a.fails, from, now); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			fail(w, http.StatusTooManyRequests, "more than "+strconv.Itoa(FailsPerMinute)+" requests a minute with a token not known, from this address")
			return
		}
		for _, k := range []string{key, here} {
			if wait, ok := a.mayTry(&a.refused, k, now); !ok {
				msg := "more than " + strconv.Itoa(FailsPerMinute) + " requests a minute with this token not taken"
				if k == here {
					msg += ", from this address"
				}
				w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
				fail(w, http.StatusTooManyRequests, msg)
				return
			}
		}
		if wait, ok := a.within(key, now); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			fail(w, http.StatusTooManyRequests, "more than "+strconv.Itoa(RatePerMinute)+" requests a minute")
			return
		}
		tok, err := apitokens.Authenticate(r.Context(), a.Store, secret, addr, now)
		// A token not known counts as the address's; one known but not taken as the token's (not the address's: a
		// stale client behind a NAT holds back no other token there), from that address if it may not come from it:
		// an ended or leaked one asks the database no more than FailsPerMinute times a minute (and doesn't use up the
		// token's own requests, which its client at the right address makes)
		switch {
		case errors.Is(err, apitokens.ErrUnknown):
			a.failed(&a.fails, from, now)
			unknown()
			return
		case errors.Is(err, apitokens.ErrEnded):
			a.failed(&a.refused, key, now)
			w.Header().Set("WWW-Authenticate", `Bearer realm="wmanager", error="invalid_token"`)
			fail(w, http.StatusUnauthorized, err.Error())
			return
		case errors.Is(err, apitokens.ErrAddress):
			a.failed(&a.refused, here, now)
			fail(w, http.StatusForbidden, err.Error())
			return
		case errors.Is(err, apitokens.ErrClosed):
			a.failed(&a.refused, key, now)
			fail(w, http.StatusForbidden, err.Error())
			return
		case err != nil:
			a.internal(w, r, err)
			return
		}
		if wait, ok := a.take(key, now); !ok { // (side by side, past the check above)
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			fail(w, http.StatusTooManyRequests, "more than "+strconv.Itoa(RatePerMinute)+" requests a minute")
			return
		}
		if right != "" && (!tok.Has(right) || all && !tok.AllUnits) {
			msg := "the token hasn't the right " + right
			if tok.Has(right) {
				msg += " with all units"
			}
			fail(w, http.StatusForbidden, msg)
			return
		}
		sc, err := apitokens.ScopeOf(r.Context(), a.Store, tok)
		if err != nil {
			a.internal(w, r, err)
			return
		}
		h(w, r, request{tok: tok, scope: sc})
	}
}

// take takes one of a known token's requests of this minute (key: its hash): false, and how long to wait, when it has
// none left.
func (a *API) take(id string, now time.Time) (time.Duration, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.sweep(now)
	wd := a.windows[id]
	if wd.minute != m {
		wd = window{minute: m}
	}
	if wd.n >= RatePerMinute {
		return time.Unix((m+1)*60, 0).Sub(now), false
	}
	wd.n++
	a.windows[id] = wd
	return 0, true
}

// within says whether a token (key: its hash) has requests of this minute left, taking none; false, and how long to
// wait, when it hasn't.
func (a *API) within(id string, now time.Time) (time.Duration, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.sweep(now)
	if wd := a.windows[id]; wd.minute == m && wd.n >= RatePerMinute {
		return time.Unix((m+1)*60, 0).Sub(now), false
	}
	return 0, true
}

// mayTry says whether a request may try a token this minute: fewer than FailsPerMinute failed of those counted with
// it (ws: a.fails by the address, a.refused by the token).
func (a *API) mayTry(ws *map[string]window, key string, now time.Time) (time.Duration, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.sweep(now)
	if wd := (*ws)[key]; wd.minute == m && wd.n >= FailsPerMinute {
		return time.Unix((m+1)*60, 0).Sub(now), false
	}
	return 0, true
}

// failed counts a request whose token wasn't taken this minute (ws: a.fails by the address, a.refused by the token).
func (a *API) failed(ws *map[string]window, key string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.sweep(now)
	wd := (*ws)[key]
	if wd.minute != m {
		wd = window{minute: m}
	}
	wd.n++
	(*ws)[key] = wd
}

// sweep drops the windows of minutes past, once a minute, and gives this minute; under a.mu.
func (a *API) sweep(now time.Time) int64 {
	m := now.Unix() / 60
	if a.windows == nil {
		a.windows, a.fails, a.refused = map[string]window{}, map[string]window{}, map[string]window{}
	}
	if a.swept != m {
		for _, ws := range []map[string]window{a.windows, a.fails, a.refused} {
			maps.DeleteFunc(ws, func(_ string, w window) bool { return w.minute != m })
		}
		a.swept = m
	}
	return m
}

// addressKey is what an address's tries count under: an IPv4 address, an IPv6 address's /64 (one host's, often).
func addressKey(addr netip.Addr) string {
	if addr = addr.Unmap(); addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// page is a list's cursor (the last key given, "" for the start) and size.
type page struct {
	after string
	limit int
}

var errBadPage = errors.New("cursor and limit: the cursor a page gave, a limit of 1 to 1000")

func pageOf(r *http.Request) (page, error) {
	p := page{limit: DefaultLimit}
	if c := r.URL.Query().Get("cursor"); c != "" {
		b, err := base64.RawURLEncoding.DecodeString(c)
		if err != nil || len(b) == 0 || len(b) > 200 {
			return p, errBadPage
		}
		p.after = string(b)
	}
	if l := r.URL.Query().Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > MaxLimit {
			return p, errBadPage
		}
		p.limit = n
	}
	return p, nil
}

// afterInt is the cursor as a number (0 for the start).
func (p page) afterInt() (int64, error) {
	if p.after == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(p.after, 10, 64)
	if err != nil || n < 0 {
		return 0, errBadPage
	}
	return n, nil
}

// cut keeps the page's items of those read (one more than it holds, to know whether more follow) with their keys,
// and gives the cursor of the next page ("" when none).
func cut[T any](p page, items []T, keys []string) ([]T, string) {
	if len(items) <= p.limit {
		return items, ""
	}
	return items[:p.limit], base64.RawURLEncoding.EncodeToString([]byte(keys[p.limit-1]))
}

// Settle is how old a row of a list numbered as it is added must be to be listed: a transaction that took a number
// may commit after one that took the next, so the newest rows wait a little, not to be passed by a cursor unseen.
const Settle = 10 * time.Second

// list is a page of a list and the cursor of the next ("" when none).
type list[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitzero"`
}

// units are the computers a query keeps to: all (all) or those of the list.
func (q request) units() (bool, []string) {
	c := q.scope.Computers()
	if c == nil {
		c = []string{}
	}
	return q.scope.All, c
}

var computerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// --- the token

type tokenOut struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Company   company   `json:"company"`
	Rights    []string  `json:"rights"`
	AllUnits  bool      `json:"all_units"`
	Groups    []string  `json:"groups"`
	Computers []string  `json:"computers"`
	Actions   []string  `json:"actions"`
	Expires   time.Time `json:"expires"`
}

type company struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (a *API) token(w http.ResponseWriter, r *http.Request, q request) {
	t := tokenOut{ID: q.tok.ID, Name: q.tok.Name, Company: company{ID: q.tok.CompanyID}, Rights: q.tok.Rights, AllUnits: q.tok.AllUnits,
		Groups: q.tok.Groups, Computers: q.tok.Computers, Actions: q.tok.Actions, Expires: q.tok.Expires}
	if err := a.Store.Tx(r.Context(), q.who(), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT name FROM companies WHERE id = $1`, q.tok.CompanyID).Scan(&t.Company.Name)
	}); err != nil {
		a.internal(w, r, err)
		return
	}
	out(w, http.StatusOK, t)
}

// --- the computers

type computerOut struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Groups      []string   `json:"groups"`
	EnrolledAt  time.Time  `json:"enrolled_at"`
	LastContact *time.Time `json:"last_contact"`
	Lost        string     `json:"lost,omitzero"` // "lock" or "wipe" while its newest mark is a lost one
}

// groupsOf is each computer's groups, as the newest state has them (its default groups too).
func (a *API) groupsOf(ctx context.Context, companyID string) (func(id string) []string, error) {
	var st *verify.State
	err := a.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		st, err = statements.NewestStateTx(ctx, tx, companyID)
		return err
	})
	return func(id string) []string {
		if st == nil {
			return []string{}
		}
		g := st.ViewOf(id).Groups
		if g == nil {
			return []string{}
		}
		return g
	}, err
}

const computerColumns = `id, name, enrolled_at, last_contact, coalesce(lost, '')`

func scanComputer(row pgx.Row) (computerOut, error) {
	var c computerOut
	err := row.Scan(&c.ID, &c.Name, &c.EnrolledAt, &c.LastContact, &c.Lost)
	return c, err
}

func (a *API) computers(w http.ResponseWriter, r *http.Request, q request) {
	p, err := pageOf(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	groups, err := a.groupsOf(r.Context(), q.tok.CompanyID)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	all, units := q.units()
	res := list[computerOut]{Items: []computerOut{}}
	var keys []string
	err = a.Store.Tx(r.Context(), q.who(), func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT `+computerColumns+` FROM computers
		                                    WHERE company_id = $1 AND id > $2 AND ($3 OR id = ANY($4)) ORDER BY id LIMIT $5`,
			q.tok.CompanyID, p.after, all, units, p.limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanComputer(rows)
			if err != nil {
				return err
			}
			c.Groups = groups(c.ID)
			res.Items, keys = append(res.Items, c), append(keys, c.ID)
		}
		return rows.Err()
	})
	if err != nil {
		a.internal(w, r, err)
		return
	}
	res.Items, res.Next = cut(p, res.Items, keys)
	out(w, http.StatusOK, res)
}

// mayComputer checks the path's computer is one of the token's units; it says so when it isn't.
func mayComputer(w http.ResponseWriter, r *http.Request, q request) (string, bool) {
	id := r.PathValue("computer")
	if !computerID.MatchString(id) || !q.scope.May(id) {
		fail(w, http.StatusNotFound, "no such computer in the token's units")
		return "", false
	}
	return id, true
}

func (a *API) computer(w http.ResponseWriter, r *http.Request, q request) {
	id, ok := mayComputer(w, r, q)
	if !ok {
		return
	}
	groups, err := a.groupsOf(r.Context(), q.tok.CompanyID)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	var c computerOut
	err = a.Store.Tx(r.Context(), q.who(), func(tx pgx.Tx) error {
		var err error
		c, err = scanComputer(tx.QueryRow(r.Context(), `SELECT `+computerColumns+` FROM computers WHERE company_id = $1 AND id = $2`,
			q.tok.CompanyID, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, http.StatusNotFound, "no such computer in the token's units")
		return
	} else if err != nil {
		a.internal(w, r, err)
		return
	}
	c.Groups = groups(c.ID)
	out(w, http.StatusOK, c)
}

type inventoryOut struct {
	Computer   string         `json:"computer"`
	FirstAt    time.Time      `json:"first_at"`
	ReportedAt time.Time      `json:"reported_at"`
	Inventory  jsontext.Value `json:"inventory"`
	Now        jsontext.Value `json:"now"`
	Errors     jsontext.Value `json:"errors"`
}

func (a *API) inventory(w http.ResponseWriter, r *http.Request, q request) {
	id, ok := mayComputer(w, r, q)
	if !ok {
		return
	}
	v := inventoryOut{Computer: id}
	err := a.Store.Tx(r.Context(), q.who(), func(tx pgx.Tx) error {
		var inv, now, errs []byte
		err := tx.QueryRow(r.Context(), `SELECT first_at, reported_at, inventory, now, errors FROM inventories
		                                 WHERE company_id = $1 AND computer_id = $2`, q.tok.CompanyID, id).
			Scan(&v.FirstAt, &v.ReportedAt, &inv, &now, &errs)
		v.Inventory, v.Now, v.Errors = inv, now, errs
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, http.StatusNotFound, "no inventory of the computer yet")
		return
	} else if err != nil {
		a.internal(w, r, err)
		return
	}
	out(w, http.StatusOK, v)
}

type changeOut struct {
	ID   int64          `json:"id"`
	At   time.Time      `json:"at"`
	Path []string       `json:"path"`
	Kind string         `json:"kind"`
	Old  jsontext.Value `json:"old,omitzero"`
	New  jsontext.Value `json:"new,omitzero"`
}

func (a *API) changes(w http.ResponseWriter, r *http.Request, q request) {
	id, ok := mayComputer(w, r, q)
	if !ok {
		return
	}
	p, err := pageOf(r)
	after, err2 := p.afterInt()
	if err != nil || err2 != nil {
		fail(w, http.StatusBadRequest, errBadPage.Error())
		return
	}
	res := list[changeOut]{Items: []changeOut{}}
	var keys []string
	err = a.Store.Tx(r.Context(), q.who(), func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT id, at, path, kind, old, new FROM inventory_changes
		                                    WHERE company_id = $1 AND computer_id = $2 AND id > $3 AND at < $5
		                                    ORDER BY id LIMIT $4`,
			q.tok.CompanyID, id, after, p.limit+1, a.now().Add(-Settle))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c changeOut
			var old, nw []byte
			if err := rows.Scan(&c.ID, &c.At, &c.Path, &c.Kind, &old, &nw); err != nil {
				return err
			}
			c.Old, c.New = old, nw
			res.Items, keys = append(res.Items, c), append(keys, strconv.FormatInt(c.ID, 10))
		}
		return rows.Err()
	})
	if err != nil {
		a.internal(w, r, err)
		return
	}
	res.Items, res.Next = cut(p, res.Items, keys)
	out(w, http.StatusOK, res)
}

// --- runs, alerts and events: the token's units' computers, oldest first, after the cursor (a number)

// numbered reads a page of a table numbered by key (oldest first), the token's units' rows only; scan reads a row
// into an item and gives its key.
func numbered[T any](a *API, w http.ResponseWriter, r *http.Request, q request, sql string, scan func(pgx.Rows) (T, int64, error)) {
	p, err := pageOf(r)
	after, err2 := p.afterInt()
	if err != nil || err2 != nil {
		fail(w, http.StatusBadRequest, errBadPage.Error())
		return
	}
	computer := r.URL.Query().Get("computer")
	if computer != "" && (!computerID.MatchString(computer) || !q.scope.May(computer)) {
		fail(w, http.StatusNotFound, "no such computer in the token's units")
		return
	}
	all, units := q.units()
	res := list[T]{Items: []T{}}
	var keys []string
	err = a.Store.Tx(r.Context(), q.who(), func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), sql, q.tok.CompanyID, after, all, units, computer, p.limit+1, a.now().Add(-Settle))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item, key, err := scan(rows)
			if err != nil {
				return err
			}
			res.Items, keys = append(res.Items, item), append(keys, strconv.FormatInt(key, 10))
		}
		return rows.Err()
	})
	if err != nil {
		a.internal(w, r, err)
		return
	}
	res.Items, res.Next = cut(p, res.Items, keys)
	out(w, http.StatusOK, res)
}

// unitsWhere keeps a query to the company ($1), after the cursor ($2) by key, to the units ($3 all, $4 the list), to
// one computer when asked ($5), at most $6 rows, and to rows added before $7 by the column added ("": the table has
// none: its rows are numbered as the server makes them, in one transaction each run's list).
func unitsWhere(key, added string) string {
	settled := `$7::timestamptz IS NOT NULL`
	if added != "" {
		settled = added + ` < $7`
	}
	return ` WHERE company_id = $1 AND ` + key + ` > $2 AND ($3 OR computer_id = ANY($4)) AND ($5 = '' OR computer_id = $5)
	         AND ` + settled + ` ORDER BY ` + key + ` LIMIT $6`
}

type runOut struct {
	Seq       int64          `json:"seq"`
	Job       string         `json:"job,omitzero"`
	ID        string         `json:"id,omitzero"`     // an action run's
	Action    string         `json:"action,omitzero"` // an action run's
	Params    jsontext.Value `json:"params,omitzero"`
	Computer  string         `json:"computer"`
	Status    string         `json:"status"`
	Requested *time.Time     `json:"requested_at,omitzero"`
	Expires   time.Time      `json:"expires"`
	StartedAt *time.Time     `json:"started_at"`
	EndedAt   *time.Time     `json:"ended_at"`
	ExitCode  *int           `json:"exit_code"`
	TookMS    *int64         `json:"took_ms"`
	Reason    string         `json:"reason,omitzero"`
	Output    string         `json:"output"`
	OutputCut bool           `json:"output_cut"`
}

func (a *API) jobRuns(w http.ResponseWriter, r *http.Request, q request) {
	numbered(a, w, r, q, `SELECT seq, job, computer_id, status, expires, started_at, ended_at, exit_code, took_ms,
	                             coalesce(reason, ''), coalesce(output, ''), coalesce(output_cut, false) FROM job_runs`+unitsWhere("seq", ""),
		func(rows pgx.Rows) (runOut, int64, error) {
			var v runOut
			err := rows.Scan(&v.Seq, &v.Job, &v.Computer, &v.Status, &v.Expires, &v.StartedAt, &v.EndedAt, &v.ExitCode, &v.TookMS,
				&v.Reason, &v.Output, &v.OutputCut)
			return v, v.Seq, err
		})
}

func (a *API) actionRuns(w http.ResponseWriter, r *http.Request, q request) {
	numbered(a, w, r, q, `SELECT seq, id, action, params, computer_id, status, requested_at, expires, started_at, ended_at,
	                             exit_code, took_ms, coalesce(reason, ''), coalesce(output, ''), coalesce(output_cut, false)
	                      FROM action_runs`+unitsWhere("seq", "requested_at"),
		func(rows pgx.Rows) (runOut, int64, error) {
			var v runOut
			var params []byte
			var requested time.Time
			err := rows.Scan(&v.Seq, &v.ID, &v.Action, &params, &v.Computer, &v.Status, &requested, &v.Expires, &v.StartedAt,
				&v.EndedAt, &v.ExitCode, &v.TookMS, &v.Reason, &v.Output, &v.OutputCut)
			v.Params, v.Requested = params, &requested
			return v, v.Seq, err
		})
}

type alertOut struct {
	ID           int64      `json:"id"`
	Computer     string     `json:"computer"`
	ComputerName string     `json:"computer_name"`
	Network      string     `json:"network,omitzero"` // a network's alert (v1.4): a token of all the units' only
	NetworkName  string     `json:"network_name,omitzero"`
	DeviceName   string     `json:"device_name,omitzero"`
	Kind         string     `json:"kind"`
	Subject      string     `json:"subject"`
	Detail       string     `json:"detail"`
	StartedAt    time.Time  `json:"started_at"`
	EndedAt      *time.Time `json:"ended_at"`
}

func (a *API) alerts(w http.ResponseWriter, r *http.Request, q request) {
	numbered(a, w, r, q, `SELECT id, coalesce(computer_id, ''), computer_name, coalesce(network_id::text, ''), network_name, device_name,
	                             kind, subject, detail, started_at, ended_at FROM alerts`+
		unitsWhere("id", "started_at"),
		func(rows pgx.Rows) (alertOut, int64, error) {
			var v alertOut
			err := rows.Scan(&v.ID, &v.Computer, &v.ComputerName, &v.Network, &v.NetworkName, &v.DeviceName, &v.Kind, &v.Subject, &v.Detail,
				&v.StartedAt, &v.EndedAt)
			return v, v.ID, err
		})
}

type eventOut struct {
	Seq          int64          `json:"seq"`
	Computer     string         `json:"computer"`
	ComputerName string         `json:"computer_name"`
	Kind         string         `json:"kind"`
	At           time.Time      `json:"at"`
	Log          string         `json:"log"`
	EventID      int            `json:"event_id"`
	Record       int64          `json:"record"`
	Fields       jsontext.Value `json:"fields"`
	ReceivedAt   time.Time      `json:"received_at"`
}

func (a *API) events(w http.ResponseWriter, r *http.Request, q request) {
	numbered(a, w, r, q, `SELECT seq, coalesce(computer_id, ''), computer_name, kind, at, log, event_id, record, fields, received_at
	                      FROM security_events`+unitsWhere("seq", "received_at"),
		func(rows pgx.Rows) (eventOut, int64, error) {
			var v eventOut
			var fields []byte
			err := rows.Scan(&v.Seq, &v.Computer, &v.ComputerName, &v.Kind, &v.At, &v.Log, &v.EventID, &v.Record, &fields, &v.ReceivedAt)
			v.Fields = fields
			return v, v.Seq, err
		})
}

// --- the audit log (all units): its entries exactly as hashed, the head the server keeps, the anchor of a cut

type auditOut struct {
	Head   *headOut     `json:"head"`
	Anchor *headOut     `json:"anchor,omitzero"`
	Items  []auditEntry `json:"items"`
	Next   string       `json:"next,omitzero"`
}

type headOut struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

type auditEntry struct {
	Entry jsontext.Value `json:"entry"`
	Hash  string         `json:"hash"`
}

func (a *API) audit(w http.ResponseWriter, r *http.Request, q request) {
	p, err := pageOf(r)
	after, err2 := p.afterInt()
	if err != nil || err2 != nil {
		fail(w, http.StatusBadRequest, errBadPage.Error())
		return
	}
	chain := audit.CompanyChain(q.tok.CompanyID)
	res := auditOut{Items: []auditEntry{}}
	var seqs []string
	// One snapshot: the head (the server's own work reads it), then the entries and the anchor as the token
	err = a.Store.TxWith(r.Context(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, store.System,
		func(tx pgx.Tx) error {
			var seq int64
			var hash []byte
			switch err := tx.QueryRow(r.Context(), `SELECT seq, hash FROM audit_heads WHERE chain = $1`, chain).Scan(&seq, &hash); {
			case errors.Is(err, pgx.ErrNoRows):
			case err != nil:
				return err
			default:
				res.Head = &headOut{seq, hexOf(hash)}
			}
			if err := store.SetWho(r.Context(), tx, q.who()); err != nil {
				return err
			}
			an, err := audit.AnchorOf(r.Context(), tx, chain)
			if err != nil {
				return err
			}
			if an != nil {
				res.Anchor = &headOut{an.Seq, hexOf(an.Hash[:])}
			}
			rows, err := tx.Query(r.Context(), `SELECT seq, entry, hash FROM audit_log WHERE chain = $1 AND seq > $2 ORDER BY seq LIMIT $3`,
				chain, after, p.limit+1)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var e []byte
				var seq int64
				if err := rows.Scan(&seq, &e, &hash); err != nil {
					return err
				}
				res.Items, seqs = append(res.Items, auditEntry{e, hexOf(hash)}), append(seqs, strconv.FormatInt(seq, 10))
			}
			return rows.Err()
		})
	if err != nil {
		a.internal(w, r, err)
		return
	}
	res.Items, res.Next = cut(p, res.Items, seqs)
	out(w, http.StatusOK, res)
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

// --- the billing (all units): a month's counts and the computers seen

type billingOut struct {
	Month     string            `json:"month"`
	Counts    map[string]int64  `json:"counts"`
	Computers []billingComputer `json:"computers"`
}

type billingComputer struct {
	Computer     string    `json:"computer"`
	ComputerName string    `json:"computer_name"`
	FirstAt      time.Time `json:"first_at"`
}

func (a *API) billing(w http.ResponseWriter, r *http.Request, q request) {
	month, err := time.Parse("2006-01", r.PathValue("month"))
	if err != nil {
		fail(w, http.StatusBadRequest, "a month is YYYY-MM")
		return
	}
	res := billingOut{Month: month.Format("2006-01"), Counts: map[string]int64{}, Computers: []billingComputer{}}
	err = a.Store.Tx(r.Context(), q.who(), func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT kind, n FROM billing_counts WHERE company_id = $1 AND month = $2`, q.tok.CompanyID, month)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k string
			var n int64
			if err := rows.Scan(&k, &n); err != nil {
				rows.Close()
				return err
			}
			res.Counts[k] = n
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(r.Context(), `SELECT computer_id, computer_name, first_at FROM billing_computers
		                                   WHERE company_id = $1 AND month = $2 ORDER BY computer_name, computer_id`, q.tok.CompanyID, month)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c billingComputer
			if err := rows.Scan(&c.Computer, &c.ComputerName, &c.FirstAt); err != nil {
				return err
			}
			res.Computers = append(res.Computers, c)
		}
		return rows.Err()
	})
	if err != nil {
		a.internal(w, r, err)
		return
	}
	out(w, http.StatusOK, res)
}

// --- the records, employees and sites

type recordOut struct {
	ID            string     `json:"id"`
	Computer      string     `json:"computer,omitzero"`
	Serial        string     `json:"serial"`
	Model         string     `json:"model"`
	Employee      string     `json:"employee,omitzero"`
	Site          string     `json:"site,omitzero"`
	AssetTag      string     `json:"asset_tag"`
	PurchasedOn   *time.Time `json:"purchased_on"`
	Supplier      string     `json:"supplier"`
	Invoice       string     `json:"invoice"`
	WarrantyUntil *time.Time `json:"warranty_until"`
	Notes         string     `json:"notes"`
	SetAt         time.Time  `json:"set_at"`
}

// keyed reads a page of a table keyed by id (a uuid, in its text's order).
func keyed[T any](a *API, w http.ResponseWriter, r *http.Request, sql string, args func(p page) []any, scan func(pgx.Rows) (T, string, error), q request) {
	p, err := pageOf(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	res := list[T]{Items: []T{}}
	var keys []string
	err = a.Store.Tx(r.Context(), q.who(), func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), sql, args(p)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item, key, err := scan(rows)
			if err != nil {
				return err
			}
			res.Items, keys = append(res.Items, item), append(keys, key)
		}
		return rows.Err()
	})
	if err != nil {
		a.internal(w, r, err)
		return
	}
	res.Items, res.Next = cut(p, res.Items, keys)
	out(w, http.StatusOK, res)
}

func (a *API) records(w http.ResponseWriter, r *http.Request, q request) {
	all, units := q.units()
	keyed(a, w, r, `SELECT id::text, coalesce(computer_id, ''), serial, model, coalesce(employee_id::text, ''), coalesce(site_id::text, ''),
	                       asset_tag, purchased_on, supplier, invoice, warranty_until, notes, set_at
	                FROM records WHERE company_id = $1 AND id::text > $2 AND ($3 OR computer_id = ANY($4))
	                ORDER BY id::text LIMIT $5`,
		func(p page) []any { return []any{q.tok.CompanyID, p.after, all, units, p.limit + 1} },
		func(rows pgx.Rows) (recordOut, string, error) {
			var v recordOut
			err := rows.Scan(&v.ID, &v.Computer, &v.Serial, &v.Model, &v.Employee, &v.Site, &v.AssetTag, &v.PurchasedOn, &v.Supplier,
				&v.Invoice, &v.WarrantyUntil, &v.Notes, &v.SetAt)
			return v, v.ID, err
		}, q)
}

type employeeOut struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Email    string     `json:"email"`
	Account  string     `json:"account"`
	Site     string     `json:"site,omitzero"`
	JoinedOn *time.Time `json:"joined_on"`
	LeftOn   *time.Time `json:"left_on"`
	Notes    string     `json:"notes"`
}

func (a *API) employees(w http.ResponseWriter, r *http.Request, q request) {
	keyed(a, w, r, `SELECT id::text, name, email, account, coalesce(site_id::text, ''), joined_on, left_on, notes FROM employees
	                WHERE company_id = $1 AND id::text > $2 ORDER BY id::text LIMIT $3`,
		func(p page) []any { return []any{q.tok.CompanyID, p.after, p.limit + 1} },
		func(rows pgx.Rows) (employeeOut, string, error) {
			var v employeeOut
			err := rows.Scan(&v.ID, &v.Name, &v.Email, &v.Account, &v.Site, &v.JoinedOn, &v.LeftOn, &v.Notes)
			return v, v.ID, err
		}, q)
}

type siteOut struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Notes string `json:"notes"`
}

func (a *API) sites(w http.ResponseWriter, r *http.Request, q request) {
	keyed(a, w, r, `SELECT id::text, name, notes FROM sites WHERE company_id = $1 AND id::text > $2 ORDER BY id::text LIMIT $3`,
		func(p page) []any { return []any{q.tok.CompanyID, p.after, p.limit + 1} },
		func(rows pgx.Rows) (siteOut, string, error) {
			var v siteOut
			err := rows.Scan(&v.ID, &v.Name, &v.Notes)
			return v, v.ID, err
		}, q)
}

// --- the actions approved in advance the token may start, with the computers of its units that run each

type actionOut struct {
	Name      string               `json:"name"`
	Params    []verify.ActionParam `json:"params"`
	PerHour   int                  `json:"per_hour"`
	Limit     int64                `json:"limit"`
	Computers []string             `json:"computers"`
}

func (a *API) actions(w http.ResponseWriter, r *http.Request, q request) {
	var st *verify.State
	if err := a.Store.Tx(r.Context(), store.System, func(tx pgx.Tx) error {
		var err error
		st, err = statements.NewestStateTx(r.Context(), tx, q.tok.CompanyID)
		return err
	}); err != nil {
		a.internal(w, r, err)
		return
	}
	res := list[actionOut]{Items: []actionOut{}}
	for _, name := range q.tok.Actions {
		var act *verify.Action
		if st != nil {
			act = st.Action(name)
		}
		if act == nil {
			continue // named, but not in the newest state
		}
		v := actionOut{Name: act.Name, Params: act.Params, PerHour: act.PerHour, Limit: act.Limit, Computers: []string{}}
		for _, c := range st.Computers {
			if q.scope.May(c.ID) && act.MayRun(st.ViewOf(c.ID).Groups) {
				v.Computers = append(v.Computers, c.ID)
			}
		}
		res.Items = append(res.Items, v)
	}
	out(w, http.StatusOK, res)
}
