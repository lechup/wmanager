package web

import (
	"cmp"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// BitLocker's recovery keys in the panel (v1.2, requirement 27; decided 2026-12-05): on the computer's page, which
// keys the server holds and since when, and which ones the computer's inventory names that it doesn't; a company's
// administrator can show one, each showing in the audit log.

// ComputerKey is a recovery key on the computer's page: held by the server, or only named by the inventory; or a
// drive with BitLocker's protection on that names none (NoPassword), as the list's filter counts it. ShownAt is when
// a key held was last shown (zero: never): it is to be changed.
type ComputerKey struct {
	Drive      string
	Protector  string
	GivenAt    time.Time // zero when not held
	ShownAt    time.Time
	Held       bool
	NoPassword bool
}

// computerKeys are the keys the server holds of the computer and those its inventory names that it doesn't, by drive.
func computerKeys(held []inventory.BitLockerKey, report *inventory.Report) []ComputerKey {
	out := []ComputerKey{}
	seen := map[string]bool{}
	for _, k := range held {
		out = append(out, ComputerKey{Drive: k.Drive, Protector: k.Protector, GivenAt: k.GivenAt, ShownAt: k.ShownAt, Held: true})
		seen[k.Protector] = true
	}
	if report != nil {
		named, without := inventory.RecoveryPasswordsOf(report.Inventory)
		for _, m := range named {
			if !seen[m.Protector] {
				out = append(out, ComputerKey{Drive: m.Drive, Protector: m.Protector})
				seen[m.Protector] = true
			}
		}
		for _, d := range without {
			out = append(out, ComputerKey{Drive: d, NoPassword: true})
		}
	}
	slices.SortFunc(out, func(a, b ComputerKey) int {
		return cmp.Or(cmp.Compare(a.Drive, b.Drive), cmp.Compare(a.Protector, b.Protector))
	})
	return out
}

// KeyPage is a recovery key shown to one of the company's administrators, and whether its change waits for a
// signature (Prepared) or couldn't be prepared (NotInState: no signed state names the computer).
type KeyPage struct {
	Company     accounts.Company
	Computer    computers.Computer
	Key         inventory.BitLockerKey
	Password    string
	Prepared    bool
	NotInState  bool
	NotPrepared bool // another reason (too many drafts waiting, an error): to prepare from the computer's page
}

// showKey shows one of the company's administrators a recovery key (a form, POST, so a link or a prefetch never
// shows one), the showing written to the audit log first.
func (s *Server) showKey(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if c.Role != "admin" {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	i := slices.IndexFunc(list, func(pc computers.Computer) bool { return pc.ID == r.PathValue("computer") })
	protector := r.PostFormValue("protector")
	if i < 0 || !agentproto.ValidProtector(protector) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	k, password, err := inventory.ShowBitLockerKey(r.Context(), s.Store, ses.AccountID, c.ID, list[i].ID, protector, s.Auth.Now())
	switch {
	case errors.Is(err, chains.ErrNotAdmin), errors.Is(err, chains.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	case errors.Is(err, inventory.ErrNoBitLockerKey):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	// Its change prepared at once (decided 2026-12-05): signed in wmanager-sign at the same sitting
	p := KeyPage{Company: c, Computer: list[i], Key: k, Password: password}
	switch err := s.prepareKeyChange(r, ses, c.ID, list[i].ID); {
	case err == nil:
		p.Prepared = true
	case errors.Is(err, errNotInState):
		p.NotInState = true
	default:
		p.NotPrepared = true
		if !errors.Is(err, statements.ErrTooMany) {
			s.Log.Error("the key change couldn't be prepared", "computer", list[i].ID, "err", err) // the key is shown all the same
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "bitlockerkey", &ses, Page{Data: p})
}

// A key change (27b): the library's single job bitlocker-new-key, for one computer, valid KeyChangeValid, at most
// KeyChangeLimit long, as SYSTEM.
const (
	KeyChangeValid = 7 * 24 * time.Hour
	KeyChangeLimit = 10 * time.Minute
)

// Why a key change couldn't be prepared: no state names the computer yet (jobs go only to the state's computers).
var errNotInState = errors.New("web: the computer isn't in the signed state")

// prepareKeyChange saves a draft of the key change for the computer, for one of the company's administrators to sign
// in wmanager-sign, unless one waits already; it says whether a draft waits now.
func (s *Server) prepareKeyChange(r *http.Request, ses auth.Session, companyID, computerID string) error {
	return s.prepareChange(r, ses, companyID, computerID, "bitlocker-new-key", KeyChangeLimit)
}

// prepareChange saves a draft of a change after a showing, the library's single job item for one computer as SYSTEM,
// valid KeyChangeValid, at most limit long (the key change; the BIOS password's, part 33c-4), unless one waits already.
func (s *Server) prepareChange(r *http.Request, ses auth.Session, companyID, computerID, item string, limit time.Duration) error {
	st, err := s.newestState(r, ses, companyID)
	if err != nil {
		return err
	}
	if st == nil || !slices.ContainsFunc(st.Computers, func(pc verify.Computer) bool { return pc.ID == computerID }) {
		return errNotInState
	}
	it, ok := library.Find(item)
	if !ok || it.Kind != "once" {
		return errors.New("web: the library has no single job " + item)
	}
	hash, err := statements.PutFile(r.Context(), s.Store, ses.AccountID, companyID, it.Text)
	if err != nil {
		return err
	}
	script := hex.EncodeToString(hash[:])
	drafts, err := statements.Drafts(r.Context(), s.Store, ses.AccountID, companyID)
	if err != nil {
		return err
	}
	for _, d := range drafts {
		if d.Type != verify.TypeJob {
			continue
		}
		full, err := statements.DraftBody(r.Context(), s.Store, ses.AccountID, companyID, d.ID)
		if err != nil {
			return err
		}
		var job struct {
			Script    string   `json:"script"`
			Computers []string `json:"computers"`
		}
		if json.Unmarshal(full.Body, &job) == nil && job.Script == script && slices.Contains(job.Computers, computerID) {
			return nil // one waits already
		}
	}
	body, err := json.Marshal(map[string]any{"computers": []string{computerID}, "groups": []string{}, "script": script,
		"run_as": "system", "secrets": []string{}, "valid_for": int(KeyChangeValid / time.Second), "limit": int(limit / time.Second)})
	if err != nil {
		return err
	}
	_, err = statements.SaveDraft(r.Context(), s.Store, ses.AccountID, companyID, verify.TypeJob, body)
	return err
}

// keyChange prepares the key change for a computer from its page (an administrator, again: one not run in time).
func (s *Server) keyChange(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if c.Role != "admin" {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	switch err := s.prepareKeyChange(r, ses, c.ID, r.PathValue("computer")); {
	case errors.Is(err, errNotInState):
		s.fail(w, r, http.StatusConflict, "keys.notinstate")
	case errors.Is(err, statements.ErrTooMany):
		s.fail(w, r, http.StatusConflict, "jobs.toomany")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/jobs?saved=1", http.StatusSeeOther)
	}
}
