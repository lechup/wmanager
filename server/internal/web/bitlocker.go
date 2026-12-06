package web

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
)

// BitLocker's recovery keys in the panel (v1.2, requirement 27; decided 2026-12-05): on the computer's page, which
// keys the server holds and since when, and which ones the computer's inventory names that it doesn't; a company's
// administrator can show one, each showing in the audit log.

// ComputerKey is a recovery key on the computer's page: held by the server, or only named by the inventory; or a
// drive with BitLocker's protection on that names none (NoPassword), as the list's filter counts it.
type ComputerKey struct {
	Drive      string
	Protector  string
	GivenAt    time.Time // zero when not held
	Held       bool
	NoPassword bool
}

// computerKeys are the keys the server holds of the computer and those its inventory names that it doesn't, by drive.
func computerKeys(held []inventory.BitLockerKey, report *inventory.Report) []ComputerKey {
	out := []ComputerKey{}
	seen := map[string]bool{}
	for _, k := range held {
		out = append(out, ComputerKey{Drive: k.Drive, Protector: k.Protector, GivenAt: k.GivenAt, Held: true})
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

// KeyPage is a recovery key shown to one of the company's administrators.
type KeyPage struct {
	Company  accounts.Company
	Computer computers.Computer
	Key      inventory.BitLockerKey
	Password string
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
	k, password, err := inventory.ShowBitLockerKey(r.Context(), s.Store, ses.AccountID, c.ID, list[i].ID, protector)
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
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "bitlockerkey", &ses, Page{Data: KeyPage{Company: c, Computer: list[i], Key: k, Password: password}})
}
