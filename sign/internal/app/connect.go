package app

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/sign/internal/api"
	"github.com/lechup/wmanager/sign/internal/home"
	"github.com/lechup/wmanager/verify"
)

// connect exchanges a code from the panel's page "Account" for a token of 12 hours. The code is typed, never
// given on the command line.
func (a *App) connect(ctx context.Context, raw string) error {
	server, err := api.Normalize(raw)
	if err != nil {
		return a.fail("err.badserver")
	}
	srv, err := a.Home.Server(server)
	if err != nil {
		return err
	}
	a.say("connect.where", server)
	code, err := a.ReadSecret(a.t("connect.code"))
	if err != nil {
		return err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return a.fail("err.nocode")
	}
	c := &api.Client{Server: server, HTTP: a.HTTP}
	l, err := c.Login(ctx, code)
	switch api.Status(err) {
	case 0:
	case http.StatusUnauthorized:
		return a.fail("err.badcode")
	case http.StatusTooManyRequests:
		return a.fail("err.toomany")
	}
	if err != nil {
		return err
	}
	if err := srv.SetToken(home.Token{Token: l.Token, Account: l.Account, Expires: l.Expires}); err != nil {
		return err
	}
	if err := a.Home.SetDefaultServer(server); err != nil {
		return err
	}
	a.say("connect.done", server, l.Expires.Local().Format("2006-01-02 15:04"))
	a.Server = server
	return a.status(ctx)
}

// disconnect forgets the token here; the panel's "Disconnect wmanager-sign everywhere" ends it on the server.
func (a *App) disconnect() error {
	server := a.Server
	if server == "" {
		var err error
		if server, err = a.Home.DefaultServer(); err != nil || server == "" {
			return err
		}
	}
	srv, err := a.Home.Server(server)
	if err != nil {
		return err
	}
	if err := srv.ForgetToken(); err != nil {
		return err
	}
	a.say("disconnect.done", server)
	return nil
}

// status lists the account's companies: whether wmanager-sign holds each one's chain, and any admin lists the
// server has that it hadn't seen.
func (a *App) status(ctx context.Context) error {
	s, err := a.connected()
	if err != nil {
		return err
	}
	me, err := s.client.Me(ctx)
	if err != nil {
		return a.apiErr(s, err)
	}
	a.say("status.server", show.Visible(s.client.Server))
	if len(me.Companies) == 0 {
		a.say("status.nocompanies")
		return a.gone(s, me)
	}
	// An alarm for one company doesn't hide the others; it ends the run with an error all the same.
	var alarm error
	for _, c := range me.Companies {
		name, role := show.Visible(c.Name), show.Visible(c.Role)
		if !c.ClosedAt.IsZero() || c.SSORequired { // nothing opens to the token: said, under the name it is held as
			heldName, err := a.heldName(s, c)
			if err != nil {
				return errors.Join(alarm, err)
			}
			if !c.ClosedAt.IsZero() { // (v1.3, requirement 26c)
				a.say("status.closed", heldName, role, a.when(c.ClosedAt), a.deleteTime(c))
			} else {
				a.say("status.ssorequired", heldName, role)
			}
			if heldName != name {
				a.say("company.renamed", heldName, name)
			}
			continue
		}
		held, ch, err := a.load(ctx, s, c)
		switch {
		case errors.Is(err, verify.ErrForkedChain):
			a.say("line", err.Error())
			alarm = cmp.Or(alarm, err)
		case err != nil:
			a.say("status.error", name, err.Error())
		case held != nil:
			a.say("status.held", show.Visible(held.Name), role, verify.Fingerprint(ch.Company), ch.Current().Sequence)
			b, err := a.loadState(ctx, s, c, held, ch)
			if errors.Is(err, verify.ErrForkedChain) {
				a.say("line", err.Error())
				alarm = cmp.Or(alarm, err)
				continue
			}
			if err != nil {
				a.say("status.error", show.Visible(held.Name), err.Error())
				continue
			}
			serial := home.Serial(b.signed)
			if b.reported > b.known {
				a.say("status.reported", b.reported)
			}
			waiting := 0
			if c.Role == "admin" {
				if ds, err := s.client.Drafts(ctx, c.ID); err == nil {
					waiting = len(ds)
				}
			}
			a.say("status.state", serial, waiting)
			head, n, from, err := a.checkAudit(ctx, s, c, held, ch)
			switch {
			case errors.Is(err, ErrAuditBroken):
				alarm = cmp.Or(alarm, err)
			case err != nil:
				a.say("status.error", show.Visible(held.Name), err.Error())
			case from > 0:
				a.say("status.auditcut", headString(head), n, from)
			case head.Seq > 0:
				a.say("status.audit", headString(head), n)
			}
		case c.Fingerprint == "":
			a.say("status.nochain", name, role)
		default:
			a.say("status.untrusted", name, role)
		}
	}
	// The companies held of this server that it no longer lists: removed, or the account no longer in them
	if err := a.gone(s, me); err != nil {
		return errors.Join(alarm, err)
	}
	return alarm
}

// heldName is the name a company is held as here, for the session's server's id of it; the server's otherwise.
func (a *App) heldName(s *session, c api.Company) (string, error) {
	h, _, err := a.Home.ByServer(s.client.Server, c.ID)
	if err != nil || h == nil {
		return show.Visible(c.Name), err
	}
	return show.Visible(h.Name), nil
}

// deleteTime is when the server says a closed company is deleted: "?" for none, or one before its closing.
func (a *App) deleteTime(c api.Company) string {
	if c.DeletedAfter.IsZero() || c.DeletedAfter.Before(c.ClosedAt) {
		return "?"
	}
	return a.when(c.DeletedAfter)
}

// gone tells the companies held of the session's server that it no longer lists (v1.3, requirement 26c: a company
// removed, or the account taken out of it); what is held of them is kept.
func (a *App) gone(s *session, me api.Me) error {
	held, _, err := a.Home.Companies()
	if err != nil {
		return err
	}
	listed := map[string]bool{}
	for _, c := range me.Companies {
		listed[c.ID] = true
	}
	for _, h := range held {
		if id, ok := h.Servers[s.client.Server]; ok && !listed[id] {
			a.say("status.gone", show.Visible(h.Name))
		}
	}
	return nil
}
