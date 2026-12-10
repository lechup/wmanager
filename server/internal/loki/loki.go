// Package loki passes the computers' logs on to Loki (docs/agent.md "The payload's logs"): the server's own Loki, in
// the company's tenant (its id, X-Scope-OrgID), or the company's own Loki with its user and token (requirement 19,
// decided 2026-12-01: Grafana Cloud as an option), which the company's administrators set in the panel after a test
// line went through.
package loki

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/store"
)

// Target is where a batch goes: Loki's address, and the tenant (the server's own Loki) or the user and token (a
// company's own).
type Target struct {
	URL, Tenant, User, Token string
}

// Errors.
var (
	// ErrRefused is Loki's refusal of a batch it will never take (400, 413: too old, too large).
	ErrRefused = errors.New("refused by Loki")
	// ErrBadOwn is a company's own Loki that isn't one: an https:// address, a user and a token are needed.
	ErrBadOwn = errors.New("loki: an https:// address, a user and a token")
	// ErrTest is a test line the company's own Loki didn't take (the error says why); nothing is kept.
	ErrTest = errors.New("loki: the test line didn't go through")
	// ErrNotAdmin is an account that isn't one of the company's administrators.
	ErrNotAdmin = chains.ErrNotAdmin
)

// Push gives a batch (Loki's push format) to Loki.
func Push(ctx context.Context, c *http.Client, t Target, body []byte) error {
	if c == nil {
		c = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(t.URL, "/")+"/loki/api/v1/push", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if t.Tenant != "" {
		req.Header.Set("X-Scope-OrgID", t.Tenant)
	}
	if t.User != "" || t.Token != "" {
		req.SetBasicAuth(t.User, t.Token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	why, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	resp.Body.Close()
	switch {
	case resp.StatusCode/100 == 2:
		return nil
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge:
		return fmt.Errorf("%w (%s): %s", ErrRefused, resp.Status, strings.ToValidUTF8(strings.TrimSpace(string(why)), "?"))
	}
	return fmt.Errorf("Loki answered %s", resp.Status)
}

// Lines is the selector of every line the server gives a tenant: each has its computer's label.
const Lines = `{computer=~".+"}`

// Delete asks Loki to delete a tenant's lines of the selector between start and end (v1.3, requirement 26a): Loki
// takes the request (204) and carries it out after its cancel period. The kit's Loki takes deletions but in the audit
// heads' tenant (a runtime override of its own: 403).
func Delete(ctx context.Context, c *http.Client, t Target, selector string, start, end time.Time) error {
	if c == nil {
		c = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	q := url.Values{"query": {selector}, "start": {strconv.FormatInt(start.Unix(), 10)}, "end": {strconv.FormatInt(end.Unix(), 10)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(t.URL, "/")+"/loki/api/v1/delete?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	if t.Tenant != "" {
		req.Header.Set("X-Scope-OrgID", t.Tenant)
	}
	if t.User != "" || t.Token != "" {
		req.SetBasicAuth(t.User, t.Token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	why, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	return fmt.Errorf("Loki answered %s: %s", resp.Status, strings.ToValidUTF8(strings.TrimSpace(string(why)), "?"))
}

// TargetOf is where the company's computers' logs go: its own Loki when it has one, else the server's (server, ""
// for none) in the company's tenant; false for nowhere.
func TargetOf(ctx context.Context, s *store.Store, companyID, server string) (Target, bool, error) {
	var t Target
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT url, login, token FROM company_loki WHERE company_id = $1`, companyID).
			Scan(&t.URL, &t.User, &t.Token)
	})
	switch {
	case err == nil:
		return t, true, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return Target{}, false, err
	case server == "":
		return Target{}, false, nil
	}
	return Target{URL: server, Tenant: companyID}, true, nil
}

// Own is a company's own Loki as the panel shows it: never its token.
type Own struct {
	URL, User string
	SetAt     time.Time
}

// OwnOf is the company's own Loki (nil for none), for one of its administrators.
func OwnOf(ctx context.Context, s *store.Store, accountID, companyID string) (*Own, error) {
	var o *Own
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var got Own
		err := tx.QueryRow(ctx, `SELECT url, login, set_at FROM company_loki WHERE company_id = $1`, companyID).
			Scan(&got.URL, &got.User, &got.SetAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		o = &got
		return err
	})
	return o, err
}

func admin(ctx context.Context, tx pgx.Tx, accountID, companyID string) error {
	role, err := chains.Role(ctx, tx, accountID, companyID)
	switch {
	case err != nil:
		return err
	case role == "":
		return chains.ErrNotMember
	case role != "admin":
		return ErrNotAdmin
	}
	return nil
}

// CheckOwn checks a company's own Loki as typed: its address as Loki's (https://host[:port][/path], without a login,
// a query or Loki's push path, which Push adds), the user and the token. Gives the address to keep.
func CheckOwn(address, user, token string) (string, error) {
	address = strings.TrimSpace(address)
	address = strings.TrimSuffix(strings.TrimSuffix(address, "/loki/api/v1/push"), "/")
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(address) > 500 {
		return "", ErrBadOwn
	}
	printable := func(s string, n int) bool {
		return s != "" && len(s) <= n && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) })
	}
	if !printable(user, 100) || !printable(token, 4096) {
		return "", ErrBadOwn
	}
	return address, nil
}

// testLine is the line sent to a company's own Loki before it is kept.
func testLine(company string, now time.Time) []byte {
	b, _ := json.Marshal(map[string]any{"streams": []any{map[string]any{
		"stream": map[string]string{"service_name": "wmanager", "host": "wmanager-server", "job": "check", "level": "info"},
		"values": [][2]string{{strconv.FormatInt(now.UnixNano(), 10), "wmanager-server: the logs of the company " + company + " come here (a test line)"}},
	}}})
	return b
}

// SetOwn keeps the company's own Loki, as one of its administrators asks, once a test line went through (c: the client
// the logs go with); in the company's audit log, without the token.
func SetOwn(ctx context.Context, s *store.Store, c *http.Client, accountID, companyID, address, user, token string, now time.Time) error {
	address, err := CheckOwn(address, user, token)
	if err != nil {
		return err
	}
	if err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error { return admin(ctx, tx, accountID, companyID) }); err != nil {
		return err
	}
	if err := Push(ctx, c, Target{URL: address, User: user, Token: token}, testLine(companyID, now)); err != nil {
		return fmt.Errorf("%w: %w", ErrTest, err)
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO company_loki (company_id, url, login, token, set_at, set_by) VALUES ($1, $2, $3, $4, $5, $6)
		                           ON CONFLICT (company_id) DO UPDATE
		                           SET url = excluded.url, login = excluded.login, token = excluded.token, set_at = excluded.set_at,
		                               set_by = excluded.set_by`, companyID, address, user, token, now, accountID); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "loki.set",
			map[string]any{"url": address, "user": user})
		return err
	})
}

// ClearOwn forgets the company's own Loki, as one of its administrators asks: its logs go to the server's again; in
// the company's audit log.
func ClearOwn(ctx context.Context, s *store.Store, accountID, companyID string) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM company_loki WHERE company_id = $1`, companyID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "loki.cleared", map[string]any{})
		return err
	})
}
