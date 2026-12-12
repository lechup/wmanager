package auth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	jsonv1 "encoding/json"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// A passkey checked in a session from SSO (v1.3, requirement 20a; docs/v1.3.md "20 SSO for the panel"): what would
// outlast a provider taken over and fixed, or lock the real administrators out, wants in such a session a passkey of
// the panel checked within PasskeyCheckFor, one the company vouched for (an administrator, or the owner, compared its
// code with the one on the person's screen). A session with a password and the panel's second factor needs none.

// PasskeyCheckFor is how long a passkey checked in a session counts.
const PasskeyCheckFor = 5 * time.Minute

// Errors of vouching.
var (
	ErrNotVoucher = errors.New("auth: only an administrator of the company, or the server's owner, vouches for a passkey")
	ErrVouchCode  = errors.New("auth: the code isn't the passkey's")
	ErrNoPasskey  = errors.New("auth: no such passkey waiting here")
	// ErrNotChecked: a passkey vouched for, in a session from SSO, is removed only with a passkey vouched for checked
	ErrNotChecked = errors.New("auth: a passkey vouched for wants one checked in this session")
)

// vouchCode is a passkey's short code as shown: its 8 hexadecimal digits (32 random bits the server drew when it was
// added) in two groups.
func vouchCode(raw string) string {
	if len(raw) != 8 {
		return raw
	}
	return raw[:4] + "-" + raw[4:]
}

// BeginPasskeyCheck starts a passkey's check in a full session: the browser's request (WebAuthn's), the user's
// verification required.
func (s *Service) BeginPasskeyCheck(ctx context.Context, rp RP, token string) ([]byte, error) {
	wa, err := rp.webauthn()
	if err != nil {
		return nil, err
	}
	var out []byte
	var answer error
	err = s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		r, err := s.fullSession(ctx, tx, token)
		if errors.Is(err, ErrNoSession) || errors.Is(err, ErrWrongStage) {
			answer = err
			return nil
		}
		if err != nil {
			return err
		}
		u, err := s.loadUser(ctx, tx, r.accountID, rp.ID)
		if err != nil {
			return err
		}
		if len(u.creds) == 0 {
			answer = ErrNoPasskeys
			return nil
		}
		assertion, sd, err := wa.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
		if err != nil {
			return err
		}
		sd.Expires = s.Now().Add(ceremonyLength)
		if err := saveCeremony(ctx, tx, token, sd); err != nil {
			return err
		}
		out, err = jsonv1.Marshal(assertion)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, answer
}

// FinishPasskeyCheck checks the browser's answer in a full session: the session notes the passkey and the time.
func (s *Service) FinishPasskeyCheck(ctx context.Context, rp RP, addr, token string, response []byte) error {
	if err := s.allow(addr); err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx) // the signature's counter is written, even when the browser goes
	wa, err := rp.webauthn()
	if err != nil {
		return err
	}
	parsed, perr := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(response))
	var answer error
	err = s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		r, err := s.fullSession(ctx, tx, token)
		if errors.Is(err, ErrNoSession) || errors.Is(err, ErrWrongStage) {
			answer = err
			return nil
		}
		if err != nil {
			return err
		}
		sd, err := s.takeCeremony(ctx, tx, token, rp)
		if errors.Is(err, ErrNoCeremony) {
			answer = err
			return nil
		}
		if err != nil {
			return err
		}
		// Only a check's own ceremony: one of adding a passkey asks for no verification of the user, and names no
		// passkey, so its answer would check a security key without its PIN.
		if sd.UserVerification != protocol.VerificationRequired || len(sd.AllowedCredentialIDs) == 0 {
			answer = ErrNoCeremony
			return nil
		}
		u, err := s.loadUser(ctx, tx, r.accountID, rp.ID)
		if err != nil {
			return err
		}
		var cred *webauthn.Credential
		if perr == nil {
			cred, err = wa.ValidateLogin(u, sd, parsed)
			if err == nil && cred.Authenticator.CloneWarning {
				err = errors.New("the signature counter went back: a cloned authenticator")
			}
		}
		if perr != nil || err != nil {
			why := errors.Join(perr, err)
			s.Log.Warn("a passkey's check refused", "account", r.accountID, "err", why)
			answer = fmt.Errorf("%w: %v", ErrPasskey, why)
			return nil
		}
		raw, err := jsonv1.Marshal(cred)
		if err != nil {
			return err
		}
		now := s.Now()
		if _, err := tx.Exec(ctx, `UPDATE passkeys SET credential = $2, last_used_at = $3 WHERE id = $1 AND account_id = $4`,
			cred.ID, raw, now, r.accountID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE sessions SET passkey_at = $2, passkey_id = $3 WHERE token_hash = $1`, tokenHash(token), now, cred.ID)
		return err
	})
	if err != nil {
		return err
	}
	return answer
}

// PasskeyChecked says whether a session may change what a passkey's check guards in a company: a session with a
// password (its second factor given) may; one from SSO when a passkey was checked in it within PasskeyCheckFor, one the
// company vouched for (or the owner, for the owner's team).
func (s *Service) PasskeyChecked(ctx context.Context, token, companyID string) (bool, error) {
	ok := false
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		r, err := s.fullSession(ctx, tx, token)
		if err != nil {
			return err
		}
		if r.sso == nil {
			ok = true
			return nil
		}
		var at *time.Time
		var id []byte
		if err := tx.QueryRow(ctx, `SELECT passkey_at, passkey_id FROM sessions WHERE token_hash = $1`, tokenHash(token)).Scan(&at, &id); err != nil {
			return err
		}
		if at == nil || s.Now().Sub(*at) > PasskeyCheckFor {
			return nil
		}
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM passkey_vouches WHERE passkey_id = $1 AND (company_id::text = $2 OR company_id IS NULL))`,
			id, companyID).Scan(&ok)
	})
	if errors.Is(err, ErrNoSession) || errors.Is(err, ErrWrongStage) {
		return false, nil
	}
	return ok, err
}

// Waiting is a passkey waiting for a company's vouching: of an account from SSO, a member of the company.
type Waiting struct {
	ID          []byte
	Name, Email string
	Created     time.Time
}

// mayVouch checks an account may vouch in a company ("" the owner's team): one of its administrators, or the owner.
func mayVouch(ctx context.Context, tx pgx.Tx, accountID, companyID string) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM accounts WHERE id = $1 AND is_owner AND NOT disabled)
	                                OR ($2 <> '' AND EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
	                                                         WHERE m.account_id = $1 AND m.company_id::text = $2 AND m.role = 'admin' AND NOT a.disabled))`,
		accountID, companyID).Scan(&ok)
	if err == nil && !ok {
		err = ErrNotVoucher
	}
	return err
}

// teamWhere chooses the accounts from SSO a company ($1; "" the owner's team) vouches for: the owner's team those of
// the owner's connection; a company its members from SSO but those (the owner vouches for them: a company's
// administrator doesn't know the owner's people, whom a provider of the owner's taken over would play).
const teamWhere = `a.sso AND NOT a.disabled
	  AND CASE WHEN $1 = '' THEN EXISTS (SELECT 1 FROM sso_connections c WHERE c.id = a.sso_connection AND c.company_id IS NULL)
	           ELSE EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.company_id::text = $1)
	                AND NOT EXISTS (SELECT 1 FROM sso_connections c WHERE c.id = a.sso_connection AND c.company_id IS NULL) END`

// waitingWhere chooses the passkeys waiting in a company ($1; "" the owner's team): of its accounts (teamWhere), not
// vouched for there yet.
const waitingWhere = `FROM passkeys p JOIN accounts a ON a.id = p.account_id
	WHERE ` + teamWhere + `
	  AND NOT EXISTS (SELECT 1 FROM passkey_vouches v WHERE v.passkey_id = p.id
	                    AND (v.company_id IS NULL OR v.company_id::text = $1))`

// WaitingPasskeys are the passkeys waiting for the company's vouching ("" the owner's team), for one of its
// administrators or the owner.
func (s *Service) WaitingPasskeys(ctx context.Context, accountID, companyID string) ([]Waiting, error) {
	var out []Waiting
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := mayVouch(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT p.id, p.name, a.email, p.created_at `+waitingWhere+` ORDER BY p.created_at`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Waiting, error) {
			var w Waiting
			return w, r.Scan(&w.ID, &w.Name, &w.Email, &w.Created)
		})
		return err
	})
	return out, err
}

// Vouch vouches for a passkey waiting in a company ("" the owner's team), for one of its administrators or the owner:
// the code typed must be the passkey's (read from the person's screen, side by side or on a call: never a link sent,
// which a provider taken over would read first). In the company's audit log, or the server's (passkey.vouch).
func (s *Service) Vouch(ctx context.Context, accountID, companyID string, passkeyID []byte, code string) error {
	return s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := mayVouch(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var email, want string
		err := tx.QueryRow(ctx, `SELECT a.email, p.vouch_code `+waitingWhere+` AND p.id = $2 FOR UPDATE OF p`, companyID, passkeyID).Scan(&email, &want)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoPasskey
		} else if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(normalizeCode(code))) != 1 {
			return ErrVouchCode
		}
		var company any
		if companyID != "" {
			company = companyID
		}
		tag, err := tx.Exec(ctx, `INSERT INTO passkey_vouches (passkey_id, company_id, vouched_by, vouched_at) VALUES ($1, $2, $3, $4)
		                          ON CONFLICT DO NOTHING`, passkeyID, company, accountID, s.Now())
		if err != nil || tag.RowsAffected() == 0 { // vouched for by another administrator at the same time
			return err
		}
		chain, c := audit.ServerChain, ""
		if companyID != "" {
			chain, c = audit.CompanyChain(companyID), companyID
		}
		_, err = audit.Append(ctx, tx, chain, c, "account:"+accountID, "passkey.vouch", map[string]any{"email": email, "code": vouchCode(want)})
		return err
	})
}

// Vouched is a passkey a company ("" the owner's team) vouched for.
type Vouched struct {
	ID          []byte
	Name, Email string
	At          time.Time
}

// VouchedPasskeys are the passkeys the company vouched for ("" the owner's team), for one of its administrators or
// the owner: to withdraw one (a key lost).
func (s *Service) VouchedPasskeys(ctx context.Context, accountID, companyID string) ([]Vouched, error) {
	var out []Vouched
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := mayVouch(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT p.id, p.name, a.email, v.vouched_at FROM passkey_vouches v
		                            JOIN passkeys p ON p.id = v.passkey_id JOIN accounts a ON a.id = p.account_id
		                            WHERE `+teamWhere+` AND v.company_id IS NOT DISTINCT FROM nullif($1, '')::uuid
		                            ORDER BY a.email, p.created_at`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Vouched, error) {
			var v Vouched
			return v, r.Scan(&v.ID, &v.Name, &v.Email, &v.At)
		})
		return err
	})
	return out, err
}

// Withdraw withdraws a company's vouching for a passkey ("" the owner's), for one of its administrators or the
// owner: in the company's audit log, or the server's (passkey.withdraw).
func (s *Service) Withdraw(ctx context.Context, accountID, companyID string, passkeyID []byte) error {
	return s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := mayVouch(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var email string
		err := tx.QueryRow(ctx, `DELETE FROM passkey_vouches v USING passkeys p, accounts a
		                         WHERE v.passkey_id = $2 AND p.id = v.passkey_id AND a.id = p.account_id AND `+teamWhere+`
		                           AND v.company_id IS NOT DISTINCT FROM nullif($1, '')::uuid RETURNING a.email`, companyID, passkeyID).Scan(&email)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoPasskey
		} else if err != nil {
			return err
		}
		chain, c := audit.ServerChain, ""
		if companyID != "" {
			chain, c = audit.CompanyChain(companyID), companyID
		}
		_, err = audit.Append(ctx, tx, chain, c, "account:"+accountID, "passkey.withdraw", map[string]any{"email": email})
		return err
	})
}

// mayRemove checks a session from SSO may remove a passkey of its account: one vouched for anywhere wants a passkey
// vouched for (anywhere) checked within PasskeyCheckFor, else a provider taken over would remove the administrators'
// passkeys and lock them out of what a check guards; one vouched for nowhere goes freely.
func (s *Service) mayRemove(ctx context.Context, tx pgx.Tx, r *sessionRow, token string, id []byte) error {
	if r.sso == nil {
		return nil
	}
	var ok bool
	err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM passkey_vouches WHERE passkey_id = $2)
	                                OR EXISTS (SELECT 1 FROM sessions s JOIN passkey_vouches v ON v.passkey_id = s.passkey_id
	                                           WHERE s.token_hash = $1 AND s.passkey_at > $3)`,
		tokenHash(token), id, s.Now().Add(-PasskeyCheckFor)).Scan(&ok)
	if err == nil && !ok {
		err = ErrNotChecked
	}
	return err
}

// normalizeCode is a code as typed, as stored: its digits upper case, the dash and spaces left out.
func normalizeCode(code string) string {
	var b []byte
	for _, r := range code {
		switch {
		case r >= 'a' && r <= 'z':
			b = append(b, byte(r-'a'+'A'))
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b = append(b, byte(r))
		}
	}
	return string(b)
}
