package auth

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// An employee's account of a passkey alone (v1.5, part 44d-2; docs/signin.md, "An employee's passkey"): made at an
// invitation's page for an employee whose e-mail has no account here, it signs in with its passkey alone, no e-mail
// typed (a resident passkey, the person verified by it: a PIN, a fingerprint, the phone's lock), and has no password
// nor TOTP. Only such an account signs in so: a member's passkey stays its second factor, after its password.

// Errors of the passkey alone.
var (
	// ErrPasskeySecond: a member's passkey offered alone; it signs in after the password
	ErrPasskeySecond = errors.New("auth: this passkey is a second factor: sign in with the password first")
	// ErrLastPasskey: an account of a passkey alone keeps one (a lost one is replaced by a new invitation)
	ErrLastPasskey = errors.New("auth: the account's only passkey stays")
	// ErrPasskeyOnly: what an account of a passkey alone has no use of (a code for wmanager-sign)
	ErrPasskeyOnly = errors.New("auth: not for an account of a passkey alone")
)

// CheckPasskeyName checks a passkey's name (ErrBadName), as one is kept.
func CheckPasskeyName(name string) error { return checkPasskeyName(strings.TrimSpace(name)) }

// NewPasskey is a passkey checked at its registration, to keep: its id, its credential as stored, and whether it is
// synced (backed up).
type NewPasskey struct {
	ID     []byte
	Raw    []byte
	Synced bool
}

// aloneSelection is what a passkey alone is made with: resident (found with no e-mail typed), the person verified.
var aloneSelection = protocol.AuthenticatorSelection{
	ResidentKey:        protocol.ResidentKeyRequirementRequired,
	RequireResidentKey: protocol.ResidentKeyRequired(),
	UserVerification:   protocol.VerificationRequired,
}

// PasskeyAloneOptions are the options of navigator.credentials.create for an account of a passkey alone (its id
// given: a new one's, or one's whose passkeys a new one replaces), and the ceremony to keep for its answer.
func (s *Service) PasskeyAloneOptions(rp RP, accountID, email, name string) (options, ceremony []byte, err error) {
	wa, err := rp.webauthn()
	if err != nil {
		return nil, nil, err
	}
	id, err := uuid.Parse(accountID)
	if err != nil {
		return nil, nil, err
	}
	creation, sd, err := wa.BeginRegistration(user{id: id, email: email, name: name},
		webauthn.WithAuthenticatorSelection(aloneSelection))
	if err != nil {
		return nil, nil, err
	}
	sd.Expires = s.Now().Add(ceremonyLength)
	if ceremony, err = jsonv1.Marshal(sd); err != nil {
		return nil, nil, err
	}
	options, err = jsonv1.Marshal(creation)
	return options, ceremony, err
}

// PasskeyAloneCredential checks the browser's answer to PasskeyAloneOptions' ceremony, kept: the account it was made
// for (its id) and the passkey; ErrNoCeremony for one past its time or of another relying party, ErrPasskey for an
// answer refused.
func (s *Service) PasskeyAloneCredential(rp RP, ceremony []byte, email, name string, response []byte) (string, NewPasskey, error) {
	wa, err := rp.webauthn()
	if err != nil {
		return "", NewPasskey{}, err
	}
	var sd webauthn.SessionData
	if err := jsonv1.Unmarshal(ceremony, &sd); err != nil {
		return "", NewPasskey{}, err
	}
	if s.Now().After(sd.Expires) || sd.RelyingPartyID != rp.ID {
		return "", NewPasskey{}, ErrNoCeremony
	}
	sd.Expires = time.Time{} // judged by the service's clock, above
	id, err := uuid.FromBytes(sd.UserID)
	if err != nil {
		return "", NewPasskey{}, ErrNoCeremony
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(response))
	var cred *webauthn.Credential
	if err == nil {
		cred, err = wa.CreateCredential(user{id: id, email: email, name: name}, sd, parsed)
	}
	if err != nil {
		s.Log.Warn("a passkey alone's registration refused", "account", id.String(), "err", err)
		return "", NewPasskey{}, fmt.Errorf("%w: %v", ErrPasskey, err)
	}
	raw, err := jsonv1.Marshal(cred)
	if err != nil {
		return "", NewPasskey{}, err
	}
	return id.String(), NewPasskey{ID: cred.ID, Raw: raw, Synced: cred.Flags.BackupState}, nil
}

// StartFull makes a full session for an account signed in by its passkey alone just made, in the transaction that
// made it: its token.
func (s *Service) StartFull(ctx context.Context, tx pgx.Tx, accountID, email string) (string, error) {
	return s.makeFull(ctx, tx, "", &accountRow{id: accountID, email: email}, "passkey")
}

// BeginPasskeyAlone starts a sign-in by a passkey alone: the token of its ceremony (the browser's cookie) and the
// options of navigator.credentials.get, as JSON. It counts against the address as a sign-in does.
func (s *Service) BeginPasskeyAlone(ctx context.Context, rp RP, addr string) (string, []byte, error) {
	if err := s.allow(addr); err != nil {
		return "", nil, err
	}
	wa, err := rp.webauthn()
	if err != nil {
		return "", nil, err
	}
	assertion, sd, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return "", nil, err
	}
	now := s.Now()
	sd.Expires = now.Add(ceremonyLength)
	raw, err := jsonv1.Marshal(sd)
	if err != nil {
		return "", nil, err
	}
	out, err := jsonv1.Marshal(assertion)
	if err != nil {
		return "", nil, err
	}
	token, hash := newToken()
	err = s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM passkey_signins WHERE expires_at <= $1`, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO passkey_signins (token_hash, webauthn, expires_at) VALUES ($1, $2, $3)`, hash, raw, sd.Expires)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	return token, out, nil
}

// FinishPasskeyAlone checks the browser's answer to BeginPasskeyAlone's ceremony (its token): the token of the full
// session of the account of a passkey alone it signs in. ErrPasskeySecond for a member's passkey; ErrPasskey for one
// not accepted; ErrNoCeremony for no ceremony, one used or past its time.
func (s *Service) FinishPasskeyAlone(ctx context.Context, rp RP, addr, ceremony string, response []byte) (string, error) {
	if err := s.allow(addr); err != nil {
		return "", err
	}
	ctx = context.WithoutCancel(ctx)
	wa, err := rp.webauthn()
	if err != nil {
		return "", err
	}
	parsed, perr := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(response))
	var full string
	var answer error
	err = s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `DELETE FROM passkey_signins WHERE token_hash = $1 RETURNING webauthn`, tokenHash(ceremony)).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			answer = ErrNoCeremony
			return nil
		}
		if err != nil {
			return err
		}
		var sd webauthn.SessionData
		if err := jsonv1.Unmarshal(raw, &sd); err != nil {
			return err
		}
		if s.Now().After(sd.Expires) || sd.RelyingPartyID != rp.ID {
			answer = ErrNoCeremony
			return nil // commit: the ceremony is used up
		}
		sd.Expires = time.Time{}
		if perr != nil {
			answer = fmt.Errorf("%w: %v", ErrPasskey, perr)
			return nil
		}
		var a accountRow
		var second bool
		handler := func(rawID, handle []byte) (webauthn.User, error) {
			id, err := uuid.FromBytes(handle)
			if err != nil {
				return nil, err
			}
			var only, disabled bool
			if err := tx.QueryRow(ctx, `SELECT email, passkey_only, disabled FROM accounts WHERE id = $1 FOR UPDATE`, id.String()).
				Scan(&a.email, &only, &disabled); err != nil {
				return nil, err
			}
			if disabled {
				return nil, errors.New("the account is disabled")
			}
			if !only {
				second = true
				return nil, errors.New("a member's passkey, a second factor")
			}
			a.id = id.String()
			u, err := s.loadUser(ctx, tx, a.id, rp.ID)
			return u, err
		}
		_, cred, err := wa.ValidatePasskeyLogin(handler, sd, parsed)
		if err == nil && cred.Authenticator.CloneWarning {
			err = errors.New("the signature counter went back: a cloned authenticator")
		}
		if err != nil {
			s.Log.Warn("a passkey alone's sign-in refused", "account", a.id, "err", err)
			answer = fmt.Errorf("%w: %v", ErrPasskey, err)
			if second {
				answer = ErrPasskeySecond
			}
			return nil
		}
		stored, err := jsonv1.Marshal(cred)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE passkeys SET credential = $2, last_used_at = $3 WHERE id = $1 AND account_id = $4`,
			cred.ID, stored, s.Now(), a.id); err != nil {
			return err
		}
		full, err = s.makeFull(ctx, tx, "", &a, "passkey")
		return err
	})
	if err != nil {
		return "", err
	}
	if answer != nil {
		return "", answer
	}
	return full, nil
}

// ReplacePasskeys keeps a new passkey alone for an account of a passkey alone in place of all its others, ending its
// sessions, in the transaction of the invitation that brought it (records.TakePasskeyInvitation): how many went.
func ReplacePasskeys(ctx context.Context, tx pgx.Tx, accountID, rpID, name string, k NewPasskey) (int64, error) {
	tag, err := tx.Exec(ctx, `DELETE FROM passkeys WHERE account_id = $1`, accountID)
	if err != nil {
		return 0, err
	}
	for _, table := range []string{"sessions", "sign_codes", "sign_tokens"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE account_id = $1`, accountID); err != nil {
			return 0, err
		}
	}
	return tag.RowsAffected(), AddPasskey(ctx, tx, accountID, rpID, name, k)
}

// AddPasskey keeps a passkey checked (PasskeyAloneCredential) for an account, in a transaction of the caller's.
func AddPasskey(ctx context.Context, tx pgx.Tx, accountID, rpID, name string, k NewPasskey) error {
	name = strings.TrimSpace(name)
	if err := checkPasskeyName(name); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO passkeys (id, account_id, rp_id, name, credential) VALUES ($1, $2, $3, $4, $5)`,
		k.ID, accountID, rpID, name, k.Raw)
	if uniqueViolation(err) {
		return fmt.Errorf("%w: a credential of that id exists", ErrPasskey)
	}
	if err != nil {
		return err
	}
	var email string
	if err := tx.QueryRow(ctx, `SELECT email FROM accounts WHERE id = $1`, accountID).Scan(&email); err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, audit.ServerChain, "", "account:"+accountID, "passkey.add",
		map[string]any{"email": email, "name": name, "synced": k.Synced, "alone": true})
	return err
}
