package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// wmanager-sign signs in with a short code made in the panel (the user's choice of the plan's options): the panel
// shows it to a person who gave their second factor within FreshFor, who types it into wmanager-sign, which gets a
// token of the sign API for SignTokenLife. The token reaches only the sign API, never the panel; signing itself
// always needs the key.
const (
	SignCodeLife  = 5 * time.Minute
	SignTokenLife = 12 * time.Hour
	// SignCodeFailures is how many wrong codes the server takes a minute from all addresses together (the
	// Service's SignCodeCap, unless set): codes guessed from many addresses at once would hit whichever account has
	// one waiting. Above it, connecting waits for the next minute, for everyone. With 50 bits a code isn't found
	// either way; the cap keeps a flood of guesses from reaching the database, and is high so that blocking
	// everyone's connecting takes many addresses (each is limited to PerAddress).
	SignCodeFailures = 1000
)

// ErrSignCode means the code is unknown, used or expired; ErrSignToken that the token is.
var (
	ErrSignCode  = errors.New("auth: the code is not valid (used, expired or wrong)")
	ErrSignToken = errors.New("auth: the token of wmanager-sign is not valid")
)

// signCodeAlphabet has no letters that look alike (no 0, O, 1, I, L).
const signCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// CreateSignCode makes a code for wmanager-sign, for a fresh session, replacing the account's earlier code. It has
// 10 characters of 31 (about 50 bits), kept as a hash: a code from a leaked database expires before it is found.
func (s *Service) CreateSignCode(ctx context.Context, sessionToken string) (string, time.Time, error) {
	b := make([]byte, 10)
	for i := range b {
		var r [1]byte
		for {
			rand.Read(r[:])
			if int(r[0]) < 256-256%len(signCodeAlphabet) {
				break
			}
		}
		b[i] = signCodeAlphabet[int(r[0])%len(signCodeAlphabet)]
	}
	code := string(b[:5]) + "-" + string(b[5:])
	expires := s.Now().Add(SignCodeLife)
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		r, err := s.freshSession(ctx, tx, sessionToken)
		if err != nil {
			return err
		}
		var alone bool
		if err := tx.QueryRow(ctx, `SELECT passkey_only FROM accounts WHERE id = $1`, r.accountID).Scan(&alone); err != nil {
			return err
		}
		if alone { // never a member: nothing to sign (v1.5, part 44d-2)
			return ErrPasskeyOnly
		}
		// The account's earlier code, and everyone's expired codes and tokens.
		if _, err := tx.Exec(ctx, `DELETE FROM sign_codes WHERE account_id = $1 OR expires_at <= $2`, r.accountID, s.Now()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sign_tokens WHERE expires_at <= $1`, s.Now()); err != nil {
			return err
		}
		// The code (and its token) opens a company that requires SSO as its session does
		_, err = tx.Exec(ctx, `INSERT INTO sign_codes (code_hash, account_id, expires_at, sso_connection, second_factor)
		                       SELECT $1, $2, $3, sso_connection, second_factor FROM sessions WHERE token_hash = $4`,
			signCodeHash(code), r.accountID, expires, tokenHash(sessionToken))
		return err
	})
	return code, expires, err
}

func signCodeHash(code string) []byte {
	norm := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	return tokenHash("wmanager-sign code\x00" + norm)
}

// reserveSignCode counts a code as wrong before it is checked, under the cap, so codes sent side by side all count;
// a right one gives its place back (signCodeRight).
func (s *Service) reserveSignCode() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	limit := s.SignCodeCap
	if limit == 0 {
		limit = SignCodeFailures
	}
	if s.Now().Sub(s.signFails.start) > time.Minute {
		s.signFails = window{start: s.Now()}
	}
	if s.signFails.n >= limit {
		return false
	}
	s.signFails.n++
	return true
}

func (s *Service) signCodeRight() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signFails.n > 0 {
		s.signFails.n--
	}
}

// ExchangeSignCode turns a code into a token of the sign API. The code works once.
func (s *Service) ExchangeSignCode(ctx context.Context, addr, code string) (token, accountID string, expires time.Time, err error) {
	if err := s.allow(addr); err != nil {
		return "", "", time.Time{}, err
	}
	if !s.reserveSignCode() {
		return "", "", time.Time{}, ErrTooMany
	}
	ctx = context.WithoutCancel(ctx)
	var answer error
	err = s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var email string
		var disabled bool
		var conn, factor *string
		err := tx.QueryRow(ctx, `DELETE FROM sign_codes c USING accounts a
		                         WHERE c.code_hash = $1 AND c.expires_at > $2 AND a.id = c.account_id
		                         RETURNING a.id, a.email, a.disabled, c.sso_connection, c.second_factor`, signCodeHash(code), s.Now()).
			Scan(&accountID, &email, &disabled, &conn, &factor)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && disabled) {
			answer = ErrSignCode
			return nil
		}
		if err != nil {
			return err
		}
		var hash []byte
		token, hash = newToken()
		expires = s.Now().Add(SignTokenLife)
		if _, err := tx.Exec(ctx, `INSERT INTO sign_tokens (token_hash, account_id, created_at, expires_at, sso_connection, second_factor)
		                           VALUES ($1, $2, $3, $4, $5, $6)`, hash, accountID, s.Now(), expires, conn, factor); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.ServerChain, "", "account:"+accountID, "sign.connected",
			map[string]any{"email": email, "address": addressKey(addr)})
		return err
	})
	if err != nil {
		return "", "", time.Time{}, err
	}
	if answer != nil {
		s.Log.Warn("a wrong code of wmanager-sign", "address", addressKey(addr))
		return "", "", time.Time{}, answer
	}
	s.signCodeRight()
	return token, accountID, expires, nil
}

// LookupSignToken returns the account of a token of the sign API.
func (s *Service) LookupSignToken(ctx context.Context, token string) (string, error) {
	var accountID string
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT t.account_id FROM sign_tokens t JOIN accounts a ON a.id = t.account_id
		                         WHERE t.token_hash = $1 AND t.expires_at > $2 AND NOT a.disabled`,
			tokenHash(token), s.Now()).Scan(&accountID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSignToken
		}
		return err
	})
	return accountID, err
}

// RevokeSignTokens ends every token of wmanager-sign of the signed-in account, and a code still waiting.
func (s *Service) RevokeSignTokens(ctx context.Context, sessionToken string) error {
	return s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		r, err := s.fullSession(ctx, tx, sessionToken)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sign_codes WHERE account_id = $1`, r.accountID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sign_tokens WHERE account_id = $1`, r.accountID); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.ServerChain, "", "account:"+r.accountID, "sign.revoked", nil)
		return err
	})
}
