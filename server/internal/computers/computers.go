// Package computers keeps the company's computers: the enrollment tokens administrators make for installers, and
// each computer's public key, which checks every request it makes (docs/agent.md). Being enrolled lets a computer
// ask for its company's statements; what it acts on is only what they say, checked by the computer itself.
package computers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/certtag"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/billing"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// Limits of enrollment tokens, and of a proof's time.
const (
	DefaultTokenLife = 7 * 24 * time.Hour
	MinTokenLife     = 24 * time.Hour
	MaxTokenLife     = 30 * 24 * time.Hour
	MaxUses          = 1000
	ProofAge         = 10 * time.Minute
)

// Errors.
var (
	ErrNotAdmin     = chains.ErrNotAdmin
	ErrNotMember    = chains.ErrNotMember
	ErrToken        = errors.New("computers: the enrollment token is not valid (wrong, used up, ended or expired)")
	ErrTokenLimits  = errors.New("computers: a token is valid for 1 to 30 days, for 1 to 1000 computers")
	ErrKey          = errors.New("computers: not an ECDSA P-256 public key")
	ErrProof        = errors.New("computers: the proof is not the key's signature of this enrollment")
	ErrName         = errors.New("computers: a computer's name has 1 to 100 characters, with no control character")
	ErrOtherCompany = errors.New("computers: the computer is enrolled in another company")
	ErrNoComputer   = errors.New("computers: no such computer")
	ErrNoToken      = errors.New("computers: no such enrollment token")
)

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// tokenAlphabet has no letters that look alike, as sign codes.
const tokenAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// newToken is 25 characters of 31 (about 124 bits), in groups of 5.
func newToken() string {
	var b strings.Builder
	for i := 0; i < 25; i++ {
		if i > 0 && i%5 == 0 {
			b.WriteByte('-')
		}
		for {
			var r [1]byte
			rand.Read(r[:])
			if int(r[0]) < 256-256%len(tokenAlphabet) {
				b.WriteByte(tokenAlphabet[int(r[0])%len(tokenAlphabet)])
				break
			}
		}
	}
	return b.String()
}

// TokenHash is the hash a token is kept as, and the one an enrollment's proof names (hex).
func TokenHash(token string) [32]byte { return agentproto.TokenHash(token) }

func member(ctx context.Context, tx pgx.Tx, accountID, companyID string, admin bool) error {
	r, err := chains.Role(ctx, tx, accountID, companyID)
	switch {
	case err != nil:
		return err
	case r == "":
		return ErrNotMember
	case admin && r != "admin":
		return ErrNotAdmin
	}
	return nil
}

// Token is an enrollment token as the panel lists it.
type Token struct {
	ID        string
	UsesLeft  int
	Expires   time.Time
	CreatedBy string
	CreatedAt time.Time
}

// CreateToken makes an enrollment token for the company, by one of its administrators. The token is returned once
// and kept as a hash.
func CreateToken(ctx context.Context, s *store.Store, accountID, companyID string, life time.Duration, uses int, now time.Time) (string, error) {
	return createToken(ctx, s, accountID, companyID, life, uses, now, "")
}

// CreateInstallerToken is CreateToken for an installer: the audit entry names the release's agent it is tagged
// into, by its SHA-256.
func CreateInstallerToken(ctx context.Context, s *store.Store, accountID, companyID string, life time.Duration, uses int,
	now time.Time, agentSHA256 string) (string, error) {
	return createToken(ctx, s, accountID, companyID, life, uses, now, agentSHA256)
}

func createToken(ctx context.Context, s *store.Store, accountID, companyID string, life time.Duration, uses int,
	now time.Time, agent string) (string, error) {
	if life < MinTokenLife || life > MaxTokenLife || uses < 1 || uses > MaxUses {
		return "", ErrTokenLimits
	}
	token := newToken()
	h := TokenHash(token)
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO enrollment_tokens (company_id, token_hash, uses_left, expires_at, created_by)
		                            VALUES ($1, $2, $3, $4, $5) RETURNING id`, companyID, h[:], uses, now.Add(life), accountID).Scan(&id); err != nil {
			return err
		}
		details := map[string]any{"token": id, "uses": uses, "expires": now.Add(life).UTC()}
		action := "enrollment-token.made"
		if agent != "" {
			action, details["agent"] = "installer.made", agent
		}
		_, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, action, details)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// Tokens is the company's enrollment tokens still valid, for one of its administrators.
func Tokens(ctx context.Context, s *store.Store, accountID, companyID string, now time.Time) ([]Token, error) {
	var out []Token
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT t.id, t.uses_left, t.expires_at, coalesce(a.email, ''), t.created_at
		                            FROM enrollment_tokens t LEFT JOIN accounts a ON a.id = t.created_by
		                            WHERE t.company_id = $1 AND t.uses_left > 0 AND t.expires_at > $2
		                            ORDER BY t.created_at`, companyID, now)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Token, error) {
			var t Token
			return t, r.Scan(&t.ID, &t.UsesLeft, &t.Expires, &t.CreatedBy, &t.CreatedAt)
		})
		return err
	})
	return out, err
}

// EndToken ends an enrollment token, for one of the company's administrators: it expires now, so not even a
// computer it enrolled gets its id again with it.
func EndToken(ctx context.Context, s *store.Store, accountID, companyID, tokenID string, now time.Time) error {
	if !uuidRe.MatchString(tokenID) {
		return ErrNoToken
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET uses_left = 0, expires_at = least(expires_at, $3)
		                          WHERE id = $1 AND company_id = $2 AND expires_at > $3`, tokenID, companyID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoToken
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "enrollment-token.ended",
			map[string]any{"token": tokenID})
		return err
	})
}

// ID is a computer's id: the SHA-256 of its public key (SPKI), in hex.
func ID(spki []byte) string { return agentproto.ID(spki) }

// ParseKey reads a computer's public key: ECDSA P-256 in its PKIX form.
func ParseKey(spki []byte) (*ecdsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, ErrKey
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, ErrKey
	}
	return pub, nil
}

// Computer is an enrolled computer.
type Computer struct {
	ID          string
	Company     string
	Key         *ecdsa.PublicKey
	Name        string
	EnrolledAt  time.Time
	LastContact time.Time
	// Held and Applied are what the computer said at its last poll: the state it holds, and the one its verified
	// copy has (zero for none). Shown; what it holds counts only Proven (the server has that state).
	Held, Applied verify.Position
	Proven        bool
	// StateLevel is the level of the state's format its agent takes (1: v1.0's; verify.MaintenanceLevel: v1.1's;
	// verify.AuditKeepLevel: v1.3's)
	StateLevel int
	// Lost is its newest mark's action while that is a lost one ("lock", "wipe"; an ended one too, as a found ends
	// it), "" otherwise: the server cuts it off (v1.2, requirement 30)
	Lost string
	// TakesMarks: its agent asks for its marks at its poll (v1.2): one older acts on a mark once it updates
	TakesMarks bool
	// ResetAt is when a run of the library's reset started on it, while it is marked as being reset (nil: it isn't);
	// ResetFailedAt, when the last reset was found not to have happened (v1.3, requirement 31; statements.StartReset)
	ResetAt, ResetFailedAt *time.Time
	// Closed: its company is closed (v1.3, requirement 26c); the server refuses its requests (Lookup's only)
	Closed bool
	// NetworksNow and OnMains are what its last poll told of the signed networks it is in and its power (v1.4; Lookup's
	// only): the poll writes them only when they change
	NetworksNow []agentproto.InNetwork
	OnMains     *bool
	// TakesWork: its agent does the networks' work (its poll says work=; v1.4, Lookup's only): only such a computer is
	// picked for it
	TakesWork bool
}

// TakeMaintenance says whether every computer of the list takes a state with maintenance (verify.MaintenanceLevel): the
// panel offers it only then, as an agent of v1.0 refuses such a state.
func TakeMaintenance(list []Computer) bool {
	for _, c := range list {
		if c.StateLevel < verify.MaintenanceLevel {
			return false
		}
	}
	return true
}

// Behind says whether the computer holds a newer state than its copy has: one it couldn't apply yet.
func (c Computer) Behind() bool { return c.Applied.Before(c.Held) }

// Enroll takes a computer's public key with an enrollment token and the key's proof, and returns the computer. A
// key enrolled already in the token's company gets its computer again, and uses no more of the token: with any
// token of the company that is valid, or with the token that enrolled it while that one hasn't expired (an answer
// lost, an installer run twice).
func Enroll(ctx context.Context, s *store.Store, server, token string, spki []byte, name, at string, now time.Time, proof []byte) (Computer, error) {
	pub, err := ParseKey(spki)
	if err != nil {
		return Computer{}, err
	}
	if verify.CheckName("a computer's name", name) != nil {
		return Computer{}, ErrName
	}
	id := ID(spki)
	th := TokenHash(token)
	d := agentproto.EnrollDigest(server, hex.EncodeToString(th[:]), id, name, at)
	t, err := time.Parse(time.RFC3339Nano, at)
	if server == "" || err != nil || t.Sub(now).Abs() > ProofAge || !ecdsa.VerifyASN1(pub, d[:], proof) {
		return Computer{}, ErrProof
	}
	var c Computer
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var tokenID, company string
		var uses int
		var expires time.Time
		var closed bool
		err := tx.QueryRow(ctx, `SELECT t.id, t.company_id, t.uses_left, t.expires_at, c.closed_at IS NOT NULL
		                         FROM enrollment_tokens t JOIN companies c ON c.id = t.company_id WHERE t.token_hash = $1 FOR UPDATE OF t`,
			th[:]).Scan(&tokenID, &company, &uses, &expires, &closed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrToken
		}
		if err != nil {
			return err
		}
		if !now.Before(expires) || closed { // (a closed company's: v1.3, requirement 26c)
			return ErrToken
		}
		var have string
		var by *string
		err = tx.QueryRow(ctx, `SELECT company_id, token_id FROM computers WHERE id = $1`, id).Scan(&have, &by)
		switch {
		case err == nil && have != company:
			return ErrOtherCompany
		case err == nil && (uses > 0 || (by != nil && *by == tokenID)):
			c = Computer{ID: id, Company: company, Key: pub, Name: name}
			return nil // enrolled already
		case err == nil:
			return ErrToken
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if uses < 1 {
			return ErrToken
		}
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, token_id, enrolled_at) VALUES ($1, $2, $3, $4, $5, $6)`,
			id, company, spki, name, tokenID, now); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "23505" {
				return errEnrolledMeanwhile
			}
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET uses_left = uses_left - 1 WHERE id = $1`, tokenID); err != nil {
			return err
		}
		// Its equipment's record (v1.4, part 33c-1, decided 2026-12-19): every enrolled computer has one, its serial
		// number and model the inventory's (records.NoteInventory)
		var record string
		if err := tx.QueryRow(ctx, `INSERT INTO records (company_id, computer_id, set_at) VALUES ($1, $2, $3) RETURNING id`,
			company, id, now).Scan(&record); err != nil {
			return err
		}
		c = Computer{ID: id, Company: company, Key: pub, Name: name, EnrolledAt: now}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(company), company, "computer:"+id, "computer.enrolled",
			map[string]any{"computer": id, "name": name, "token": tokenID, "record": record})
		return err
	})
	if errors.Is(err, errEnrolledMeanwhile) {
		// The same key enrolled at the same moment by another request: its computer, if of this company.
		if got, lerr := Lookup(ctx, s, id); lerr == nil {
			th := TokenHash(token)
			var company string
			if s.Tx(ctx, store.System, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT company_id FROM enrollment_tokens WHERE token_hash = $1`, th[:]).Scan(&company)
			}) == nil && company == got.Company {
				return got, nil
			}
		}
		return Computer{}, ErrOtherCompany
	}
	return c, err
}

var errEnrolledMeanwhile = errors.New("computers: enrolled meanwhile")

// TokenCompany is the company an enrollment token enrolls in, with its name as the server keeps it: what the
// installer shows, with the company's admin chain, before the person at the computer types the fingerprint and
// enrolls it. The token must not have expired (nor been ended), and have uses left, or have enrolled the computer of
// this public key (SPKI): Enroll still takes it from that computer, an installer run again after its answer was lost.
// A closed company's tokens are not valid.
func TokenCompany(ctx context.Context, s *store.Store, token string, spki []byte, now time.Time) (id, name string, err error) {
	th := TokenHash(token)
	computer := ID(spki)
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT c.id, c.name FROM enrollment_tokens t JOIN companies c ON c.id = t.company_id
		                         WHERE t.token_hash = $1 AND t.expires_at > $2 AND c.closed_at IS NULL
		                           AND (t.uses_left > 0 OR EXISTS (SELECT 1 FROM computers m WHERE m.id = $3 AND m.token_id = t.id))`,
			th[:], now, computer).Scan(&id, &name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrToken
		}
		return err
	})
	return id, name, err
}

// Remove removes a computer from the company, for one of its administrators: it can't ask the server for anything
// any more, and enrolls again only with a valid token (end the one it came with, if that may have leaked).
func Remove(ctx context.Context, s *store.Store, accountID, companyID, id string) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		// Its record goes with it when it holds nothing more than its enrollment gave it (v1.4, part 33c-1); another
		// stays, for the computer enrolled again
		if err := records.DropEmpty(ctx, tx, companyID, id); err != nil {
			return err
		}
		var name string
		err := tx.QueryRow(ctx, `DELETE FROM computers WHERE id = $1 AND company_id = $2 RETURNING name`, id, companyID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoComputer
		}
		if err != nil {
			return err
		}
		// The addresses it had while marked lost are kept the company's period from now
		if err := EndAddresses(ctx, tx, id, time.Now()); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "computer.removed",
			map[string]any{"computer": id, "name": name})
		return err
	})
}

// Lookup is an enrolled computer by its id, for the server's own check of its requests.
func Lookup(ctx context.Context, s *store.Store, id string) (Computer, error) {
	var c Computer
	var spki []byte
	var last *time.Time
	var networksNow string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT m.id, m.company_id, m.public_key, m.name, m.enrolled_at, m.last_contact, coalesce(m.lost, ''),
		                                m.takes_marks, m.reset_at, m.reset_failed_at, c.closed_at IS NOT NULL, m.networks_now::text, m.on_mains,
		                                m.takes_work
		                         FROM computers m JOIN companies c ON c.id = m.company_id WHERE m.id = $1`, id).
			Scan(&c.ID, &c.Company, &spki, &c.Name, &c.EnrolledAt, &last, &c.Lost, &c.TakesMarks, &c.ResetAt, &c.ResetFailedAt, &c.Closed,
				&networksNow, &c.OnMains, &c.TakesWork)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoComputer
		}
		return err
	})
	if err != nil {
		return Computer{}, err
	}
	if c.Key, err = ParseKey(spki); err != nil {
		return Computer{}, err
	}
	if last != nil {
		c.LastContact = *last
	}
	if json.Unmarshal([]byte(networksNow), &c.NetworksNow) != nil { // not as written: written again at the next poll
		c.NetworksNow = nil
	}
	return c, nil
}

// SetNetworksNow writes the signed networks the computer's poll told it is in now and its power (v1.4; in none: the
// power not kept), when they differ from what Lookup read (c.NetworksNow, c.OnMains): most polls write nothing.
func SetNetworksNow(ctx context.Context, s *store.Store, c Computer, now agentproto.Now) error {
	list := now.Networks
	if list == nil {
		list = []agentproto.InNetwork{}
	}
	var mains *bool
	if len(list) > 0 {
		mains = &now.Mains
	}
	if c.NetworksNow != nil && slices.Equal(c.NetworksNow, list) && (mains == nil) == (c.OnMains == nil) &&
		(mains == nil || *mains == *c.OnMains) {
		return nil
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	id := c.ID
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET networks_now = $2::jsonb, on_mains = $3
		                        WHERE id = $1 AND (networks_now, on_mains) IS DISTINCT FROM ($2::jsonb, $3::boolean)`,
			id, string(raw), mains)
		return err
	})
}

// SetTakesMarks writes whether the computer's agent asks for its marks (only called when that changed).
func SetTakesMarks(ctx context.Context, s *store.Store, id string, takes bool) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET takes_marks = $2 WHERE id = $1`, id, takes)
		return err
	})
}

// ContactEvery is how often a computer's last contact is written down: not at each request.
const ContactEvery = time.Minute

// Contact writes down a computer's last contact and address, when the one kept is older than ContactEvery; and its
// first contact in a month counts it in that month's billing (v1.3, requirement 36).
func Contact(ctx context.Context, s *store.Store, id, addr string, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// Also a first contact in a new month, however soon after the last: it counts the computer in that month
		tag, err := tx.Exec(ctx, `UPDATE computers SET last_contact = $2, last_address = $3
		                          WHERE id = $1 AND (last_contact IS NULL OR last_contact < $4 OR seen_month IS DISTINCT FROM $5)`,
			id, now, addr, now.Add(-ContactEvery), billing.Month(now))
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return billing.Seen(ctx, tx, id, now)
	})
}

// ReportEvery is how often a computer's report is written at most while it changes: a key taken from a computer
// that sends another each time makes no more writes than that.
const ReportEvery = 10 * time.Second

// ErrNotHeld is a state a computer sent that isn't the one it said it holds, or that doesn't check.
var ErrNotHeld = errors.New("computers: not the state the computer holds, or not one of its company")

// Report keeps what a computer says it holds (its position and its statement's hash, nil for an agent that doesn't
// say) and has applied (nil for an agent that doesn't say), written only when it changes, at most every
// ReportEvery; and the level of the state's format its agent takes (verify.StateLevel; 0 for an agent that doesn't
// say, of v1.0: 1), written when it changes. What it holds is proven when the server has that state (kept, or sent
// by a computer before); when it isn't, Report says so: the computer is asked for it (ProveHeld).
func Report(ctx context.Context, s *store.Store, c Computer, held verify.Position, heldHash []byte, applied *verify.Position,
	level int, now time.Time) (unproven bool, err error) {
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if level >= 1 && level <= 100 {
			if _, err := tx.Exec(ctx, `UPDATE computers SET state_level = $2 WHERE id = $1 AND state_level <> $2`, c.ID, level); err != nil {
				return err
			}
		}
		proven := false
		if heldHash != nil {
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM statements WHERE company_id = $1 AND type = 'state'
			                              AND hash = $2 AND admins = $3 AND serial = $4)
			                            OR EXISTS (SELECT 1 FROM held_states WHERE company_id = $1 AND hash = $2
			                              AND admins = $3 AND serial = $4)`,
				c.Company, heldHash, held.Admins, held.Serial).Scan(&proven); err != nil {
				return err
			}
		}
		unproven = heldHash != nil && !proven && held.Serial > 0
		q := `UPDATE computers SET held_admins = $2, held_serial = $3, held_hash = $4, held_proven = $5, reported_at = $6`
		args := []any{c.ID, held.Admins, held.Serial, heldHash, proven, now}
		if applied != nil {
			q += `, applied_admins = $8, applied_serial = $9`
			args = append(args, now.Add(-ReportEvery), applied.Admins, applied.Serial)
			q += ` WHERE id = $1 AND (reported_at IS NULL OR reported_at < $7) AND (held_admins, held_serial, held_hash, held_proven,
			       applied_admins, applied_serial) IS DISTINCT FROM ($2, $3, $4::bytea, $5, $8, $9)`
		} else {
			args = append(args, now.Add(-ReportEvery))
			q += ` WHERE id = $1 AND (reported_at IS NULL OR reported_at < $7) AND (held_admins, held_serial, held_hash, held_proven)
			       IS DISTINCT FROM ($2, $3, $4::bytea, $5)`
		}
		_, err := tx.Exec(ctx, q, args...)
		return err
	})
	return unproven, err
}

// ProveHeld takes the state a computer sent as the one it holds, when the server didn't have it: it must be the one
// the computer said it holds (its hash), and check against the company's chain as a computer checks a state it
// holds (signed under the admin list it names, of the company, naming this server). It is kept, and the computer's
// report proven.
func ProveHeld(ctx context.Context, s *store.Store, c Computer, server string, signed verify.Signed) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var said []byte
		if err := tx.QueryRow(ctx, `SELECT held_hash FROM computers WHERE id = $1`, c.ID).Scan(&said); err != nil {
			return err
		}
		h := signed.Hash()
		if !bytes.Equal(said, h[:]) {
			return ErrNotHeld
		}
		ch, err := chains.Held(ctx, tx, c.Company)
		if err != nil {
			return err
		}
		if ch == nil {
			return ErrNotHeld
		}
		st, err := ch.CheckState(signed)
		if err != nil || server == "" || st.Server != server {
			return ErrNotHeld
		}
		raw, err := json.Marshal(signed)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO held_states (company_id, hash, admins, serial, signed) VALUES ($1, $2, $3, $4, $5)
		                           ON CONFLICT DO NOTHING`, c.Company, h[:], st.Admins, st.Serial, raw); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE computers SET held_proven = true WHERE id = $1 AND held_hash = $2
		                         AND held_admins = $3 AND held_serial = $4 AND NOT held_proven`, c.ID, h[:], st.Admins, st.Serial)
		return err
	})
}

// NewestHeld is the newest state the company's computers hold under its newest admin list, as proven (Report,
// ProveHeld): its serial, 0 for none. wmanager-sign signs no state whose serial isn't above it.
func NewestHeld(ctx context.Context, s *store.Store, companyID string) (int64, error) {
	var n int64
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce(max(held_serial), 0) FROM computers WHERE company_id = $1 AND held_proven
		                           AND held_admins = (SELECT max(sequence) FROM admin_lists WHERE company_id = $1)`,
			companyID).Scan(&n)
	})
	return n, err
}

// List is the company's computers, for one of its members.
func List(ctx context.Context, s *store.Store, accountID, companyID string) ([]Computer, error) {
	var out []Computer
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, company_id, name, enrolled_at, last_contact, held_admins, held_serial,
		                                   applied_admins, applied_serial, held_proven, state_level, coalesce(lost, ''), takes_marks,
		                                   reset_at, reset_failed_at
		                            FROM computers WHERE company_id = $1 ORDER BY name, id`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Computer, error) {
			var c Computer
			var last *time.Time
			err := r.Scan(&c.ID, &c.Company, &c.Name, &c.EnrolledAt, &last, &c.Held.Admins, &c.Held.Serial,
				&c.Applied.Admins, &c.Applied.Serial, &c.Proven, &c.StateLevel, &c.Lost, &c.TakesMarks, &c.ResetAt, &c.ResetFailedAt)
			if last != nil {
				c.LastContact = *last
			}
			return c, err
		})
		return err
	})
	return out, err
}

// MakeInstaller makes a company's installer, for one of its administrators: a new token for so many days and
// computers, and the release's signed agent (pe) tagged with the server's address, the token, and the company's id,
// name and admin lists. The agent must take a tag before the token is made; the audit entry names it by its SHA-256.
func MakeInstaller(ctx context.Context, s *store.Store, accountID, companyID, companyName, server string,
	lists []verify.Signed, pe []byte, life time.Duration, uses int, now time.Time) ([]byte, error) {
	if err := certtag.Taggable(pe); err != nil {
		return nil, fmt.Errorf("the release's agent can't be tagged: %w", err)
	}
	sum := sha256.Sum256(pe)
	token, err := CreateInstallerToken(ctx, s, accountID, companyID, life, uses, now, hex.EncodeToString(sum[:]))
	if err != nil {
		return nil, err
	}
	tag, err := json.Marshal(agentproto.Tag{Format: 1, Type: agentproto.TagType, Server: server, Token: token,
		Company: companyID, Name: companyName, Lists: lists})
	if err != nil {
		return nil, err
	}
	out, err := certtag.Set(pe, tag)
	if err != nil {
		return nil, fmt.Errorf("tagging the agent: %w", err)
	}
	return out, nil
}
