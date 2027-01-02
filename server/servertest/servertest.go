// Package servertest runs the whole server (the panel and the sign API, on a fresh database of its own) for the
// tests of programs that talk to it, such as wmanager-sign. It needs what storetest needs:
// WMANAGER_TEST_DATABASE_URL. It is never used outside tests.
package servertest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/compliance"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/loki"
	"github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/receivers"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/releases"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
	"github.com/lechup/wmanager/server/internal/web"
	"github.com/lechup/wmanager/verify"
)

// PollFor is how long an agent's poll waits for news here (50 seconds on a real server).
const PollFor = 3 * time.Second

// Password is every test account's password.
const Password = "a long enough password"

// Server is a running server.
type Server struct {
	URL         string            // https://127.0.0.1:port, also the server's WMANAGER_PUBLIC_URL
	LocalURL    string            // https://127.0.0.1:port: where this computer reaches it (URL, unless NewAt)
	Client      *http.Client      // trusts the server's test certificate
	Certificate *x509.Certificate // the server's test certificate (for 127.0.0.1 and example.com)
	Store       *store.Store
	Owner       string // the owner's account id

	t        *testing.T
	auth     *auth.Service
	panel    *web.Server // nil for Connect's
	superURL string      // Connect's superuser; "" for storetest's
	live     bool        // the real clock (Connect)
	mu       sync.Mutex
	now      time.Time
	secrets  map[string][]byte // TOTP secrets by account id
	emails   map[string]string
}

// New starts a server.
func New(t *testing.T) *Server { return NewAt(t, "") }

// NewAt starts a server whose public address (WMANAGER_PUBLIC_URL, which proofs and agents sign) names host
// instead of 127.0.0.1: "example.com", which its certificate is for too, for a test machine that reaches it there.
func NewAt(t *testing.T, host string) *Server {
	t.Helper()
	s := storetest.New(t)
	ctx := context.Background()
	owner, err := accounts.CreateAccount(ctx, s, accounts.SystemActor, "owner@example.com", "Owner", Password, true)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Store: s, Owner: owner, t: t, now: time.Now().UTC(), secrets: map[string][]byte{},
		emails: map[string]string{owner: "owner@example.com"}}
	a := auth.New(s)
	a.Now = srv.Now
	a.Log = slog.New(slog.DiscardHandler)
	srv.auth = a
	panel, err := web.New(s, a, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	panel.PollFor = PollFor
	panel.PrivateTargets = true            // the tests' Lokis and receivers are on the loopback
	panel.InventoryEvery = time.Nanosecond // each report taken (SetInventoryEvery for the server's own)
	srv.panel = panel
	h := httptest.NewTLSServer(panel.Handler())
	t.Cleanup(h.Close)
	srv.URL, srv.LocalURL, srv.Client, srv.Certificate = h.URL, h.URL, h.Client(), h.Certificate()
	if host != "" {
		u, _ := url.Parse(h.URL)
		srv.URL = "https://" + host + ":" + u.Port()
	}
	panel.PublicURL, panel.FilesDir = srv.URL, t.TempDir()
	return srv
}

// Connect is a Server on the database of a server that runs elsewhere (the self-hosting kit's, the stage 8 test):
// runtime the server's role's connection string (in wmanager_runtime, as the server's own), super the superuser's
// (what a test reads and changes that no role of the server may), url that server's public address. Nothing is
// served here: what it keeps reaches that server's agents at their next poll, which nothing wakes, and Client,
// Certificate and the panel's settings are none. Its clock is the real one. It makes the owner, as NewAt does.
func Connect(t *testing.T, runtime, super, url string) *Server {
	t.Helper()
	ctx := context.Background()
	s, err := store.Open(ctx, runtime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	owner, err := accounts.CreateAccount(ctx, s, accounts.SystemActor, "owner@example.com", "Owner", Password, true)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Store: s, Owner: owner, t: t, superURL: super, live: true, now: time.Now().UTC(),
		secrets: map[string][]byte{}, emails: map[string]string{owner: "owner@example.com"}, URL: url, LocalURL: url}
	a := auth.New(s)
	a.Now = srv.Now
	a.Log = slog.New(slog.DiscardHandler)
	srv.auth = a
	return srv
}

// superuser connects to the server's database as the superuser.
func (s *Server) superuser() *pgx.Conn {
	s.t.Helper()
	if s.superURL == "" {
		return storetest.Superuser(s.t, s.Store)
	}
	c, err := pgx.Connect(context.Background(), s.superURL)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

// notify wakes the agents' polls of the company, on a server of its own.
func (s *Server) notify(company string) {
	if s.panel != nil {
		s.panel.Hub.Notify(company)
	}
}

// Now is the server's clock.
func (s *Server) Now() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live {
		return time.Now().UTC()
	}
	return s.now
}

// Advance moves the server's clock.
func (s *Server) Advance(d time.Duration) { s.mu.Lock(); s.now = s.now.Add(d); s.mu.Unlock() }

// Company makes a company.
func (s *Server) Company(name string) string {
	s.t.Helper()
	id, err := accounts.CreateCompany(context.Background(), s.Store, accounts.Actor{AccountID: s.Owner}, name)
	if err != nil {
		s.t.Fatal(err)
	}
	return id
}

// Person makes an account and puts it into the company with the role ("admin" or "person"; no company for "").
func (s *Server) Person(email, company, role string) string {
	s.t.Helper()
	ctx := context.Background()
	id, err := accounts.CreateAccount(ctx, s.Store, accounts.SystemActor, email, "Person", Password, false)
	if err != nil {
		s.t.Fatal(err)
	}
	s.mu.Lock()
	s.emails[id] = email
	s.mu.Unlock()
	if company != "" {
		s.Join(id, company, role)
	}
	return id
}

// Join puts an account into a company with the role.
func (s *Server) Join(account, company, role string) {
	s.t.Helper()
	if err := accounts.AddMember(context.Background(), s.Store, accounts.Actor{AccountID: s.Owner}, company, account, role); err != nil {
		s.t.Fatal(err)
	}
}

func totp(secret []byte, at time.Time) string {
	m := hmac.New(sha1.New, secret)
	binary.Write(m, binary.BigEndian, uint64(at.Unix()/30))
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1000000)
}

// SignCode signs the account in to the panel, with its second factor (set up the first time), and makes a code
// for wmanager-sign, as the page "Account" does.
func (s *Server) SignCode(account string) string {
	s.t.Helper()
	ctx := context.Background()
	s.mu.Lock()
	email, secret := s.emails[account], s.secrets[account]
	s.mu.Unlock()
	if email == "" {
		s.t.Fatalf("servertest: no account %s", account)
	}
	tok, err := s.auth.SignIn(ctx, "192.0.2.1", email, Password)
	if err != nil {
		s.t.Fatal(err)
	}
	s.Advance(30 * time.Second) // a TOTP code counts once
	if secret == nil {
		u, err := s.auth.BeginTOTP(ctx, tok)
		if err != nil {
			s.t.Fatal(err)
		}
		pu, err := url.Parse(u)
		if err != nil {
			s.t.Fatal(err)
		}
		secret, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(pu.Query().Get("secret")))
		if err != nil {
			s.t.Fatal(err)
		}
		if tok, _, err = s.auth.ConfirmTOTP(ctx, "192.0.2.1", tok, totp(secret, s.Now())); err != nil {
			s.t.Fatal(err)
		}
		s.mu.Lock()
		s.secrets[account] = secret
		s.mu.Unlock()
	} else if tok, err = s.auth.SecondFactor(ctx, "192.0.2.1", tok, totp(secret, s.Now())); err != nil {
		s.t.Fatal(err)
	}
	code, _, err := s.auth.CreateSignCode(ctx, tok)
	if err != nil {
		s.t.Fatal(err)
	}
	return code
}

// EnrollmentToken makes an enrollment token of the company for a number of computers, valid for 7 days, as one of
// its administrators does on the company's page.
func (s *Server) EnrollmentToken(account, company string, uses int) string {
	s.t.Helper()
	token, err := computers.CreateToken(context.Background(), s.Store, account, company, computers.DefaultTokenLife, uses, s.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return token
}

// AppendList keeps the company's next admin list from one of its administrators, as wmanager-sign sends it, and
// wakes the agents' polls.
func (s *Server) AppendList(account, company string, next verify.Signed) {
	s.t.Helper()
	if _, err := chains.Append(context.Background(), s.Store, account, company, next); err != nil {
		s.t.Fatal(err)
	}
	s.notify(company)
}

// SubmitState keeps a state of the company signed by one of its administrators (naming this server), as
// wmanager-sign sends it, and wakes the agents' polls.
func (s *Server) SubmitState(account, company string, signed verify.Signed) {
	s.t.Helper()
	if _, err := statements.SubmitState(context.Background(), s.Store, s.URL, account, company, signed, "", nil); err != nil {
		s.t.Fatal(err)
	}
	s.notify(company)
}

// SubmitJob keeps a job of the company signed by one of its administrators, as wmanager-sign sends it (its runs made
// for its computers), and wakes the agents' polls.
func (s *Server) SubmitJob(account, company string, signed verify.Signed) {
	s.t.Helper()
	if err := statements.SubmitJob(context.Background(), s.Store, account, company, signed, ""); err != nil {
		s.t.Fatal(err)
	}
	s.notify(company)
}

// SubmitStop keeps a stop of one of the company's jobs signed by one of its administrators, and wakes the polls.
func (s *Server) SubmitStop(account, company string, signed verify.Signed) {
	s.t.Helper()
	if err := statements.SubmitStop(context.Background(), s.Store, account, company, signed, ""); err != nil {
		s.t.Fatal(err)
	}
	s.notify(company)
}

// The refusals of a mark, for the tests of other packages (statements is the server's own).
var (
	ErrOlderMark  = statements.ErrOlderMark
	ErrNoComputer = statements.ErrNoComputer
	ErrMarkAhead  = statements.ErrMarkAhead
	ErrNotAdmin   = statements.ErrNotAdmin
	ErrNotForThem = statements.ErrNotForThem
)

// Marks are the computer's marks as the server keeps them, the newest first, for one of the company's members.
func (s *Server) Marks(account, company, computer string) []statements.Mark {
	s.t.Helper()
	m, err := statements.Marks(context.Background(), s.Store, account, company, computer, false)
	if err != nil {
		s.t.Fatal(err)
	}
	return m
}

// Addresses are a lost computer's addresses the server keeps, as one of the company's administrators sees them.
func (s *Server) Addresses(account, company, computer string) []computers.Address {
	s.t.Helper()
	as, err := s.AddressesOf(account, company, computer)
	if err != nil {
		s.t.Fatal(err)
	}
	return as
}

// AddressesOf is Addresses with its refusal (to one who isn't an administrator of the company).
func (s *Server) AddressesOf(account, company, computer string) ([]computers.Address, error) {
	return computers.Addresses(context.Background(), s.Store, account, company, computer, s.Now())
}

// TakesMarks says whether the server notes the computer's agent asks for its marks (the poll's mark_after).
func (s *Server) TakesMarks(id string) bool {
	s.t.Helper()
	c, err := computers.Lookup(context.Background(), s.Store, id)
	if err != nil {
		s.t.Fatal(err)
	}
	return c.TakesMarks
}

// MarkStep is the computer's last step report as the panel shows it (nil: none).
func (s *Server) MarkStep(account, company, computer string) *statements.MarkStep {
	s.t.Helper()
	st, err := statements.LastMarkStep(context.Background(), s.Store, account, company, computer)
	if err != nil {
		s.t.Fatal(err)
	}
	return st
}

// SecurityEvents are what the server keeps of a computer's security events: the events (kind and record, by record),
// the counts dropped by kind, and the stretches lost (log first-last).
func (s *Server) SecurityEvents(computer string) (map[int64]string, map[string]int, []string) {
	s.t.Helper()
	ctx := context.Background()
	c := s.superuser()
	evs, drops, gaps := map[int64]string{}, map[string]int{}, []string{}
	rows, err := c.Query(ctx, `SELECT record, kind FROM security_events WHERE computer_id = $1`, computer)
	if err != nil {
		s.t.Fatal(err)
	}
	for rows.Next() {
		var r int64
		var k string
		if err := rows.Scan(&r, &k); err != nil {
			s.t.Fatal(err)
		}
		evs[r] = k
	}
	rows.Close()
	rows, err = c.Query(ctx, `SELECT kind, sum(count) FROM security_event_drops WHERE computer_id = $1 GROUP BY kind`, computer)
	if err != nil {
		s.t.Fatal(err)
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			s.t.Fatal(err)
		}
		drops[k] = n
	}
	rows.Close()
	rows, err = c.Query(ctx, `SELECT log || ' ' || first || '-' || last FROM security_event_gaps WHERE computer_id = $1 ORDER BY seq`, computer)
	if err != nil {
		s.t.Fatal(err)
	}
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			s.t.Fatal(err)
		}
		gaps = append(gaps, g)
	}
	rows.Close()
	return evs, drops, gaps
}

// Employee puts a person on the company's list of employees: their id, 32 hex, as the agent's account mark has it.
func (s *Server) Employee(company, name string) string {
	s.t.Helper()
	var id string
	if err := s.superuser().QueryRow(context.Background(), `INSERT INTO employees (company_id, name, created_at) VALUES ($1, $2, $3)
	                                                         RETURNING replace(id::text, '-', '')`, company, name, s.Now()).Scan(&id); err != nil {
		s.t.Fatal(err)
	}
	return id
}

// ActivityDays are the statistics' days the server keeps of a computer (v1.5): each person's active time by
// "date employee", the computer's own sleeps by "date" (its power).
func (s *Server) ActivityDays(computer string) map[string]int64 {
	s.t.Helper()
	out := map[string]int64{}
	rows, err := s.superuser().Query(context.Background(), `SELECT day::text || ' ' || replace(employee_id::text, '-', ''), active_ms FROM activity_days WHERE computer_id = $1
	                                                        UNION ALL SELECT day::text, (power->>'sleeps')::bigint FROM activity_power WHERE computer_id = $1`, computer)
	if err != nil {
		s.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int64
		if err := rows.Scan(&k, &n); err != nil {
			s.t.Fatal(err)
		}
		out[k] = n
	}
	return out
}

// ActivityReceived is the last time the server took a day of a computer's statistics (both tables), as text ("" none).
func (s *Server) ActivityReceived(computer string) string {
	s.t.Helper()
	var at string
	if err := s.superuser().QueryRow(context.Background(), `SELECT coalesce(max(r)::text, '') FROM (SELECT received_at r, rev FROM activity_days WHERE computer_id = $1
	                                                        UNION ALL SELECT received_at, rev FROM activity_power WHERE computer_id = $1) x`, computer).Scan(&at); err != nil {
		s.t.Fatal(err)
	}
	return at
}

// ErrWiped is the keys of a computer marked to be wiped, which the server refuses.
var ErrWiped = inventory.ErrWiped

// SubmitMark keeps a lost or found mark signed by one of the company's administrators (v1.2, requirement 30), and
// wakes the polls; its refusal as it is.
func (s *Server) SubmitMark(account, company string, signed verify.Signed) error {
	s.t.Helper()
	if err := statements.SubmitMark(context.Background(), s.Store, account, company, signed, "", s.Now()); err != nil {
		return err
	}
	s.notify(company)
	return nil
}

// StartAction starts an action of the company's newest state on the computers, as the panel does, and wakes the
// polls: the run's id.
func (s *Server) StartAction(account, company, action string, computers []string, params map[string]string) (string, error) {
	s.t.Helper()
	id, err := statements.StartAction(context.Background(), s.Store, account, company, action, computers, params, s.Now())
	if err == nil {
		s.notify(company)
	}
	return id, err
}

// ActionRun is the run of the action on the computer ("" Status: none).
func (s *Server) ActionRun(company, id, computer string) Run {
	s.t.Helper()
	var r Run
	err := s.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(context.Background(), `SELECT status, reason, output, exit_code FROM action_runs
		                                          WHERE company_id = $1 AND id = $2 AND computer_id = $3`, company, id, computer).
			Scan(&r.Status, &r.Reason, &r.Output, &r.ExitCode)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return r
}

// ActionFile is the file a run of an action left, as the panel gives it to the account (an administrator's only).
func (s *Server) ActionFile(account, company, id, computer string) ([]byte, error) {
	s.t.Helper()
	var b bytes.Buffer
	err := statements.WriteActionFile(context.Background(), s.Store, account, company, id, computer, s.Now(), func(int64) {}, &b)
	return b.Bytes(), err
}

// Release keeps a release made here, as tools/sign-release.sh makes one (signed with a key of its own): its files by
// name, and its release certificate's SHA-256.
func (s *Server) Release(tag string) (map[string][]byte, string) {
	s.t.Helper()
	return s.ReleaseOf(tag, []byte("MZ the agent of "+tag), []byte("PK the payload of "+tag))
}

// ReleaseOf keeps a release made here of the agent and the payload's ZIP given, as Release.
func (s *Server) ReleaseOf(tag string, agentExe, zip []byte) (map[string][]byte, string) {
	s.t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wmanager release " + tag},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		s.t.Fatal(err)
	}
	files := map[string][]byte{"release-certificate.cer": cert, "wmanager-" + tag + ".zip": zip, "wmanager-agent.exe": agentExe}
	var sums strings.Builder
	for _, name := range []string{"release-certificate.cer", "wmanager-" + tag + ".zip", "wmanager-agent.exe"} {
		h := sha256.Sum256(files[name])
		fmt.Fprintf(&sums, "%x  %s\n", h, name)
	}
	files["SHA256SUMS"] = []byte(sums.String())
	d := sha256.Sum256(files["SHA256SUMS"])
	files["SHA256SUMS.sig"], _ = ecdsa.SignASN1(rand.Reader, key, d[:])
	if err := releases.Put(context.Background(), s.Store, tag, false, s.Now(), files, s.Now()); err != nil {
		s.t.Fatal(err)
	}
	return files, verify.CertHash(cert)
}

// Run is a run of a job on a computer, as the server keeps it.
type Run struct {
	Status, Reason, Output string
	ExitCode               *int
}

// JobRun is the run of the job on the computer ("" Status: none).
func (s *Server) JobRun(company, job, computer string) Run {
	s.t.Helper()
	var r Run
	err := s.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(context.Background(), `SELECT status, reason, output, exit_code FROM job_runs
		                                          WHERE company_id = $1 AND job = $2 AND computer_id = $3`, company, job, computer).
			Scan(&r.Status, &r.Reason, &r.Output, &r.ExitCode)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return r
}

// Secret is a secret's value as wmanager-sign gives it, with its salt.
type Secret struct {
	Name        string
	Salt, Value []byte
}

// SubmitStateSecrets is SubmitState with the secrets' values given with it, as wmanager-sign gives them.
func (s *Server) SubmitStateSecrets(account, company string, signed verify.Signed, secrets []Secret) {
	s.t.Helper()
	given := make([]statements.Secret, len(secrets))
	for i, v := range secrets {
		given[i] = statements.Secret{Name: v.Name, Salt: v.Salt, Value: v.Value}
	}
	if _, err := statements.SubmitState(context.Background(), s.Store, s.URL, account, company, signed, "", given); err != nil {
		s.t.Fatal(err)
	}
	s.notify(company)
}

// SpoilSecret changes the value the server keeps for a secret's hash, as a hacked server could.
func (s *Server) SpoilSecret(company, name string, value []byte) {
	s.t.Helper()
	if _, err := s.superuser().Exec(context.Background(),
		`UPDATE secrets SET value = $3 WHERE company_id = $1 AND name = $2`, company, name, value); err != nil {
		s.t.Fatal(err)
	}
}

// ReplaceJob puts another job signed by one of the company's administrators, of the same id, in the place of one
// kept (its runs' script too), as a hacked server could hand it, past the server's checks (the values' against its
// script's rules, the item's text, the computers' level).
func (s *Server) ReplaceJob(company, id string, signed verify.Signed) {
	s.t.Helper()
	j, err := verify.ParseJob(signed.Statement)
	if err != nil {
		s.t.Fatal(err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		s.t.Fatal(err)
	}
	h := signed.Hash()
	script, _ := hex.DecodeString(j.Script)
	db := s.superuser()
	if tag, err := db.Exec(context.Background(), `UPDATE statements SET signed = $3, hash = $4 WHERE company_id = $1 AND type = 'job' AND job = $2`,
		company, id, raw, h[:]); err != nil || tag.RowsAffected() != 1 {
		s.t.Fatalf("the job not replaced: %v", err)
	}
	if _, err := db.Exec(context.Background(), `UPDATE job_runs SET script = $3 WHERE company_id = $1 AND job = $2`, company, id, script); err != nil {
		s.t.Fatal(err)
	}
}

// SetLevel is the state's level a computer's agent told the server it takes.
func (s *Server) SetLevel(computer string, level int) {
	s.t.Helper()
	if _, err := s.superuser().Exec(context.Background(), `UPDATE computers SET state_level = $2 WHERE id = $1`, computer, level); err != nil {
		s.t.Fatal(err)
	}
}

// SetLost marks a computer lost ("lock", "wipe") or not (""), as its newest mark would, without a signed mark: for
// what the server does for a computer marked lost, as its BIOS password's (v1.4).
func (s *Server) SetLost(computer, action string) {
	s.t.Helper()
	if _, err := s.superuser().Exec(context.Background(), `UPDATE computers SET lost = nullif($2, '') WHERE id = $1`, computer, action); err != nil {
		s.t.Fatal(err)
	}
}

// SetBIOSPasswordBy says another computer (by: its id) gave the server the BIOS passwords a computer's record holds, as
// a computer enrolled again, given its record, has them (v1.4, part 33c-4).
func (s *Server) SetBIOSPasswordBy(computer, by string) {
	s.t.Helper()
	if _, err := s.superuser().Exec(context.Background(), `UPDATE bios_passwords b SET current_by = $2, pending_by = $2 FROM records r
	                                                       WHERE r.id = b.record_id AND r.computer_id = $1`, computer, by); err != nil {
		s.t.Fatal(err)
	}
}

// SetInventoryEvery is how often at most a computer's inventory is taken (0: the server's own, inventory.Every).
func (s *Server) SetInventoryEvery(d time.Duration) { s.ownPanel().InventoryEvery = d }

// SetLoki is where the server passes the computers' logs on ("" for nowhere).
func (s *Server) SetLoki(url string) { s.ownPanel().LokiURL = url }

// OwnLoki keeps the company's own Loki, as one of its administrators sets it in the panel (a test line sent with
// client first), and the server's logs go there with that client from now on.
func (s *Server) OwnLoki(account, company, url, user, token string, client *http.Client) {
	s.t.Helper()
	s.ownPanel().LokiClient = client
	if err := loki.SetOwn(context.Background(), s.Store, client, account, company, url, user, token, s.Now()); err != nil {
		s.t.Fatal(err)
	}
}

// ownPanel is the panel of a server of its own (not Connect's, whose settings are that server's).
func (s *Server) ownPanel() *web.Server {
	s.t.Helper()
	if s.panel == nil {
		s.t.Fatal("servertest: a setting of a server that runs elsewhere")
	}
	return s.panel
}

// ReleaseFiles is a release the server keeps signed with the release certificate (its SHA-256): its computers'
// files by name with their SHA-256, as the version's page fills a state in; nil while it isn't kept.
func (s *Server) ReleaseFiles(tag, certHash string) map[string]string {
	s.t.Helper()
	files, err := releases.FilesFor(context.Background(), s.Store, tag, certHash)
	if errors.Is(err, releases.ErrNoRelease) {
		return nil
	}
	if err != nil {
		s.t.Fatal(err)
	}
	return files
}

// Computer is the id of the company's computer of that name, as enrolled ("" for none).
func (s *Server) Computer(company, name string) string {
	s.t.Helper()
	var id string
	err := s.superuser().QueryRow(context.Background(), `SELECT id FROM computers WHERE company_id = $1 AND lower(name) = lower($2)`,
		company, name).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ""
	}
	if err != nil {
		s.t.Fatal(err)
	}
	return id
}

// Inventory is a computer's newest inventory and its newest changes, as a member of its company sees them.
func (s *Server) Inventory(account, company, id string) (*inventory.Report, []inventory.Change) {
	r, ch, _, err := inventory.Of(context.Background(), s.Store, account, company, id)
	if err != nil {
		s.t.Fatal(err)
	}
	return r, ch
}

// Packages are the Chocolatey packages of the company's computers as the panel's versions per group read them
// (inventory.Packages, v1.1): by computer id, by package id, the version.
func (s *Server) Packages(account, company string) map[string]map[string]string {
	s.t.Helper()
	p, err := inventory.Packages(context.Background(), s.Store, account, company)
	if err != nil {
		s.t.Fatal(err)
	}
	return p
}

// AuditEntries adds n entries to the company's audit log, as the server's own events.
func (s *Server) AuditEntries(company string, n int) {
	s.t.Helper()
	for range n {
		if err := s.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
			_, err := audit.Append(context.Background(), tx, audit.CompanyChain(company), company, "system", "test.event",
				nil)
			return err
		}); err != nil {
			s.t.Fatal(err)
		}
	}
}

// CutAudit makes the company's audit entries up to upto look added days ago (as only a superuser can), then cuts
// those older than keep days off the log's start (v1.3, 26b), as the server's daily turn does, whatever the state
// signs (a hacked server too). It returns the anchor's number, 0 when nothing was cut.
func (s *Server) CutAudit(company string, upto int64, days, keep int) int64 {
	s.t.Helper()
	ctx := context.Background()
	su := s.superuser()
	if _, err := su.Exec(ctx, `SET session_replication_role = replica`); err != nil {
		s.t.Fatal(err)
	}
	if _, err := su.Exec(ctx, `UPDATE audit_log SET added = now() - make_interval(days => $3)
	                          WHERE chain = $1 AND seq <= $2`, audit.CompanyChain(company), upto, days); err != nil {
		s.t.Fatal(err)
	}
	if _, err := su.Exec(ctx, `SET session_replication_role = DEFAULT`); err != nil {
		s.t.Fatal(err)
	}
	var a *audit.Anchor
	if err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		a, _, err = audit.Cut(ctx, tx, audit.CompanyChain(company), company, keep)
		return err
	}); err != nil {
		s.t.Fatal(err)
	}
	if a == nil {
		return 0
	}
	return a.Seq
}

// Lists is the company's admin lists as the server keeps them.
func (s *Server) Lists(company string) []verify.Signed {
	s.t.Helper()
	lists, err := chains.After(context.Background(), s.Store, company, 0)
	if err != nil {
		s.t.Fatal(err)
	}
	return lists
}

// NewestState is the company's newest state as the server keeps it (nil when there is none), parsed, whatever the
// admin list it is signed under.
func (s *Server) NewestState(company string) *verify.State {
	s.t.Helper()
	var raw []byte
	err := s.superuser().QueryRow(context.Background(), `SELECT signed FROM statements
	    WHERE company_id = $1 AND type = 'state' ORDER BY admins DESC, serial DESC LIMIT 1`, company).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		s.t.Fatal(err)
	}
	var signed verify.Signed
	if err := json.Unmarshal(raw, &signed); err != nil {
		s.t.Fatal(err)
	}
	st, err := verify.ParseState(signed.Statement)
	if err != nil {
		s.t.Fatal(err)
	}
	return st
}

// Installer is a company's installer as the panel makes one: a new token for so many computers, and the signed
// agent given, tagged with this server, the token and the company's chain.
func (s *Server) Installer(account, company string, agent []byte, uses int) []byte {
	s.t.Helper()
	ctx := context.Background()
	lists, err := chains.Load(ctx, s.Store, account, company)
	if err != nil {
		s.t.Fatal(err)
	}
	var name string
	if err := s.superuser().QueryRow(ctx, `SELECT name FROM companies WHERE id = $1`, company).Scan(&name); err != nil {
		s.t.Fatal(err)
	}
	out, err := computers.MakeInstaller(ctx, s.Store, account, company, name, s.URL, lists, agent, computers.DefaultTokenLife,
		uses, s.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return out
}

// EnrollComputer enrolls a computer with a key of its own in the company, under the name given, with a token of the
// administrator's, as wmanager-agent does: its key and its id.
func (s *Server) EnrollComputer(account, company, name string) (*ecdsa.PrivateKey, string) {
	s.t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		s.t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		s.t.Fatal(err)
	}
	token := s.EnrollmentToken(account, company, 1)
	at := s.Now().UTC().Format(agentproto.TimeFormat)
	th := agentproto.TokenHash(token)
	d := agentproto.EnrollDigest(s.URL, hex.EncodeToString(th[:]), agentproto.ID(spki), name, at)
	proof, err := ecdsa.SignASN1(rand.Reader, k, d[:])
	if err != nil {
		s.t.Fatal(err)
	}
	c, err := computers.Enroll(context.Background(), s.Store, s.URL, token, spki, name, at, s.Now(), proof)
	if err != nil {
		s.t.Fatal(err)
	}
	return k, c.ID
}

// GiveWireGuardKeys keeps the keys of a computer's WireGuard tunnels (by tunnel), each signed with the key given at
// the time given, as its agent gives them and the server checks them.
func (s *Server) GiveWireGuardKeys(id string, key *ecdsa.PrivateKey, at time.Time, keys map[string]string) error {
	s.t.Helper()
	ctx := context.Background()
	c, err := computers.Lookup(ctx, s.Store, id)
	if err != nil {
		s.t.Fatal(err)
	}
	signedAt := at.UTC().Format(agentproto.WireGuardTimeFormat)
	var given []agentproto.WireGuardKey
	for tunnel, k := range keys {
		d := agentproto.WireGuardDigest(id, tunnel, k, signedAt)
		sig, err := ecdsa.SignASN1(rand.Reader, key, d[:])
		if err != nil {
			s.t.Fatal(err)
		}
		given = append(given, agentproto.WireGuardKey{Tunnel: tunnel, Key: k, SignedAt: signedAt, Signature: sig})
	}
	return inventory.TakeWireGuardKeys(ctx, s.Store, c, given, s.Now())
}

// SealKeys are the sealing keys the server passes on of the company's computers of those ids, as their agents gave
// them (v1.5, part 45a-3), as a computer of the company gets them.
func (s *Server) SealKeys(company string, ids ...string) []agentproto.SignedSealKey {
	s.t.Helper()
	keys, err := computers.SealKeys(context.Background(), s.Store, company, ids, s.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return keys
}

// SetSealKey puts a computer's sealing key in the server's database as it is, unchecked: a hacked server's.
func (s *Server) SetSealKey(computer string, k agentproto.SealKey) {
	s.t.Helper()
	if _, err := s.superuser().Exec(context.Background(), `
		INSERT INTO seal_keys (computer_id, company_id, public_key, signed_at, signature)
		SELECT id, company_id, $2, $3, $4 FROM computers WHERE id = $1
		ON CONFLICT (computer_id) DO UPDATE SET public_key = excluded.public_key, signed_at = excluded.signed_at,
		    signature = excluded.signature`, computer, k.Key, k.SignedAt, k.Signature); err != nil {
		s.t.Fatal(err)
	}
}

// GiveBitLockerKeys keeps a computer's recovery passwords as its agent gives them (v1.2, requirement 27), with the
// drives whose keys it couldn't read, and answers the ids the server then holds of it.
func (s *Server) GiveBitLockerKeys(id string, keys []agentproto.BitLockerKey, unread ...string) ([]string, error) {
	s.t.Helper()
	c, err := computers.Lookup(context.Background(), s.Store, id)
	if err != nil {
		s.t.Fatal(err)
	}
	return inventory.TakeBitLockerKeys(context.Background(), s.Store, c, keys, unread, s.Now(), s.Now())
}

// WireGuardKeys are the keys of the company's computers' WireGuard tunnels the server keeps, as one of the company's
// administrators gets them for wmanager-sign.
func (s *Server) WireGuardKeys(account, company string) []inventory.SignedWireGuardKey {
	s.t.Helper()
	keys, err := s.WireGuardKeysOf(account, company)
	if err != nil {
		s.t.Fatal(err)
	}
	return keys
}

// WireGuardKeysOf is WireGuardKeys for any account: its refusal for one that isn't an administrator of the company.
func (s *Server) WireGuardKeysOf(account, company string) ([]inventory.SignedWireGuardKey, error) {
	return inventory.SignedWireGuardKeys(context.Background(), s.Store, account, company)
}

// BIOSUpdate is the BIOS update's state a computer's agent gave last (nil: none; v1.4, part 33d-3c-2), as one of
// its company's members sees it.
func (s *Server) BIOSUpdate(account, company, computer string) *computers.BIOSUpdate {
	s.t.Helper()
	u, err := computers.BIOSUpdateOf(context.Background(), s.Store, account, company, computer)
	if err != nil {
		s.t.Fatal(err)
	}
	return u
}

// CloseCompany announces the company's removal and closes it, as the owner of the server does once its closing date
// comes (the date moved to the database's day; v1.3, requirement 26c).
func (s *Server) CloseCompany(company string) {
	s.t.Helper()
	ctx := context.Background()
	by := accounts.Actor{AccountID: s.Owner}
	if err := accounts.AnnounceRemoval(ctx, s.Store, by, company, s.Now().AddDate(0, 0, 7), s.Now()); err != nil {
		s.t.Fatal(err)
	}
	var name string
	if err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `UPDATE companies SET removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1 RETURNING name`, company).Scan(&name)
	}); err != nil {
		s.t.Fatal(err)
	}
	if err := accounts.CloseCompany(ctx, s.Store, by, company, name, s.Now()); err != nil {
		s.t.Fatal(err)
	}
}

// TakeOut takes an account out of a company (its membership deleted).
func (s *Server) TakeOut(account, company string) {
	s.t.Helper()
	if err := s.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `DELETE FROM memberships WHERE account_id = $1 AND company_id = $2`, account, company)
		return err
	}); err != nil {
		s.t.Fatal(err)
	}
}

// ReopenCompany opens a closed company again, as the owner of the server does.
func (s *Server) ReopenCompany(company string) {
	s.t.Helper()
	if err := accounts.ReopenCompany(context.Background(), s.Store, accounts.Actor{AccountID: s.Owner}, company, s.Now()); err != nil {
		s.t.Fatal(err)
	}
}

// ResetMark is when a run of the library's reset started on the computer while it is marked as being reset (nil: it
// isn't), and when its last reset was found not to have happened (nil: none; v1.3, requirement 31).
func (s *Server) ResetMark(id string) (at, failed *time.Time) {
	s.t.Helper()
	c, err := computers.Lookup(context.Background(), s.Store, id)
	if err != nil {
		s.t.Fatal(err)
	}
	return c.ResetAt, c.ResetFailedAt
}

// AddSyslogReceiver adds a syslog receiver of the company taking every type of its events, as one of its
// administrators does on its page "Event receivers" (v1.3, requirement 21c): its address (host:port, over TLS), its
// format ("json" or "cef"), its own CA (PEM, "" for the system's roots) and whether it gets a client certificate,
// which it returns (PEM, "" for none) with the receiver's id.
func (s *Server) AddSyslogReceiver(account, company, name, address, format, ca string, withCert bool) (id, cert string) {
	s.t.Helper()
	id, cert, err := receivers.AddSyslog(context.Background(), s.Store, account, company, name, address, format, receivers.Types, ca,
		withCert, s.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return id, cert
}

// Receivers are the company's event receivers as one of its administrators sees them: each with the last event it
// got, when, and its last error.
func (s *Server) Receivers(account, company string) []receivers.Receiver {
	s.t.Helper()
	rs, err := receivers.List(context.Background(), s.Store, account, company)
	if err != nil {
		s.t.Fatal(err)
	}
	return rs
}

// SetRetention sets one of the company's periods, in days (kind: one of retention.Kinds, "loki", "runs"...), as one of
// its administrators does on its page "Retention" (v1.3, requirement 26a); lokiKeep is the kit's Loki's retention in
// days (WMANAGER_LOKI_KEEP, 0 for no Loki of the kit's).
func (s *Server) SetRetention(account, company, kind string, days, lokiKeep int) {
	s.t.Helper()
	if err := retention.SetPeriods(context.Background(), s.Store, account, company, map[retention.Kind]int{retention.Kind(kind): days},
		lokiKeep, s.Now()); err != nil {
		s.t.Fatal(err)
	}
}

// Retention is the company's retention as its page shows it to one of its administrators: its periods, the server's
// last deleting, its last request to the kit's Loki and what Loki answered (lokiKeep as SetRetention's).
func (s *Server) Retention(account, company string, lokiKeep int) retention.Settings {
	s.t.Helper()
	r, err := retention.Company(context.Background(), s.Store, account, company, lokiKeep)
	if err != nil {
		s.t.Fatal(err)
	}
	return r
}

// RemoveComputer removes an enrolled computer, as one of the company's administrators does on its page.
func (s *Server) RemoveComputer(account, company, id string) {
	s.t.Helper()
	if err := computers.Remove(context.Background(), s.Store, account, company, id); err != nil {
		s.t.Fatal(err)
	}
}

// LastContact is when the computer last asked the server for something (zero if never).
func (s *Server) LastContact(id string) time.Time {
	s.t.Helper()
	c, err := computers.Lookup(context.Background(), s.Store, id)
	if err != nil {
		s.t.Fatal(err)
	}
	return c.LastContact
}

// ForgetLists removes a company's admin lists after the first keep, as restoring an older backup would.
func (s *Server) ForgetLists(company string, keep int64) {
	s.t.Helper()
	c := s.superuser()
	if _, err := c.Exec(context.Background(), `DELETE FROM admin_lists WHERE company_id = $1 AND sequence > $2`, company, keep); err != nil {
		s.t.Fatal(err)
	}
}

// Draft makes a draft of the company as the panel will (stage 4a), by one of its administrators: body as JSON.
func (s *Server) Draft(account, company, typ string, body any) string {
	s.t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		s.t.Fatal(err)
	}
	id, err := statements.SaveDraft(context.Background(), s.Store, account, company, typ, b)
	if err != nil {
		s.t.Fatal(err)
	}
	return id
}

// Typed is a draft's type and body, for DraftsTogether.
type Typed struct {
	Type string
	Body any
}

// DraftsTogether keeps drafts made together by one action of the panel (a batch), in their order, and returns their
// ids.
func (s *Server) DraftsTogether(account, company string, ds ...Typed) []string {
	s.t.Helper()
	var in []statements.NewDraft
	for _, d := range ds {
		b, err := json.Marshal(d.Body)
		if err != nil {
			s.t.Fatal(err)
		}
		in = append(in, statements.NewDraft{Type: d.Type, Body: b})
	}
	ids, err := statements.SaveDrafts(context.Background(), s.Store, account, company, in)
	if err != nil {
		s.t.Fatal(err)
	}
	return ids
}

// File keeps a file of the company, as the panel will, and returns its hash in hex.
func (s *Server) File(account, company string, content []byte) string {
	s.t.Helper()
	h, err := statements.PutFile(context.Background(), s.Store, account, company, content)
	if err != nil {
		s.t.Fatal(err)
	}
	return hex.EncodeToString(h[:])
}

// Drafts is how many drafts of the company wait.
func (s *Server) Drafts(account, company string) int {
	s.t.Helper()
	ds, err := statements.Drafts(context.Background(), s.Store, account, company)
	if err != nil {
		s.t.Fatal(err)
	}
	return len(ds)
}

// ClearDrafts removes every draft of the company.
func (s *Server) ClearDrafts(company string) {
	s.t.Helper()
	c := s.superuser()
	if _, err := c.Exec(context.Background(), `DELETE FROM drafts WHERE company_id = $1`, company); err != nil {
		s.t.Fatal(err)
	}
}

// ReportEvery is how often a computer's report is written at most (advance the clock by it between reports).
const ReportEvery = computers.ReportEvery

// Report is what a computer last said it holds and runs, and whether what it holds is proven.
func (s *Server) Report(id string) (held, applied int64, proven bool) {
	s.t.Helper()
	ctx := context.Background()
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT held_serial, applied_serial, held_proven FROM computers WHERE id = $1`, id).
			Scan(&held, &applied, &proven)
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return
}

// LoseStates drops the company's states, as a backup restored from before them would, and what was proven of
// the computers' reports.
func (s *Server) LoseStates(company string) {
	s.t.Helper()
	c := s.superuser()
	ctx := context.Background()
	if _, err := c.Exec(ctx, `DELETE FROM statements WHERE company_id = $1 AND type = 'state'`, company); err != nil {
		s.t.Fatal(err)
	}
	if _, err := c.Exec(ctx, `UPDATE computers SET held_proven = false, reported_at = NULL WHERE company_id = $1`, company); err != nil {
		s.t.Fatal(err)
	}
}

// BitLockerKeys are the recovery keys the server holds of a computer, as one of the company's members lists them
// (v1.2, requirement 27).
func (s *Server) BitLockerKeys(account, company, computer string) []inventory.BitLockerKey {
	s.t.Helper()
	keys, err := inventory.BitLockerKeysOf(context.Background(), s.Store, account, company, computer)
	if err != nil {
		s.t.Fatal(err)
	}
	return keys
}

// ShowBitLockerKey is a recovery key the server holds, shown to one of the company's administrators (in its audit
// log, as the panel's showing is).
func (s *Server) ShowBitLockerKey(account, company, computer, protector string) string {
	s.t.Helper()
	_, password, err := inventory.ShowBitLockerKey(context.Background(), s.Store, account, company, computer, protector, s.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return password
}

// EvaluateAlerts evaluates the companies' alerts now, as the server's loop does, and lists the company's (open, and
// ended in the last day) as one of its members sees them: kind, subject and detail (v1.1, requirement 13).
func (s *Server) EvaluateAlerts(account, company string) []string {
	s.t.Helper()
	ctx := context.Background()
	if err := alerts.Evaluate(ctx, s.Store, s.Now()); err != nil {
		s.t.Fatal(err)
	}
	open, ended, err := alerts.List(ctx, s.Store, account, company, func(string) bool { return true }, func(string) bool { return true },
		s.Now().Add(-24*time.Hour), 1000)
	if err != nil {
		s.t.Fatal(err)
	}
	var out []string
	for _, a := range append(open, ended...) {
		out = append(out, a.Kind+" "+a.Subject+" "+a.Detail)
	}
	return out
}

// Compliance is the company's compliance report now, as one of its members sees it (v1.2, requirement 14).
func (s *Server) Compliance(account, company string) compliance.Report {
	s.t.Helper()
	r, err := compliance.Of(context.Background(), s.Store, account, company, nil, s.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return r
}

// Network makes a computer's network of the company (as its inventory would report it: an adapter in the subnet
// behind the router's MAC address) with a site, as an administrator gives one (v1.4): its id.
func (s *Server) Network(account, company, computer, subnet, gatewayMAC, address string) string {
	s.t.Helper()
	ctx := context.Background()
	p := netip.MustParsePrefix(subnet)
	if err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return networks.Note(ctx, tx, company, computer, map[string]any{"adapters": map[string]any{"00:16:3e:00:00:99": map[string]any{
			"kind": "cable", "ipv4": []any{address + "/" + strconv.Itoa(p.Bits())}, "gateway": p.Addr().Next().String(),
			"gateway_mac": gatewayMAC, "ssid": ""}}}, nil, s.Now())
	}); err != nil {
		s.t.Fatal(err)
	}
	var id, site string
	if err := s.superuser().QueryRow(ctx, `SELECT id FROM networks WHERE company_id = $1 AND subnet = $2::cidr AND gateway_mac = $3::macaddr`,
		company, subnet, gatewayMAC).Scan(&id); err != nil {
		s.t.Fatal(err)
	}
	if err := s.superuser().QueryRow(ctx, `INSERT INTO sites (company_id, name) VALUES ($1, 'Office '||$2) RETURNING id`, company, id[:8]).Scan(&site); err != nil {
		s.t.Fatal(err)
	}
	if err := networks.Set(ctx, s.Store, account, company, id, "", site, s.Now()); err != nil {
		s.t.Fatal(err)
	}
	return id
}

// NetworkOf is the id of the company's network its computers' inventories told the server of: the subnet behind the
// router of that MAC address ("" none yet; v1.4).
func (s *Server) NetworkOf(company, subnet, gatewayMAC string) string {
	s.t.Helper()
	var id string
	err := s.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(context.Background(), `SELECT id FROM networks WHERE company_id = $1 AND subnet = $2::cidr
		                                          AND gateway_mac = $3::macaddr`, company, subnet, gatewayMAC).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return id
}

// NameNetwork names one of the company's networks and gives it a new site of that name, as an administrator does in
// the panel (v1.4).
func (s *Server) NameNetwork(account, company, network, name, site string) {
	s.t.Helper()
	ctx := context.Background()
	id, err := records.SaveSite(ctx, s.Store, account, company, records.Site{Name: site})
	if err != nil {
		s.t.Fatal(err)
	}
	if err := networks.Set(ctx, s.Store, account, company, network, name, id, s.Now()); err != nil {
		s.t.Fatal(err)
	}
}

// Devices is the devices a network's discoveries found, as one of the company's administrators sees them (v1.4).
func (s *Server) Devices(account, company, network string) []networks.Device {
	s.t.Helper()
	d, err := networks.ListDevices(context.Background(), s.Store, account, company, network, "", nil, 1, s.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return d.List
}

// WatchDevice watches a device of a network, by its MAC address (a found one) or its address, and names the state's
// secret its SNMP credentials are in ("" none), as an administrator does (v1.4): its id.
func (s *Server) WatchDevice(account, company, network, mac, address, name, snmp string) string {
	s.t.Helper()
	ctx := context.Background()
	id, err := networks.Watch(ctx, s.Store, account, company, network, mac, address, name, s.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	if snmp != "" {
		if err := networks.SetSNMP(ctx, s.Store, account, company, network, id, snmp); err != nil {
			s.t.Fatal(err)
		}
	}
	return id
}

// Watched is a network's watched devices, as one of the company's administrators sees them (v1.4).
func (s *Server) Watched(account, company, network string) []networks.Watched {
	s.t.Helper()
	w, err := networks.ListWatched(context.Background(), s.Store, account, company, network, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	return w
}

// Link is a network's link as its page shows it to one of the company's administrators (v1.4): its measurements,
// hours and outages.
func (s *Server) Link(account, company, network string) networks.LinkDetail {
	s.t.Helper()
	l, err := networks.LinkOf(context.Background(), s.Store, account, company, network, nil, s.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return l
}

// AlertKinds turns the alerts of those kinds on for the company, its other settings kept, as an administrator does
// (the networks' are off until then: v1.4).
func (s *Server) AlertKinds(account, company string, kinds ...string) {
	s.t.Helper()
	ctx := context.Background()
	set, err := alerts.SettingsOf(ctx, s.Store, account, company)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, k := range kinds {
		if !slices.Contains(set.Kinds, k) {
			set.Kinds = append(set.Kinds, k)
		}
	}
	if err := alerts.SetSettings(ctx, s.Store, account, company, set, s.Now()); err != nil {
		s.t.Fatal(err)
	}
}

// Discoveries is a network's discoveries (v1.4): each one's status, the computer that did it, and how many devices
// it found (-1 none), oldest first.
func (s *Server) Discoveries(network string) []string {
	s.t.Helper()
	rows, err := s.superuser().Query(context.Background(), `SELECT status || ' ' || coalesce(done_by, '-') || ' ' || coalesce(devices, -1)
	                                                       FROM network_work WHERE network_id = $1 ORDER BY asked_at`, network)
	if err != nil {
		s.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		s.t.Fatal(err)
	}
	return out
}
