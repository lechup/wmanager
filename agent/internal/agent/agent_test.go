package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// memKey is a computer's key in memory, as the TPM keeps it on Windows.
type memKey struct{ k *ecdsa.PrivateKey }

func newKey(t *testing.T) *memKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &memKey{k}
}

func (m *memKey) Public() *ecdsa.PublicKey { return &m.k.PublicKey }
func (m *memKey) SignDigest(d []byte) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, m.k, d)
}

// company is a company on the test server with an administrator's key and its admin chain.
type company struct {
	srv     *servertest.Server
	id      string // the server's
	admin   string // an administrator's account
	key     *softkey.Key
	lists   []verify.Signed
	chainID string
}

func newCompany(t *testing.T, srv *servertest.Server, name string) *company {
	t.Helper()
	c := &company{srv: srv, id: srv.Company(name)}
	c.admin = srv.Person(strings.ToLower(name)+"-admin@example.com", c.id, "admin")
	k, err := softkey.New(verify.ES256)
	if err != nil {
		t.Fatal(err)
	}
	c.key = k
	nonce := make([]byte, 16)
	rand.Read(nonce)
	c.sign(t, verify.Admins{Format: verify.Format, Type: verify.TypeAdmins, SignedAt: srv.Now().Truncate(time.Second),
		Nonce: hex.EncodeToString(nonce), Sequence: 1,
		Administrators: []verify.Administrator{{Name: "Anna", Keys: []verify.Key{k.ListKey()}}}})
	h := c.lists[0].Hash()
	c.chainID = hex.EncodeToString(h[:])
	return c
}

// sign signs an admin list with the administrator's key and keeps it on the server.
func (c *company) sign(t *testing.T, list verify.Admins) {
	t.Helper()
	raw, err := verify.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c.srv.AppendList(c.admin, c.id, s)
	c.lists = append(c.lists, s)
}

// next keeps the next admin list, with one more administrator.
func (c *company) next(t *testing.T, name string) {
	t.Helper()
	cur, err := verify.ParseAdmins(c.lists[len(c.lists)-1].Statement)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := softkey.New(verify.ES256)
	h := c.lists[len(c.lists)-1].Hash()
	c.sign(t, verify.Admins{Format: verify.Format, Type: verify.TypeAdmins, SignedAt: c.srv.Now().Truncate(time.Second),
		Company: c.chainID, Sequence: cur.Sequence + 1, Previous: hex.EncodeToString(h[:]),
		Administrators: append(cur.Administrators, verify.Administrator{Name: name, Keys: []verify.Key{k.ListKey()}})})
}

// state is a state of the company, signed by its administrator (by another key when by is given).
func (c *company) state(t *testing.T, serial int64, server string, by *softkey.Key) verify.Signed {
	t.Helper()
	raw, err := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: c.srv.Now().Truncate(time.Second),
		Company: c.chainID, Serial: serial, Server: server, Release: strings.Repeat("ab", 32),
		Computers: []verify.Computer{}, Files: map[string]string{}, Version: verify.Version{Name: "v1", Files: map[string]string{}},
		Secrets: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	if by == nil {
		by = c.key
	}
	s, err := by.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (c *company) fingerprint() string { return verify.Fingerprint(c.lists[0].Hash()) }

func newClient(t *testing.T, srv *servertest.Server, key client.Signer) *client.Client {
	t.Helper()
	c, err := client.New(srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client
	return c
}

// enrolled is a computer enrolled in the company, its agent loaded from its folder.
func enrolled(t *testing.T, co *company) *Agent {
	t.Helper()
	ctx := context.Background()
	key := newKey(t)
	c := newClient(t, co.srv, key)
	token := co.srv.EnrollmentToken(co.admin, co.id, 1)
	o, err := Discover(ctx, c, token)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := o.Check(co.fingerprint())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := Enroll(ctx, dir, c, o, chain, token, "OFFICE-03"); err != nil {
		t.Fatal(err)
	}
	a, err := Load(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	a.Client.HTTP = co.srv.Client
	return a
}

func TestEnrollAndPoll(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	key := newKey(t)
	c := newClient(t, srv, key)
	token := srv.EnrollmentToken(acme.admin, acme.id, 2)

	// What the token enrolls in, checked against the fingerprint typed at the computer
	o, err := Discover(ctx, c, token)
	if err != nil {
		t.Fatal(err)
	}
	if o.Company.Name != "Acme" || o.Company.ID != acme.id || len(o.Company.Lists) != 1 {
		t.Fatalf("the offer: %+v", o.Company)
	}
	other := newCompany(t, srv, "Globex")
	if _, err := o.Check(other.fingerprint()); err == nil {
		t.Fatal("another company's fingerprint checked")
	}
	if _, err := Discover(ctx, c, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"); client.Status(err) != http.StatusUnauthorized {
		t.Fatalf("a wrong token: %v", err)
	}
	chain, err := o.Check(acme.fingerprint())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if _, err := Enroll(ctx, dir, c, o, chain, token, "bad\tname"); err == nil {
		t.Fatal("a name with a control character")
	}
	id, err := Enroll(ctx, dir, c, o, chain, token, "OFFICE-03")
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := c.ID(); id.Computer != want || id.Company != acme.chainID || id.ServerCompany != acme.id || id.Server != srv.URL {
		t.Fatalf("the identity: %+v", id)
	}
	if _, err := Enroll(ctx, dir, c, o, chain, token, "OFFICE-03"); !errors.Is(err, ErrEnrolled) {
		t.Fatalf("enrolled twice: %v", err)
	}
	if _, err := Load(dir, newKey(t)); err == nil {
		t.Fatal("loaded with another key")
	}

	a, err := Load(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	a.Client.HTTP = srv.Client
	// Nothing new: the poll waits the server's time, and answers with nothing
	start := time.Now()
	if err := a.Step(ctx); err != nil || time.Since(start) < servertest.PollFor/2 {
		t.Fatalf("a poll with nothing new: %v after %v", err, time.Since(start))
	}
	if srv.LastContact(id.Computer).IsZero() {
		t.Error("no last contact")
	}

	// A state kept while the poll waits wakes it
	done := make(chan error, 1)
	go func() { done <- a.Step(ctx) }()
	time.Sleep(300 * time.Millisecond)
	start = time.Now()
	srv.SubmitState(acme.admin, acme.id, acme.state(t, 1, srv.URL, nil))
	if err := <-done; err != nil || a.Held.Serial != 1 || time.Since(start) > servertest.PollFor/2 {
		t.Fatalf("a state: %v, serial %d, after %v", err, a.Held.Serial, time.Since(start))
	}
	// The next admin list, and a state after it
	acme.next(t, "Bob")
	srv.SubmitState(acme.admin, acme.id, acme.state(t, 2, srv.URL, nil))
	if err := a.Step(ctx); err != nil || len(a.Held.Lists) != 2 || a.Held.Serial != 2 {
		t.Fatalf("a list and a state: %v, %d lists, serial %d", err, len(a.Held.Lists), a.Held.Serial)
	}

	// What was taken is kept, and checked again when loaded
	b, err := Load(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Held.Lists) != 2 || b.Held.Serial != 2 || b.Chain().Current().Sequence != 2 {
		t.Fatalf("loaded again: %d lists, serial %d", len(b.Held.Lists), b.Held.Serial)
	}
}

// What doesn't check is refused, and what was held is kept.
func TestRefuses(t *testing.T) {
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	stranger, _ := softkey.New(verify.ES256)
	globex := newCompany(t, srv, "Globex")
	good := acme.state(t, 3, srv.URL, nil)
	if err := a.take(&client.News{State: &good}); err != nil || a.Held.Serial != 3 {
		t.Fatalf("a good state: %v", err)
	}
	for name, n := range map[string]*client.News{
		"a state signed by a key not in the admin list": {State: ptr(acme.state(t, 4, srv.URL, stranger))},
		"a state naming another server":                 {State: ptr(acme.state(t, 4, "https://wm.example.com", nil))},
		"a state not newer than the one held":           {State: ptr(acme.state(t, 3, srv.URL, nil))},
		"an older state":                                {State: ptr(acme.state(t, 2, srv.URL, nil))},
		"another company's state":                       {State: ptr(globex.state(t, 9, srv.URL, nil))},
		"another company's admin list":                  {Lists: globex.lists},
		"the first admin list again":                    {Lists: acme.lists[:1]},
	} {
		err := a.take(n)
		if !errors.Is(err, ErrRefused) || a.Held.Serial != 3 || len(a.Held.Lists) != 1 {
			t.Errorf("%s: %v (serial %d, %d lists)", name, err, a.Held.Serial, len(a.Held.Lists))
		}
	}
	// A good state with a list that doesn't check: the state is still taken
	next := acme.state(t, 5, srv.URL, nil)
	if err := a.take(&client.News{Lists: globex.lists, State: &next}); !errors.Is(err, ErrRefused) || a.Held.Serial != 5 {
		t.Fatalf("a bad list with a good state: %v, serial %d", err, a.Held.Serial)
	}
	b, err := Load(a.Dir, a.Client.Key)
	if err != nil || b.Held.Serial != 5 {
		t.Fatalf("loaded after the refusals: %v", err)
	}

	// A folder changed by hand is refused when loaded
	raw, _ := os.ReadFile(filepath.Join(a.Dir, HeldFile))
	os.WriteFile(filepath.Join(a.Dir, HeldFile), []byte(strings.Replace(string(raw), `"serial":5`, `"serial":6`, 1)), 0o600)
	if _, err := Load(a.Dir, a.Client.Key); err == nil {
		t.Fatal("a serial changed by hand")
	}
}

func ptr[T any](v T) *T { return &v }

// A computer removed on the company's page can't ask for anything; Run waits after it, and ends with its context.
func TestRemoved(t *testing.T) {
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	srv.RemoveComputer(acme.admin, acme.id, a.Identity.Computer)
	if err := a.Step(context.Background()); client.Status(err) != http.StatusUnauthorized {
		t.Fatalf("a removed computer's poll: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if err := a.Run(ctx); err != nil || time.Since(start) > 3*time.Second {
		t.Fatalf("Run: %v after %v", err, time.Since(start))
	}
}

// A computer whose clock is off is told so.
func TestClockOff(t *testing.T) {
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Client.Now = func() time.Time { return time.Now().Add(-time.Hour) }
	err := a.Step(context.Background())
	var ce *client.Error
	if !errors.As(err, &ce) || ce.Status != http.StatusUnauthorized || ce.ClockOff > -59*time.Minute || ce.ClockOff < -61*time.Minute {
		t.Fatalf("a clock an hour behind: %v", err)
	}
	if !strings.Contains(err.Error(), "clock is -1h0m0s off") {
		t.Errorf("the message: %v", err)
	}
}
