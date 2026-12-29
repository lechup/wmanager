package enroll

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/agent/internal/console"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/certtag"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

type memKey struct{ k *ecdsa.PrivateKey }

func (m *memKey) Public() *ecdsa.PublicKey            { return &m.k.PublicKey }
func (m *memKey) SignDigest(d []byte) ([]byte, error) { return ecdsa.SignASN1(rand.Reader, m.k, d) }

func newKey() *memKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &memKey{k}
}

// company makes a company with its first admin list (Anna's, a name with a character shown as its code)
// and returns its server id, an administrator's account and the fingerprint.
func company(t *testing.T, srv *servertest.Server, name string) (string, string, string) {
	t.Helper()
	id := srv.Company(name)
	admin := srv.Person(strings.ToLower(name)+"@example.com", id, "admin")
	k, _ := softkey.New(verify.ES256)
	nonce := make([]byte, 16)
	rand.Read(nonce)
	raw, err := verify.Marshal(verify.Admins{Format: verify.Format, Type: verify.TypeAdmins,
		SignedAt: srv.Now().Truncate(time.Second), Nonce: hex.EncodeToString(nonce), Sequence: 1,
		Administrators: []verify.Administrator{{Name: "Anna \u0141ukasik", Keys: []verify.Key{k.ListKey()}}}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := k.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv.AppendList(admin, id, s)
	return id, admin, verify.Fingerprint(s.Hash())
}

func run(t *testing.T, srv *servertest.Server, dir, input string, s Setup) (*agent.Identity, string, error) {
	t.Helper()
	var out strings.Builder
	s.Console = &console.Console{In: bufio.NewReader(strings.NewReader(input)), Out: &out, Lang: "en"}
	s.Dir, s.Transport = dir, srv.Client.Transport
	if s.Key == nil {
		s.Key = newKey()
	}
	if s.KeyNote == "" {
		s.KeyNote, s.KeyArg = "key.tpm", "TPM 2.0"
	}
	id, err := Run(context.Background(), s)
	return id, out.String(), err
}

func TestEnroll(t *testing.T) {
	srv := servertest.New(t)
	acme, admin, fp := company(t, srv, "Acme")
	_, _, otherFP := company(t, srv, "Globex")
	token := srv.EnrollmentToken(admin, acme, 5)

	// Everything asked, with wrong answers first: an address, a token, the other company's fingerprint, a name
	input := strings.Join([]string{"http://wm.example.com", srv.URL, "WRONG-TOKEN", token, otherFP, fp, "bad\tname", ""}, "\n") + "\n"
	dir := t.TempDir()
	id, out, err := run(t, srv, dir, input, Setup{Name: "OFFICE-03"})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// The end shows the computer's whole fingerprint (128 bits of its id, as wmanager-sign asks for it), not 8 characters
	if b, _ := hex.DecodeString(id.Computer); id.Name != "OFFICE-03" || len(b) != 32 ||
		!strings.Contains(out, "The computer's fingerprint is "+verify.Fingerprint([32]byte(b))+":") {
		t.Fatalf("the end: %+v\n%s", id, out)
	}
	if fp := fingerprint(id.Computer); len(fp) != 39 || !strings.HasPrefix(fp, strings.ToUpper(id.Computer[:4])+"-") ||
		strings.Contains(out, "begins with "+id.Computer[:8]) || fingerprint("abc") != "?" {
		t.Errorf("the fingerprint shown: %q of %s", fp, id.Computer)
	}
	for _, want := range []string{"That is not a server's address", "doesn't take this token", "The fingerprint doesn't match",
		"says the token is for the company Acme", "Anna <U+0141>ukasik", "A computer's name has", "made in its TPM (TPM 2.0)"} {
		if !strings.Contains(out, want) {
			t.Errorf("not said: %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "‮") {
		t.Error("a character that reorders the line was shown as it is")
	}
	if _, err := agent.Load(dir, nil); err == nil {
		t.Fatal("loaded without the key")
	}

	// Given the server and the token (a tagged installer), a name typed; the fingerprint wrong three times: nothing
	_, out, err = run(t, srv, t.TempDir(), strings.Repeat(otherFP+"\n", 3), Setup{Server: srv.URL, Token: token})
	if !errors.Is(err, ErrAborted) || !strings.Contains(out, "Nothing has been enrolled") {
		t.Fatalf("three wrong fingerprints: %v\n%s", err, out)
	}
	// The key in software: said so, without a stray argument
	other := srv.EnrollmentToken(admin, acme, 1)
	_, out, err = run(t, srv, t.TempDir(), fp+"\nOFFICE-05\n", Setup{Server: srv.URL, Token: other, KeyNote: "key.software"})
	if err != nil || !strings.Contains(out, "kept by Windows in software") || strings.Contains(out, "%!") {
		t.Fatalf("a key in software: %v\n%s", err, out)
	}
	// The input ending: no answer
	if _, _, err := run(t, srv, t.TempDir(), "", Setup{}); !errors.Is(err, console.ErrNoAnswer) {
		t.Fatalf("no input: %v", err)
	}
	// Enrolled already in that folder
	_, out, err = run(t, srv, dir, fp+"\nOFFICE-04\n", Setup{Server: srv.URL, Token: token})
	if !errors.Is(err, agent.ErrEnrolled) || !strings.Contains(out, "enrolled already") {
		t.Fatalf("enrolled twice: %v\n%s", err, out)
	}
}

// A tagged installer: the server, the token and the chain from its tag; only the fingerprint and the name asked.
func TestEnrollTagged(t *testing.T) {
	srv := servertest.New(t)
	acme, admin, fp := company(t, srv, "Acme")
	_, _, otherFP := company(t, srv, "Globex")
	token := srv.EnrollmentToken(admin, acme, 1)
	lists := srv.Lists(acme)
	tag := &agentproto.Tag{Format: 1, Type: agentproto.TagType, Server: srv.URL, Token: token, Company: acme, Name: "Acme", Lists: lists}
	id, out, err := run(t, srv, t.TempDir(), otherFP+"\n"+fp+"\n\n", Setup{Name: "OFFICE-03", Tag: tag})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if id.ServerCompany != acme || strings.Contains(out, "The server's address") || strings.Contains(out, "The enrollment token") ||
		strings.Contains(out, "an enrollment token from") || !strings.Contains(out, "which this installer names") ||
		!strings.Contains(out, "This installer is for the company Acme") || !strings.Contains(out, "The fingerprint doesn't match") {
		t.Fatalf("a tagged enrollment: %+v\n%s", id, out)
	}
	// -server naming another than the tag's
	if _, out, err := run(t, srv, t.TempDir(), "", Setup{Server: "https://wm.example.org", Tag: tag}); !errors.Is(err, ErrAborted) ||
		!strings.Contains(out, "The installer is for the server") {
		t.Fatalf("another server than the tag's: %v\n%s", err, out)
	}
}

// The program's own file: a signed one with a tag gives it; one built and not signed (from source) has none.
func TestReadTag(t *testing.T) {
	pe, err := certtag.TestPE(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tag, err := ReadTag(pe); err != nil || tag != nil {
		t.Fatalf("signed, untagged: %v %v", tag, err)
	}
	raw, _ := json.Marshal(agentproto.Tag{Format: 1, Type: agentproto.TagType, Server: "https://wm.example.com",
		Token: "AAAAA", Company: "11111111-1111-4111-8111-111111111111", Name: "Acme", Lists: []verify.Signed{{Statement: []byte("{}")}}})
	tagged, _ := certtag.Set(pe, raw)
	if tag, err := ReadTag(tagged); err != nil || tag == nil || tag.Server != "https://wm.example.com" {
		t.Fatalf("tagged: %v %v", tag, err)
	}
	bad, _ := certtag.Set(pe, []byte(`{"format":2}`))
	if _, err := ReadTag(bad); err == nil {
		t.Fatal("a tag that isn't one")
	}
	// Not signed at all: the data directory's signature entry empty, no table (TestPE's PE32+ layout)
	unsigned := append([]byte{}, pe[:64+4+20+240]...)
	binary.LittleEndian.PutUint64(unsigned[64+4+20+112+8*4:], 0)
	if tag, err := ReadTag(unsigned); err != nil || tag != nil {
		t.Fatalf("a program not signed: %v %v", tag, err)
	}
}
