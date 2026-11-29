package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/certtag"
	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/verify"
)

// MaxInstaller is the largest installer checked.
const MaxInstaller = 256 << 20

// checkInstaller checks an installer before it goes on a USB drive or to a computer (docs/architecture.md,
// "Enrolling a computer"): its Authenticode signature, by the release's certificate (the one the company's state
// names, or the one given: the release's release-certificate.cer, before a state names one), and its tag: this
// server, this company, and an admin chain that starts with the company's fingerprint and doesn't leave the chain
// held here. A hacked server can make an installer of its own; the agent checks the chain against the fingerprint
// typed at the computer, but not who made the program: this does.
func (a *App) checkInstaller(ctx context.Context, which, path, release string) error {
	s, err := a.connected()
	if err != nil {
		return err
	}
	c, h, ch, err := a.held(ctx, s, which)
	if err != nil {
		return err
	}
	pe, err := readLimited(path, MaxInstaller)
	if err != nil {
		return err
	}
	cert, err := certtag.Signer(pe)
	if err != nil {
		return a.fail("installer.badsig", show.Visible(path), err.Error())
	}
	got := sha256.Sum256(cert.Raw)
	gotHex := hex.EncodeToString(got[:])
	who := show.Visible(cert.Subject.String())

	// The release's certificate: the one the company's state names (what its computers accept), else the one given
	b, err := a.loadState(ctx, s, c, h, ch)
	if err != nil {
		return err
	}
	want, from := "", ""
	if b.st != nil && !b.foreign {
		want, from = b.st.Release, a.t("installer.fromstate", b.st.Serial, b.st.Admins)
	}
	if release != "" {
		given, err := certificateHash(release)
		if err != nil {
			return err
		}
		if want != "" && given != want {
			// A file given (perhaps as a hacked panel says) doesn't override what the state names
			return a.fail("installer.givenother", show.Visible(release), given, want, from)
		}
		if want == "" {
			want, from = given, show.Visible(release)
		}
	}
	switch {
	case want == "" && b.foreign:
		return a.fail("installer.foreignstate", who, gotHex, show.Visible(h.Name), show.Visible(b.foreignBy))
	case want == "":
		return a.fail("installer.norelease", who, gotHex, show.Visible(h.Name))
	}
	if gotHex != want {
		return a.fail("installer.othercert", who, gotHex, want, from)
	}

	raw, ok, err := certtag.Get(pe)
	if err != nil {
		return a.fail("installer.badtag", err.Error())
	}
	if !ok {
		a.say("installer.untagged", who, gotHex, from)
		return nil
	}
	tag, err := agentproto.ParseTag(raw)
	if err != nil {
		return a.fail("installer.badtag", err.Error())
	}
	if tag.Server != s.client.Server {
		return a.fail("installer.otherserver", show.Visible(tag.Server), show.Visible(s.client.Server))
	}
	if tag.Company != c.ID {
		return a.fail("installer.othercompany", show.Visible(tag.Name), show.Visible(h.Name))
	}
	fp := verify.Fingerprint(ch.Company)
	if _, err := verify.VerifyChain(fp, tag.Lists); err != nil {
		return a.fail("installer.badchain", fp, err.Error())
	}
	// No older chain than the one held here: one stopping before a later list would bring back the keys it removed
	// (a leaked key's), for a computer that a hacked server never gives the later list
	if len(tag.Lists) < len(ch.Signed) {
		return a.fail("installer.oldchain", len(tag.Lists), len(ch.Signed))
	}
	// Nor a fork: the tag's is the same, or longer
	n := min(len(tag.Lists), len(ch.Signed))
	if !slices.EqualFunc(tag.Lists[:n], ch.Signed[:n], func(x, y verify.Signed) bool { return x.Hash() == y.Hash() }) {
		return a.fail("installer.badchain", fp, "it leaves the chain held here")
	}
	if len(tag.Lists) > len(ch.Signed) {
		longer := &verify.Chain{Company: ch.Company, Lists: slices.Clone(ch.Lists), Signed: slices.Clone(ch.Signed)}
		if err := longer.Update(tag.Lists); err != nil {
			return a.fail("installer.badchain", fp, err.Error())
		}
	}
	a.say("installer.ok", who, gotHex, from, show.Visible(h.Name), show.Visible(tag.Server), fp, len(tag.Lists))
	return nil
}

// certificateHash is the SHA-256 of a certificate file's DER (DER, or PEM).
func certificateHash(path string) (string, error) {
	b, err := readLimited(path, 1<<20)
	if err != nil {
		return "", err
	}
	if p, _ := pem.Decode(b); p != nil && p.Type == "CERTIFICATE" {
		b = p.Bytes
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return b, nil
}
