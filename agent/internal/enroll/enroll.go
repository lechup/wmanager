// Package enroll is the enrollment at the computer (docs/architecture.md, "Enrolling a computer"): the person types
// the server's address and the token (a tagged installer will carry both, stage 3b), sees the company the server
// says the token is for, types the company's fingerprint, which the agent checks the company's admin chain against
// before anything is enrolled, then the computer's name. At the end it shows the computer's fingerprint (the first
// 128 bits of its id, in 8 groups of 4, as keys' fingerprints are shown), which an administrator types when the
// computer is added to the company's state.
package enroll

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/agent/internal/console"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/certtag"
	"github.com/lechup/wmanager/internal/serveraddr"
	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/verify"
)

// Tries is how many times a wrong answer is asked again before the enrollment ends.
const Tries = 3

// ErrAborted is an enrollment ended at the computer, or after too many wrong answers: nothing was enrolled.
var ErrAborted = errors.New("enroll: nothing was enrolled")

// Setup is what an enrollment needs.
type Setup struct {
	Console *console.Console
	Dir     string        // the agent's folder
	Key     client.Signer // the computer's key
	// KeyNote is what is said of the key before enrolling: "key.tpm" (with KeyArg, the TPM's kind) or "key.software".
	KeyNote, KeyArg string
	KeyStore        string // where the key is, kept in the identity
	Server          string // given (a flag), else asked
	Token           string // given, else asked
	// Tag is the installer's tag, when it has one: the server, the token and the company's chain come from it,
	// and only the fingerprint and the computer's name are asked.
	Tag  *agentproto.Tag
	Name string // the name offered: the computer's own
	// Transport is the HTTP transport (tests: one that trusts the test server); the client's own when nil.
	Transport http.RoundTripper
}

// Run enrolls the computer, asking what it isn't given.
func Run(ctx context.Context, s Setup) (*agent.Identity, error) {
	c := s.Console
	if s.Tag != nil {
		c.Say("enroll.introtagged")
	} else {
		c.Say("enroll.intro")
	}
	if s.Tag != nil {
		if s.Server != "" && s.Server != s.Tag.Server {
			c.Say("err.tagserver", show.Visible(s.Tag.Server))
			return nil, ErrAborted
		}
		s.Server, s.Token = s.Tag.Server, s.Tag.Token
	}
	cl, err := s.client()
	if err != nil {
		return nil, err
	}
	var token string
	var offer *agent.Offer
	if s.Tag != nil {
		token = s.Tag.Token
		offer = &agent.Offer{Company: &client.Company{ID: s.Tag.Company, Name: s.Tag.Name, Lists: s.Tag.Lists}}
	} else if token, offer, err = s.offer(ctx, cl); err != nil {
		return nil, err
	}
	if s.Tag != nil {
		c.Say("enroll.tagged", show.Visible(offer.Company.Name), show.Visible(cl.Server))
	} else {
		c.Say("enroll.company", show.Visible(cl.Server), show.Visible(offer.Company.Name))
	}
	chain, err := s.check(offer)
	if err != nil {
		return nil, err
	}
	c.Say("enroll.checked")
	for _, a := range chain.Current().Administrators {
		c.Line("  " + show.Visible(a.Name))
	}
	name, err := s.name()
	if err != nil {
		return nil, err
	}
	if s.KeyNote == "key.tpm" { // the only note that names something: the TPM's kind
		c.Say(s.KeyNote, s.KeyArg)
	} else {
		c.Say(s.KeyNote)
	}
	id, err := agent.Enroll(ctx, s.Dir, cl, offer, chain, token, name, s.KeyStore)
	switch {
	case err == nil:
	case errors.Is(err, agent.ErrEnrolled):
		c.Say("err.enrolled")
		return nil, err
	case client.Status(err) == http.StatusUnauthorized && s.Tag != nil:
		c.Say("err.tagtoken")
		return nil, err
	case client.Status(err) == http.StatusUnauthorized:
		c.Say("err.token")
		return nil, err
	case client.Status(err) == http.StatusConflict:
		c.Say("err.othercompany")
		return nil, err
	default:
		c.Say("err.enroll", show.Clip(err.Error(), 300))
		return nil, err
	}
	c.Say("enroll.done", show.Visible(id.Name), fingerprint(id.Computer))
	return id, nil
}

// fingerprint is a computer's id as the installer shows it at the end: its first 128 bits in 8 groups of 4
// (verify.Fingerprint), all of which wmanager-sign asks for when the computer is added to a signed state, so a
// server can't name a key of its own whose id merely starts alike. "?" for an id not as enrollment makes it.
func fingerprint(id string) string {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 32 {
		return "?"
	}
	return verify.Fingerprint([32]byte(b))
}

// client is a client of the server given, or asked until it is an address.
func (s Setup) client() (*client.Client, error) {
	server := s.Server
	for try := 0; ; try++ {
		if server == "" {
			a, err := s.Console.Ask("ask.server")
			if err != nil {
				return nil, err
			}
			server = a
		}
		cl, err := client.New(server, s.Key)
		if err == nil {
			if s.Transport != nil {
				cl.HTTP.Transport = s.Transport
			}
			return cl, nil
		}
		if !errors.Is(err, serveraddr.ErrBad) {
			return nil, err
		}
		s.Console.Say("err.server")
		if try+1 >= Tries {
			s.Console.Say("enroll.aborted")
			return nil, ErrAborted
		}
		server = ""
	}
}

// offer is what the token enrolls in, the token asked again while the server doesn't take it.
func (s Setup) offer(ctx context.Context, cl *client.Client) (string, *agent.Offer, error) {
	token := s.Token
	for try := 0; ; try++ {
		for token == "" {
			a, err := s.Console.Ask("ask.token")
			if err != nil {
				return "", nil, err
			}
			token = a
		}
		o, err := agent.Discover(ctx, cl, token)
		switch {
		case err == nil:
			return token, o, nil
		case client.Status(err) == http.StatusUnauthorized:
			s.Console.Say("err.token")
		case client.Status(err) == http.StatusTooManyRequests:
			s.Console.Say("err.toomany")
			return "", nil, err
		default:
			s.Console.Say("err.unreachable", show.Clip(err.Error(), 300))
			return "", nil, err
		}
		if try+1 >= Tries {
			s.Console.Say("enroll.aborted")
			return "", nil, ErrAborted
		}
		token = ""
	}
}

// check checks the company's chain against the fingerprint typed, asked again while it doesn't match.
func (s Setup) check(o *agent.Offer) (*verify.Chain, error) {
	for try := 0; ; try++ {
		fp, err := s.Console.Ask("ask.fingerprint")
		if err != nil {
			return nil, err
		}
		chain, err := o.Check(fp)
		if err == nil {
			return chain, nil
		}
		s.Console.Say("err.fingerprint")
		if try+1 >= Tries {
			s.Console.Say("enroll.aborted")
			return nil, ErrAborted
		}
	}
}

// name is the computer's name, the one offered when nothing is typed.
func (s Setup) name() (string, error) {
	for try := 0; ; try++ {
		offered := s.Name != "" && verify.CheckName("a computer's name", s.Name) == nil
		var name string
		var err error
		if offered {
			name, err = s.Console.Ask("ask.name.default", show.Visible(s.Name))
		} else {
			name, err = s.Console.Ask("ask.name")
		}
		if err != nil {
			return "", err
		}
		if name == "" && offered {
			name = s.Name
		}
		if verify.CheckName("a computer's name", name) == nil {
			return name, nil
		}
		s.Console.Say("err.name")
		if try+1 >= Tries {
			s.Console.Say("enroll.aborted")
			return "", ErrAborted
		}
	}
}

// ReadTag reads an installer's tag from its program's file: nil for an untagged one (the release's exe as it is, or
// a program built and not signed, as from source), an error for a tag that isn't one of wmanager's.
func ReadTag(pe []byte) (*agentproto.Tag, error) {
	raw, ok, err := certtag.Get(pe)
	if errors.Is(err, certtag.ErrUnsigned) {
		return nil, nil
	}
	if err != nil || !ok {
		return nil, err
	}
	return agentproto.ParseTag(raw)
}
