package ssotest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"
)

// SAML is a SAML identity provider for tests of SSO (v1.3, requirement 20b): its metadata at /saml/metadata, its
// entity id that address, its single sign-on service /saml/sso.
type SAML struct {
	*httptest.Server
	EntityID, MetadataURL string

	mu    sync.Mutex
	key   *rsa.PrivateKey
	cert  *x509.Certificate
	md    []byte // its metadata, the same until Rotate
	reads int
}

// NewSAML is a SAML identity provider with a key and a certificate of its own.
func NewSAML(t *testing.T) *SAML {
	t.Helper()
	p := &SAML{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /saml/metadata", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.reads++
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_, _ = w.Write(p.Metadata(t))
	})
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Server.Close)
	p.MetadataURL = p.Server.URL + "/saml/metadata"
	p.EntityID = p.MetadataURL
	p.Rotate(t)
	return p
}

// Rotate gives the provider a new key and certificate, as a provider changing its keys.
func (p *SAML) Rotate(t *testing.T) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := SelfSigned(t, key, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0))
	md, _ := url.Parse(p.MetadataURL)
	sso, _ := url.Parse(p.Server.URL + "/saml/sso")
	idp := &saml.IdentityProvider{Key: key, Certificate: cert, MetadataURL: *md, SSOURL: *sso,
		NameIDFormats: []saml.NameIDFormat{saml.EmailAddressNameIDFormat}}
	out, err := xml.MarshalIndent(idp.Metadata(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.key, p.cert, p.md = key, cert, append([]byte(xml.Header), out...)
}

// SAMLAnswer is a sign-in the provider gives: its session (NameID, its format, groups, e-mail, the
// AuthnContextClassRef, CreateTime the AuthnInstant), the provider's time, and the assertion's ID when it must be one
// (a provider answering with one assertion twice).
type SAMLAnswer struct {
	Session     saml.Session
	Now         time.Time
	AssertionID string
	// How the provider makes it: its response unsigned (only the assertion signed, as Google and Entra ID do by
	// default), the assertion encrypted with AES-CBC (Keycloak's), signed with SHA-1; a status other than Success
	// (the response unsigned then, as a provider refusing may send it)
	UnsignedResponse, CBC, SHA1 bool
	Status                      string
}

// Answer answers the panel's request, the address its sign-in sent the browser to: the panel's metadata trusted, the
// request checked (signed, as the provider wants it), the response made as the provider makes it (signed, its
// assertion encrypted to the panel's key). It returns the address the browser posts it to, and the form.
func (p *SAML) Answer(t *testing.T, authURL string, spMetadata []byte, a SAMLAnswer) (string, url.Values) {
	t.Helper()
	var md saml.EntityDescriptor
	if err := xml.Unmarshal(spMetadata, &md); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	key, cert := p.key, p.cert
	p.mu.Unlock()
	mdURL, _ := url.Parse(p.MetadataURL)
	ssoURL, _ := url.Parse(p.Server.URL + "/saml/sso")
	idp := &saml.IdentityProvider{Key: key, Certificate: cert, MetadataURL: *mdURL, SSOURL: *ssoURL, Clock: dsig.NewFakeClockAt(a.Now),
		ServiceProviderProvider: spProvider{md.EntityID: &md}, WantAuthnRequestsSigned: true, RejectSHA1Signatures: true}
	if a.SHA1 {
		idp.SignatureMethod = dsig.RSASHA1SignatureMethod
	}
	if a.CBC {
		enc := xmlenc.OAEP()
		enc.BlockCipher = xmlenc.AES128CBC
		idp.AssertionEncrypter = enc
	}
	req, err := saml.NewIdpAuthnRequest(idp, httptest.NewRequest(http.MethodGet, authURL, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("the panel's request: %v", err)
	}
	session := a.Session
	if session.CreateTime.IsZero() {
		session.CreateTime = a.Now
	}
	session.ExpireTime, session.ID, session.Index = a.Now.Add(time.Hour), "session", "1"
	if err := (maker{id: a.AssertionID}).MakeAssertion(req, &session); err != nil {
		t.Fatal(err)
	}
	form, err := req.PostBinding()
	if err != nil {
		t.Fatal(err)
	}
	response := form.SAMLResponse
	if a.UnsignedResponse || a.Status != "" {
		raw, err := base64.StdEncoding.DecodeString(response)
		if err != nil {
			t.Fatal(err)
		}
		doc := etree.NewDocument()
		if err := doc.ReadFromBytes(raw); err != nil {
			t.Fatal(err)
		}
		root := doc.Root()
		for _, el := range root.ChildElements() {
			switch {
			case el.Tag == "Signature":
				root.RemoveChild(el)
			case el.Tag == "Status" && a.Status != "":
				for _, code := range el.ChildElements() {
					if code.Tag == "StatusCode" {
						code.CreateAttr("Value", a.Status)
					}
				}
			}
		}
		if raw, err = doc.WriteToBytes(); err != nil {
			t.Fatal(err)
		}
		response = base64.StdEncoding.EncodeToString(raw)
	}
	return form.URL, url.Values{"SAMLResponse": {response}, "RelayState": {form.RelayState}}
}

// LastRequest is the panel's request in the address its sign-in sent the browser to: whether it asks for a fresh
// sign-in (ForceAuthn), and its NameIDPolicy's format.
func LastRequest(t *testing.T, authURL string) (forceAuthn bool, nameIDFormat string) {
	t.Helper()
	idp := &saml.IdentityProvider{}
	req, err := saml.NewIdpAuthnRequest(idp, httptest.NewRequest(http.MethodGet, authURL, nil))
	if err != nil {
		t.Fatal(err)
	}
	var r saml.AuthnRequest
	if err := xml.Unmarshal(req.RequestBuffer, &r); err != nil {
		t.Fatal(err)
	}
	if r.NameIDPolicy != nil && r.NameIDPolicy.Format != nil {
		nameIDFormat = *r.NameIDPolicy.Format
	}
	return r.ForceAuthn != nil && *r.ForceAuthn, nameIDFormat
}

// spProvider is the service providers the provider knows, by entity id.
type spProvider map[string]*saml.EntityDescriptor

func (m spProvider) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	if d, ok := m[id]; ok {
		return d, nil
	}
	return nil, os.ErrNotExist
}

// maker makes the assertion crewjam's way, its ID the one given.
type maker struct{ id string }

func (m maker) MakeAssertion(req *saml.IdpAuthnRequest, s *saml.Session) error {
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, s); err != nil {
		return err
	}
	if m.id != "" {
		req.Assertion.ID = m.id
	}
	return nil
}

// Metadata is the provider's metadata, as it serves it.
func (p *SAML) Metadata(t *testing.T) []byte {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.md
}

// Reads is how many times its metadata was read.
func (p *SAML) Reads() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reads
}

// SelfSigned is a self-signed certificate of the key, valid from notBefore to notAfter.
func SelfSigned(t *testing.T, key *rsa.PrivateKey, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "test IdP"},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
