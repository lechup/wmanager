package ssotest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/xml"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/crewjam/saml"
)

// SAML is a SAML identity provider for tests of SSO (v1.3, requirement 20b): its metadata at /saml/metadata, its
// entity id that address, its single sign-on service /saml/sso.
type SAML struct {
	*httptest.Server
	EntityID, MetadataURL string

	mu    sync.Mutex
	idp   *saml.IdentityProvider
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
	p.idp, p.md = idp, append([]byte(xml.Header), out...)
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
