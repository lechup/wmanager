package sso

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/lechup/wmanager/server/internal/store"
)

// SAML connections (v1.3, requirement 20b; docs/v1.3.md "20 SSO for the panel", trial 40; decided 2026-12-13): the
// identity provider's metadata as its administrators pasted it, or read from its address when the connection is saved
// or they ask ("Read the metadata again"), never by itself, so nobody changes its keys unseen. Each connection has a
// key of the panel's own (RSA), made when it is first saved as SAML's: it signs the requests (Keycloak wants them
// signed when its client is made from the panel's metadata) and decrypts the assertions encrypted to it.

// Kinds of a connection.
const (
	KindOIDC = "oidc"
	KindSAML = "saml"
)

// MaxMetadata is the most an identity provider's metadata may be, pasted or read.
const MaxMetadata = 1 << 20

// SAMLACSPath is the panel's assertion consumer service, every SAML connection's (the sign-in under way names its
// connection).
const SAMLACSPath = "/signin/saml/acs"

// SAMLMetadataPath is the address of a SAML connection's metadata of the panel (also its entity id, with the panel's
// public address before it).
func SAMLMetadataPath(connectionID string) string {
	return "/signin/saml/" + connectionID + "/metadata"
}

// samlKeyBits is the size of a connection's key: RSA, as XML encryption's key transport wants.
const samlKeyBits = 2048

// idp is what the panel takes from an identity provider's metadata.
type idp struct {
	entityID string
	ssoURL   string // its single sign-on service, HTTP-Redirect binding
	certs    []*x509.Certificate
	desc     *saml.EntityDescriptor
}

// parseIdP reads an identity provider's metadata: an EntityDescriptor (or the one of an EntitiesDescriptor) with an
// IDPSSODescriptor, its entity id, a single sign-on service with the HTTP-Redirect binding at an https:// address, and
// a signing certificate (under a KeyDescriptor for signing, or for no use named) not past its time. Its errors say
// what is missing, in English (shown to the administrators as they are).
func parseIdP(raw []byte, now time.Time) (*idp, error) {
	if len(raw) == 0 {
		return nil, errors.New("no metadata")
	}
	if len(raw) > MaxMetadata {
		return nil, errors.New("the metadata is over 1 MB")
	}
	// UTF-8 text, as the database keeps it (encoding/xml lets a comment carry anything)
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("the metadata isn't UTF-8 text")
	}
	var root struct{ XMLName xml.Name }
	if err := xml.Unmarshal(raw, &root); err != nil {
		return nil, errors.New("the metadata isn't XML")
	}
	var ds []saml.EntityDescriptor
	switch root.XMLName.Local {
	case "EntityDescriptor":
		var d saml.EntityDescriptor
		if err := xml.Unmarshal(raw, &d); err != nil {
			return nil, errors.New("the metadata isn't SAML's")
		}
		ds = append(ds, d)
	case "EntitiesDescriptor":
		var es saml.EntitiesDescriptor
		if err := xml.Unmarshal(raw, &es); err != nil {
			return nil, errors.New("the metadata isn't SAML's")
		}
		ds = es.EntityDescriptors
	default:
		return nil, errors.New("the metadata isn't SAML's")
	}
	var found []saml.EntityDescriptor
	for _, d := range ds {
		if len(d.IDPSSODescriptors) > 0 {
			found = append(found, d)
		}
	}
	if len(found) != 1 {
		return nil, errors.New("the metadata names no identity provider, or several")
	}
	d := found[0]
	out := &idp{entityID: strings.TrimSpace(d.EntityID), desc: &d}
	if !printable(out.entityID, 500) {
		return nil, errors.New("the metadata's entityID is missing or too long")
	}
	var expired bool
	for _, sd := range d.IDPSSODescriptors {
		for _, s := range sd.SingleSignOnServices {
			if s.Binding == saml.HTTPRedirectBinding && httpsURL(s.Location) && out.ssoURL == "" {
				out.ssoURL = s.Location
			}
		}
		for _, k := range sd.KeyDescriptors {
			if k.Use != "" && k.Use != "signing" {
				continue
			}
			for _, c := range k.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Data), ""))
				if err != nil {
					return nil, errors.New("a signing certificate of the metadata isn't base64")
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return nil, errors.New("a signing certificate of the metadata can't be read")
				}
				if now.After(cert.NotAfter) {
					expired = true
					continue
				}
				out.certs = append(out.certs, cert)
			}
		}
	}
	if out.ssoURL == "" {
		return nil, errors.New("the metadata has no single sign-on service with the HTTP-Redirect binding at an https:// address")
	}
	if len(out.certs) == 0 {
		if expired {
			return nil, errors.New("the metadata's signing certificates are past their time")
		}
		return nil, errors.New("the metadata has no signing certificate")
	}
	return out, nil
}

// metadataHash is the SHA-256 of metadata, hexadecimal: what the audit log says of it.
func metadataHash(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// fetchMetadata reads an identity provider's metadata from its https:// address through the client (the webhooks':
// public addresses only, unless the server allows private ones), MaxMetadata at most, in 15 seconds. Its errors say
// no more than the answer's status.
func fetchMetadata(ctx context.Context, client *http.Client, address string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("the address isn't one")
	}
	req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")
	resp, err := Limited(client).Do(req)
	if err != nil {
		if errors.Is(err, ErrTooLong) {
			return nil, ErrTooLong
		}
		return nil, errors.New("the address can't be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the address answered %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxMetadata+1))
	if errors.Is(err, ErrTooLong) || len(raw) > MaxMetadata {
		return nil, errors.New("the metadata is over 1 MB")
	}
	if err != nil {
		return nil, errors.New("the address's answer broke off")
	}
	return raw, nil
}

// checkMetadataURL checks the address of a provider's metadata: https:// (as written: the database checks it so), a
// host, no user, 500 characters at most.
func checkMetadataURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && strings.HasPrefix(s, "https://") && u.Host != "" && u.User == nil && u.Fragment == "" && len(s) <= 500
}

// newSAMLKey makes a connection's key and its self-signed certificate (10 years: the providers that check it don't
// make the administrators renew it), as kept: PKCS #8 and DER.
func newSAMLKey(now time.Time) (keyDER, certDER []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, samlKeyBits)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "wmanager SAML"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	if certDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key); err != nil {
		return nil, nil, err
	}
	keyDER, err = x509.MarshalPKCS8PrivateKey(key)
	return keyDER, certDER, err
}

// samlKeyPair is a connection's key and certificate as kept (PKCS #8, DER).
type samlKeyPair struct{ key, cert []byte }

// ensureSAMLKey keeps a connection's key when it has none (the first save as SAML's): the one made before the
// transaction (made in it, if none was), not to make it while the transaction holds its locks; a key kept stays.
func ensureSAMLKey(ctx context.Context, tx pgx.Tx, connectionID string, made *samlKeyPair, now time.Time) error {
	var has bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sso_saml_keys WHERE connection_id = $1)`, connectionID).Scan(&has); err != nil || has {
		return err
	}
	if made == nil {
		key, cert, err := newSAMLKey(now)
		if err != nil {
			return err
		}
		made = &samlKeyPair{key, cert}
	}
	_, err := tx.Exec(ctx, `INSERT INTO sso_saml_keys (connection_id, key, cert, made_at) VALUES ($1, $2, $3, $4)`, connectionID, made.key, made.cert, now)
	return err
}

// samlKey reads a connection's key.
func samlKey(ctx context.Context, tx pgx.Tx, connectionID string) (*rsa.PrivateKey, *x509.Certificate, error) {
	var keyDER, certDER []byte
	if err := tx.QueryRow(ctx, `SELECT key, cert FROM sso_saml_keys WHERE connection_id = $1`, connectionID).Scan(&keyDER, &certDER); err != nil {
		return nil, nil, err
	}
	return parseSAMLKey(keyDER, certDER)
}

// parseSAMLKey reads a connection's key and certificate as kept.
func parseSAMLKey(keyDER, certDER []byte) (*rsa.PrivateKey, *x509.Certificate, error) {
	k, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, nil, err
	}
	key, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("sso: a SAML key isn't RSA's")
	}
	cert, err := x509.ParseCertificate(certDER)
	return key, cert, err
}

// serviceProvider is the panel as a SAML connection's service provider, base its public address: its entity id the
// address of its metadata, its requests signed (RSA-SHA256) with the connection's key, which decrypts too.
func serviceProvider(connectionID, base string, key *rsa.PrivateKey, cert *x509.Certificate) (*saml.ServiceProvider, error) {
	base = strings.TrimSuffix(base, "/")
	md, err := url.Parse(base + SAMLMetadataPath(connectionID))
	if err != nil {
		return nil, err
	}
	acs, err := url.Parse(base + SAMLACSPath)
	if err != nil {
		return nil, err
	}
	return &saml.ServiceProvider{EntityID: md.String(), Key: key, Certificate: cert, MetadataURL: *md, AcsURL: *acs,
		SignatureMethod: dsig.RSASHA256SignatureMethod, MetadataOmitValidUntil: true,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding}, AuthnNameIDFormat: saml.UnspecifiedNameIDFormat,
		// The NameID's format the provider's (never transient: Finish refuses it), named: Keycloak refuses a request without
		SendUnspecifiedNameIDFormat: true}, nil
}

// SAMLMetadata is a SAML connection's metadata of the panel, base its public address: what its administrators give
// the identity provider (its entity id, its assertion consumer service, its certificate for signing and encryption;
// the private key not read). ErrNone when there is no such SAML connection.
func SAMLMetadata(ctx context.Context, s *store.Store, connectionID, base string) ([]byte, error) {
	var certDER []byte
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT k.cert FROM sso_connections c JOIN sso_saml_keys k ON k.connection_id = c.id
		                         WHERE c.id::text = $1 AND c.kind = 'saml'`, connectionID).Scan(&certDER)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNone
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	sp, err := serviceProvider(connectionID, base, nil, cert)
	if err != nil {
		return nil, err
	}
	out, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), bytes.TrimSpace(out)...), nil
}
