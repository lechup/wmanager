package sso

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/lechup/wmanager/server/internal/sso/ssotest"
)

// An identity provider's metadata: its entity id, single sign-on service (HTTP-Redirect, https://) and signing
// certificates taken, in an EntityDescriptor or the one IdP of an EntitiesDescriptor; what is missing or wrong is
// refused, saying what.
func TestParseIdP(t *testing.T) {
	p := ssotest.NewSAML(t)
	now := time.Now()
	raw := p.Metadata(t)
	d, err := parseIdP(raw, now)
	if err != nil || d.entityID != p.EntityID || d.ssoURL != p.Server.URL+"/saml/sso" || len(d.certs) != 1 {
		t.Fatalf("the metadata: %+v %v", d, err)
	}
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(raw, &ed); err != nil {
		t.Fatal(err)
	}
	marshal := func(v any) []byte {
		out, err := xml.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// The one IdP of an EntitiesDescriptor, an SP's beside it
	sp := saml.EntityDescriptor{EntityID: "https://sp.example.com", SPSSODescriptors: []saml.SPSSODescriptor{{}}}
	if d, err := parseIdP(marshal(saml.EntitiesDescriptor{EntityDescriptors: []saml.EntityDescriptor{sp, ed}}), now); err != nil || d.entityID != p.EntityID {
		t.Fatalf("an EntitiesDescriptor: %+v %v", d, err)
	}
	// A new certificate beside an old one past its time: the new one taken
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	old := ssotest.SelfSigned(t, key, now.AddDate(-2, 0, 0), now.AddDate(-1, 0, 0))
	withOld := ed
	withOld.IDPSSODescriptors = []saml.IDPSSODescriptor{ed.IDPSSODescriptors[0]}
	withOld.IDPSSODescriptors[0].KeyDescriptors = append([]saml.KeyDescriptor{{Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
		X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(old.Raw)}}}}}},
		ed.IDPSSODescriptors[0].KeyDescriptors...)
	if d, err := parseIdP(marshal(withOld), now); err != nil || len(d.certs) != 1 {
		t.Fatalf("an old certificate beside: %+v %v", d, err)
	}

	for name, c := range map[string]struct {
		raw  func() []byte
		want string
	}{
		"empty":    {func() []byte { return nil }, "no metadata"},
		"a nul":    {func() []byte { return []byte(strings.Replace(string(raw), "?>", "?><!-- \x00 -->", 1)) }, "UTF-8 text"},
		"not utf8": {func() []byte { return []byte(strings.Replace(string(raw), "?>", "?><!-- \xff -->", 1)) }, "UTF-8 text"},
		"huge":     {func() []byte { return append(raw, bytes.Repeat([]byte(" "), MaxMetadata)...) }, "over 1 MB"},
		"not xml":  {func() []byte { return []byte("{}") }, "isn't XML"},
		"not saml": {func() []byte { return []byte("<html/>") }, "isn't SAML's"},
		"two idps": {func() []byte {
			two := ed
			two.EntityID = "https://other.example.com"
			return marshal(saml.EntitiesDescriptor{EntityDescriptors: []saml.EntityDescriptor{ed, two}})
		}, "or several"},
		"an sp only": {func() []byte { return marshal(sp) }, "no identity provider"},
		"no entity id": {func() []byte {
			e := ed
			e.EntityID = strings.Repeat("x", 501)
			return marshal(e)
		}, "entityID"},
		"post only": {func() []byte {
			e := ed
			e.IDPSSODescriptors = []saml.IDPSSODescriptor{ed.IDPSSODescriptors[0]}
			e.IDPSSODescriptors[0].SingleSignOnServices = []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: p.Server.URL + "/saml/sso"}}
			return marshal(e)
		}, "HTTP-Redirect"},
		"plain http": {func() []byte {
			e := ed
			e.IDPSSODescriptors = []saml.IDPSSODescriptor{ed.IDPSSODescriptors[0]}
			e.IDPSSODescriptors[0].SingleSignOnServices = []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "http://idp.example.com/sso"}}
			return marshal(e)
		}, "HTTP-Redirect"},
		"encryption only": {func() []byte {
			e := ed
			e.IDPSSODescriptors = []saml.IDPSSODescriptor{ed.IDPSSODescriptors[0]}
			e.IDPSSODescriptors[0].KeyDescriptors = []saml.KeyDescriptor{ed.IDPSSODescriptors[0].KeyDescriptors[1]}
			return marshal(e)
		}, "no signing certificate"},
		"expired": {func() []byte {
			e := withOld
			e.IDPSSODescriptors = []saml.IDPSSODescriptor{withOld.IDPSSODescriptors[0]}
			e.IDPSSODescriptors[0].KeyDescriptors = withOld.IDPSSODescriptors[0].KeyDescriptors[:1]
			return marshal(e)
		}, "past their time"},
		"bad base64": {func() []byte {
			e := ed
			e.IDPSSODescriptors = []saml.IDPSSODescriptor{ed.IDPSSODescriptors[0]}
			e.IDPSSODescriptors[0].KeyDescriptors = []saml.KeyDescriptor{{KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
				X509Certificates: []saml.X509Certificate{{Data: "!!"}}}}}}
			return marshal(e)
		}, "isn't base64"},
		"not a certificate": {func() []byte {
			e := ed
			e.IDPSSODescriptors = []saml.IDPSSODescriptor{ed.IDPSSODescriptors[0]}
			e.IDPSSODescriptors[0].KeyDescriptors = []saml.KeyDescriptor{{KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
				X509Certificates: []saml.X509Certificate{{Data: "AAAA"}}}}}}
			return marshal(e)
		}, "can't be read"},
	} {
		if _, err := parseIdP(c.raw(), now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The metadata's address: https://, a host, no user or fragment
	for s, want := range map[string]bool{"https://idp.example.com/md": true, "http://idp.example.com/md": false, "HTTPS://idp.example.com/md": false, "https:///md": false,
		"https://u:p@idp.example.com/md": false, "https://idp.example.com/md#x": false, "https://idp.example.com/" + strings.Repeat("x", 500): false} {
		if checkMetadataURL(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}

// The panel as a service provider: its entity id the address of its metadata, its requests signed, its keys for
// signing and for encryption in its metadata.
func TestServiceProvider(t *testing.T) {
	now := time.Now()
	keyDER, certDER, err := newSAMLKey(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(keyDER) == 0 || len(certDER) == 0 {
		t.Fatal("no key")
	}
	k, c, err := parseSAMLKey(keyDER, certDER)
	if err != nil || k.N.BitLen() != samlKeyBits || c.NotAfter.Before(now.AddDate(9, 11, 0)) {
		t.Fatalf("the key: %v", err)
	}
	sp, err := serviceProvider("c1", "https://wm.example.com/", k, c)
	if err != nil {
		t.Fatal(err)
	}
	md := sp.Metadata()
	if md.EntityID != "https://wm.example.com/signin/saml/c1/metadata" || len(md.SPSSODescriptors) != 1 {
		t.Fatalf("the metadata: %+v", md)
	}
	d := md.SPSSODescriptors[0]
	if d.AuthnRequestsSigned == nil || !*d.AuthnRequestsSigned || len(d.AssertionConsumerServices) != 1 ||
		d.AssertionConsumerServices[0].Location != "https://wm.example.com/signin/saml/acs" || d.AssertionConsumerServices[0].Binding != saml.HTTPPostBinding {
		t.Fatalf("the descriptor: %+v", d)
	}
	uses := map[string]bool{}
	for _, k := range d.KeyDescriptors {
		uses[k.Use] = true
	}
	if !uses["signing"] || !uses["encryption"] {
		t.Fatalf("the keys: %v", uses)
	}
}
