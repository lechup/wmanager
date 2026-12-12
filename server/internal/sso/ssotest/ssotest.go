// Package ssotest is an OIDC provider for tests of SSO's sign-in (v1.3, requirement 20a): its discovery, its keys,
// its token endpoint (PKCE and the client's secret checked), and the sign-in a test makes it give (Authorize).
package ssotest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Provider is an OIDC provider: its issuer the server's address and /oidc.
type Provider struct {
	*httptest.Server
	Issuer, ClientID, Secret string
	// Now is the provider's clock (the panel's test clock, when the test has one)
	Now func() time.Time

	key   *rsa.PrivateKey
	mu    sync.Mutex
	codes map[string]flow
	// LastAuth is the last authorization request's parameters
	LastAuth url.Values
}

type flow struct {
	nonce, challenge, redirect string
	claims                     map[string]any
}

// New is a provider for the client and its secret.
func New(t *testing.T, clientID, secret string) *Provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &Provider{ClientID: clientID, Secret: secret, Now: time.Now, key: key, codes: map[string]flow{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /oidc/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{"issuer": p.Issuer, "authorization_endpoint": p.Issuer + "/auth",
			"token_endpoint": p.Issuer + "/token", "jwks_uri": p.Issuer + "/certs", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("GET /oidc/certs", func(w http.ResponseWriter, r *http.Request) {
		_ = json.MarshalWrite(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /oidc/token", p.token)
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Server.Close)
	p.Issuer = p.Server.URL + "/oidc"
	return p
}

// Authorize is the provider's answer to an authorization request (the panel's sign-in sent the browser there), after
// a sign-in with these claims (sub, email, groups, amr...; iss, aud, iat, exp, auth_time and the nonce filled unless
// given): the callback's address, with the code and the state.
func (p *Provider) Authorize(t *testing.T, authURL string, claims map[string]any) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("client_id") != p.ClientID || q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
		t.Fatalf("the authorization request: %v", q)
	}
	b := make([]byte, 16)
	rand.Read(b)
	code := hex.EncodeToString(b)
	p.mu.Lock()
	p.LastAuth = q
	p.codes[code] = flow{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), claims: claims}
	p.mu.Unlock()
	cb, _ := url.Parse(q.Get("redirect_uri"))
	cq := cb.Query()
	cq.Set("code", code)
	cq.Set("state", q.Get("state"))
	cb.RawQuery = cq.Encode()
	return cb.String()
}

// token exchanges a code: its client's secret, its verifier (PKCE), its redirect; an ID token signed RS256.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	id, secret, ok := r.BasicAuth()
	if err := r.ParseForm(); err != nil || !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	p.mu.Lock()
	f, known := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !known || id != p.ClientID || secret != p.Secret || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge ||
		r.PostForm.Get("redirect_uri") != f.redirect {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	now := p.Now()
	c := map[string]any{"iss": p.Issuer, "aud": p.ClientID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": f.nonce,
		"auth_time": now.Unix()}
	for k, v := range f.claims {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	payload, _ := json.Marshal(c)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	idt, _ := jws.CompactSerialize()
	w.Header().Set("Content-Type", "application/json")
	_ = json.MarshalWrite(w, map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": idt})
}
