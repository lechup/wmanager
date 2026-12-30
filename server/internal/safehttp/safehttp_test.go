package safehttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/lechup/wmanager/server/internal/safehttp"
)

// Public addresses only: not loopback, private, link-local, shared, documentation, NAT64 or 6to4, IPv4 in IPv6 too.
func TestPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true, "2a00:1450:4001:80b::200e": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "0.0.0.0": false, "255.255.255.255": false, "224.0.0.1": false, "192.0.2.1": false,
		"198.18.0.1": false, "::1": false, "fe80::1": false, "fd00::1": false, "::ffff:127.0.0.1": false,
		"::ffff:10.0.0.1": false, "64:ff9b::a00:1": false, "2002:a00:1::1": false, "2001:db8::1": false, "::": false,
	} {
		if got := safehttp.Public(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

// The guarded client refuses a server on the loopback, unless private addresses are allowed; it follows no redirect.
func TestGuard(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/away" {
			http.Redirect(w, r, "https://example.com/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	if _, err := safehttp.Guard(srv.Client(), false).Get(srv.URL); !errors.Is(err, safehttp.ErrPrivate) {
		t.Fatalf("the loopback: %v", err)
	}
	c := safehttp.Guard(srv.Client(), true)
	resp, err := c.Get(srv.URL)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("allowed: %v %v", resp, err)
	}
	resp.Body.Close()
	if resp, err = c.Get(srv.URL + "/away"); err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("a redirect followed: %v %v", resp, err)
	}
	resp.Body.Close()
}

// failing is a transport whose every request fails with err.
type failing struct{ err error }

func (f failing) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// A request's error says its host, not its address (whose path is a webhook's secret); what it wraps stays.
func TestNoAddress(t *testing.T) {
	for _, cause := range []error{errors.New("connection refused"), context.DeadlineExceeded} {
		_, err := (&http.Client{Transport: failing{cause}}).Post("https://hooks.example.com/services/T0/B0/MARKER-SECRET?token=MARKER-SECRET",
			"application/json", nil)
		if !strings.Contains(err.Error(), "MARKER-SECRET") {
			t.Fatalf("the client's own error has no address: %v", err)
		}
		err = safehttp.NoAddress(err)
		if strings.Contains(err.Error(), "MARKER-SECRET") || !strings.Contains(err.Error(), "hooks.example.com") || !errors.Is(err, cause) {
			t.Errorf("%v: %v", cause, err)
		}
	}
	if _, err := http.NewRequest(http.MethodPost, "https://hooks.example.com/MARKER-SECRET\x7f", nil); err == nil ||
		strings.Contains(safehttp.NoAddress(err).Error(), "MARKER-SECRET") {
		t.Errorf("a bad address: %v", safehttp.NoAddress(err))
	}
	plain := errors.New("x")
	if safehttp.NoAddress(plain) != plain || safehttp.NoAddress(nil) != nil {
		t.Error("an error without an address changed")
	}
}
