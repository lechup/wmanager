// Package safehttp is the HTTP client for the addresses a company's administrators give the server (a webhook of its
// alerts, its own Loki): it connects to public addresses only, each address checked as it is dialed (a name that
// resolves to one, or comes to), and follows no redirect, so that a company's administrator can't make the server
// reach into the network it runs in (server-side request forgery). A server whose companies' receivers are on its
// own network allows private addresses (WMANAGER_PRIVATE_TARGETS=allow).
package safehttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

// ErrPrivate is an address that isn't public, refused.
var ErrPrivate = errors.New("not a public address")

// Not public, beyond what netip says of an address: shared (carrier-grade NAT), IETF's, benchmarking, documentation,
// reserved, NAT64's and 6to4's (which name an IPv4 address of any kind), and IPv6's documentation.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("100::/64"),
}

// Public says whether the address is a public one: a global unicast address, not private, nor of notPublic.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Dialer is a dialer that connects to public addresses only, unless allowPrivate: each address is checked as it is
// dialed, so a name that resolves to a private one later is refused too (e.g. a syslog receiver's).
func Dialer(allowPrivate bool) *net.Dialer {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if !allowPrivate {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || !Public(ip) {
				return fmt.Errorf("%w: %s", ErrPrivate, host)
			}
			return nil
		}
	}
	return d
}

// Guard is a client like base (its TLS settings, its timeout; http.DefaultClient's when nil) that connects to public
// addresses only, unless allowPrivate, without a proxy (which would connect for it) and without following redirects.
func Guard(base *http.Client, allowPrivate bool) *http.Client {
	if base == nil {
		base = http.DefaultClient
	}
	var tr *http.Transport
	if t, ok := base.Transport.(*http.Transport); ok {
		tr = t.Clone()
	} else {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	d := Dialer(allowPrivate)
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return d.DialContext(ctx, network, address)
	}
	timeout := base.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{Transport: tr, Timeout: timeout, Jar: nil,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// NoAddress is a request's error with its address cut to the host: a *url.Error says the whole URL, whose path or
// query many receivers take as their secret (a Slack or Teams webhook's), and the error goes to the server's log.
// What it wraps stays (alerts.ErrorKey reads the cause).
func NoAddress(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	host := "an address"
	if u, perr := url.Parse(ue.URL); perr == nil && u.Host != "" {
		host = u.Host
	}
	return fmt.Errorf("%s %s: %w", ue.Op, host, ue.Err)
}
