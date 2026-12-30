// Package serveraddr is how wmanager's programs write a server's address: the one form their signatures name, so a
// signature made for one server can't be taken by another.
package serveraddr

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// hostRe is a host name: letters, digits and "-" in labels between dots.
var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ErrBad refuses an address that isn't https://host[:port].
var ErrBad = errors.New("the server's address is https://host or https://host:port, with nothing after it")

// Normalize is a server's address as wmanager-sign and wmanager-agent keep it, their proofs name it and a signed state
// must write it (verify): https://host[:port] in lower case, the default port left out, one spelling for each
// address. The host is a name whose last label starts with a letter (one of digits, "10.1", or in hex, "0x7f.1", is an
// address some resolvers read loosely), an IPv4 address in its dotted form, or an IPv6 one in its short form (RFC
// 5952, as netip writes it; no zone, no dotted part, not an IPv4-mapped one, which netip writes dotted). A bare host
// gets https://. What it gives, it gives again unchanged.
func Normalize(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.HasSuffix(raw, "?") || strings.HasSuffix(raw, "#") {
		return "", ErrBad
	}
	host := strings.ToLower(u.Hostname())
	ip, ipErr := netip.ParseAddr(host)
	switch {
	case strings.Contains(host, ":"):
		if ipErr != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" || strings.Contains(host, ".") {
			return "", ErrBad
		}
		host = "[" + ip.String() + "]"
	case ipErr == nil && ip.Is4(): // netip reads only four decimal parts without leading zeros
	case !hostRe.MatchString(host):
		return "", ErrBad
	default:
		if last := host[strings.LastIndex(host, ".")+1:]; last[0] < 'a' || last[0] > 'z' {
			return "", ErrBad
		}
	}
	out := "https://" + host
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", ErrBad
		}
		if n != 443 {
			out += ":" + strconv.Itoa(n)
		}
	}
	return out, nil
}
