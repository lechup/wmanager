// Package serveraddr is how wmanager's programs write a server's address: the one form their signatures name, so a
// signature made for one server can't be taken by another.
package serveraddr

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// hostRe is a host name (letters, digits and "-" in labels between dots) or an IPv4 address.
var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ErrBad refuses an address that isn't https://host[:port].
var ErrBad = errors.New("the server's address is https://host or https://host:port, with nothing after it")

// Normalize is a server's address as wmanager-sign and wmanager-agent keep it and their proofs name it:
// https://host[:port] in lower case, the default port left out. A bare host gets https://.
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
	switch {
	case strings.Contains(host, ":"):
		if net.ParseIP(host) == nil || strings.Contains(host, ".") {
			return "", ErrBad
		}
		host = "[" + host + "]"
	case !hostRe.MatchString(host):
		return "", ErrBad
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
