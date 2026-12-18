// Package config reads the server's settings from environment variables and files, never from the command line:
// a command line is visible to every user of the host and lands in logs.
package config

import (
	"errors"
	"fmt"
	"net"
	netmail "net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/internal/serveraddr"
	"github.com/lechup/wmanager/server/internal/mail"
	"github.com/lechup/wmanager/server/internal/releases"
)

// Config is the server's settings.
type Config struct {
	// DatabaseURL is the PostgreSQL connection string of the server's role, in the group wmanager_runtime
	// (WMANAGER_DATABASE_URL, or a file named by WMANAGER_DATABASE_URL_FILE, e.g. a Docker secret).
	DatabaseURL string
	// MigrateDatabaseURL is the connection string of the role that owns the tables, for the migrations
	// (WMANAGER_MIGRATE_DATABASE_URL or ..._FILE). Optional for serve, which then expects a migrated database.
	MigrateDatabaseURL string
	// Listen is the address of the HTTP server behind Caddy (WMANAGER_LISTEN, default 127.0.0.1:8080).
	Listen string
	// PublicURL is the panel's address as people reach it, for the links it gives out (WMANAGER_PUBLIC_URL,
	// e.g. https://wm.example.com). Without it, the links use the request's host over https.
	PublicURL string
	// TrustedProxies are the addresses (CIDR) whose X-Forwarded-For is believed (WMANAGER_TRUSTED_PROXIES,
	// comma-separated). Name Caddy's exact address, not a whole network: with Docker's network, a connection from
	// outside that Docker forwards may come from the network's gateway. Without them, the client's address is the
	// connection's.
	TrustedProxies []netip.Prefix
	// LokiURL is where the audit log's heads are written down every LokiHeadEvery (WMANAGER_LOKI_URL, e.g.
	// http://loki:3100; WMANAGER_LOKI_TENANT, default wmanager-server; WMANAGER_LOKI_HEAD_EVERY, default 5m).
	// Without it, nothing is sent.
	LokiURL       string
	LokiTenant    string
	LokiHeadEvery time.Duration
	// LokiKeep is how long that Loki keeps the lines, in days: its retention_period (WMANAGER_LOKI_KEEP, e.g. 90d or
	// 2160h; default 90d, the kit's), which a company's period of its logs can't pass (v1.3, requirement 26a). 0
	// without WMANAGER_LOKI_URL.
	LokiKeep int
	// FilesDir is where the files added with wmanager-sign add-file are kept, by their hash (WMANAGER_FILES_DIR,
	// an absolute path; the kit's volume files-data). Without it, add-file is refused.
	FilesDir string
	// AgentDir holds the release's signed wmanager-agent.exe, which the panel tags for a company's installer
	// (WMANAGER_AGENT_DIR, an absolute path; the kit's agent/, fetched by selfhosted.sh agent). Without it, the
	// panel makes no installer.
	AgentDir string
	// Releases is where the server lists wmanager's releases to keep (WMANAGER_RELEASES: a GitHub-like API's
	// releases, GitHub's by default; a folder of releases, file:///path, for a server that can't reach it; "off" for
	// none), each Every (6 hours).
	Releases      string
	ReleasesEvery time.Duration
	// AlertsEvery is how often the companies' alerts are evaluated (WMANAGER_ALERTS_EVERY, default 5m; a minute or
	// more).
	AlertsEvery time.Duration
	// SMTP is the server's e-mail, the alerts' (WMANAGER_SMTP_HOST, host:port, port 587 when none is given;
	// WMANAGER_SMTP_USER, WMANAGER_SMTP_PASSWORD or ..._FILE; WMANAGER_SMTP_FROM; WMANAGER_SMTP_TLS: starttls, the
	// default, tls, the default on port 465, or none, for a relay on the server's network). Nil without the host or
	// the sender, or with WMANAGER_SMTP_ENABLED=false (the kit's SMTP_ENABLED, Grafana's too).
	SMTP *mail.Server
	// Warnings are settings the server goes without (e-mail without a sender, say): for its log.
	Warnings []string
	// PrivateTargets lets the addresses a company's administrators give (a webhook of its alerts, its own Loki) be
	// private ones, on the server's own network (WMANAGER_PRIVATE_TARGETS=allow). Without it, public ones only.
	PrivateTargets bool
	// SelfCheck is where the server connects each minute (TCP, nothing sent) to tell it has internet of its own, for
	// judging a network's outages when no other network reached it meanwhile (WMANAGER_SELF_CHECK, host:port, default
	// 1.1.1.1:443; off: none, those outages not judged the link's; v1.4, part 38c-2b).
	SelfCheck string
}

// Load reads the settings. getenv is os.Getenv outside tests.
func Load(getenv func(string) string) (Config, error) {
	c := Config{Listen: "127.0.0.1:8080"}
	var err error
	if c.DatabaseURL, err = secret(getenv, "WMANAGER_DATABASE_URL"); err != nil {
		return Config{}, err
	}
	if c.DatabaseURL == "" {
		return Config{}, errors.New("config: WMANAGER_DATABASE_URL or WMANAGER_DATABASE_URL_FILE is not set")
	}
	if c.MigrateDatabaseURL, err = secret(getenv, "WMANAGER_MIGRATE_DATABASE_URL"); err != nil {
		return Config{}, err
	}
	if v := getenv("WMANAGER_LISTEN"); v != "" {
		c.Listen = v
	}
	// In the one form wmanager-sign and the agents sign it (lower case, no default port): any other would make
	// every proof and every agent's request fail.
	if v := strings.TrimRight(getenv("WMANAGER_PUBLIC_URL"), "/"); v != "" {
		if !strings.HasPrefix(strings.ToLower(v), "https://") {
			return Config{}, errors.New("config: WMANAGER_PUBLIC_URL must be https://host[:port]")
		}
		n, err := serveraddr.Normalize(v)
		if err != nil {
			return Config{}, errors.New("config: WMANAGER_PUBLIC_URL must be https://host[:port]")
		}
		c.PublicURL = n
	}
	for _, p := range strings.Split(getenv("WMANAGER_TRUSTED_PROXIES"), ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			addr, err2 := netip.ParseAddr(p)
			if err2 != nil {
				return Config{}, fmt.Errorf("config: WMANAGER_TRUSTED_PROXIES: %q is not an address or CIDR", p)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		c.TrustedProxies = append(c.TrustedProxies, netip.PrefixFrom(prefix.Addr().Unmap(), unmappedBits(prefix)).Masked())
	}
	if v := strings.TrimRight(getenv("WMANAGER_LOKI_URL"), "/"); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Config{}, errors.New("config: WMANAGER_LOKI_URL must be http(s)://host[:port]")
		}
		c.LokiURL = v
	}
	c.LokiTenant, c.LokiHeadEvery = "wmanager-server", 5*time.Minute
	if c.LokiURL != "" {
		c.LokiKeep = 90
		if v := getenv("WMANAGER_LOKI_KEEP"); v != "" {
			d, ok := lokiDays(v)
			if !ok {
				return Config{}, errors.New("config: WMANAGER_LOKI_KEEP must be Loki's retention_period: whole days, 1d to 36600d (e.g. 90d, 2160h)")
			}
			c.LokiKeep = d
		}
	}
	if v := getenv("WMANAGER_LOKI_TENANT"); v != "" {
		c.LokiTenant = v
	}
	if v := getenv("WMANAGER_FILES_DIR"); v != "" {
		if !filepath.IsAbs(v) {
			return Config{}, errors.New("config: WMANAGER_FILES_DIR must be an absolute path")
		}
		c.FilesDir = filepath.Clean(v)
	}
	if v := getenv("WMANAGER_AGENT_DIR"); v != "" {
		if !filepath.IsAbs(v) {
			return Config{}, errors.New("config: WMANAGER_AGENT_DIR must be an absolute path")
		}
		c.AgentDir = filepath.Clean(v)
	}
	c.Releases, c.ReleasesEvery = releases.GitHub, 6*time.Hour
	switch v := getenv("WMANAGER_RELEASES"); {
	case v == "off":
		c.Releases = ""
	case strings.HasPrefix(v, "file://"):
		// A folder of releases (releases.DirSource): an absolute path, as Docker mounts one
		if dir := strings.TrimPrefix(v, "file://"); !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
			return Config{}, errors.New("config: WMANAGER_RELEASES file:// must name an absolute, clean path")
		}
		c.Releases = v
	case v != "" && !strings.HasPrefix(v, "https://"):
		return Config{}, errors.New("config: WMANAGER_RELEASES must be an https:// address, a file:// folder, or off")
	case v != "":
		c.Releases = v
	}
	host := strings.TrimSpace(getenv("WMANAGER_SMTP_HOST"))
	switch enabled := strings.ToLower(getenv("WMANAGER_SMTP_ENABLED")); {
	case enabled == "false":
		host = ""
	case enabled != "" && enabled != "true":
		return Config{}, errors.New("config: WMANAGER_SMTP_ENABLED must be true or false")
	}
	if host != "" && strings.TrimSpace(getenv("WMANAGER_SMTP_FROM")) == "" {
		// Grafana makes up a sender of its own: a kit with the host for Grafana only starts, without e-mail
		c.Warnings = append(c.Warnings, "WMANAGER_SMTP_HOST without WMANAGER_SMTP_FROM: the alerts are sent by no e-mail")
		host = ""
	}
	if host != "" {
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(host, "587")
		}
		password, err := secret(getenv, "WMANAGER_SMTP_PASSWORD")
		if err != nil {
			return Config{}, err
		}
		m := &mail.Server{Addr: host, User: getenv("WMANAGER_SMTP_USER"), Password: password,
			From: strings.TrimSpace(getenv("WMANAGER_SMTP_FROM")), TLS: strings.ToLower(getenv("WMANAGER_SMTP_TLS"))}
		if u, err := url.Parse(c.PublicURL); err == nil && u.Hostname() != "" {
			m.Hello = u.Hostname() // the name the server greets with: its own
		}
		if a, err := netmail.ParseAddress(m.From); err != nil || a.Address != m.From {
			return Config{}, errors.New("config: WMANAGER_SMTP_FROM must be an e-mail address (name@example.com)")
		}
		if m.TLS != "" && m.TLS != mail.StartTLS && m.TLS != mail.TLS && m.TLS != mail.None {
			return Config{}, errors.New("config: WMANAGER_SMTP_TLS must be starttls, tls or none")
		}
		if m.TLS == mail.None && m.User != "" {
			return Config{}, errors.New("config: WMANAGER_SMTP_USER needs TLS (WMANAGER_SMTP_TLS starttls or tls)")
		}
		c.SMTP = m
	}
	switch v := getenv("WMANAGER_PRIVATE_TARGETS"); v {
	case "allow":
		c.PrivateTargets = true
	case "":
	default:
		return Config{}, errors.New("config: WMANAGER_PRIVATE_TARGETS must be allow, or not set")
	}
	switch v := getenv("WMANAGER_SELF_CHECK"); v {
	case "":
		c.SelfCheck = "1.1.1.1:443"
	case "off":
	default:
		host, port, err := net.SplitHostPort(v)
		if n, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
			return Config{}, errors.New("config: WMANAGER_SELF_CHECK must be host:port, or off")
		}
		c.SelfCheck = v
	}
	c.AlertsEvery = 5 * time.Minute
	if v := getenv("WMANAGER_ALERTS_EVERY"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute {
			return Config{}, errors.New("config: WMANAGER_ALERTS_EVERY must be a duration of a minute or more")
		}
		c.AlertsEvery = d
	}
	if v := getenv("WMANAGER_LOKI_HEAD_EVERY"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second {
			return Config{}, errors.New("config: WMANAGER_LOKI_HEAD_EVERY must be a duration of a second or more")
		}
		c.LokiHeadEvery = d
	}
	return c, nil
}

// lokiDays is a period as Loki's retention_period writes it, in whole days: Nd, Nw, or a Go duration of whole days.
func lokiDays(v string) (int, bool) {
	n, unit := 0, 0
	if num, ok := strings.CutSuffix(v, "d"); ok {
		n, unit = atoi(num), 1
	} else if num, ok := strings.CutSuffix(v, "w"); ok {
		n, unit = atoi(num), 7
	} else if d, err := time.ParseDuration(v); err == nil && d%(24*time.Hour) == 0 && d > 0 && d <= 36600*24*time.Hour {
		n, unit = int(d/(24*time.Hour)), 1
	}
	if n < 1 || n > 36600 || n*unit > 36600 {
		return 0, false
	}
	return n * unit, true
}

// atoi is a whole number of at most six digits, else -1.
func atoi(s string) int {
	if len(s) == 0 || len(s) > 6 {
		return -1
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return -1
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// secret reads NAME, or the file NAME_FILE names. Setting both is an error, so it is clear which one is used.
func secret(getenv func(string) string, name string) (string, error) {
	v, file := getenv(name), getenv(name+"_FILE")
	switch {
	case v != "" && file != "":
		return "", fmt.Errorf("config: both %s and %s_FILE are set", name, name)
	case file != "":
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("config: %s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return v, nil
}

// unmappedBits is a prefix's length once an IPv4-mapped IPv6 address becomes IPv4.
func unmappedBits(p netip.Prefix) int {
	if p.Addr().Is4In6() {
		return max(p.Bits()-96, 0)
	}
	return p.Bits()
}
