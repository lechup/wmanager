package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoad(t *testing.T) {
	if _, err := Load(env(nil)); err == nil {
		t.Fatal("no database URL accepted")
	}
	c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x"}))
	if err != nil || c.DatabaseURL != "postgres://x" || c.Listen != "127.0.0.1:8080" {
		t.Fatalf("%+v %v", c, err)
	}
	f := filepath.Join(t.TempDir(), "db")
	os.WriteFile(f, []byte("postgres://from-file\n"), 0o600)
	c, err = Load(env(map[string]string{"WMANAGER_DATABASE_URL_FILE": f, "WMANAGER_LISTEN": ":9000"}))
	if err != nil || c.DatabaseURL != "postgres://from-file" || c.Listen != ":9000" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL_FILE": f, "WMANAGER_DATABASE_URL": "x"})); err == nil {
		t.Fatal("both the value and the file accepted")
	}
}

// The public address in the one form the agents and wmanager-sign sign it.
func TestPublicURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://wm.example.com":        "https://wm.example.com",
		"https://WM.Example.com:443/":   "https://wm.example.com",
		"HTTPS://wm.example.com:8443":   "https://wm.example.com:8443",
		"http://wm.example.com":         "",
		"wm.example.com":                "",
		"https://wm.example.com/panel":  "",
		"https://wm.example.com/?x=1":   "",
		"https://user@wm.example.com":   "",
		"https://wm.example.com:999999": "",
	} {
		c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_PUBLIC_URL": in}))
		if want == "" && err == nil || want != "" && (err != nil || c.PublicURL != want) {
			t.Errorf("%q: %q %v", in, c.PublicURL, err)
		}
	}
	// The e-mail: none without the host; the port 587 by default; the sender an address; TLS one of three, a login
	// over TLS only; the password from a file too
	if c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x"})); err != nil || c.SMTP != nil || c.PrivateTargets {
		t.Fatalf("no SMTP: %+v %v", c.SMTP, err)
	}
	pw := filepath.Join(t.TempDir(), "smtp")
	if err := os.WriteFile(pw, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_SMTP_HOST": "smtp.example.com",
		"WMANAGER_SMTP_USER": "wm", "WMANAGER_SMTP_PASSWORD_FILE": pw, "WMANAGER_SMTP_FROM": "wm@example.com",
		"WMANAGER_PRIVATE_TARGETS": "allow"}))
	if err != nil || c.SMTP == nil || c.SMTP.Addr != "smtp.example.com:587" || c.SMTP.Password != "secret" || c.SMTP.Mode() != "starttls" ||
		!c.PrivateTargets {
		t.Fatalf("SMTP: %+v %v", c.SMTP, err)
	}
	if c.SMTP.Hello != "" {
		t.Fatalf("a greeting without the public address: %q", c.SMTP.Hello)
	}
	// The host without a sender (Grafana's only): started, without e-mail, said; turned off as Grafana's is
	for _, v := range []map[string]string{{"WMANAGER_SMTP_HOST": "smtp.example.com:465"},
		{"WMANAGER_SMTP_HOST": "smtp.example.com", "WMANAGER_SMTP_FROM": "wm@example.com", "WMANAGER_SMTP_ENABLED": "false"}} {
		v["WMANAGER_DATABASE_URL"] = "postgres://x"
		if c, err := Load(env(v)); err != nil || c.SMTP != nil {
			t.Errorf("%v: %+v %v", v, c.SMTP, err)
		}
	}
	if c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_SMTP_HOST": "smtp.example.com:465"})); err != nil ||
		len(c.Warnings) != 1 {
		t.Fatalf("no warning: %v %v", c.Warnings, err)
	}
	if c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_SMTP_HOST": "smtp.example.com",
		"WMANAGER_SMTP_FROM": "wm@example.com", "WMANAGER_SMTP_ENABLED": "true", "WMANAGER_PUBLIC_URL": "https://wm.example.com"})); err != nil ||
		c.SMTP == nil || c.SMTP.Hello != "wm.example.com" {
		t.Fatalf("enabled, greeting with the panel's name: %+v %v", c.SMTP, err)
	}
	for _, bad := range []map[string]string{{"WMANAGER_SMTP_HOST": "smtp.example.com", "WMANAGER_SMTP_ENABLED": "yes"},
		{"WMANAGER_SMTP_HOST": "smtp.example.com:465", "WMANAGER_SMTP_FROM": "WM <wm@example.com>"},
		{"WMANAGER_SMTP_HOST": "relay:25", "WMANAGER_SMTP_FROM": "wm@example.com", "WMANAGER_SMTP_TLS": "maybe"},
		{"WMANAGER_SMTP_HOST": "relay:25", "WMANAGER_SMTP_FROM": "wm@example.com", "WMANAGER_SMTP_TLS": "none", "WMANAGER_SMTP_USER": "u"},
		{"WMANAGER_PRIVATE_TARGETS": "yes"}} {
		bad["WMANAGER_DATABASE_URL"] = "postgres://x"
		if _, err := Load(env(bad)); err == nil {
			t.Errorf("%v taken", bad)
		}
	}
	// The alerts: every 5 minutes by default, a minute or more
	if c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x"})); err != nil || c.AlertsEvery != 5*time.Minute {
		t.Fatalf("the alerts: %v %v", c.AlertsEvery, err)
	}
	if c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_ALERTS_EVERY": "2m"})); err != nil || c.AlertsEvery != 2*time.Minute {
		t.Fatalf("the alerts every 2m: %v %v", c.AlertsEvery, err)
	}
	for _, bad := range []string{"30s", "soon"} {
		if _, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_ALERTS_EVERY": bad})); err == nil {
			t.Errorf("the alerts every %s taken", bad)
		}
	}
	// The server's own connection (v1.4, part 38c-2b): 1.1.1.1:443 by default, another host:port, or off
	for v, want := range map[string]string{"": "1.1.1.1:443", "off": "", "probe.example.com:443": "probe.example.com:443",
		"[2606:4700:4700::1111]:443": "[2606:4700:4700::1111]:443"} {
		if c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_SELF_CHECK": v})); err != nil || c.SelfCheck != want {
			t.Fatalf("the self check %q: %q %v", v, c.SelfCheck, err)
		}
	}
	for _, bad := range []string{"1.1.1.1", ":443", "1.1.1.1:", "no", "1.1.1.1:https", "1.1.1.1:0", "1.1.1.1:65536"} {
		if _, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_SELF_CHECK": bad})); err == nil {
			t.Errorf("the self check %q taken", bad)
		}
	}
	// The releases: GitHub's by default, another https list, or none
	if c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x"})); err != nil || c.Releases != "https://api.github.com/repos/lechup/wmanager/releases" || c.ReleasesEvery != 6*time.Hour {
		t.Fatalf("the releases: %q %v", c.Releases, err)
	}
	if c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_RELEASES": "off"})); err != nil || c.Releases != "" {
		t.Fatalf("no releases: %q %v", c.Releases, err)
	}
	if c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_RELEASES": "file:///srv/releases"})); err != nil || c.Releases != "file:///srv/releases" {
		t.Fatalf("a folder of releases: %q %v", c.Releases, err)
	}
	for _, bad := range []string{"file://releases", "file:///srv/../etc", "file:///srv/releases/"} {
		if _, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_RELEASES": bad})); err == nil {
			t.Fatalf("%s taken", bad)
		}
	}
	if _, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_RELEASES": "http://example.com"})); err == nil {
		t.Fatal("releases over http")
	}
}

// The kit's Loki's retention, in days: 90 by default with Loki, none without; as Loki writes its retention_period.
func TestLokiKeep(t *testing.T) {
	if c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_LOKI_KEEP": "30d"})); err != nil || c.LokiKeep != 0 {
		t.Errorf("without Loki: %d %v", c.LokiKeep, err)
	}
	for in, want := range map[string]int{"": 90, "30d": 30, "2160h": 90, "4w": 28, "36600d": 36600,
		"0d": 0, "12h": 0, "36601d": 0, "-5d": 0, "+5d": 0, "90": 0, "1y": 0, "d": 0, "1000000w": 0} {
		c, err := Load(env(map[string]string{"WMANAGER_DATABASE_URL": "postgres://x", "WMANAGER_LOKI_URL": "http://loki:3100", "WMANAGER_LOKI_KEEP": in}))
		if want == 0 && err == nil || want != 0 && (err != nil || c.LokiKeep != want) {
			t.Errorf("%q: %d %v", in, c.LokiKeep, err)
		}
	}
}
