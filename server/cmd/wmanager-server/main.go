// Command wmanager-server is the server of wmanager v1 (docs/architecture.md).
//
//	wmanager-server serve                       serve the panel (plain HTTP behind Caddy); migrates first when
//	                                            WMANAGER_MIGRATE_DATABASE_URL is set
//	wmanager-server migrate                     migrate the database, as the role that owns the tables
//	wmanager-server healthcheck                 ask the running server's /healthz (for Docker's health check)
//	wmanager-server create-owner <e-mail>       make the owner of the server; asks for the password
//	wmanager-server unlock <e-mail>             end an account's lockout after wrong second-factor codes
//	wmanager-server audit verify <chain> [<seq>:<hash> [<time seen>]]
//	                                            check a chain of the audit log, and that it leads to a head seen
//	                                            (one before the chain's cut: by when it was seen, e.g. Loki's time)
//	wmanager-server audit export <chain> json|csv
//	                                            write a chain of the audit log
//
// A chain is "server" or "company:<id>". The settings come from the environment, never from the command line:
// WMANAGER_DATABASE_URL (the server's role, in wmanager_runtime), WMANAGER_MIGRATE_DATABASE_URL (the role that
// owns the tables), each also as ..._FILE, WMANAGER_LISTEN, WMANAGER_PUBLIC_URL and WMANAGER_TRUSTED_PROXIES.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/compliance"
	"github.com/lechup/wmanager/server/internal/config"
	"github.com/lechup/wmanager/server/internal/feed"
	"github.com/lechup/wmanager/server/internal/lokihead"
	"github.com/lechup/wmanager/server/internal/notices"
	"github.com/lechup/wmanager/server/internal/reach"
	"github.com/lechup/wmanager/server/internal/receivers"
	"github.com/lechup/wmanager/server/internal/releases"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/safehttp"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/web"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "wmanager-server:", err)
		os.Exit(1)
	}
}

const usage = `usage:
  wmanager-server serve | migrate | healthcheck
  wmanager-server create-owner <e-mail>
  wmanager-server unlock <e-mail>
  wmanager-server audit verify <chain> [<seq>:<hash> [<time seen, RFC 3339>]]
  wmanager-server audit export <chain> json|csv`

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	if args[0] == "healthcheck" && len(args) == 1 {
		return healthcheck(getenv)
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	if args[0] == "migrate" && len(args) == 1 {
		if cfg.MigrateDatabaseURL == "" {
			return errors.New("migrate needs WMANAGER_MIGRATE_DATABASE_URL: the role that owns the tables")
		}
		if err := store.Migrate(ctx, cfg.MigrateDatabaseURL); err != nil {
			return err
		}
		// And the server's own role is one it may run as (not the owner, in wmanager_runtime only).
		s, err := store.Open(ctx, cfg.DatabaseURL)
		if err != nil {
			return err
		}
		s.Close()
		fmt.Fprintln(stdout, "the database is up to date")
		return nil
	}
	if args[0] == "serve" && cfg.MigrateDatabaseURL != "" {
		if err := store.Migrate(ctx, cfg.MigrateDatabaseURL); err != nil {
			return err
		}
	}
	s, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer s.Close()
	switch {
	case args[0] == "serve" && len(args) == 1:
		return serve(ctx, cfg, s, stderr)
	case args[0] == "create-owner" && len(args) == 2:
		pw, err := readPassword(stdin, stderr)
		if err != nil {
			return err
		}
		id, err := accounts.CreateAccount(ctx, s, accounts.SystemActor, args[1], "", pw, true)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "owner %s made (%s); the second factor is set up at the first sign-in\n", args[1], id)
		return nil
	case args[0] == "unlock" && len(args) == 2:
		if err := accounts.Unlock(ctx, s, accounts.SystemActor, args[1]); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s unlocked\n", args[1])
		return nil
	case args[0] == "audit" && len(args) >= 3 && args[1] == "verify" && len(args) <= 5:
		var seen *audit.Head
		var seenAt time.Time
		if len(args) >= 4 {
			h, err := parseHead(args[2], args[3])
			if err != nil {
				return err
			}
			seen = &h
		}
		if len(args) == 5 {
			if seenAt, err = time.Parse(time.RFC3339Nano, args[4]); err != nil {
				return errors.New("the time a head was seen is RFC 3339, e.g. 2026-12-10T08:00:00Z (Loki's)")
			}
		}
		head, anchor, err := audit.Verify(ctx, s, store.System, args[2], seen)
		if err != nil {
			return err
		}
		// A chain cut (26b): judged by the period in force when it was cut, against the head seen and when
		keep, err := retention.CutKeep(ctx, s, args[2], anchor)
		if err != nil {
			return err
		}
		if err := audit.Judge(anchor, seen, seenAt, keep); err != nil {
			return err
		}
		if anchor != nil {
			fmt.Fprintf(stdout, "the chain is whole from its cut (up to %d:%x, on %s); its head: %d:%x\n",
				anchor.Seq, anchor.Hash, anchor.At.UTC().Format(time.RFC3339), head.Seq, head.Hash)
			return nil
		}
		fmt.Fprintf(stdout, "the chain is whole; its head: %d:%x\n", head.Seq, head.Hash)
		return nil
	case args[0] == "audit" && len(args) == 4 && args[1] == "export":
		recs, anchor, err := audit.Read(ctx, s, store.System, args[2])
		if err != nil {
			return err
		}
		switch args[3] {
		case "json":
			return audit.ExportJSON(stdout, anchor, recs)
		case "csv":
			return audit.ExportCSV(stdout, recs)
		}
	}
	return errors.New(usage)
}

func parseHead(chain, s string) (audit.Head, error) {
	seq, hash, ok := strings.Cut(s, ":")
	n, err1 := strconv.ParseInt(seq, 10, 64)
	b, err2 := hex.DecodeString(hash)
	if !ok || err1 != nil || err2 != nil || len(b) != 32 {
		return audit.Head{}, errors.New("a head is <seq>:<64 hex characters>")
	}
	h := audit.Head{Chain: chain, Seq: n}
	copy(h.Hash[:], b)
	return h, nil
}

// readPassword asks for the password twice at a terminal, without showing it. From a pipe (e.g.
// docker exec -i) it reads one line. It is never taken from the command line.
func readPassword(stdin io.Reader, stderr io.Writer) (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(stderr, "Password (at least 12 characters): ")
		a, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return "", err
		}
		fmt.Fprint(stderr, "The same password again: ")
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return "", err
		}
		if string(a) != string(b) {
			return "", errors.New("the passwords differ")
		}
		return string(a), nil
	}
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", errors.New("no password on the standard input")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func serve(ctx context.Context, cfg config.Config, s *store.Store, stderr io.Writer) error {
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	a := auth.New(s)
	a.Log = log
	panel, err := web.New(s, a, log)
	if err != nil {
		return err
	}
	panel.PublicURL, panel.TrustedProxies, panel.FilesDir = cfg.PublicURL, cfg.TrustedProxies, cfg.FilesDir
	panel.AgentDir = cfg.AgentDir
	if err := panel.CheckAgentDir(); err != nil { // no release taken from it: said once, here
		log.Warn("WMANAGER_AGENT_DIR: release-certificate.cer isn't a certificate, no state takes the server's release", "err", err)
	}
	panel.LokiURL = cfg.LokiURL // the audit's heads in the server's tenant, the computers' logs each in its company's
	panel.LokiKeep = cfg.LokiKeep
	if err := statements.CleanUploads(cfg.FilesDir); err != nil {
		return fmt.Errorf("WMANAGER_FILES_DIR: %w", err)
	}
	if cfg.Releases != "" { // wmanager's releases kept here, for the computers and the panel (docs/server.md)
		go releases.Loop(ctx, s, releases.SourceOf(cfg.Releases), cfg.ReleasesEvery, time.Now, log)
	}
	for _, w := range cfg.Warnings {
		log.Warn(w)
	}
	// What is wrong with the computers, sent by e-mail and to the companies' webhooks (requirement 13)
	sender := &alerts.Sender{Store: s, Client: safehttp.Guard(nil, cfg.PrivateTargets), Text: web.AlertText, Words: web.Words,
		PanelURL: cfg.PublicURL, Log: log}
	if cfg.SMTP != nil {
		sender.Mail = cfg.SMTP
	}
	panel.Alerts, panel.PrivateTargets = sender, cfg.PrivateTargets
	if cfg.SMTP != nil { // the employees' invitations (v1.5, part 44d)
		panel.Mail = cfg.SMTP
	}
	go alerts.Loop(ctx, s, cfg.AlertsEvery, time.Now, sender, log)
	// The monthly compliance reports, kept and sent to the companies' alert addresses (v1.2, requirement 14)
	monthly := &compliance.Monthly{Store: s, Files: web.ComplianceFiles, Words: web.Words, PanelURL: cfg.PublicURL, Log: log}
	if cfg.SMTP != nil {
		monthly.Mail = cfg.SMTP
	}
	go compliance.Loop(ctx, monthly, time.Hour, time.Now)
	// What a company's administrators must know of (an account for a provider that is down signed in, SSO required
	// set...), e-mailed to each of them (v1.3, requirement 20a)
	noticer := &notices.Sender{Store: s, Words: web.Words, PanelURL: cfg.PublicURL, Log: log}
	if cfg.SMTP != nil {
		noticer.Mail = cfg.SMTP
	}
	go noticer.Loop(ctx, time.Minute, time.Now)
	// What the companies keep past their periods, deleted each day; their lines in the kit's Loki too (v1.3, 26a)
	keeper := &retention.Keeper{Store: s, LokiURL: cfg.LokiURL, LokiKeep: cfg.LokiKeep, FilesDir: cfg.FilesDir, Log: log, State: statements.NewestStateTx}
	go keeper.Loop(ctx, time.Hour, time.Now)
	// The companies' events numbered as they come (v1.3, 21a), and sent to their receivers (21b)
	go feed.Loop(ctx, s, 5*time.Second, log)
	panel.Receivers = &receivers.Sender{Store: s, Client: safehttp.Guard(nil, cfg.PrivateTargets),
		Dial: safehttp.Dialer(cfg.PrivateTargets).DialContext, Host: hostOf(cfg.PublicURL), Log: log}
	go panel.Receivers.Loop(ctx, 10*time.Second)
	// What reached the server each minute (the networks' computers, the server's own connection), and the outages
	// the computers tell judged by it (v1.4, part 38c-2b)
	panel.Reach = &reach.Recorder{}
	reacher := &reach.Loop{Store: s, Recorder: panel.Reach, Address: cfg.SelfCheck, Log: log}
	reacherDone := make(chan struct{})
	go func() { reacher.Run(ctx, time.Minute, time.Now); close(reacherDone) }()
	if cfg.LokiURL != "" {
		p := &lokihead.Pusher{Store: s, URL: cfg.LokiURL, Tenant: cfg.LokiTenant, Every: cfg.LokiHeadEvery, Log: log}
		go p.Run(ctx)
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           panel.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second, // long polls of the agents wait up to 50 seconds
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	// The agents' long polls answer at once when the server shuts down, rather than holding it for their 50 seconds;
	// other requests are let finish.
	srv.RegisterOnShutdown(panel.Stop)
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("serving", "listen", cfg.Listen)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(shut)
		// The networks' minutes the last polls noted (v1.4, part 38c-2b), before the store closes: once the loop's
		// turn is over (a flush of its that fails notes its minutes again)
		select {
		case <-reacherDone:
		case <-time.After(5 * time.Second):
		}
		last, cancelLast := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelLast()
		if ferr := panel.Reach.Flush(last, s); ferr != nil {
			log.Warn("reach: the networks' last minutes", "err", ferr)
		}
		return err
	}
}

// healthcheck asks the server listening at WMANAGER_LISTEN (the image has no curl).
func healthcheck(getenv func(string) string) error {
	listen := getenv("WMANAGER_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:8080"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: %s", resp.Status)
	}
	return nil
}

// hostOf is the host of the server's address ("" for none), which a syslog receiver's messages name.
func hostOf(public string) string {
	u, err := url.Parse(public)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
