package receivers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"encoding/json/v2"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// The syslog receivers (v1.3, requirement 21c; docs/siem.md): over TLS, checked against the system's roots or the
// receiver's own CA, with a client certificate when the SIEM wants one.

// CertLife is how long a client certificate the server makes is valid; CertWarn how long before its end the page warns.
const (
	CertLife = 365 * 24 * time.Hour
	CertWarn = 30 * 24 * time.Hour
)

// Formats are a syslog receiver's message formats: the event's JSON, or a CEF line.
var Formats = []string{"json", "cef"}

// checkHostPort checks a syslog receiver's address: a host (a name or an address) and a port.
func checkHostPort(address string) (string, error) {
	address = strings.TrimSpace(address)
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || len(address) > 300 || strings.ContainsFunc(host, func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == ':')
	}) {
		return "", &BadError{"address"}
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", &BadError{"address"}
	}
	return address, nil
}

// checkCA checks the PEM of a receiver's own CA: one certificate or more, nothing else.
func checkCA(ca string) (string, error) {
	ca = strings.TrimSpace(ca)
	if ca == "" {
		return "", nil
	}
	if len(ca) > 64<<10 {
		return "", &BadError{"ca"}
	}
	rest, n := []byte(ca), 0
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return "", &BadError{"ca"}
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return "", &BadError{"ca"}
		}
		n++
	}
	if n == 0 || strings.TrimSpace(string(rest)) != "" {
		return "", &BadError{"ca"}
	}
	return ca + "\n", nil
}

// clientCert makes a client certificate: a P-256 key and a self-signed certificate (CN "wmanager"), valid CertLife.
func clientCert(company, name string, now time.Time) (certPEM, keyPEM string, until time.Time, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", time.Time{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", time.Time{}, err
	}
	until = now.Add(CertLife).UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "wmanager", Organization: []string{company},
		OrganizationalUnit: []string{name}}, NotBefore: now.Add(-time.Hour), NotAfter: until,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", time.Time{}, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})), until, nil
}

// AddSyslog adds a syslog receiver of the company, for one of its administrators: its address (host:port, over TLS),
// format ("json" or "cef"), types, its own CA (PEM, "" for the system's roots), and whether it gets a client
// certificate, which it returns (PEM, "" for none) to put on the SIEM. In the company's audit log (receiver.add).
func AddSyslog(ctx context.Context, s *store.Store, accountID, companyID, name, address, format string, types []string, ca string,
	withCert bool, now time.Time) (id, cert string, err error) {
	if address, err = checkHostPort(address); err != nil {
		return "", "", err
	}
	if !slices.Contains(Formats, format) {
		return "", "", &BadError{"format"}
	}
	return add(ctx, s, accountID, companyID, newReceiver{kind: "syslog", name: name, url: address, audit: "tls://" + address,
		format: format, types: types, ca: ca, withCert: withCert}, now)
}

// newReceiver is a syslog or OpenTelemetry receiver to add: audit its address as the audit log names it (a URL).
type newReceiver struct {
	kind, name, url, audit, format, ca string
	types                              []string
	withCert                           bool
	headers                            []Header
}

// add adds a syslog or OpenTelemetry receiver (AddSyslog, AddOTLP): its name, types and CA checked, its client
// certificate made when it wants one.
func add(ctx context.Context, s *store.Store, accountID, companyID string, r newReceiver, now time.Time) (id, cert string, err error) {
	r.name = strings.TrimSpace(r.name)
	if n := len([]rune(r.name)); n < 1 || n > 100 || strings.ContainsFunc(r.name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", "", &BadError{"name"}
	}
	types := slices.Compact(slices.Sorted(slices.Values(r.types)))
	if len(types) == 0 || slices.ContainsFunc(types, func(t string) bool { return !slices.Contains(Types, t) }) {
		return "", "", &BadError{"types"}
	}
	ca, err := checkCA(r.ca)
	if err != nil {
		return "", "", err
	}
	if r.headers == nil {
		r.headers = []Header{}
	}
	headers, err := json.Marshal(r.headers)
	if err != nil {
		return "", "", err
	}
	var key string
	var until *time.Time
	if r.withCert {
		var u time.Time
		if cert, key, u, err = clientCert(companyID, r.name, now); err != nil {
			return "", "", err
		}
		until = &u
	}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('wmanager.webhooks'), hashtext($1))`, companyID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM receivers WHERE company_id = $1)
		                                 + (SELECT count(*) FROM alert_webhooks WHERE company_id = $1)`, companyID).Scan(&n); err != nil {
			return err
		}
		if n >= Max {
			return ErrTooMany
		}
		err := tx.QueryRow(ctx, `INSERT INTO receivers (company_id, kind, name, url, secret, types, seq, added_at, added_by, format, ca,
		                                                client_cert, client_key, client_until, headers)
		                         VALUES ($1, $12, $2, $3, '', $4,
		                                 coalesce((SELECT seq FROM company_event_heads WHERE company_id = $1), 0), $5, $6, $7, $8, $9, $10, $11,
		                                 $13)
		                         RETURNING id`, companyID, r.name, r.url, types, now, accountID, r.format, ca, cert, key, until, r.kind,
			string(headers)).Scan(&id)
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return ErrExists
		}
		if err != nil {
			return err
		}
		d := details(id, r.kind, r.name, r.audit, types)
		d["own_ca"], d["client_cert"] = ca != "", r.withCert
		if r.kind == "syslog" {
			d["format"] = r.format
		}
		if r.kind == "otlp" {
			names := []string{}
			for _, h := range r.headers {
				names = append(names, h.Name)
			}
			d["headers"] = names
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "receiver.add", d)
		return err
	})
	if err != nil {
		return "", "", err
	}
	return id, cert, nil
}

// RenewCert makes a syslog receiver's client certificate anew, for one of the company's administrators: the new one,
// to put on the SIEM (the old one isn't shown any more). In the company's audit log (receiver.cert).
func RenewCert(ctx context.Context, s *store.Store, accountID, companyID, id string, now time.Time) (string, error) {
	var cert string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var name string
		err := tx.QueryRow(ctx, `SELECT name FROM receivers WHERE company_id = $1 AND id::text = $2 AND kind IN ('syslog', 'otlp')
		                         FOR UPDATE`,
			companyID, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNone
		} else if err != nil {
			return err
		}
		c, key, until, err := clientCert(companyID, name, now)
		if err != nil {
			return err
		}
		cert = c
		if _, err := tx.Exec(ctx, `UPDATE receivers SET client_cert = $2, client_key = $3, client_until = $4 WHERE id = $1`,
			id, c, key, until); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "receiver.cert",
			map[string]any{"receiver": id, "name": name, "until": until.Format(time.RFC3339)})
		return err
	})
	return cert, err
}

// deliver sends events to a receiver: a webhook's POST, a syslog receiver's messages, an OpenTelemetry receiver's logs.
func (s *Sender) deliver(ctx context.Context, t target, evs []Event, test bool) error {
	switch t.kind {
	case "syslog":
		return s.syslog(ctx, t, evs, test)
	case "otlp":
		return s.otlp(ctx, t, evs, test)
	}
	return s.post(ctx, t, evs, test)
}

// syslog sends events to a syslog receiver over TLS, one framed message each, in one connection.
func (s *Sender) syslog(ctx context.Context, t target, evs []Event, test bool) error {
	host, _, err := net.SplitHostPort(t.url)
	if err != nil {
		return &PostError{err}
	}
	cfg, err := tlsConfig(t, host)
	if err != nil {
		return &PostError{err}
	}
	var buf []byte
	c := Company{t.company, t.name}
	for _, e := range evs {
		if test {
			e.Data = nil
		}
		m, err := syslogMessage(e, c, s.Host, t.format)
		if err != nil {
			return err
		}
		buf = append(buf, m...)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dial := s.Dial
	if dial == nil {
		return errors.New("receivers: no dialer for the syslog receivers")
	}
	start := time.Now()
	raw, err := dial(ctx, "tcp", t.url)
	if err != nil {
		return &PostError{err}
	}
	conn := tls.Client(raw, cfg)
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return &PostError{certRefused(err)}
	}
	// A receiver refusing the client's certificate (or that there is none) says so after the handshake, which the client
	// thinks done (TLS 1.3), or only closes the connection (rsyslog, trial 35): the connection is read a moment first, and
	// its end or an alert is a refusal, while nothing is a yes. The moment is the connection's and handshake's own time
	// (its end comes a round trip after the handshake), with a margin, RefusalWait at most
	wait := min(max(time.Since(start)+refusalMargin, refusalMargin), RefusalWait)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	if _, err := conn.Read(make([]byte, 512)); !timeout(err) {
		if err == nil || errors.Is(err, io.EOF) {
			return &PostError{alerts.ErrClientCert}
		}
		return &PostError{fmt.Errorf("%w (%w)", alerts.ErrClientCert, err)}
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(dl)
	}
	if _, err := conn.Write(buf); err != nil {
		return &PostError{err}
	}
	// A clean end: the receiver has what was written once the close is through
	if err := conn.CloseWrite(); err != nil {
		return &PostError{err}
	}
	// What it answers is read a moment too: its end, or nothing, is a yes; an alert a no
	_ = conn.SetReadDeadline(time.Now().Add(AnswerWait))
	if _, err := io.Copy(io.Discard, io.LimitReader(conn, 4096)); err != nil && !timeout(err) {
		return &PostError{certRefused(err)}
	}
	return nil
}

// certRefused is a TLS alert of the receiver about a certificate as ErrClientCert: the receiver's own certificate is
// checked here, so an alert of its about one (an unknown CA, a bad or a missing certificate) is about the client's,
// as TLS 1.2 refuses it, within the handshake.
func certRefused(err error) error {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "remote error" && strings.Contains(oe.Err.Error(), "certificate") {
		return fmt.Errorf("%w (%w)", alerts.ErrClientCert, err)
	}
	return err
}

// timeout is whether err is a read's deadline passing.
func timeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// RefusalWait is the longest a syslog receiver's connection is read after the handshake, before the events are written
// (a near receiver's moment is shorter: the connection's own time and a margin), as a refusal of the client certificate
// comes at once. AnswerWait is how long its answer is read after them.
var (
	RefusalWait = time.Second
	AnswerWait  = 2 * time.Second
)

// refusalMargin is added to the connection's own time for the read after the handshake.
const refusalMargin = 100 * time.Millisecond
