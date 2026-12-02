// Package mail sends the server's e-mail (the alerts, requirement 13) through an SMTP server (WMANAGER_SMTP_*): over
// TLS from the start (port 465) or after STARTTLS (by default; a server that doesn't offer it is refused), or, for a
// relay on the server's own network, without TLS (and then without a login).
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

// The ways to TLS.
const (
	StartTLS = "starttls"
	TLS      = "tls"
	None     = "none"
)

// MaxTo is the most addresses one message goes to.
const MaxTo = 20

// Errors.
var (
	// ErrAddress is an address that isn't one (or too many of them).
	ErrAddress = errors.New("mail: not an e-mail address")
	// ErrNoStartTLS is an SMTP server that doesn't offer STARTTLS.
	ErrNoStartTLS = errors.New("mail: the SMTP server offers no STARTTLS")
)

// Server is where the e-mail goes: host:port, the login (none: no login), the sender's address, and how TLS is
// used ("" for StartTLS, TLS on port 465).
type Server struct {
	Addr, User, Password, From, TLS string
}

// Mode is how TLS is used with the server.
func (s Server) Mode() string {
	if s.TLS != "" {
		return s.TLS
	}
	if _, port, _ := net.SplitHostPort(s.Addr); port == "465" {
		return TLS
	}
	return StartTLS
}

// CheckAddresses checks e-mail addresses as typed, one per line or separated by commas, at most MaxTo; gives them
// cleaned, each once (the case of a mailbox kept).
func CheckAddresses(text string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' ' || r == '\t' }) {
		a, err := mail.ParseAddress(f)
		if err != nil || a.Name != "" || a.Address != f || len(f) > 254 || !strings.Contains(f[strings.LastIndex(f, "@")+1:], ".") {
			return nil, fmt.Errorf("%w: %q", ErrAddress, f)
		}
		if k := strings.ToLower(f); !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	if len(out) > MaxTo {
		return nil, fmt.Errorf("%w: more than %d", ErrAddress, MaxTo)
	}
	return out, nil
}

// Message is the e-mail as sent: plain text in UTF-8, marked as sent automatically.
func Message(from string, to []string, subject, body string, now time.Time) []byte {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	domain := from[strings.LastIndex(from, "@")+1:]
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n", from, strings.Join(to, ", "),
		mime.QEncoding.Encode("utf-8", subject), now.Format(time.RFC1123Z), hex.EncodeToString(id), domain)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n")
	b.WriteString("Auto-Submitted: auto-generated\r\n\r\n")
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")))
	_ = w.Close()
	return b.Bytes()
}

// Send sends the message to the addresses, within a minute.
func (s Server) Send(ctx context.Context, to []string, subject, body string, now time.Time) error {
	if _, err := mail.ParseAddress(s.From); err != nil {
		return fmt.Errorf("%w: the sender %q", ErrAddress, s.From)
	}
	if len(to) == 0 || len(to) > MaxTo {
		return fmt.Errorf("%w: %d addresses", ErrAddress, len(to))
	}
	for _, a := range to {
		if p, err := mail.ParseAddress(a); err != nil || p.Address != a {
			return fmt.Errorf("%w: %q", ErrAddress, a)
		}
	}
	host, _, err := net.SplitHostPort(s.Addr)
	if err != nil {
		return fmt.Errorf("mail: the SMTP server %q: %w", s.Addr, err)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	mode := s.Mode()
	if mode == TLS {
		conn = tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Hello("wmanager-server"); err != nil {
		return err
	}
	if mode == StartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return ErrNoStartTLS
		}
		if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if s.User != "" {
		if mode == None {
			return errors.New("mail: a login is sent over TLS only")
		}
		if err := c.Auth(smtp.PlainAuth("", s.User, s.Password, host)); err != nil {
			return err
		}
	}
	if err := c.Mail(s.From); err != nil {
		return err
	}
	for _, a := range to {
		if err := c.Rcpt(a); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(Message(s.From, to, subject, body, now)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
