// Package mail sends the server's e-mail (the alerts, requirement 13) through an SMTP server (WMANAGER_SMTP_*): over
// TLS from the start (port 465) or after STARTTLS (by default; a server that doesn't offer it is refused), or, for a
// relay on the server's own network, without TLS (and then without a login).
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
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

// RefusedError is addresses the SMTP server refused (a mailbox that is gone, say): the message went to the others,
// or, All, to none.
type RefusedError struct {
	Refused []string
	All     bool
}

func (e *RefusedError) Error() string {
	if e.All {
		return "mail: every address refused: " + strings.Join(e.Refused, ", ")
	}
	return "mail: sent, but these addresses refused: " + strings.Join(e.Refused, ", ")
}

// Server is where the e-mail goes: host:port, the login (none: no login), the sender's address, how TLS is used (""
// for StartTLS, TLS on port 465), and the name the server greets with (EHLO: its own host name; "localhost" when "").
type Server struct {
	Addr, User, Password, From, TLS, Hello string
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

// byAddress says whether the address names its host by an IP address rather than a domain name: a domain literal
// (name@[10.0.0.5]), an address alone (name@10.0.0.5), or one a resolver would read as an address (its last label
// numbers, as 127.1, 0177.0.0.1, 0x7f.0.0.1: no top-level domain is). Its e-mail would go to that host itself, maybe
// one of the server's own network through its relay. Best effort only: a name may still resolve to such a host
// (10.0.0.5.nip.io, a name of the relay's own network), so keeping a relay from delivering inside is its own work.
func byAddress(address string) bool {
	domain := address[strings.LastIndex(address, "@")+1:]
	if strings.HasPrefix(domain, "[") || net.ParseIP(domain) != nil {
		return true
	}
	labels := strings.Split(strings.TrimSuffix(domain, "."), ".")
	last := strings.ToLower(labels[len(labels)-1])
	return last != "" && (strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x"))
}

// CheckAddresses checks e-mail addresses as typed, one per line or separated by commas, at most MaxTo; gives them
// cleaned, each once (the case of a mailbox kept). Each has a domain name, not an IP address (byAddress).
func CheckAddresses(text string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' ' || r == '\t' }) {
		a, err := mail.ParseAddress(f)
		if err != nil || a.Name != "" || a.Address != f || len(f) > 254 || !strings.Contains(f[strings.LastIndex(f, "@")+1:], ".") ||
			byAddress(f) {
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

// Attachment is a file an e-mail carries: its name, media type and bytes.
type Attachment struct {
	Name string
	Type string
	Data []byte
}

// Message is the e-mail as sent: plain text in UTF-8, marked as sent automatically; with attachments, a multipart
// message of the text and each file (base64).
func Message(from string, to []string, subject, body string, now time.Time, attachments ...Attachment) []byte {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	domain := from[strings.LastIndex(from, "@")+1:]
	var b bytes.Buffer
	// Each address on a line of its own, so a header stays within its lines' limit (998)
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n", from, strings.Join(to, ",\r\n "),
		mime.QEncoding.Encode("utf-8", subject), now.Format(time.RFC1123Z), hex.EncodeToString(id), domain)
	b.WriteString("MIME-Version: 1.0\r\n")
	text := func(w io.Writer) {
		q := quotedprintable.NewWriter(w)
		_, _ = q.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")))
		_ = q.Close()
	}
	if len(attachments) == 0 {
		b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n")
		b.WriteString("Auto-Submitted: auto-generated\r\n\r\n")
		text(&b)
		return b.Bytes()
	}
	var parts bytes.Buffer
	mw := multipart.NewWriter(&parts)
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=%q\r\nAuto-Submitted: auto-generated\r\n\r\n", mw.Boundary())
	if w, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"},
		"Content-Transfer-Encoding": {"quoted-printable"}}); err == nil {
		text(w)
	}
	for _, a := range attachments {
		w, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {mime.FormatMediaType(a.Type, map[string]string{"name": a.Name})},
			"Content-Disposition":       {mime.FormatMediaType("attachment", map[string]string{"filename": a.Name})},
			"Content-Transfer-Encoding": {"base64"},
		})
		if err != nil {
			continue
		}
		enc := base64.StdEncoding.EncodeToString(a.Data)
		for len(enc) > 76 { // lines of 76 characters, as MIME has them
			_, _ = io.WriteString(w, enc[:76]+"\r\n")
			enc = enc[76:]
		}
		_, _ = io.WriteString(w, enc+"\r\n")
	}
	_ = mw.Close()
	b.Write(parts.Bytes())
	return b.Bytes()
}

// Send sends the message to the addresses, within half a minute: to those the SMTP server takes, a RefusedError
// naming the others. An address that isn't one, or names its host by an IP address (byAddress, one kept from before
// that rule), is left out as refused: the company's other addresses still get it.
func (s Server) Send(ctx context.Context, to []string, subject, body string, now time.Time) error {
	return s.SendFiles(ctx, to, subject, body, now)
}

// SendFiles is Send with files attached.
func (s Server) SendFiles(ctx context.Context, to []string, subject, body string, now time.Time, attachments ...Attachment) error {
	if _, err := mail.ParseAddress(s.From); err != nil {
		return fmt.Errorf("%w: the sender %q", ErrAddress, s.From)
	}
	if len(to) == 0 || len(to) > MaxTo {
		return fmt.Errorf("%w: %d addresses", ErrAddress, len(to))
	}
	var bad, good []string
	for _, a := range to {
		if p, err := mail.ParseAddress(a); err != nil || p.Address != a || byAddress(a) {
			bad = append(bad, a)
		} else {
			good = append(good, a)
		}
	}
	if len(good) == 0 {
		return &RefusedError{Refused: bad, All: true}
	}
	to = good
	host, _, err := net.SplitHostPort(s.Addr)
	if err != nil {
		return fmt.Errorf("mail: the SMTP server %q: %w", s.Addr, err)
	}
	// Half a minute, and a second more for each 50 KB attached (a slow relay), at most ten minutes
	size := 0
	for _, a := range attachments {
		size += len(a.Data)
	}
	ctx, cancel := context.WithTimeout(ctx, min(30*time.Second+time.Duration(size/50_000)*time.Second, 10*time.Minute))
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
	hello := s.Hello
	if hello == "" {
		hello = "localhost"
	}
	if err := c.Hello(hello); err != nil {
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
	taken, refused := []string(nil), bad
	for _, a := range to {
		if err := c.Rcpt(a); err != nil {
			var te *textproto.Error
			if !errors.As(err, &te) || te.Code/100 != 5 { // not a refusal of this address: the server's trouble
				return err
			}
			refused = append(refused, a)
			continue
		}
		taken = append(taken, a)
	}
	if len(taken) == 0 {
		return &RefusedError{Refused: refused, All: true}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(Message(s.From, to, subject, body, now, attachments...)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if err := c.Quit(); err != nil {
		return err
	}
	if len(refused) > 0 {
		return &RefusedError{Refused: refused}
	}
	return nil
}
