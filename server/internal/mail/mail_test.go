package mail_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	netmail "net/mail"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/internal/mail"
)

// fakeSMTP is an SMTP server on the loopback without TLS, which keeps what it is told; offering STARTTLS or not.
type fakeSMTP struct {
	ln       net.Listener
	startTLS bool
	mu       sync.Mutex
	from     string
	hello    string
	to       []string
	data     string
}

func newFake(t *testing.T, startTLS bool) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, startTLS: startTLS}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(conn net.Conn) {
	defer conn.Close()
	tp := textproto.NewConn(conn)
	_ = tp.PrintfLine("220 fake ESMTP")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.Fields(line + " x")[0])
		switch cmd {
		case "EHLO":
			f.mu.Lock()
			f.hello = line
			f.mu.Unlock()
			if f.startTLS {
				_ = tp.PrintfLine("250-fake\r\n250 STARTTLS")
			} else {
				_ = tp.PrintfLine("250 fake")
			}
		case "MAIL":
			f.mu.Lock()
			f.from = line
			f.mu.Unlock()
			_ = tp.PrintfLine("250 ok")
		case "RCPT":
			if strings.Contains(line, "gone@") {
				_ = tp.PrintfLine("550 5.1.1 no such user")
				continue
			}
			f.mu.Lock()
			f.to = append(f.to, line)
			f.mu.Unlock()
			_ = tp.PrintfLine("250 ok")
		case "DATA":
			_ = tp.PrintfLine("354 go on")
			b, err := tp.ReadDotBytes()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.data = string(b)
			f.mu.Unlock()
			_ = tp.PrintfLine("250 kept")
		case "QUIT":
			_ = tp.PrintfLine("221 bye")
			return
		default:
			_ = tp.PrintfLine("502 no")
		}
	}
}

// Sent without TLS to a relay (no login then), in UTF-8 quoted-printable, its subject encoded; refused without
// STARTTLS when it is wanted, with a login over no TLS, to an address that isn't one.
func TestSend(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	f := newFake(t, false)
	s := mail.Server{Addr: f.ln.Addr().String(), From: "wmanager@example.com", TLS: mail.None, Hello: "wm.example.com"}
	body := "Dysk C: wolne 3 GB (5 %)\nZażółć gęślą jaźń: " + strings.Repeat("x", 100)
	if err := s.Send(ctx, []string{"it@example.com", "boss@example.com"}, "Acme: 1 alert started — ąę", body, now); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	from, to, data, hello := f.from, f.to, f.data, f.hello
	f.to = nil
	f.mu.Unlock()
	if from != "MAIL FROM:<wmanager@example.com>" || len(to) != 2 || to[1] != "RCPT TO:<boss@example.com>" || hello != "EHLO wm.example.com" {
		t.Fatalf("%q %q %q", from, to, hello)
	}
	head, enc, _ := strings.Cut(data, "\n\n")
	for _, want := range []string{"From: wmanager@example.com", "To: it@example.com,\n boss@example.com", "Subject: =?utf-8?q?Acme",
		"Date: Wed, 02 Dec 2026 10:00:00 +0000", "Message-ID: <", "@example.com>", "Content-Type: text/plain; charset=utf-8",
		"Auto-Submitted: auto-generated"} {
		if !strings.Contains(head, want) {
			t.Errorf("no %q in\n%s", want, head)
		}
	}
	got, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(enc)))
	if err != nil || strings.ReplaceAll(string(got), "\r\n", "\n") != body+"\n" && strings.ReplaceAll(string(got), "\r\n", "\n") != body {
		t.Fatalf("the body: %q %v", got, err)
	}

	// A mailbox gone: sent to the others, the refused named; all of them gone: sent to none
	var re *mail.RefusedError
	if err := s.Send(ctx, []string{"gone@example.com", "it@example.com"}, "s", "b", now); !errors.As(err, &re) || re.All ||
		len(re.Refused) != 1 || re.Refused[0] != "gone@example.com" {
		t.Fatalf("one gone: %v", err)
	}
	f.mu.Lock()
	if len(f.to) != 1 || f.to[0] != "RCPT TO:<it@example.com>" {
		t.Fatalf("sent to %q", f.to)
	}
	f.mu.Unlock()
	if err := s.Send(ctx, []string{"gone@example.com"}, "s", "b", now); !errors.As(err, &re) || !re.All {
		t.Fatalf("all gone: %v", err)
	}

	if err := (mail.Server{Addr: f.ln.Addr().String(), From: "wmanager@example.com"}).Send(ctx, []string{"it@example.com"}, "s", "b", now); !errors.Is(err, mail.ErrNoStartTLS) {
		t.Fatalf("no STARTTLS: %v", err)
	}
	if err := (mail.Server{Addr: f.ln.Addr().String(), From: "wmanager@example.com", TLS: mail.None, User: "u", Password: "p"}).
		Send(ctx, []string{"it@example.com"}, "s", "b", now); err == nil {
		t.Fatal("a login without TLS")
	}
	if err := s.Send(ctx, []string{}, "s", "b", now); !errors.Is(err, mail.ErrAddress) {
		t.Errorf("none: %v", err)
	}
	// An address that isn't one, or by an IP address (kept from before that rule), is left out as refused
	for _, bad := range [][]string{{"not an address"}, {"Jan <jan@example.com>"}, {"ops@[10.0.0.5]", "ops@127.1"}} {
		var re *mail.RefusedError
		if err := s.Send(ctx, bad, "s", "b", now); !errors.As(err, &re) || !re.All || len(re.Refused) != len(bad) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	var some *mail.RefusedError
	if err := s.Send(ctx, []string{"it@example.com", "ops@[10.0.0.5]"}, "s", "b", now); !errors.As(err, &some) || some.All ||
		len(some.Refused) != 1 || some.Refused[0] != "ops@[10.0.0.5]" {
		t.Errorf("the other addresses get it: %v", err)
	}
	if (mail.Server{Addr: "smtp.example.com:465"}).Mode() != mail.TLS || (mail.Server{Addr: "smtp.example.com:587"}).Mode() != mail.StartTLS {
		t.Fatal("the modes by port")
	}
}

// Addresses as typed: one per line or by commas, each once, at most 20, no names or other text, a domain name (not an
// IP address: e-mail to a host of the server's own network through its relay).
func TestCheckAddresses(t *testing.T) {
	got, err := mail.CheckAddresses("it@example.com\r\nboss@example.com, IT@example.com\n\n")
	if err != nil || len(got) != 2 || got[0] != "it@example.com" || got[1] != "boss@example.com" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := mail.CheckAddresses("  "); err != nil || len(got) != 0 {
		t.Fatalf("none: %q %v", got, err)
	}
	if got, err := mail.CheckAddresses("ops@10.example.com"); err != nil || len(got) != 1 {
		t.Fatalf("a name with digits: %q %v", got, err)
	}
	for _, bad := range []string{"jan", "jan@localhost", "<jan@example.com>", "jan@example.com\nx", strings.Repeat("x", 250) + "@example.com",
		"ops@[10.0.0.5]", "ops@[IPv6:::ffff:10.0.0.5]", "ops@10.0.0.5", `"ops@x"@[192.168.1.1]`,
		"ops@127.1", "ops@0177.0.0.1", "ops@0x7f.0.0.1", "ops@10.0.0.005", "ops@1.2.3.4.5", "ops@example.0x1"} {
		if _, err := mail.CheckAddresses(bad); !errors.Is(err, mail.ErrAddress) {
			t.Errorf("%q taken", bad)
		}
	}
	var many []string
	for i := range 21 {
		many = append(many, strings.Repeat("a", i+1)+"@example.com")
	}
	if _, err := mail.CheckAddresses(strings.Join(many, "\n")); !errors.Is(err, mail.ErrAddress) {
		t.Fatal("21 taken")
	}
}

// A message with attachments: multipart, its text and each file as sent, readable back (v1.2, requirement 14: the
// monthly compliance report).
func TestMessageAttachments(t *testing.T) {
	pdf := bytes.Repeat([]byte("%PDF-1.4 ąę\x00\xff"), 100)
	raw := mail.Message("wm@example.com", []string{"a@example.com"}, "Raport zgodności", "Załączone.\nDo widzenia.",
		time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC), mail.Attachment{Name: "zgodność-2026-12.pdf", Type: "application/pdf", Data: pdf},
		mail.Attachment{Name: "r.csv", Type: "text/csv", Data: []byte("a,b\r\n")})
	m, err := netmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	media, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || media != "multipart/mixed" {
		t.Fatalf("%s %v", media, err)
	}
	r := multipart.NewReader(m.Body, params["boundary"])
	var got []string
	for {
		p, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		switch p.Header.Get("Content-Transfer-Encoding") {
		case "base64":
			d, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(b), "\r\n", ""))
			if err != nil {
				t.Fatal(err)
			}
			if p.FileName() == "zgodność-2026-12.pdf" && !bytes.Equal(d, pdf) {
				t.Fatal("the PDF changed")
			}
			got = append(got, p.FileName())
		default:
			q, _ := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(b)))
			got = append(got, string(q))
		}
	}
	if strings.Join(got, "|") != "Załączone.\r\nDo widzenia.|zgodność-2026-12.pdf|r.csv" {
		t.Fatalf("the parts: %q", got)
	}
	for _, l := range strings.Split(string(raw), "\r\n") {
		if len(l) > 998 {
			t.Fatal("a line over 998 characters")
		}
	}
}
