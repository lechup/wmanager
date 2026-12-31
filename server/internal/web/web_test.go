package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/certtag"
	"github.com/lechup/wmanager/internal/pkglist"
	"github.com/lechup/wmanager/internal/scriptlines"
	"github.com/lechup/wmanager/library"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/agentapi"
	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/auth/authtest"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/compliance"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/reach"
	"github.com/lechup/wmanager/server/internal/releases"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/safehttp"
	"github.com/lechup/wmanager/server/internal/signapi"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

const pw = "a long enough password"

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type env struct {
	t     *testing.T
	srv   *httptest.Server
	clock *clock
	owner string
	panel *Server
	logs  *safeBuffer
}

type safeBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *safeBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func (b *browser) cookie() string {
	u, _ := url.Parse(b.e.srv.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == CookieName {
			return c.Value
		}
	}
	return ""
}

func setup(t *testing.T) *env {
	t.Helper()
	s := storetest.New(t)
	owner, err := accounts.CreateAccount(context.Background(), s, accounts.SystemActor, "owner@example.com", "Owner", pw, true)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Now()}
	a := auth.New(s)
	a.Now = c.now
	a.Log = slog.New(slog.DiscardHandler)
	logs := &safeBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(logs.String())
		}
	})
	panel, err := New(s, a, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	panel.Reach = &reach.Recorder{} // the networks the polls come from, flushed by a test (v1.4, part 38c-2b)
	srv := httptest.NewTLSServer(panel.Handler())
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, clock: c, owner: owner, panel: panel, logs: logs}
}

// browser is one person's browser: its own cookies.
type browser struct {
	e    *env
	c    *http.Client
	last string // the last page's body
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	// A client of its own: the test server's Client() is one shared client, and its jar would be shared too.
	c := &http.Client{Transport: e.srv.Client().Transport, Jar: jar}
	return &browser{e: e, c: c}
}

func (b *browser) do(req *http.Request) (int, string) {
	b.e.t.Helper()
	resp, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	b.last = string(body)
	return resp.StatusCode, b.last
}

func (b *browser) get(path string, header ...string) (int, string) {
	req, _ := http.NewRequest(http.MethodGet, b.e.srv.URL+path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return b.do(req)
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// post sends a form, with the CSRF token of the last page unless the form has one.
func (b *browser) post(path string, form url.Values, header ...string) (int, string) {
	if form == nil {
		form = url.Values{}
	}
	if _, ok := form["csrf"]; !ok {
		if m := csrfRe.FindStringSubmatch(b.last); m != nil {
			form.Set("csrf", m[1])
		}
	}
	req, _ := http.NewRequest(http.MethodPost, b.e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return b.do(req)
}

func totpNow(t *testing.T, secretGroups string, at time.Time) string {
	t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(secretGroups, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha1.New, secret)
	binary.Write(m, binary.BigEndian, uint64(at.Unix()/30))
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1000000)
}

var secretRe = regexp.MustCompile(`<code class="secret">([A-Z2-7 ]+)</code>`)

// enroll signs in for the first time with the password and sets up TOTP; it returns the secret.
func (b *browser) enroll(email string) string {
	t := b.e.t
	t.Helper()
	if code, _ := b.get("/signin"); code != http.StatusOK {
		t.Fatalf("GET /signin: %d", code)
	}
	if code, body := b.post("/signin", url.Values{"email": {email}, "password": {pw}}); code != http.StatusOK ||
		!strings.Contains(body, `class="qr"`) {
		t.Fatalf("after the password: %d, no QR code", code)
	}
	return b.confirmTOTP()
}

func (b *browser) confirmTOTP() string {
	t := b.e.t
	t.Helper()
	m := secretRe.FindStringSubmatch(b.last)
	if m == nil {
		t.Fatalf("no secret on the page: %s", b.last)
	}
	code, body := b.post("/signin/totp", url.Values{"code": {totpNow(t, m[1], b.e.clock.now())}})
	if code != http.StatusOK || strings.Count(body, "<li><code>") != 10 {
		t.Fatalf("confirming TOTP: %d, %d recovery codes", code, strings.Count(body, "<li><code>"))
	}
	return m[1]
}

var linkRe = regexp.MustCompile(`/setup/([A-Za-z0-9_-]+)</code>`)
var optionRe = regexp.MustCompile(`<option value="([0-9a-f-]{36})">([^<]+)</option>`)

func (b *browser) idOf(label string) string {
	b.e.t.Helper()
	for _, m := range optionRe.FindAllStringSubmatch(b.last, -1) {
		if m[2] == label {
			return m[1]
		}
	}
	b.e.t.Fatalf("no option %q on the page", label)
	return ""
}

func TestHeadersAndSignIn(t *testing.T) {
	e := setup(t)
	b := e.browser()
	resp, err := b.c.Get(e.srv.URL + "/signin")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for h, want := range map[string]string{
		"Content-Security-Policy":   "default-src 'none'",
		"X-Frame-Options":           "DENY",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"Cache-Control":             "no-store",
		"Strict-Transport-Security": "max-age=31536000",
	} {
		if got := resp.Header.Get(h); !strings.Contains(got, want) {
			t.Errorf("%s: %q", h, got)
		}
	}
	if code, body := b.post("/signin", url.Values{"email": {"owner@example.com"}, "password": {"wrong password here"}}); code != http.StatusUnauthorized ||
		!strings.Contains(body, "Wrong e-mail address or password.") {
		t.Fatalf("a wrong password: %d", code)
	}
	// The session cookie's attributes, as sent.
	noFollow := &http.Client{Transport: b.c.Transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	form := url.Values{"email": {"owner@example.com"}, "password": {pw}}
	resp, err = noFollow.PostForm(e.srv.URL+"/signin", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	sc := resp.Header.Get("Set-Cookie")
	for _, want := range []string{CookieName + "=", "Path=/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(sc, want) {
			t.Errorf("Set-Cookie %q lacks %s", sc, want)
		}
	}
	if strings.Contains(sc, "Domain=") {
		t.Errorf("Set-Cookie %q has a Domain", sc)
	}

	secret := b.enroll("owner@example.com")
	if code, body := b.get("/"); code != http.StatusOK || !strings.Contains(body, "belong to any company yet.") {
		t.Fatalf("home: %d", code)
	}
	if code, _ := b.post("/signout", nil); code != http.StatusOK {
		t.Fatalf("sign out: %d", code)
	}
	if code, _ := b.get("/"); code != http.StatusOK || !strings.Contains(b.last, `action="/signin"`) {
		t.Fatal("not sent to the sign-in after signing out")
	}
	// A second sign-in, later, with a code from the app.
	e.clock.add(time.Minute)
	if code, body := b.post("/signin", url.Values{"email": {"owner@example.com"}, "password": {pw}}); code != http.StatusOK ||
		!strings.Contains(body, `action="/signin/code"`) {
		t.Fatalf("the password at a second sign-in: %d", code)
	}
	if code, _ := b.post("/signin/code", url.Values{"code": {"000000"}}); code != http.StatusUnauthorized {
		t.Fatalf("a wrong code: %d", code)
	}
	b.get("/signin/code")
	if code, body := b.post("/signin/code", url.Values{"code": {totpNow(t, secret, e.clock.now())}}); code != http.StatusOK ||
		!strings.Contains(body, "belong to any company yet.") {
		t.Fatalf("the code at a second sign-in: %d", code)
	}
}

func TestWrongFirstCodeKeepsTheSecret(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.post("/signin", url.Values{"email": {"owner@example.com"}, "password": {pw}})
	first := secretRe.FindStringSubmatch(b.last)[1]
	b.get("/signin/totp") // a reload
	if again := secretRe.FindStringSubmatch(b.last)[1]; again != first {
		t.Fatal("a reload offered another secret")
	}
	if code, body := b.post("/signin/totp", url.Values{"code": {"000000"}}); code != http.StatusUnauthorized ||
		secretRe.FindStringSubmatch(body)[1] != first || strings.Contains(body, "<footer>") {
		t.Fatalf("a wrong first code: %d, or another secret, or language links on the page", code)
	}
	b.confirmTOTP()
	if strings.Contains(b.last, "<footer>") {
		t.Fatal("language links on the page of the recovery codes")
	}
}

func TestInviteAndCompanies(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")

	if code, _ := owner.get("/admin"); code != http.StatusOK {
		t.Fatalf("admin: %d", code)
	}
	if code, _ := owner.post("/admin/company", url.Values{"name": {"Acme"}}); code != http.StatusOK {
		t.Fatalf("new company: %d", code)
	}
	invite := func(email string) string {
		code, body := owner.post("/admin/invite", url.Values{"email": {email}, "name": {"Anna"}})
		m := linkRe.FindStringSubmatch(body)
		if code != http.StatusOK || m == nil {
			t.Fatalf("invite %s: %d, no link", email, code)
		}
		return m[1]
	}
	link := invite("anna@example.com")
	outsiderLink := invite("bob@example.com")
	if code, body := owner.post("/admin/invite", url.Values{"email": {"eve@example.com"}, "name": {"<script>alert(1)</script>"}}); code != http.StatusOK ||
		strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("a name with markup: %d, not escaped", code)
	}
	// Before using the link, the account has no password: signing in fails like a wrong one.
	if code, _ := e.browser().post("/signin", url.Values{"email": {"anna@example.com"}, "password": {pw}}); code != http.StatusUnauthorized {
		t.Fatalf("signing in before the setup: %d", code)
	}
	owner.get("/admin")
	acme, anna := owner.idOf("Acme"), owner.idOf("anna@example.com")
	if code, _ := owner.post("/admin/member", url.Values{"company": {acme}, "account": {anna}, "role": {"admin"}}); code != http.StatusOK {
		t.Fatalf("add member: %d", code)
	}
	if code, _ := owner.post("/admin/member", url.Values{"company": {"not-an-id"}, "account": {anna}, "role": {"admin"}}); code != http.StatusBadRequest {
		t.Fatalf("a bad company id: %d", code)
	}

	// Anna opens her link, sets her password and second factor.
	a := e.browser()
	if code, body := a.get("/setup/" + link); code != http.StatusOK || !strings.Contains(body, "anna@example.com") {
		t.Fatalf("setup page: %d", code)
	}
	if code, body := a.post("/setup/"+link, url.Values{"password": {pw}, "again": {pw + "x"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "The two passwords differ.") {
		t.Fatalf("different passwords: %d", code)
	}
	if code, _ := a.post("/setup/"+link, url.Values{"password": {"short"}, "again": {"short"}}); code != http.StatusBadRequest {
		t.Fatalf("a short password: %d", code)
	}
	if code, body := a.post("/setup/"+link, url.Values{"password": {pw}, "again": {pw}}); code != http.StatusOK || !strings.Contains(body, `class="qr"`) {
		t.Fatalf("setting the password: %d", code)
	}
	a.confirmTOTP()
	if code, _ := e.browser().get("/setup/" + link); code != http.StatusNotFound {
		t.Fatalf("the link opened a second time: %d", code)
	}
	if code, _ := e.browser().post("/setup/"+link, url.Values{"password": {pw}, "again": {pw}}); code != http.StatusNotFound {
		t.Fatalf("the link used a second time: %d", code)
	}
	if strings.Contains(e.logs.String(), link) {
		t.Fatal("a setup token in the server's log")
	}
	if code, body := a.get("/"); code != http.StatusOK || !strings.Contains(body, "/c/"+acme) {
		t.Fatalf("Anna's home: %d\n%s", code, body)
	}
	if code, body := a.get("/c/" + acme); code != http.StatusOK || !strings.Contains(body, "The chain is whole: 2 entries") ||
		!strings.Contains(body, "anna@example.com") {
		t.Fatalf("Anna's company: %d", code)
	}
	resp, err := a.c.Get(e.srv.URL + "/c/" + acme + "/audit.json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Content-Disposition"), "attachment") || strings.Count(string(body), "\n") != 2 {
		t.Fatalf("export: %q, %d lines", resp.Header.Get("Content-Disposition"), strings.Count(string(body), "\n"))
	}
	if code, _ := a.get("/admin"); code != http.StatusNotFound {
		t.Fatalf("the owner's page for an administrator of a company: %d", code)
	}

	// Bob is in no company: Acme doesn't exist for him; nor for the owner of the server, who isn't in it.
	bob := e.browser()
	bob.get("/setup/" + outsiderLink)
	bob.post("/setup/"+outsiderLink, url.Values{"password": {pw}, "again": {pw}})
	bob.confirmTOTP()
	for name, br := range map[string]*browser{"an outsider": bob, "the owner": owner} {
		for _, p := range []string{"/c/" + acme, "/c/" + acme + "/audit.csv"} {
			if code, _ := br.get(p); code != http.StatusNotFound {
				t.Errorf("%s: %s: %d", name, p, code)
			}
		}
	}
}

func TestFormsNeedTheirToken(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.enroll("owner@example.com")
	b.get("/admin")
	for name, c := range map[string]struct {
		form   url.Values
		header []string
	}{
		"no token":          {url.Values{"name": {"X"}, "csrf": {""}}, nil},
		"a wrong token":     {url.Values{"name": {"X"}, "csrf": {"AAAA"}}, nil},
		"from another site": {url.Values{"name": {"X"}}, []string{"Sec-Fetch-Site", "cross-site"}},
		"another origin":    {url.Values{"name": {"X"}}, []string{"Origin", "https://evil.example"}},
	} {
		b.get("/admin") // a page with the token, so a case without one leaves it out on purpose
		if code, _ := b.post("/admin/company", c.form, c.header...); code != http.StatusForbidden {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, body := b.get("/admin"); code != http.StatusOK || strings.Contains(body, ">X <") {
		t.Fatal("a company was made by a refused form")
	}
	// The sign-in form from another site is refused too.
	if code, _ := e.browser().post("/signin", url.Values{"email": {"owner@example.com"}, "password": {pw}},
		"Sec-Fetch-Site", "cross-site"); code != http.StatusForbidden {
		t.Errorf("sign-in from another site: %d", code)
	}
}

func TestNotSignedIn(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, p := range []string{"/", "/admin", "/c/00000000-0000-0000-0000-000000000000", "/signin/code", "/signin/totp"} {
		if code, _ := b.get(p); code != http.StatusSeeOther {
			t.Errorf("%s: %d, want a redirect to /signin", p, code)
		}
	}
	if code, _ := b.post("/admin/company", url.Values{"name": {"X"}}); code != http.StatusForbidden {
		t.Errorf("a form without a session: %d", code)
	}
	if code, _ := b.get("/setup/nope"); code != http.StatusNotFound {
		t.Errorf("an unknown setup link: %d", code)
	}
}

func TestLanguages(t *testing.T) {
	e := setup(t)
	b := e.browser()
	if _, body := b.get("/signin?lang=pl"); !strings.Contains(body, "Logowanie") || !strings.Contains(body, `lang="pl"`) {
		t.Fatal("?lang=pl")
	}
	if _, body := b.get("/signin"); !strings.Contains(body, "Logowanie") {
		t.Fatal("the language isn't kept")
	}
	if _, body := e.browser().get("/signin", "Accept-Language", "de-AT,de;q=0.9,en;q=0.5"); !strings.Contains(body, "Anmelden") {
		t.Fatal("Accept-Language de")
	}
	if _, body := e.browser().get("/signin", "Accept-Language", "ja"); !strings.Contains(body, "Sign in") {
		t.Fatal("an unknown language falls back to English")
	}
}

var placeholder = regexp.MustCompile(`%(\[\d+\])?[sdv]`)
var templateKey = regexp.MustCompile(`\{\{t "([a-z.]+)"`)

// Every language has every message, with the same placeholders, and every message a template uses exists.
func TestCatalogs(t *testing.T) {
	en := catalogs["en"]
	for _, l := range languages {
		m := catalogs[l]
		for k, v := range en {
			got, ok := m[k]
			if !ok || strings.TrimSpace(got) == "" {
				t.Errorf("%s: %s missing", l, k)
				continue
			}
			if a, b := placeholder.FindAllString(v, -1), placeholder.FindAllString(got, -1); strings.Join(a, "") != strings.Join(b, "") {
				t.Errorf("%s: %s has placeholders %v, English %v", l, k, b, a)
			}
		}
		for k := range m {
			if _, ok := en[k]; !ok {
				t.Errorf("%s: %s is not in English", l, k)
			}
		}
	}
	names, _ := fs.Glob(files, "templates/*.html")
	for _, n := range names {
		b, _ := fs.ReadFile(files, n)
		for _, m := range templateKey.FindAllStringSubmatch(string(b), -1) {
			if _, ok := en[m[1]]; !ok {
				t.Errorf("%s uses %s, which has no message", n, m[1])
			}
		}
	}
	for _, s := range agentproto.BIOSUpdateStates { // the BIOS update's states the computer's page shows
		if _, ok := en["fw.upd.s."+s]; !ok {
			t.Errorf("the BIOS update's state %s has no words (fw.upd.s.%s)", s, s)
		}
	}
	for k := range agentproto.ActivityKinds { // a program's kind on a person's statistics
		if _, ok := en["stats.kind."+k]; k != "" && !ok {
			t.Errorf("a program's kind %s has no words (stats.kind.%s)", k, k)
		}
	}
	for _, r := range statements.ServerRights { // the rights in a person's form and an SSO rule's
		for _, k := range []string{"memberrights.right." + r, "tokens.r." + r} {
			if _, ok := en[k]; !ok {
				t.Errorf("the right %s has no words (%s)", r, k)
			}
		}
	}
	for _, s := range invSections { // the computer page's headings of the sections it knows
		if _, ok := en["inv.s."+s]; !ok {
			t.Errorf("the inventory's section %s has no heading (inv.s.%s)", s, s)
		}
	}
	for _, k := range []string{"role.admin", "role.person", "error.signin", "error.code", "error.locked", "error.toomany",
		"error.setup", "error.weak", "error.session", "error.notfound", "error.forbidden", "error.internal",
		"error.exists", "error.badinput", "error.lockedsetup", "error.notpending", "password.mismatch"} {
		if _, ok := en[k]; !ok {
			t.Errorf("%s, used by the code, has no message", k)
		}
	}
}

// testWriter sends the panel's errors to the test's log.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

func TestExpiredLinkAndNewLink(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	secret := owner.enroll("owner@example.com")
	owner.get("/admin") // the page of the recovery codes has no form, so no token
	_, body := owner.post("/admin/invite", url.Values{"email": {"carl@example.com"}})
	old := linkRe.FindStringSubmatch(body)[1]
	if !strings.Contains(body, "link works until") {
		t.Fatal("the link's expiry isn't shown")
	}
	e.clock.add(auth.SetupLinkValid + time.Hour)
	if code, _ := e.browser().get("/setup/" + old); code != http.StatusNotFound {
		t.Fatalf("an expired link: %d", code)
	}
	// The owner's session ended meanwhile (idle): sign in again, with a code from the app.
	owner.post("/signin", url.Values{"email": {"owner@example.com"}, "password": {pw}})
	if code, _ := owner.post("/signin/code", url.Values{"code": {totpNow(t, secret, e.clock.now())}}); code != http.StatusOK {
		t.Fatalf("signing in again: %d", code)
	}
	owner.get("/admin")
	code, body := owner.post("/admin/link", url.Values{"account": {owner.idOf("carl@example.com")}})
	m := linkRe.FindStringSubmatch(body)
	if code != http.StatusOK || m == nil || m[1] == old {
		t.Fatalf("a new link: %d", code)
	}
	if code, _ := e.browser().get("/setup/" + m[1]); code != http.StatusOK {
		t.Fatalf("the new link: %d", code)
	}
	owner.get("/admin")
	if code, _ := owner.post("/admin/link", url.Values{"account": {owner.idOf("owner@example.com")}}); code != http.StatusConflict {
		t.Fatalf("a new link for an account set up already: %d", code)
	}
}

func TestClientAddrWalksProxies(t *testing.T) {
	s := &Server{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::1/128")}}
	cases := []struct {
		peer string
		xff  []string
		want string
	}{
		{"10.1.2.3:1", []string{"203.0.113.9, 198.51.100.7"}, "198.51.100.7"},
		{"10.1.2.3:1", []string{"6.6.6.6", "198.51.100.7"}, "198.51.100.7"}, // a second header line is read too
		{"10.1.2.3:1", []string{"198.51.100.7, 10.9.9.9"}, "198.51.100.7"},  // past a second trusted proxy
		{"10.1.2.3:1", []string{"198.51.100.7, not-an-ip"}, "10.1.2.3"},     // a bad entry stops at the proxy
		{"10.1.2.3:1", nil, "10.1.2.3"},
		{"192.0.2.1:1", []string{"198.51.100.7"}, "192.0.2.1"}, // not a trusted peer: its header is ignored
		{"[2001:db8::1]:1", []string{"2001:db8:5::9"}, "2001:db8:5::9"},
		{"[::ffff:10.1.2.3]:1", []string{"198.51.100.7"}, "198.51.100.7"},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.peer
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := s.clientAddr(r); got != c.want {
			t.Errorf("%s %q: %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
	if redact("//setup/secret-token") != "//setup/…" || redact("/setup/x") != "/setup/…" {
		t.Error("redact")
	}
}

// postJSON sends a passkey request with the CSRF token of the last page, or a given one.
func (b *browser) postJSON(path, csrfToken string, body []byte) (int, []byte) {
	b.e.t.Helper()
	if csrfToken == "" {
		if m := regexp.MustCompile(`data-csrf="([^"]+)"`).FindStringSubmatch(b.last); m != nil {
			csrfToken = m[1]
		}
	}
	if body == nil {
		body = []byte("{}")
	}
	req, _ := http.NewRequest(http.MethodPost, b.e.srv.URL+path, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	if csrfToken != "-" {
		req.Header.Set("X-CSRF-Token", csrfToken)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func TestPasskeyInThePanel(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://localhost" // the relying party: browsers refuse an IP address as its id
	b := e.browser()
	secret := b.enroll("owner@example.com")
	pk := authtest.NewPasskey("localhost", "https://localhost")

	code, body := b.get("/account")
	if code != http.StatusOK || !strings.Contains(body, `src="/static/passkey.js"`) || !strings.Contains(body, "Add a passkey") {
		t.Fatalf("account page: %d", code)
	}
	if code, _ := b.postJSON("/account/passkey/begin", "-", nil); code != http.StatusForbidden {
		t.Fatalf("begin without the CSRF header: %d", code)
	}
	code, opts := b.postJSON("/account/passkey/begin", "", nil)
	if code != http.StatusOK {
		t.Fatalf("begin: %d %s", code, opts)
	}
	answer, err := pk.Register(opts)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := b.postJSON("/account/passkey/finish?name=YubiKey", "", answer); code != http.StatusOK ||
		!strings.Contains(string(out), `"redirect":"/account"`) {
		t.Fatalf("finish: %d %s", code, out)
	}
	if _, body := b.get("/account"); !strings.Contains(body, "<td>YubiKey") {
		t.Fatal("the passkey isn't listed")
	}

	// Signing in again: the code page offers the passkey; the passkey makes the session full.
	b.post("/signout", nil)
	e.clock.add(time.Minute)
	if _, body := b.post("/signin", url.Values{"email": {"owner@example.com"}, "password": {pw}}); !strings.Contains(body, "Use a passkey") {
		t.Fatal("the code page doesn't offer the passkey")
	}
	code, opts = b.postJSON("/signin/passkey/begin", "", nil)
	if code != http.StatusOK {
		t.Fatalf("sign-in begin: %d", code)
	}
	wrong, _ := authtest.NewPasskey("localhost", "https://localhost").Assert(opts)
	if code, _ := b.postJSON("/signin/passkey/finish", "", wrong); code != http.StatusBadRequest {
		t.Fatalf("another key: %d", code)
	}
	b.get("/signin/code")
	_, opts = b.postJSON("/signin/passkey/begin", "", nil)
	answer, _ = pk.Assert(opts)
	if code, out := b.postJSON("/signin/passkey/finish", "", answer); code != http.StatusOK || !strings.Contains(string(out), `"redirect":"/"`) {
		t.Fatalf("sign-in finish: %d %s", code, out)
	}
	if code, body := b.get("/"); code != http.StatusOK || !strings.Contains(body, "belong to any company yet.") {
		t.Fatalf("home after the passkey: %d", code)
	}
	_ = secret

	// Removing it.
	b.get("/account")
	id := regexp.MustCompile(`name="id" value="([^"]+)"`).FindStringSubmatch(b.last)
	if id == nil {
		t.Fatal("no remove form")
	}
	if code, _ := b.post("/account/passkey/remove", url.Values{"id": {id[1]}}); code != http.StatusOK {
		t.Fatalf("remove: %d", code)
	}
	if _, body := b.get("/account"); strings.Contains(body, "<td>YubiKey") {
		t.Fatal("the passkey is still listed")
	}
	resp, err := b.c.Get(e.srv.URL + "/static/passkey.js")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("passkey.js served as %q", ct)
	}
}

func TestPasskeysNeedThePublicURL(t *testing.T) {
	e := setup(t) // PublicURL unset: the relying party would come from a Host header, so there are no passkeys
	b := e.browser()
	b.enroll("owner@example.com")
	if _, body := b.get("/account"); strings.Contains(body, `data-passkey="register"`) || !strings.Contains(body, "WMANAGER_PUBLIC_URL") {
		t.Fatal("the account page offers passkeys without the panel's address")
	}
	tok := csrfRe.FindStringSubmatch(b.last)[1] // from the sign-out form: the page has no passkey button
	if code, out := b.postJSON("/account/passkey/begin", tok, nil); code != http.StatusNotFound || !strings.Contains(string(out), "unavailable") {
		t.Fatalf("begin without the panel's address: %d %s", code, out)
	}
}

func TestPasskeyJSONAfterTheSessionEnds(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://localhost"
	b := e.browser()
	b.enroll("owner@example.com")
	b.get("/account")
	e.clock.add(auth.SessionIdle + time.Hour)
	if code, out := b.postJSON("/account/passkey/begin", "", nil); code != http.StatusUnauthorized || !strings.Contains(string(out), "signin") {
		t.Fatalf("a JSON request after the session ended: %d %s", code, out)
	}
}

// api calls the sign API with a token (or none).
func (e *env) api(method, path, tok string, body any) (int, []byte) {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := jsonv2.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+"/api/sign/v1/"+path, rdr)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

var signCodeRe = regexp.MustCompile(`<code class="secret">([A-Z2-9]{5}-[A-Z2-9]{5})</code>`)

// signIn connects wmanager-sign for a browser that is signed in: a code from the account page, exchanged.
func (b *browser) signIn() (tok, account string) {
	t := b.e.t
	t.Helper()
	b.get("/account")
	_, body := b.post("/account/sign-code", nil)
	m := signCodeRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no code on the account page: %s", body)
	}
	code, out := b.e.api("POST", "login", "", map[string]string{"code": strings.ToLower(m[1])})
	var login struct {
		Token   string `json:"token"`
		Account string `json:"account"`
	}
	if code != http.StatusOK || jsonv2.Unmarshal(out, &login) != nil || login.Token == "" {
		t.Fatalf("login: %d %s", code, out)
	}
	return login.Token, login.Account
}

// registerKey registers a software key for the account, with its proof.
func (e *env) registerKey(tok, account string, k *softkey.Key) (int, []byte) {
	e.t.Helper()
	proof, err := k.SignStatement(verify.MakeKeyProof(e.panel.PublicURL, account, e.clock.now()), softkey.Options{})
	if err != nil {
		e.t.Fatal(err)
	}
	return e.api("POST", "keys", tok, map[string]any{"cose": k.COSEKey(), "proof": proof})
}

// person makes an account, signs it in in a browser of its own, and puts it into the company with the role.
func (e *env) person(owner *browser, email, company, role string) *browser {
	e.t.Helper()
	id, err := accounts.CreateAccount(context.Background(), e.panel.Store, accounts.SystemActor, email, "Person", pw, false)
	if err != nil {
		e.t.Fatal(err)
	}
	if company != "" {
		owner.get("/admin")
		if code, _ := owner.post("/admin/member", url.Values{"company": {company}, "account": {id}, "role": {role}}); code != http.StatusOK {
			e.t.Fatalf("add %s: %d", email, code)
		}
	}
	b := e.browser()
	b.enroll(email)
	return b
}

func firstList(t *testing.T, k *softkey.Key, at time.Time) verify.Signed {
	t.Helper()
	l := verify.Admins{Format: 1, Type: "admins", SignedAt: at, Nonce: strings.Repeat("ab", 16), Sequence: 1,
		Administrators: []verify.Administrator{{Name: "Owner", Keys: []verify.Key{k.ListKey()}}}}
	raw, _ := verify.Marshal(l)
	s, err := k.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func nextList(t *testing.T, prev verify.Signed, seq int64, by *softkey.Key, at time.Time, admins ...*softkey.Key) verify.Signed {
	t.Helper()
	h := prev.Hash()
	var ks []verify.Key
	for _, a := range admins {
		ks = append(ks, a.ListKey())
	}
	var company string
	if seq == 2 {
		company = hex.EncodeToString(h[:])
	} else {
		var p verify.Admins
		if err := jsonv2.Unmarshal(prev.Statement, &p); err != nil {
			t.Fatal(err)
		}
		company = p.Company
	}
	l := verify.Admins{Format: 1, Type: "admins", SignedAt: at, Company: company, Sequence: seq,
		Previous: hex.EncodeToString(h[:]), Administrators: []verify.Administrator{{Name: "Owner", Keys: ks}}}
	raw, _ := verify.Marshal(l)
	s, err := by.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSignAPI(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})

	tok, account := owner.signIn()
	if account != me {
		t.Fatalf("login names account %s, not %s", account, me)
	}
	if code, out := e.api("GET", "me", tok, nil); code != http.StatusOK || !strings.Contains(string(out), `"name":"Acme"`) ||
		strings.Contains(string(out), "fingerprint") || !strings.Contains(string(out), me) {
		t.Fatalf("me: %d %s", code, out)
	}

	// A key registered, the first admin list signed with it, then a second.
	anna, _ := softkey.New(verify.ES256)
	if code, out := e.registerKey(tok, account, anna); code != http.StatusOK || !strings.Contains(string(out), anna.ID()) {
		t.Fatalf("register a key: %d %s", code, out)
	}
	if code, _ := e.registerKey(tok, account, anna); code != http.StatusOK {
		t.Fatalf("the same key again: %d", code)
	}
	if code, out := e.api("GET", "companies/"+acme+"/keys", tok, nil); code != http.StatusOK || strings.Count(string(out), anna.ID()) != 1 {
		t.Fatalf("the company's keys: %d %s", code, out)
	}
	now := e.clock.now().UTC()
	s1 := firstList(t, anna, now)
	code, out := e.api("POST", "companies/"+acme+"/chain", tok, s1)
	if code != http.StatusOK || !strings.Contains(string(out), verify.Fingerprint(s1.Hash())) {
		t.Fatalf("the first list: %d %s", code, out)
	}
	if code, _ := e.api("POST", "companies/"+acme+"/chain", tok, s1); code != http.StatusConflict {
		t.Fatalf("the first list again: %d", code)
	}
	if code, _ := e.api("POST", "companies/"+acme+"/chain", tok, firstList(t, anna, now.Add(time.Second))); code != http.StatusConflict {
		t.Fatalf("a second first list: %d", code)
	}
	stranger, _ := softkey.New(verify.ES256)
	if code, _ := e.api("POST", "companies/"+acme+"/chain", tok, nextList(t, s1, 2, stranger, now, anna)); code != http.StatusConflict {
		t.Fatalf("a list signed by a stranger: %d", code)
	}
	s2 := nextList(t, s1, 2, anna, now, anna)
	if code, out := e.api("POST", "companies/"+acme+"/chain", tok, s2); code != http.StatusOK || !strings.Contains(string(out), `"sequence":2`) {
		t.Fatalf("the second list: %d %s", code, out)
	}
	var chain struct {
		Lists []verify.Signed `json:"lists"`
	}
	code, out = e.api("GET", "companies/"+acme+"/chain", tok, nil)
	if code != http.StatusOK || jsonv2.Unmarshal(out, &chain) != nil || len(chain.Lists) != 2 {
		t.Fatalf("the chain: %d %s", code, out)
	}
	if _, err := verify.VerifyChain(verify.Fingerprint(s1.Hash()), chain.Lists); err != nil {
		t.Fatalf("the chain as handed out: %v", err)
	}
	if code, out := e.api("GET", "me", tok, nil); code != http.StatusOK || !strings.Contains(string(out), verify.Fingerprint(s1.Hash())) {
		t.Fatalf("me after the first list: %d %s", code, out)
	}
	_, body := owner.get("/c/" + acme)
	if !strings.Contains(body, verify.Fingerprint(s1.Hash())) || !strings.Contains(body, "Admin list number 2") ||
		!strings.Contains(body, "admins.signed") {
		t.Fatal("the company page doesn't show the chain and its audit entries")
	}
	if code, _ := e.api("GET", "time", "", nil); code != http.StatusOK {
		t.Fatalf("time: %d", code)
	}

	// The same chain under a second company is refused.
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Other"}})
	other := owner.idOf("Other")
	owner.post("/admin/member", url.Values{"company": {other}, "account": {me}, "role": {"admin"}})
	if code, _ := e.api("POST", "companies/"+other+"/chain", tok, s1); code != http.StatusConflict {
		t.Fatalf("Acme's first list for another company: %d", code)
	}

	// A list changed by hand in the database shows on the company page.
	db := storetest.Superuser(t, e.panel.Store)
	bad := s2
	bad.Signature = append([]byte{}, s2.Signature...)
	bad.Signature[len(bad.Signature)-1] ^= 1
	raw, _ := jsonv2.Marshal(bad)
	if _, err := db.Exec(context.Background(), `UPDATE admin_lists SET signed = $1 WHERE sequence = 2`, raw); err != nil {
		t.Fatal(err)
	}
	if _, body := owner.get("/c/" + acme); !strings.Contains(body, "The stored admin lists don&#39;t check") {
		t.Fatal("a broken stored chain doesn't show")
	}
	if code, _ := e.api("POST", "companies/"+acme+"/chain", tok, nextList(t, s2, 3, anna, now, anna)); code != http.StatusConflict {
		t.Fatalf("a list over a broken stored chain: %d", code)
	}

	// Disconnected from the panel: the token stops working, and so does a code still waiting.
	owner.get("/account")
	_, body = owner.post("/account/sign-code", nil)
	waiting := signCodeRe.FindStringSubmatch(body)
	owner.post("/account/sign-revoke", nil)
	if code, _ := e.api("GET", "me", tok, nil); code != http.StatusUnauthorized {
		t.Fatalf("a token after disconnecting: %d", code)
	}
	if code, _ := e.api("POST", "login", "", map[string]string{"code": waiting[1]}); code != http.StatusUnauthorized {
		t.Fatalf("a code made before disconnecting: %d", code)
	}
}

func TestSignAPIRefusals(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	secret := owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	s1 := firstList(t, anna, e.clock.now().UTC())
	if code, _ := e.api("POST", "companies/"+acme+"/chain", tok, s1); code != http.StatusOK {
		t.Fatalf("the first list: %d", code)
	}

	// A person (not an administrator) and an outsider.
	person := e.person(owner, "person@example.com", acme, "person")
	ptok, paccount := person.signIn()
	outsider := e.person(owner, "outsider@example.com", "", "")
	otok, _ := outsider.signIn()
	s2 := nextList(t, s1, 2, anna, e.clock.now().UTC(), anna)
	for _, c := range []struct {
		name, method, path, tok string
		body                    any
		want                    int
	}{
		{"a person appends", "POST", "companies/" + acme + "/chain", ptok, s2, http.StatusForbidden},
		{"a person lists the keys", "GET", "companies/" + acme + "/keys", ptok, nil, http.StatusForbidden},
		{"an outsider reads the chain", "GET", "companies/" + acme + "/chain", otok, nil, http.StatusForbidden},
		{"an outsider appends", "POST", "companies/" + acme + "/chain", otok, s2, http.StatusForbidden},
		{"an outsider lists the keys", "GET", "companies/" + acme + "/keys", otok, nil, http.StatusForbidden},
		{"a company that doesn't exist", "GET", "companies/00000000-0000-0000-0000-000000000000/chain", tok, nil, http.StatusForbidden},
		{"an id that isn't one", "GET", "companies/not-an-id/chain", tok, nil, http.StatusNotFound},
		{"a call that doesn't exist", "GET", "nothing", tok, nil, http.StatusNotFound},
		{"no token", "GET", "me", "", nil, http.StatusUnauthorized},
		{"a wrong token", "GET", "me", "nope", nil, http.StatusUnauthorized},
		{"an unknown member", "POST", "keys", tok, map[string]string{"other": "x"}, http.StatusBadRequest},
		{"a key without a proof", "POST", "keys", tok, map[string][]byte{"cose": anna.COSEKey()}, http.StatusBadRequest},
	} {
		code, out := e.api(c.method, c.path, c.tok, c.body)
		if code != c.want || !strings.HasPrefix(string(out), `{"error":`) {
			t.Errorf("%s: %d %s, want %d and JSON", c.name, code, out, c.want)
		}
	}
	if code, _ := e.api("GET", "companies/"+acme+"/chain", ptok, nil); code != http.StatusOK {
		t.Errorf("a person reads the chain: %d", code)
	}

	// Keys: a proof for another server, for another account, a key someone else registered, the cap.
	elsewhere, _ := anna.SignStatement(verify.MakeKeyProof("https://other.example.com", account, e.clock.now()), softkey.Options{})
	if code, _ := e.api("POST", "keys", tok, map[string]any{"cose": anna.COSEKey(), "proof": elsewhere}); code != http.StatusBadRequest {
		t.Errorf("a proof made for another server: %d", code)
	}
	url0 := e.panel.PublicURL
	e.panel.PublicURL = ""
	if code, _ := e.registerKey(tok, account, anna); code != http.StatusServiceUnavailable {
		t.Errorf("a key without WMANAGER_PUBLIC_URL: %d", code)
	}
	e.panel.PublicURL = url0
	proof, _ := anna.SignStatement(verify.MakeKeyProof(e.panel.PublicURL, account, e.clock.now()), softkey.Options{})
	if code, _ := e.api("POST", "keys", ptok, map[string]any{"cose": anna.COSEKey(), "proof": proof}); code != http.StatusBadRequest {
		t.Errorf("the owner's proof sent by a person: %d", code)
	}
	if code, _ := e.registerKey(ptok, paccount, anna); code != http.StatusConflict {
		t.Errorf("a key registered by another account: %d", code)
	}
	for i := 1; i < chains.MaxKeys; i++ {
		k, _ := softkey.New(verify.EdDSA)
		if code, _ := e.registerKey(tok, account, k); code != http.StatusOK {
			t.Fatalf("key %d: %d", i+1, code)
		}
	}
	k, _ := softkey.New(verify.EdDSA)
	if code, _ := e.registerKey(tok, account, k); code != http.StatusConflict {
		t.Errorf("a key over the cap: %d", code)
	}

	// A code needs a fresh second factor, works for 5 minutes, and gives a token for 12 hours.
	e.clock.add(auth.FreshFor + time.Minute)
	owner.get("/account")
	if _, body := owner.post("/account/sign-code", nil); signCodeRe.MatchString(body) || !strings.Contains(body, "sign in again") {
		t.Error("a code for a session whose second factor is old")
	}
	late := e.browser()
	late.get("/signin")
	late.post("/signin", url.Values{"email": {"owner@example.com"}, "password": {pw}})
	if code, _ := late.post("/signin/code", url.Values{"code": {totpNow(t, secret, e.clock.now())}}); code != http.StatusOK {
		t.Fatalf("signing in again: %d", code)
	}
	late.get("/account")
	_, body := late.post("/account/sign-code", nil)
	m := signCodeRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no code after signing in again")
	}
	e.clock.add(auth.SignCodeLife + time.Second)
	if code, _ := e.api("POST", "login", "", map[string]string{"code": m[1]}); code != http.StatusUnauthorized {
		t.Errorf("an expired code: %d", code)
	}
	e.clock.add(auth.SignTokenLife - auth.SignCodeLife - auth.FreshFor)
	if code, _ := e.api("GET", "me", tok, nil); code != http.StatusUnauthorized {
		t.Errorf("an expired token: %d", code)
	}

	// A disabled account: its token stops working (it worked just before).
	e.clock.add(-time.Hour) // back within the person's token
	if code, _ := e.api("GET", "me", ptok, nil); code != http.StatusOK {
		t.Fatalf("the person's token before disabling: %d", code)
	}
	db := storetest.Superuser(t, e.panel.Store)
	if _, err := db.Exec(context.Background(), `UPDATE accounts SET disabled = true WHERE email = 'person@example.com'`); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.api("GET", "me", ptok, nil); code != http.StatusUnauthorized {
		t.Errorf("a disabled account's token: %d", code)
	}

	// Guessing: the limit per address answers 429.
	var last int
	for range auth.PerAddress + 1 {
		last, _ = e.api("POST", "login", "", map[string]string{"code": "AAAAA-AAAAA"})
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("guessing codes: %d", last)
	}
}

func TestStatesAPI(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	s1 := firstList(t, anna, e.clock.now().UTC())
	if code, _ := e.api("POST", "companies/"+acme+"/chain", tok, s1); code != http.StatusOK {
		t.Fatalf("the first list: %d", code)
	}
	ctx := context.Background()
	script := []byte("Write-Output 'hello'\n")
	h, err := statements.PutFile(ctx, e.panel.Store, account, acme, script)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := statements.SaveDraft(ctx, e.panel.Store, account, acme, "state", []byte(`{"files": {}}`))
	if err != nil {
		t.Fatal(err)
	}

	if code, out := e.api("GET", "companies/"+acme+"/drafts", tok, nil); code != http.StatusOK || !strings.Contains(string(out), draft) ||
		strings.Contains(string(out), `"body"`) {
		t.Fatalf("drafts: %d %s", code, out)
	}
	if code, out := e.api("GET", "companies/"+acme+"/drafts/"+draft, tok, nil); code != http.StatusOK || !strings.Contains(string(out), `"body"`) {
		t.Fatalf("a draft: %d %s", code, out)
	}
	if code, _ := e.api("GET", "companies/"+acme+"/drafts/x", tok, nil); code != http.StatusNotFound {
		t.Fatalf("a draft id that isn't one: %d", code)
	}
	var f struct {
		Content []byte `json:"content"`
	}
	code, out := e.api("GET", "companies/"+acme+"/files/"+hex.EncodeToString(h[:]), tok, nil)
	if code != http.StatusOK || jsonv2.Unmarshal(out, &f) != nil || string(f.Content) != string(script) {
		t.Fatalf("a file: %d %s", code, out)
	}
	for _, p := range []string{"files/" + strings.Repeat("0", 64), "files/xyz", "files/" + strings.ToUpper(hex.EncodeToString(h[:]))} {
		if code, _ := e.api("GET", "companies/"+acme+"/"+p, tok, nil); code != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, code)
		}
	}
	if code, out := e.api("GET", "companies/"+acme+"/state", tok, nil); code != http.StatusOK || !strings.Contains(string(out), `"state":null`) {
		t.Fatalf("no state yet: %d %s", code, out)
	}

	company := hex.EncodeToString(func() []byte { x := s1.Hash(); return x[:] }())
	state := func(serial int64, server string) verify.Signed {
		raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
			Company: company, Admins: 1, Serial: serial, Server: server, Release: strings.Repeat("ab", 32), Settings: verify.DefaultSettings(), Computers: []verify.Computer{},
			Files:   map[string]string{"groups/office/hello.ps1": hex.EncodeToString(h[:])},
			Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
		s, err := anna.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if code, _ := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": state(1, "https://other.example.com")}); code != http.StatusConflict {
		t.Fatalf("a state for another server: %d", code)
	}
	if code, _ := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": state(1, "https://wm.example.com"), "draft": "x"}); code != http.StatusNotFound {
		t.Fatalf("a draft id that isn't one: %d", code)
	}
	if code, out := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": state(1, "https://wm.example.com"), "draft": draft}); code != http.StatusOK || !strings.Contains(string(out), `"serial":1`) {
		t.Fatalf("a state: %d %s", code, out)
	}
	if code, _ := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": state(1, "https://wm.example.com")}); code != http.StatusConflict {
		t.Fatalf("the same serial again: %d", code)
	}
	var got struct {
		State *verify.Signed `json:"state"`
	}
	code, out = e.api("GET", "companies/"+acme+"/state", tok, nil)
	if code != http.StatusOK || jsonv2.Unmarshal(out, &got) != nil || got.State == nil {
		t.Fatalf("the state: %d %s", code, out)
	}
	ch, _ := verify.VerifyChain(verify.Fingerprint(s1.Hash()), []verify.Signed{s1})
	if _, err := ch.VerifyState(*got.State, verify.Position{}); err != nil {
		t.Fatalf("the state as handed out: %v", err)
	}
	if code, out := e.api("GET", "companies/"+acme+"/drafts", tok, nil); code != http.StatusOK || strings.Contains(string(out), draft) {
		t.Fatalf("the draft after signing: %d %s", code, out)
	}

	// A person and an outsider.
	person := e.person(owner, "person@example.com", acme, "person")
	ptok, _ := person.signIn()
	outsider := e.person(owner, "outsider@example.com", "", "")
	otok, _ := outsider.signIn()
	for _, c := range []struct {
		name, method, path, tok string
		body                    any
		want                    int
	}{
		{"a person's drafts", "GET", "drafts", ptok, nil, http.StatusForbidden},
		{"a person's state", "POST", "states", ptok, map[string]any{"signed": state(2, "https://wm.example.com")}, http.StatusForbidden},
		{"an outsider's file", "GET", "files/" + hex.EncodeToString(h[:]), otok, nil, http.StatusForbidden},
		{"an outsider's state", "GET", "state", otok, nil, http.StatusForbidden},
	} {
		if code, _ := e.api(c.method, "companies/"+acme+"/"+c.path, c.tok, c.body); code != c.want {
			t.Errorf("%s: %d, want %d", c.name, code, c.want)
		}
	}
	if code, _ := e.api("GET", "companies/"+acme+"/state", ptok, nil); code != http.StatusOK {
		t.Fatalf("a person reads the state: %d", code)
	}

	// The audit entries, as stored, for wmanager-sign to link.
	var au struct {
		Entries [][]byte `json:"entries"`
	}
	code, out = e.api("GET", "companies/"+acme+"/audit?after=0", ptok, nil)
	if code != http.StatusOK || jsonv2.Unmarshal(out, &au) != nil || len(au.Entries) < 2 || !strings.Contains(string(au.Entries[0]), `"seq":1`) {
		t.Fatalf("the audit entries: %d %s", code, out)
	}
	if code, out := e.api("GET", "companies/"+acme+"/audit?after=1", ptok, nil); code != http.StatusOK || strings.Contains(string(out), `"seq":1,`) {
		t.Fatalf("the entries after 1: %d %s", code, out)
	}
	for _, q := range []string{"", "?after=-1", "?after=x"} {
		if code, _ := e.api("GET", "companies/"+acme+"/audit"+q, ptok, nil); code != http.StatusBadRequest {
			t.Errorf("audit%s: %d", q, code)
		}
	}
	if code, _ := e.api("GET", "companies/"+acme+"/audit?after=0", otok, nil); code != http.StatusForbidden {
		t.Fatalf("an outsider's audit: %d", code)
	}
}

// An upload of add-file takes longer than the server's read and write timeouts, as a large file over the internet
// does: it goes through while it keeps coming.
func TestSlowUpload(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL, e.panel.FilesDir = "https://wm.example.com", t.TempDir()
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	tok, _ := owner.signIn()

	srv := httptest.NewUnstartedServer(e.panel.Handler())
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 300*time.Millisecond, 600*time.Millisecond
	srv.StartTLS()
	defer srv.Close()
	chunk := bytes.Repeat([]byte{0x4d, 0x5a, 0, 1}, signapi.UploadPace/4)
	const chunks = 5
	whole := sha256.New()
	for range chunks {
		whole.Write(chunk)
	}
	h := hex.EncodeToString(whole.Sum(nil))
	put := func(body io.Reader, size int64) (int, string) {
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/sign/v1/companies/"+acme+"/files/"+h, body)
		req.ContentLength = size
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := srv.Client().Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	pr, pw := io.Pipe()
	go func() {
		for range chunks {
			time.Sleep(250 * time.Millisecond)
			pw.Write(chunk)
		}
		pw.Close()
	}()
	if code, out := put(pr, int64(chunks*len(chunk))); code != http.StatusOK {
		t.Fatalf("a slow upload: %d %s", code, out)
	}
	// The API's other answers: a wrong hash, no folder (the limits are StoreFile's own test).
	if code, _ := put(bytes.NewReader(chunk), int64(len(chunk))); code != http.StatusBadRequest {
		t.Errorf("a wrong hash: %d", code)
	}
	e.panel.FilesDir = ""
	if code, _ := put(bytes.NewReader(chunk), int64(len(chunk))); code != http.StatusServiceUnavailable {
		t.Errorf("no folder: %d", code)
	}
}

// fakeAgent is a computer with a software key, as the agent's protocol has it (docs/agent.md).
type fakeAgent struct {
	e   *env
	key *ecdsa.PrivateKey
	id  string
	n   atomic.Int64 // the tests' clock stands still: each request a nanosecond later, as a real agent's are
}

func newAgent(t *testing.T, e *env) *fakeAgent {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return &fakeAgent{e: e, key: k, id: computers.ID(spki)}
}

func (a *fakeAgent) enroll(token, name string, at time.Time) (int, []byte) {
	spki, _ := x509.MarshalPKIXPublicKey(&a.key.PublicKey)
	th := computers.TokenHash(token)
	ts := at.UTC().Format(time.RFC3339Nano)
	d := agentproto.EnrollDigest(a.e.panel.PublicURL, hex.EncodeToString(th[:]), a.id, name, ts)
	proof, _ := ecdsa.SignASN1(rand.Reader, a.key, d[:])
	return a.e.agentCall(http.MethodPost, "enroll", "", map[string]any{"token": token, "public_key": spki, "name": name,
		"time": ts, "proof": proof})
}

func (a *fakeAgent) sign(method, path string, at time.Time, body []byte) (string, []byte) {
	ts := at.Add(time.Duration(a.n.Add(1))).UTC().Format(time.RFC3339Nano)
	d := agentproto.RequestDigest(a.e.panel.PublicURL, method, path, ts, body)
	sig, _ := ecdsa.SignASN1(rand.Reader, a.key, d[:])
	return ts, sig
}

func (a *fakeAgent) authorization(method, path string, at time.Time, body []byte) string {
	ts, sig := a.sign(method, path, at, body)
	return "WM-Agent id=" + a.id + ", time=" + ts + ", sig=" + base64.StdEncoding.EncodeToString(sig)
}

func (e *env) agentCall(method, path, authz string, body any) (int, []byte) {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := jsonv2.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+"/api/agent/v1/"+path, rdr)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (a *fakeAgent) poll(lists int, serial int64) (int, []byte) {
	admins := int64(0)
	if serial > 0 {
		admins = 1 // the tests' states are under the first admin list
	}
	path := fmt.Sprintf("/api/agent/v1/poll?lists=%d&admins=%d&serial=%d", lists, admins, serial)
	return a.e.agentCall(http.MethodGet, strings.TrimPrefix(path, "/api/agent/v1/"), a.authorization(http.MethodGet, path, a.e.clock.now(), nil), nil)
}

func TestAgentAPI(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL, e.panel.PollFor = "https://wm.example.com", time.Second
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	owner.post("/admin/company", url.Values{"name": {"Other"}})
	acme, other, me := owner.idOf("Acme"), owner.idOf("Other"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	owner.post("/admin/member", url.Values{"company": {other}, "account": {me}, "role": {"admin"}})
	tok, account := owner.signIn()
	ctx := context.Background()
	token, err := computers.CreateToken(ctx, e.panel.Store, account, acme, computers.DefaultTokenLife, 2, e.clock.now())
	if err != nil {
		t.Fatal(err)
	}

	pc := newAgent(t, e)
	now := e.clock.now()
	for name, c := range map[string]struct {
		token, name string
		at          time.Time
		want        int
	}{
		"a wrong token":     {"AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", "PC", now, http.StatusUnauthorized},
		"an old proof":      {token, "PC", now.Add(-time.Hour), http.StatusUnauthorized},
		"a name with a tab": {token, "P\tC", now, http.StatusBadRequest},
	} {
		if code, out := pc.enroll(c.token, c.name, c.at); code != c.want {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	code, out := pc.enroll(strings.ToLower(token), "OFFICE-03", now)
	if code != http.StatusOK || !strings.Contains(string(out), pc.id) || !strings.Contains(string(out), acme) {
		t.Fatalf("enroll: %d %s", code, out)
	}
	if code, _ := pc.enroll(token, "OFFICE-03", now); code != http.StatusOK {
		t.Fatalf("the same computer again: %d", code)
	}
	// The token is for two computers; the second uses it up.
	if code, _ := newAgent(t, e).enroll(token, "OFFICE-07", now); code != http.StatusOK {
		t.Fatal("a second computer")
	}
	if code, _ := newAgent(t, e).enroll(token, "OFFICE-09", now); code != http.StatusUnauthorized {
		t.Fatalf("a token used up: %d", code)
	}
	// The same key with another company's token.
	token2, _ := computers.CreateToken(ctx, e.panel.Store, account, other, computers.DefaultTokenLife, 1, now)
	if code, _ := pc.enroll(token2, "OFFICE-03", now); code != http.StatusConflict {
		t.Fatalf("a computer of another company: %d", code)
	}

	// The poll: nothing yet, after its wait.
	code, out = pc.poll(0, 0)
	if code != http.StatusOK || !strings.Contains(string(out), `"lists":[]`) || !strings.Contains(string(out), `"state":null`) {
		t.Fatalf("an empty poll: %d %s", code, out)
	}
	// A poll waiting is woken by the first admin list.
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	s1 := firstList(t, anna, now)
	done := make(chan string)
	go func() {
		_, out := pc.poll(0, 0)
		done <- string(out)
	}()
	time.Sleep(100 * time.Millisecond)
	if code, _ := e.api("POST", "companies/"+acme+"/chain", tok, s1); code != http.StatusOK {
		t.Fatal("the first list")
	}
	select {
	case got := <-done:
		if !strings.Contains(got, `"lists":[{`) {
			t.Fatalf("the woken poll: %s", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the poll wasn't woken")
	}
	if code, out := pc.poll(1, 0); code != http.StatusOK || !strings.Contains(string(out), `"lists":[]`) {
		t.Fatalf("a poll with the list held: %d %s", code, out)
	}
	// The level of the state's format its agent takes: 1 for one that doesn't say (v1.0's), kept when it says
	level := func() int {
		t.Helper()
		var l int
		if err := e.panel.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT state_level FROM computers WHERE id = $1`, pc.id).Scan(&l)
		}); err != nil {
			t.Fatal(err)
		}
		return l
	}
	if level() != 1 {
		t.Fatalf("a v1.0 agent's level: %d", level())
	}
	lp := "/api/agent/v1/poll?lists=1&admins=0&serial=0&level=2"
	if code, _ := e.agentCall(http.MethodGet, strings.TrimPrefix(lp, "/api/agent/v1/"), pc.authorization(http.MethodGet, lp, e.clock.now(), nil), nil); code != http.StatusOK || level() != 2 {
		t.Fatalf("a v1.1 agent's level: %d %d", code, level())
	}
	if pc.poll(1, 0); level() != 1 { // put back to v1.0 (a disk image, say): it says none again
		t.Fatalf("back to v1.0: %d", level())
	}
	// The signed networks it is in now (v1.4, part 2e): kept as told, with its power; a list that doesn't read leaves
	// them; none told: in none, the power not kept
	networksNow := func() string {
		t.Helper()
		var list string
		var mains *bool
		if err := e.panel.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT networks_now::text, on_mains FROM computers WHERE id = $1`, pc.id).Scan(&list, &mains)
		}); err != nil {
			t.Fatal(err)
		}
		if mains == nil {
			return list + " -"
		}
		return list + " " + strconv.FormatBool(*mains)
	}
	netPoll := func(q string) {
		t.Helper()
		p := "/api/agent/v1/poll?lists=1&admins=0&serial=0&level=5" + q
		if code, _ := e.agentCall(http.MethodGet, strings.TrimPrefix(p, "/api/agent/v1/"), pc.authorization(http.MethodGet, p, e.clock.now(), nil), nil); code != http.StatusOK {
			t.Fatalf("a poll with %s: %d", q, code)
		}
	}
	if got := networksNow(); got != "[] -" {
		t.Fatalf("before: %s", got)
	}
	office := "3fba6824-e7fc-4543-a054-3f16f66d0167"
	netPoll("&networks=" + office + ":cable,0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01:wifi&mains=1")
	if got := networksNow(); got != `[{"id": "3fba6824-e7fc-4543-a054-3f16f66d0167", "cable": true}, {"id": "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01", "cable": false}] true` {
		t.Fatalf("told: %s", got)
	}
	netPoll("&networks=" + strings.ToUpper(office) + ":cable&mains=0")
	if got := networksNow(); !strings.HasSuffix(got, "true") || !strings.Contains(got, "0c3cd4f1") {
		t.Fatalf("a list that doesn't read: %s", got)
	}
	netPoll("&networks=" + office + ":wifi&mains=0")
	if got := networksNow(); got != `[{"id": "3fba6824-e7fc-4543-a054-3f16f66d0167", "cable": false}] false` {
		t.Fatalf("moved: %s", got)
	}
	netPoll("&networks=")
	if got := networksNow(); got != "[] -" {
		t.Fatalf("in none: %s", got)
	}
	netPoll("&networks=" + office + ":cable&mains=1")
	netPoll("") // put back before v1.4: tells none
	if got := networksNow(); got != "[] -" {
		t.Fatalf("an agent that doesn't tell them: %s", got)
	}

	// Refusals of a signed request: a replay, a time too far, another computer's key, an unknown computer.
	path := "/api/agent/v1/poll?lists=1&admins=0&serial=0"
	authz := pc.authorization(http.MethodGet, path, e.clock.now(), nil)
	if code, _ := e.agentCall(http.MethodGet, "poll?lists=1&admins=0&serial=0", authz, nil); code != http.StatusOK {
		t.Fatal("a signed poll")
	}
	if code, _ := e.agentCall(http.MethodGet, "poll?lists=1&admins=0&serial=0", authz, nil); code != http.StatusUnauthorized {
		t.Fatal("a replayed poll")
	}
	if code, _ := e.agentCall(http.MethodGet, "poll?lists=1&admins=0&serial=0", pc.authorization(http.MethodGet, path, e.clock.now().Add(-10*time.Minute), nil), nil); code != http.StatusUnauthorized {
		t.Fatal("a poll of 10 minutes ago")
	}
	if code, _ := e.agentCall(http.MethodGet, "poll?lists=0&admins=0&serial=0", authz, nil); code != http.StatusUnauthorized {
		t.Fatal("a signature over another query")
	}
	stranger := newAgent(t, e)
	if code, _ := e.agentCall(http.MethodGet, "poll?lists=1&admins=0&serial=0", stranger.authorization(http.MethodGet, path, e.clock.now(), nil), nil); code != http.StatusUnauthorized {
		t.Fatal("an unknown computer")
	}
	forged := strings.Replace(stranger.authorization(http.MethodGet, path, e.clock.now(), nil), stranger.id, pc.id, 1)
	if code, _ := e.agentCall(http.MethodGet, "poll?lists=1&admins=0&serial=0", forged, nil); code != http.StatusUnauthorized {
		t.Fatal("another key under the computer's id")
	}
	// Its own BIOS password (v1.4, part 33c-2): a new one, then the one the BIOS took; the poll names its id when
	// asked; one not as an agent makes it, or a member this call doesn't take, refused
	bios := func(body string) (int, []byte) {
		e.clock.add(time.Second)
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/api/agent/v1/bios-password", strings.NewReader(body))
		req.Header.Set("Authorization", pc.authorization(http.MethodPost, "/api/agent/v1/bios-password", e.clock.now(), []byte(body)))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	pw, err := agentproto.NewBIOSPassword()
	if err != nil {
		t.Fatal(err)
	}
	one := `{"id":"` + pw.ID + `","password":"` + pw.Password + `"}`
	if code, out := bios(`{"pending":` + one + `}`); code != http.StatusOK || strings.TrimSpace(string(out)) != `{"current":"","pending":"`+pw.ID+`"}` {
		t.Fatalf("a new one: %d %s", code, out)
	}
	taken := `{"id":"` + pw.ID + `","password":"` + pw.Password + `","taken":"2026-12-19T10:00:00Z"}`
	if code, out := bios(`{"current":` + taken + `}`); code != http.StatusOK || !strings.Contains(string(out), `"current":"`+pw.ID+`","pending":""`) {
		t.Fatalf("the BIOS took it: %d %s", code, out)
	}
	for _, body := range []string{`{"pending":{"id":"` + pw.ID + `","password":"secret"}}`, `{"current":` + one + `}`,
		`{"current":` + taken + `,"later":1}`, `[]`} {
		if code, out := bios(body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, code, out)
		}
	}
	for query, want := range map[string]string{"": "", "&bios": `"bios_password":"` + pw.ID + `"`} {
		e.clock.add(time.Second)
		path := "/api/agent/v1/poll?lists=1&admins=0&serial=0" + query
		code, out := e.agentCall(http.MethodGet, strings.TrimPrefix(path, "/api/agent/v1/"), pc.authorization(http.MethodGet, path, e.clock.now(), nil), nil)
		if code != http.StatusOK || want == "" && strings.Contains(string(out), "bios_password") || want != "" && !strings.Contains(string(out), want) {
			t.Errorf("a poll %q: %d %s", query, code, out)
		}
	}
	// The last contact is kept.
	cs, err := computers.List(ctx, e.panel.Store, account, acme)
	if err != nil || len(cs) != 2 {
		t.Fatalf("List: %v %v", cs, err)
	}
	for _, c := range cs {
		if c.ID == pc.id && c.LastContact.IsZero() {
			t.Fatal("no last contact")
		}
	}
}

var tokenRe = regexp.MustCompile(`<code class="secret">([A-Z2-9]{5}(-[A-Z2-9]{5}){4})</code>`)

func TestEnrollmentTokensPanel(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL, e.panel.PollFor = "https://wm.example.com", time.Second
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})

	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "No computer is enrolled yet") || !strings.Contains(owner.last, "No token is waiting") {
		t.Fatal("the company page without computers or tokens")
	}
	_, body := owner.post("/c/"+acme+"/token", url.Values{"days": {"40"}, "uses": {"1"}})
	if !strings.Contains(body, "valid for 1 to 30 days") {
		t.Fatal("a token valid too long")
	}
	_, body = owner.post("/c/"+acme+"/token", url.Values{"days": {"7"}, "uses": {"3"}})
	m := tokenRe.FindStringSubmatch(body)
	if m == nil || strings.Contains(body, `hreflang`) {
		t.Fatalf("the new token isn't shown once: %s", body)
	}
	// A computer enrolls with it and shows on the page.
	pc := newAgent(t, e)
	if code, out := pc.enroll(m[1], "OFFICE-03", e.clock.now()); code != http.StatusOK {
		t.Fatalf("enroll with the panel's token: %d %s", code, out)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "OFFICE-03") || !strings.Contains(owner.last, pc.id[:8]) || !strings.Contains(owner.last, ">2<") {
		t.Fatalf("the computer and the token's uses left: %s", owner.last)
	}
	// A person sees the computers, not the tokens.
	person := e.person(owner, "person@example.com", acme, "person")
	person.get("/c/" + acme)
	if !strings.Contains(person.last, "OFFICE-03") || strings.Contains(person.last, "Enrollment tokens") {
		t.Fatal("a person's view of the company")
	}
	if code, _ := person.post("/c/"+acme+"/token", url.Values{"days": {"7"}, "uses": {"1"}}); code != http.StatusForbidden {
		t.Fatalf("a person makes a token: %d", code)
	}
	// The token ended: it enrolls nothing more.
	owner.get("/c/" + acme)
	id := regexp.MustCompile(`name="token" value="([0-9a-f-]{36})"`).FindStringSubmatch(owner.last)
	if id == nil {
		t.Fatal("no token to end")
	}
	owner.post("/c/"+acme+"/token-end", url.Values{"token": {id[1]}})
	if !strings.Contains(owner.last, "No token is waiting") {
		t.Fatal("the token isn't ended")
	}
	if code, _ := newAgent(t, e).enroll(m[1], "OFFICE-07", e.clock.now()); code != http.StatusUnauthorized {
		t.Fatalf("an ended token: %d", code)
	}
}

// The review's cases of the agent API.
func TestAgentAPIRefusals(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL, e.panel.PollFor = "https://wm.example.com", 500*time.Millisecond
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	owner.post("/admin/company", url.Values{"name": {"Other"}})
	acme, other, me := owner.idOf("Acme"), owner.idOf("Other"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	owner.post("/admin/member", url.Values{"company": {other}, "account": {me}, "role": {"admin"}})
	tok, account := owner.signIn()
	ctx := context.Background()
	now := e.clock.now()

	// A single-use token: the computer enrolled with it gets its id again (an answer lost), another doesn't.
	one, _ := computers.CreateToken(ctx, e.panel.Store, account, acme, computers.DefaultTokenLife, 1, now)
	pc := newAgent(t, e)
	if code, _ := pc.enroll(one, "OFFICE-03", now); code != http.StatusOK {
		t.Fatal("enroll")
	}
	if code, out := pc.enroll(one, "OFFICE-03", now); code != http.StatusOK {
		t.Fatalf("enrolled again with its used-up token: %d %s", code, out)
	}
	if code, _ := newAgent(t, e).enroll(one, "OFFICE-07", now); code != http.StatusUnauthorized {
		t.Fatal("another computer with a used-up token")
	}
	// An expired token.
	short, _ := computers.CreateToken(ctx, e.panel.Store, account, acme, time.Hour, 5, now)
	e.clock.add(2 * time.Hour)
	if code, _ := newAgent(t, e).enroll(short, "OFFICE-09", e.clock.now()); code != http.StatusUnauthorized {
		t.Fatal("an expired token")
	}

	// A replay with the signature's other form (s and n-s both verify) is still a replay.
	path := "/api/agent/v1/poll?lists=0&admins=0&serial=0"
	ts, sig := pc.sign(http.MethodGet, path, e.clock.now(), nil)
	if code, _ := e.agentCall(http.MethodGet, "poll?lists=0&admins=0&serial=0", "WM-Agent id="+pc.id+", time="+ts+", sig="+base64.StdEncoding.EncodeToString(sig), nil); code != http.StatusOK {
		t.Fatal("a signed poll")
	}
	var parts struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &parts); err != nil {
		t.Fatal(err)
	}
	parts.S.Sub(elliptic.P256().Params().N, parts.S)
	other2, _ := asn1.Marshal(parts)
	if code, _ := e.agentCall(http.MethodGet, "poll?lists=0&admins=0&serial=0", "WM-Agent id="+pc.id+", time="+ts+", sig="+base64.StdEncoding.EncodeToString(other2), nil); code != http.StatusUnauthorized {
		t.Fatalf("a replay with the other form of the signature: %d", code)
	}

	// Polls: a state woken for, the serial held filtering it, and no more than two at once.
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	s1 := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, s1)
	company := hex.EncodeToString(func() []byte { x := s1.Hash(); return x[:] }())
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: company, Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32), Settings: verify.DefaultSettings(),
		Computers: []verify.Computer{}, Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if code, out := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": st}); code != http.StatusOK {
		t.Fatalf("a state: %d %s", code, out)
	}
	if code, out := pc.poll(1, 0); code != http.StatusOK || !strings.Contains(string(out), `"state":{`) {
		t.Fatalf("a poll for a newer state: %d %s", code, out)
	}
	if code, out := pc.poll(1, 1); code != http.StatusOK || !strings.Contains(string(out), `"state":null`) {
		t.Fatalf("a poll with the state held: %d %s", code, out)
	}
	results := make(chan int, 3)
	for range 3 {
		go func() { c, _ := pc.poll(1, 1); results <- c }()
	}
	got := map[int]int{}
	for range 3 {
		got[<-results]++
	}
	if got[http.StatusTooManyRequests] != 1 || got[http.StatusOK] != 2 {
		t.Fatalf("three polls at once: %v", got)
	}

	// Failed enrollments are limited per address; good ones aren't.
	many, _ := computers.CreateToken(ctx, e.panel.Store, account, acme, computers.DefaultTokenLife, 50, e.clock.now())
	for i := range 25 {
		if code, out := newAgent(t, e).enroll(many, fmt.Sprintf("LAB-%02d", i), e.clock.now()); code != http.StatusOK {
			t.Fatalf("enrollment %d of a room: %d %s", i, code, out)
		}
	}
	var last int
	for range agentapi.FailedEnrolls + 1 {
		last, _ = newAgent(t, e).enroll("AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", "X", e.clock.now())
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("too many wrong tokens: %d", last)
	}

	// Ending: a person can't, another company's token through this one's page isn't found, a non-id neither.
	person := e.person(owner, "person@example.com", acme, "person")
	tid := regexp.MustCompile(`name="token" value="([0-9a-f-]{36})"`)
	owner.get("/c/" + acme)
	acmeToken := tid.FindStringSubmatch(owner.last)
	if acmeToken == nil {
		t.Fatal("no token on the page")
	}
	person.get("/c/" + acme)
	if code, _ := person.post("/c/"+acme+"/token-end", url.Values{"token": {acmeToken[1]}}); code != http.StatusForbidden {
		t.Fatalf("a person ends a token: %d", code)
	}
	computers.CreateToken(ctx, e.panel.Store, account, other, computers.DefaultTokenLife, 1, e.clock.now())
	owner.get("/c/" + other)
	otherToken := tid.FindStringSubmatch(owner.last)
	owner.get("/c/" + acme)
	if code, _ := owner.post("/c/"+acme+"/token-end", url.Values{"token": {otherToken[1]}}); code != http.StatusNotFound {
		t.Fatalf("another company's token through this one: %d", code)
	}
	owner.get("/c/" + acme) // the form's CSRF token
	if code, _ := owner.post("/c/"+acme+"/token-end", url.Values{"token": {"x"}}); code != http.StatusNotFound {
		t.Fatalf("a token id that isn't one: %d", code)
	}

	// A computer removed asks for nothing more.
	owner.get("/c/" + acme)
	owner.post("/c/"+acme+"/computer-remove", url.Values{"computer": {pc.id}})
	if code, _ := pc.poll(1, 1); code != http.StatusUnauthorized {
		t.Fatalf("a removed computer's poll: %d", code)
	}
	cs, err := computers.List(ctx, e.panel.Store, account, acme)
	if err != nil || len(cs) != 25 || !strings.Contains(owner.last, "computer.removed") {
		t.Fatalf("after removing the computer: %d computers, %v", len(cs), err)
	}
}

// A shutdown ends the polls waiting at once, with a normal answer of nothing new.
func TestPollsEndAtShutdown(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL, e.panel.PollFor = "https://wm.example.com", 30*time.Second
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	token, _ := computers.CreateToken(context.Background(), e.panel.Store, me, acme, computers.DefaultTokenLife, 1, e.clock.now())
	pc := newAgent(t, e)
	if code, _ := pc.enroll(token, "OFFICE-03", e.clock.now()); code != http.StatusOK {
		t.Fatal("enroll")
	}
	done := make(chan string)
	go func() { _, out := pc.poll(0, 0); done <- string(out) }()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	e.panel.Stop()
	select {
	case out := <-done:
		if !strings.Contains(out, `"lists":[]`) || time.Since(start) > 5*time.Second {
			t.Fatalf("the poll at shutdown: %s", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the poll held the shutdown")
	}
}

// What a token enrolls in, for the installer to show and check before it enrolls: only for a valid token, and
// failures limited per address as enrollments' are.
func TestAgentCompany(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	ctx := context.Background()
	token, _ := computers.CreateToken(ctx, e.panel.Store, me, acme, computers.DefaultTokenLife, 1, e.clock.now())
	if code, _ := e.agentCall(http.MethodPost, "company", "", map[string]any{"token": token}); code != http.StatusServiceUnavailable {
		t.Fatalf("without WMANAGER_PUBLIC_URL: %d", code)
	}
	e.panel.PublicURL = "https://wm.example.com"
	code, out := e.agentCall(http.MethodPost, "company", "", map[string]any{"token": strings.ToLower(token)})
	if code != http.StatusOK || !strings.Contains(string(out), `"company":"`+acme+`"`) || !strings.Contains(string(out), `"name":"Acme"`) ||
		!strings.Contains(string(out), `"lists":[]`) {
		t.Fatalf("a valid token (typed in lower case): %d %s", code, out)
	}
	if code, _ := e.agentCall(http.MethodPost, "company", "", map[string]any{"token": token, "more": 1}); code != http.StatusBadRequest {
		t.Fatalf("a field more: %d", code)
	}
	// Used up, it still answers (the installer run again after its answer was lost: enrolling takes it from that
	// computer); ended, or wrong, it doesn't
	pc := newAgent(t, e)
	if code, _ := pc.enroll(token, "OFFICE-03", e.clock.now()); code != http.StatusOK {
		t.Fatal("enroll")
	}
	spki, _ := x509.MarshalPKIXPublicKey(&pc.key.PublicKey)
	if code, _ := e.agentCall(http.MethodPost, "company", "", map[string]any{"token": token, "public_key": spki}); code != http.StatusOK {
		t.Fatalf("a used-up token, from the computer it enrolled: %d", code)
	}
	otherKey, _ := x509.MarshalPKIXPublicKey(&newAgent(t, e).key.PublicKey)
	for _, k := range [][]byte{nil, otherKey} {
		if code, _ := e.agentCall(http.MethodPost, "company", "", map[string]any{"token": token, "public_key": k}); code != http.StatusUnauthorized {
			t.Fatalf("a used-up token, from another computer: %d", code)
		}
	}
	ended, _ := computers.CreateToken(ctx, e.panel.Store, me, acme, computers.DefaultTokenLife, 5, e.clock.now())
	ts, _ := computers.Tokens(ctx, e.panel.Store, me, acme, e.clock.now())
	for _, tk := range ts {
		computers.EndToken(ctx, e.panel.Store, me, acme, tk.ID, e.clock.now())
	}
	if code, _ := e.agentCall(http.MethodPost, "company", "", map[string]any{"token": ended}); code != http.StatusUnauthorized {
		t.Fatalf("an ended token: %d", code)
	}
	for i := 0; i < agentapi.FailedEnrolls; i++ {
		e.agentCall(http.MethodPost, "company", "", map[string]any{"token": "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"})
	}
	valid, _ := computers.CreateToken(ctx, e.panel.Store, me, acme, computers.DefaultTokenLife, 5, e.clock.now())
	if code, _ := e.agentCall(http.MethodPost, "company", "", map[string]any{"token": valid}); code != http.StatusTooManyRequests {
		t.Fatalf("after %d wrong tokens: %d", agentapi.FailedEnrolls, code)
	}
}

// The installer: the release's agent tagged with this server, a new token and the company's chain, for an
// administrator only, and only with an agent and a chain there.
func TestInstaller(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "No installer can be made") || strings.Contains(owner.last, "/installer") {
		t.Fatal("the company page without an agent")
	}
	// The company's Loki tenant, its id, for the kit's add-company, once the server passes logs on
	if !strings.Contains(owner.last, "The server passes no logs on") || strings.Contains(owner.last, "add-company") {
		t.Fatal("the company page without Loki")
	}
	e.panel.LokiURL = "http://loki:3100"
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "./selfhosted.sh add-company NAME "+acme) {
		t.Fatal("the company page doesn't give its Loki tenant")
	}
	// The release's agent (a file shaped like a signed exe)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wmanager test release"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	cert, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	pe, err := certtag.TestPE([][]byte{cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.panel.AgentDir = t.TempDir()
	os.WriteFile(filepath.Join(e.panel.AgentDir, "wmanager-agent.exe"), pe, 0o644)
	owner.get("/c/" + acme)
	if _, body := owner.post("/c/"+acme+"/installer", url.Values{"days": {"7"}, "uses": {"1"}}); !strings.Contains(body, "the company has no admin list") {
		t.Fatalf("an installer without a chain: %.300s", body)
	}
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)

	owner.get("/c/" + acme)
	code, exe := owner.post("/c/"+acme+"/installer", url.Values{"days": {"7"}, "uses": {"2"}})
	raw, ok, err := certtag.Get([]byte(exe))
	if code != http.StatusOK || !ok || err != nil {
		t.Fatalf("the installer: %d %v %v", code, ok, err)
	}
	tag, err := agentproto.ParseTag(raw)
	if err != nil {
		t.Fatal(err)
	}
	if tag.Server != "https://wm.example.com" || tag.Company != acme || tag.Name != "Acme" || len(tag.Lists) != 1 ||
		tag.Lists[0].Hash() != first.Hash() {
		t.Fatalf("the tag: %+v", tag)
	}
	// The audit log names it, with the agent's hash
	owner.get("/c/" + acme)
	if sum := sha256.Sum256(pe); !strings.Contains(owner.last, "installer.made") || !strings.Contains(owner.last, hex.EncodeToString(sum[:])) {
		t.Fatal("the installer isn't in the audit log, with the agent's hash")
	}
	// Its token enrolls: two computers
	pc := newAgent(t, e)
	if code, _ := pc.enroll(tag.Token, "OFFICE-03", e.clock.now()); code != http.StatusOK {
		t.Fatalf("enrolling with the installer's token: %d", code)
	}
	// An agent of some MB (a certificate of its signature with a large extension), its installer read slowly, for
	// longer than the server's write timeout: it arrives whole
	largeTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "wmanager test release"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}, Value: bytes.Repeat([]byte("padding "), 3<<20/8)}}}
	largeCert, err := x509.CreateCertificate(rand.Reader, largeTmpl, largeTmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	largePE, err := certtag.TestPE([][]byte{largeCert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(e.panel.AgentDir, "wmanager-agent.exe"), largePE, 0o644)
	owner.get("/c/" + acme)
	form := url.Values{"days": {"7"}, "uses": {"1"}, "csrf": {csrfRe.FindStringSubmatch(owner.last)[1]}}
	code, slow, err := newSlowPanel(owner).do(http.MethodPost, "/c/"+acme+"/installer", "application/x-www-form-urlencoded", []byte(form.Encode()))
	if err != nil || code != http.StatusOK || len(slow) <= len(largePE) {
		t.Fatalf("a large installer read slowly: %d, %d bytes, %v", code, len(slow), err)
	}
	if raw, ok, err := certtag.Get(slow); !ok || err != nil {
		t.Fatalf("a large installer read slowly: its tag %v %v", ok, err)
	} else if tag, err := agentproto.ParseTag(raw); err != nil || tag.Company != acme {
		t.Fatalf("a large installer read slowly: %+v %v", tag, err)
	}
	// A person of the company makes none
	person := e.person(owner, "person@example.com", acme, "person")
	person.get("/c/" + acme)
	if code, _ := person.post("/c/"+acme+"/installer", url.Values{"days": {"7"}, "uses": {"1"}}); code != http.StatusForbidden {
		t.Fatalf("a person makes an installer: %d", code)
	}
	if strings.Contains(person.last, "Make an installer") {
		t.Fatal("a person sees the installer's form")
	}

	// The computer's inventory, on its page, for an administrator (a person's rights: TestActionRuns)
	owner.get("/c/" + acme + "/computer/" + pc.id)
	if !strings.Contains(owner.last, "No inventory yet") {
		t.Fatal("the computer's page before its inventory")
	}
	report := []byte(`{"version":1,"at":"2026-11-30T12:00:00Z","inventory":{"system":{"build":"26100.2314"},` +
		`"last_user":"AzureAD\\JanKowalski","programs":{"7-Zip":{"version":"24.08"}}},"now":{"uptime_days":2},"errors":{"bitlocker":"Access denied"}}`)
	path := "/api/agent/v1/inventory"
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, bytes.NewReader(report))
	req.Header.Set("Authorization", pc.authorization(http.MethodPost, path, e.clock.now(), report))
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the inventory: %d", resp.StatusCode)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "/c/"+acme+"/computer/"+pc.id) {
		t.Fatal("the company page doesn't link the computer's page")
	}
	owner.get("/c/" + acme + "/computer/" + pc.id)
	for _, want := range []string{"26100.2314", `AzureAD\JanKowalski`, "Last signed-in user", "7-Zip › version", "24.08", "Access denied",
		"No change since the first report", "a hacked computer can show false values"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the computer's page lacks %q", want)
		}
	}
	if code, _ := owner.get("/c/" + acme + "/computer/" + strings.Repeat("f", 64)); code != http.StatusNotFound {
		t.Fatalf("no such computer: %d", code)
	}
	// Under another company of the owner's: not there
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Globex"}})
	globex := owner.idOf("Globex")
	owner.post("/admin/member", url.Values{"company": {globex}, "account": {me}, "role": {"admin"}})
	if code, _ := owner.get("/c/" + globex + "/computer/" + pc.id); code != http.StatusNotFound {
		t.Fatalf("a computer under another company: %d", code)
	}
	if code, _ := person.get("/c/" + globex + "/computer/" + pc.id); code != http.StatusNotFound {
		t.Fatalf("a company not the person's: %d", code)
	}

	// The company's list, with its filter: a second computer, its report a string where an object should be
	pc2 := newAgent(t, e)
	if code, _ := pc2.enroll(tag.Token, "OFFICE-04", e.clock.now()); code != http.StatusOK {
		t.Fatalf("enrolling a second: %d", code)
	}
	e.panel.InventoryEvery = time.Nanosecond // each report taken (the server takes one in 6 hours)
	send := func(a *fakeAgent, report string) {
		// A second on: the database keeps microseconds, so two reports at one clock time can be 0 apart, under
		// InventoryEvery's nanosecond, and the second not kept
		e.clock.add(time.Second)
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(report))
		req.Header.Set("Authorization", a.authorization(http.MethodPost, path, e.clock.now(), []byte(report)))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("a report: %d", resp.StatusCode)
		}
	}
	send(pc, `{"version":1,"inventory":{"system":{"os":"Windows 11 Pro","build":"26100.2314","manufacturer":"Dell Inc.","model":"Latitude 5490"},`+
		`"bios":{"maker":"Dell Inc.","version":"1.20.0","date":"2024-03-02","chassis":"laptop"},"local_admins":["OFFICE-03\\Administrator","AzureAD\\JanKowalski"],`+
		`"bitlocker":{"C:":{"protection":"off"}},"security":{"tpm_present":true,"tpm_ready":false,"tpm_version":"2.0","secure_boot":"on"},`+
		`"programs":{"Mozilla Firefox":{"version":"128.5.1"},"7-Zip":{"version":"24.08"}},"user_programs":{"C:\\Users\\anna":{"Zoom":{"version":"5.17"}}},`+
		// Its health (requirement 37): a disk Windows warns of, not activated, a certificate expiring in 10 days, a worn battery
		`"physical_disks":{"Samsung (0)":{"health":"Warning"}},"activation":{"licensed":false},`+
		`"certificates":{"AA":{"subject":"CN=vpn","not_after":"`+e.clock.now().AddDate(0, 0, 10).UTC().Format(time.RFC3339)+`"}}},`+
		`"now":{"battery":{"health_pct":41},"updates":{"failed_30d":0,"last_search":"2026-12-01T07:00:00Z","waiting":{`+
		// The Windows updates waiting (requirement 15), by their id: one wmanager installs, a driver it doesn't
		`"5d0b8d2e-0f39-4c2e-9a49-8a0ea4f8c1a1":{"kb":"KB5046617","title":"2026-12 Cumulative Update","kind":"security","size_mb":812.4,"optional":false,"wanted":true},`+
		`"0e6ad5d1-5c4f-4b13-a4a5-6f3d3f7c2b9e":{"kb":"","title":"Realtek - Audio","kind":"driver","size_mb":null,"optional":true,"wanted":false},`+
		// firmware Windows Update offers, which wmanager never installs (v1.4, part 33a), and the BIOS Dell's catalog
		// lists, newer, its last reading failed
		`"6f1c2b3a-1111-4c2e-9a49-8a0ea4f8c1a2":{"kb":"","title":"Dell - Firmware - 1.2.3","kind":"firmware","size_mb":4.2,"optional":false,"wanted":false}}},`+
		`"firmware":{"checked":"2026-12-19T12:17:04Z","maker":"dell","bios":"1.20.0","latest":{"name":"Dell Latitude 5490 System BIOS",`+
		`"version":"1.41.0","released":"2026-11-02","importance":"critical","size":33554432},"newer":true}},`+
		`"errors":{"firmware":"the catalog: 503 Service Unavailable"}}`)
	send(pc2, `{"version":1,"inventory":{"system":"not an object","programs":"nor this","user_programs":{"C:\\Users\\x":"nor this","C:\\Users\\y":{"Zoom":"a string","Zoom 2":{"version":5}}},"local_admins":["OFFICE-04\\Administrator"],`+
		`"bitlocker":{"C:":{"protection":"on"}}}}`)
	list := func(query string) string {
		code, body := owner.get("/c/" + acme + "/inventory?" + query)
		if code != http.StatusOK {
			t.Fatalf("the list %s: %d", query, code)
		}
		return body
	}
	if b := list(""); !strings.Contains(b, "2 of 2 computers") || !strings.Contains(b, "Windows 11 Pro 26100.2314") ||
		!strings.Contains(b, "not ready") || !strings.Contains(b, "C: off") {
		t.Fatalf("the whole list: %.2000s", b)
	}
	if b := list("program=firefox&older=133"); !strings.Contains(b, "1 of 2 computers") || !strings.Contains(b, "Mozilla Firefox 128.5.1") ||
		strings.Contains(b, "7-Zip") || strings.Contains(b, "OFFICE-04") {
		t.Fatalf("firefox older than 133: %.2000s", b)
	}
	if b := list("program=firefox&older=128"); !strings.Contains(b, "0 of 2 computers") {
		t.Fatal("firefox older than 128")
	}
	if b := list("program=zoom&older=6"); !strings.Contains(b, "2 of 2 computers") || !strings.Contains(b, `C:\Users\anna › Zoom 5.17`) ||
		!strings.Contains(b, `C:\Users\y › Zoom 2 5`) || strings.Contains(b, `C:\Users\y › Zoom<`) {
		t.Fatalf("a user's program: %.3000s", b)
	}
	if b := list("bitlocker=off"); !strings.Contains(b, "1 of 2 computers") || strings.Contains(b, "OFFICE-04") {
		t.Fatal("BitLocker off")
	}
	if b := list("updates=waiting"); !strings.Contains(b, "1 of 2 computers") || !strings.Contains(b, "1 to install") || strings.Contains(b, "OFFICE-04") {
		t.Fatalf("updates to install: %.3000s", b)
	}
	if b := list(""); !strings.Contains(b, "unknown (an older payload") {
		t.Fatalf("a computer whose report doesn't tell: %.4000s", b)
	}
	// The BIOS (v1.4, part 33b): its model and version in the list, a newer one its catalog lists, Windows Update's
	// firmware; the filters
	if b := list(""); !strings.Contains(b, "Dell Inc. Latitude 5490<br>1.20.0 <span class=\"error\">newer: 1.41.0</span>") ||
		!strings.Contains(b, "firmware from Windows Update: 1") || !strings.Contains(b, "<th>Model, BIOS</th>") {
		t.Fatalf("the list's BIOS: %.6000s", b)
	}
	if b := list("firmware=waiting"); !strings.Contains(b, "1 of 2 computers") || strings.Contains(b, "OFFICE-04") ||
		!strings.Contains(b, `name="firmware" value="waiting" checked`) {
		t.Fatalf("those with firmware to update: %.3000s", b)
	}
	if b := list("model=LATITUDE+54"); !strings.Contains(b, "1 of 2 computers") || strings.Contains(b, "OFFICE-04") ||
		!strings.Contains(b, `name="model" value="LATITUDE 54"`) {
		t.Fatalf("one model: %.3000s", b)
	}
	if b := list("model=Latitude+5590"); !strings.Contains(b, "0 of 2 computers") {
		t.Fatal("another model")
	}
	if code, b := owner.get("/c/" + acme + "/computer/" + pc.id); code != http.StatusOK ||
		!strings.Contains(b, `<h3 id="bios">BIOS updates</h3>`) || !strings.Contains(b, "Its BIOS: Dell Inc. 1.20.0 2024-03-02.") ||
		!strings.Contains(b, "Dell&#39;s catalog, read 2026-12-19 12:17:04 UTC, compared with its BIOS 1.20.0:") ||
		!strings.Contains(b, "<td>Dell Latitude 5490 System BIOS</td><td>1.41.0</td><td>2026-11-02</td><td>critical</td><td>32</td>") ||
		!strings.Contains(b, "newer than its own") || !strings.Contains(b, "Windows Update offers it firmware (1, among the updates above)") ||
		!strings.Contains(b, "The last reading failed (what was found before stays): the catalog: 503 Service Unavailable") ||
		!strings.Contains(b, "<td>Dell - Firmware - 1.2.3</td>\n  <td>firmware</td>") || strings.Contains(b, "firmware ›") {
		t.Fatalf("the computer's BIOS: %.9000s", b)
	}
	if code, b := owner.get("/c/" + acme + "/computer/" + pc2.id); code != http.StatusOK || !strings.Contains(b, "Its report doesn&#39;t tell its BIOS") ||
		!strings.Contains(b, "Its maker&#39;s catalog isn&#39;t read") || strings.Contains(b, "Windows Update offers it firmware") {
		t.Fatalf("a computer whose report doesn't tell its BIOS: %.9000s", b)
	}
	if _, b := owner.get("/c/" + acme + "/computer/" + pc.id); strings.Contains(b, "<td>firmware</td><td class=\"error\">") ||
		strings.Count(b, "the catalog: 503") != 1 {
		t.Fatal("the reading's error shown twice")
	}
	pc2Firmware := func(fw string) string {
		send(pc2, `{"version":1,"inventory":{"system":"not an object","local_admins":["OFFICE-04\\Administrator"],"bitlocker":{"C:":{"protection":"on"}}},`+
			`"now":{"firmware":`+fw+`}}`)
		code, b := owner.get("/c/" + acme + "/computer/" + pc2.id)
		if code != http.StatusOK {
			t.Fatalf("the second's page: %d", code)
		}
		return b
	}
	if b := pc2Firmware(`{"checked":"2026-12-19T12:17:04Z","maker":"lenovo","bios":""}`); !strings.Contains(b, "Lenovo&#39;s catalog, read 2026-12-19 12:17:04 UTC:") ||
		!strings.Contains(b, "The catalog lists no BIOS for it") || strings.Contains(b, "firmware ›") {
		t.Fatalf("a model its catalog doesn't list: %.9000s", b)
	}
	if b := pc2Firmware(`{"checked":"2026-12-19T12:17:04Z","maker":"acer","bios":"1"}`); !strings.Contains(b, "isn&#39;t as an agent gives it") ||
		!strings.Contains(b, "firmware › maker") || strings.Contains(b, "catalog isn&#39;t read") {
		t.Fatalf("a reading not as an agent gives it: %.9000s", b)
	}
	if b := pc2Firmware(`{"checked":"2026-12-19T12:17:04Z","maker":"hp","bios":"<b>01.37.01</b>","latest":{"name":"<b>HP BIOS</b>","version":"01.37.01"}}`); !strings.Contains(b, "its own is as new") ||
		!strings.Contains(b, "<td>&lt;b&gt;HP BIOS&lt;/b&gt;</td><td>01.37.01</td><td></td><td></td><td></td>") || strings.Contains(b, "<b>HP") ||
		!strings.Contains(b, "compared with its BIOS &lt;b&gt;01.37.01&lt;/b&gt;:") {
		t.Fatalf("a BIOS as new as listed: %.9000s", b)
	}
	if b := list("firmware=waiting"); !strings.Contains(b, "1 of 2 computers") || strings.Contains(b, "OFFICE-04") {
		t.Fatal("a BIOS as new as listed has none to update")
	}
	// The BIOS update's state (v1.4, part 33d-3c-2): its agent gives it at each change, the last one shown, its state
	// in the panel's language, its outcome as it is; one not as an agent gives it refused
	biosUpdate := func(a *fakeAgent, body string) int {
		full := "/api/agent/v1/bios-update"
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+full, strings.NewReader(body))
		req.Header.Set("Authorization", a.authorization(http.MethodPost, full, e.clock.now(), []byte(body)))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if _, b := owner.get("/c/" + acme + "/computer/" + pc2.id); strings.Contains(b, "BIOS update:") {
		t.Fatal("none given, shown")
	}
	for _, body := range []string{`{"state":"marked","outcome":"marked: in its window","outcome_at":"2026-12-23T02:00:00Z"}`,
		`{"state":"later","version":"01.38.00","outcome":"not installed for now: <b>off mains</b>","outcome_at":"2026-12-23T03:00:00+01:00"}`} {
		if code := biosUpdate(pc2, body); code != http.StatusOK {
			t.Fatalf("%s: %d", body, code)
		}
	}
	for _, body := range []string{`{"state":"waiting"}`, `{"state":"later","outcome":"no time"}`, `{"state":"none","later":1}`, `[]`,
		`{"state":"later","outcome":"a\u0000b","outcome_at":"2026-12-23T02:00:00Z"}`} {
		if code := biosUpdate(pc2, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, code)
		}
	}
	if _, b := owner.get("/c/" + acme + "/computer/" + pc2.id); !strings.Contains(b,
		"wmanager&#39;s BIOS update: not installed for now, tried again in the next window (why below). (BIOS 01.38.00) <span class=\"muted\">(given by its agent ") ||
		!strings.Contains(b, "Its agent&#39;s last outcome, 2026-12-23 02:00:00 UTC, in English as its log has it: <code>not installed for now: &lt;b&gt;off mains&lt;/b&gt;</code>") ||
		strings.Contains(b, "marked by the signed job") || strings.Contains(b, "<b>off") {
		t.Fatalf("the BIOS update's state: %.12000s", b)
	}
	// Each enrolled computer has its record from its enrollment (v1.4, part 33c-1), its model the inventory's; the
	// enrollment's audit entry names it
	if entries, _, err := audit.Read(context.Background(), e.panel.Store, store.System, audit.CompanyChain(acme)); err != nil {
		t.Fatal(err)
	} else if n := len(slices.DeleteFunc(entries, func(r audit.Record) bool {
		id, _ := r.Entry.Details["record"].(string)
		return r.Entry.Action != "computer.enrolled" || len(id) != 36
	})); n != 2 {
		t.Fatalf("the enrollments' entries naming their records: %d", n)
	}
	if code, b := owner.get("/c/" + acme + "/records"); code != http.StatusOK || !strings.Contains(b, "<td>Latitude 5490</td>") ||
		!strings.Contains(b, ">OFFICE-04</a>") || strings.Contains(b, "Computers without a record") {
		t.Fatalf("the records of the computers enrolled: %d %.6000s", code, b)
	}
	if code, b := owner.get("/c/" + acme + "/computer/" + pc.id); code != http.StatusOK || !strings.Contains(b, "Windows updates waiting") ||
		!strings.Contains(b, "<td>KB5046617</td><td>2026-12 Cumulative Update</td>") || !strings.Contains(b, "<td>812.4</td>") ||
		!strings.Contains(b, "Realtek - Audio <span class=\"muted\">(optional)</span>") || !strings.Contains(b, "2026-12-01T07:00:00Z") ||
		strings.Contains(b, "waiting ›") {
		t.Fatalf("the computer's updates: %.6000s", b)
	}
	if b := list("admins=Administrator"); !strings.Contains(b, "1 of 2 computers") || !strings.Contains(b, `<strong class="error">AzureAD\JanKowalski</strong>`) {
		t.Fatalf("a stranger among the administrators: %.3000s", b)
	}
	if b := list("health=issues"); !strings.Contains(b, "1 of 2 computers") || strings.Contains(b, "OFFICE-04") ||
		!strings.Contains(b, "Windows is not activated") || !strings.Contains(b, "Disk Samsung (0): Windows calls it Warning") {
		t.Fatalf("those with something wrong: %.3000s", b)
	}
	if b := list(""); !strings.Contains(b, "nothing wrong") {
		t.Fatal("a computer with nothing wrong")
	}
	owner.get("/c/" + acme + "/computer/" + pc.id)
	for _, want := range []string{"Health", "The battery holds 41 % of its design capacity", "The certificate CN=vpn expires on",
		"Windows is not activated"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the computer's health lacks %q: %.3000s", want, owner.last)
		}
	}
	if code, _ := person.get("/c/" + globex + "/inventory"); code != http.StatusNotFound {
		t.Fatalf("another company's list: %d", code)
	}

	// The single jobs: no state yet, then a state with the two computers, a job's draft, its runs as told
	owner.get("/c/" + acme + "/jobs")
	if !strings.Contains(owner.last, "No state is signed yet") {
		t.Fatalf("the jobs before a state: %.2000s", owner.last)
	}
	company := hex.EncodeToString(func() []byte { h := first.Hash(); return h[:] }())
	salt := bytes.Repeat([]byte{1}, 16)
	raw, _ = verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: company, Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pc.id, Name: "OFFICE-03", Groups: []string{"office"}},
			{ID: pc2.id, Name: "OFFICE-04", Groups: []string{"finance"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{"Wifi": verify.SecretHash(company, "Wifi", salt, []byte("pw"))}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if code, out := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": st,
		"secrets": []map[string]any{{"name": "Wifi", "salt": salt, "value": []byte("pw")}}}); code != http.StatusOK {
		t.Fatalf("the state: %d %s", code, out)
	}
	owner.get("/c/" + acme + "/jobs")
	for _, want := range []string{"OFFICE-03", "OFFICE-04", "finance", "Wifi", "system-report", "Make the draft for wmanager-sign"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the new job's form lacks %q", want)
		}
	}
	draftOf := func(v url.Values) (int, string) {
		owner.get("/c/" + acme + "/jobs") // the form's token
		return owner.post("/c/"+acme+"/jobs/draft", v)
	}
	for _, c := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"computers": {strings.Repeat("e", 64)}, "script": {"x"}, "run_as": {"system"}, "valid_hours": {"24"}, "limit_minutes": {"10"}}, "the newest state doesn"},
		{url.Values{"groups": {"lab"}, "script": {"x"}, "run_as": {"system"}, "valid_hours": {"24"}, "limit_minutes": {"10"}}, "the newest state doesn"},
		{url.Values{"script": {"x"}, "run_as": {"system"}, "valid_hours": {"24"}, "limit_minutes": {"10"}}, "Choose a computer or a group"},
		{url.Values{"groups": {"office"}, "run_as": {"system"}, "valid_hours": {"24"}, "limit_minutes": {"10"}}, "Choose a script"},
		{url.Values{"groups": {"office"}, "script": {"x"}, "run_as": {"system"}, "valid_hours": {"200"}, "limit_minutes": {"10"}}, "Valid for 1 to 168"},
		{url.Values{"groups": {"office"}, "script": {"x"}, "run_as": {"system"}, "secrets": {"Ledger"}, "valid_hours": {"24"}, "limit_minutes": {"10"}}, "A secret the newest state"},
		// Values only to a library item that takes them (v1.3, 31a)
		{url.Values{"groups": {"office"}, "script": {"x"}, "run_as": {"system"}, "values": {"account=x"}, "valid_hours": {"24"}, "limit_minutes": {"10"}}, "The values aren"},
		{url.Values{"groups": {"office"}, "library": {"system-report"}, "run_as": {"system"}, "values": {"account=x"}, "valid_hours": {"24"}, "limit_minutes": {"10"}}, "The values aren"},
	} {
		if code, body := draftOf(c.form); code != http.StatusBadRequest || !strings.Contains(body, c.want) {
			t.Errorf("a draft refused (%s): %d", c.want, code)
		}
	}
	if code, _ := draftOf(url.Values{"computers": {pc.id}, "groups": {"finance"}, "script": {"Write-Output 'hi'\nexit 2"}, "run_as": {"system"},
		"secrets": {"Wifi"}, "valid_hours": {"24"}, "limit_minutes": {"10"}}); code != http.StatusOK || !strings.Contains(owner.last, "waits for wmanager-sign") {
		t.Fatalf("the draft: %d %.2000s", code, owner.last)
	}
	drafts, _ := statements.Drafts(context.Background(), e.panel.Store, account, acme)
	var jd statements.Draft
	for _, d := range drafts {
		if d.Type == "job" {
			jd, _ = statements.DraftBody(context.Background(), e.panel.Store, account, acme, d.ID)
		}
	}
	var body struct {
		Computers []string `json:"computers"`
		Groups    []string `json:"groups"`
		Secrets   []string `json:"secrets"`
		Script    string   `json:"script"`
		RunAs     string   `json:"run_as"`
		ValidFor  int      `json:"valid_for"`
		Limit     int      `json:"limit"`
	}
	scriptHash := sha256.Sum256([]byte("Write-Output 'hi'\r\nexit 2"))
	if jsonv2.Unmarshal(jd.Body, &body, jsonv2.RejectUnknownMembers(true)) != nil || !slices.Equal(body.Computers, []string{pc.id}) || !slices.Equal(body.Groups, []string{"finance"}) ||
		body.Script != hex.EncodeToString(scriptHash[:]) || body.ValidFor != 86400 || body.Limit != 600 || !slices.Equal(body.Secrets, []string{"Wifi"}) {
		t.Fatalf("the job's draft: %s", jd.Body)
	}
	// A group in another case: its computers as wmanager-sign has them (verify.State.ViewOf, regardless of case)
	if code, _ := draftOf(url.Values{"groups": {"FINANCE"}, "script": {"Write-Output 'hi'"}, "run_as": {"system"},
		"valid_hours": {"24"}, "limit_minutes": {"10"}}); code != http.StatusOK || !strings.Contains(owner.last, "waits for wmanager-sign") {
		t.Fatalf("a group in another case: %d %.2000s", code, owner.last)
	}
	// From the library, with a start: its text as a group's copy, the start in UTC
	start := e.clock.now().UTC().Add(time.Hour).Truncate(time.Minute)
	if code, _ := draftOf(url.Values{"groups": {"office"}, "library": {"system-report"}, "run_as": {"system"},
		"valid_hours": {"24"}, "limit_minutes": {"30"}, "start_after": {start.Format("2006-01-02T15:04")}}); code != http.StatusOK {
		t.Fatalf("a draft from the library: %d %.2000s", code, owner.last)
	}
	item, _ := library.Find("system-report")
	itemHash := sha256.Sum256(item.Text)
	drafts, _ = statements.Drafts(context.Background(), e.panel.Store, account, acme)
	found := false
	for _, d := range drafts {
		full, _ := statements.DraftBody(context.Background(), e.panel.Store, account, acme, d.ID)
		var lib struct {
			Script     string    `json:"script"`
			StartAfter time.Time `json:"start_after"`
		}
		if d.Type == "job" && jsonv2.Unmarshal(full.Body, &lib) == nil && lib.Script == hex.EncodeToString(itemHash[:]) {
			found = lib.StartAfter.Equal(start)
		}
	}
	if !found {
		t.Fatal("the library's job, its start, in the draft")
	}
	// A library item with values (v1.3, 31a): refused for an agent too old to take it, or values against the item's
	// rules; else drafted with its item and values (the spaces around them taken off), valid no longer than its life
	setLevel := func(l int) {
		t.Helper()
		if err := e.panel.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `UPDATE computers SET state_level = $2 WHERE id = $1`, pc.id, l)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	emp := strings.Repeat("a", 32)
	join := func(values string) url.Values {
		return url.Values{"computers": {pc.id}, "library": {"employee-join"}, "run_as": {"system"}, "valid_hours": {"24"},
			"limit_minutes": {"10"}, "values": {values}}
	}
	good := "employee=" + emp + "\naccount=jkowalski\r\n full_name = Jan Kowalski \nmin_length=12"
	setLevel(3)
	if code, body := draftOf(join(good)); code != http.StatusBadRequest || !strings.Contains(body, "too old to take a job with values") {
		t.Fatalf("a job with values for an old agent: %d", code)
	}
	byGroup := join(good)
	byGroup.Del("computers")
	byGroup.Set("groups", "OFFICE") // its computer's group, in another case
	if code, body := draftOf(byGroup); code != http.StatusBadRequest || !strings.Contains(body, "too old to take a job with values") {
		t.Fatalf("a job with values for an old agent, by its group: %d", code)
	}
	setLevel(verify.JobValuesLevel)
	owner.get("/c/" + acme + "/jobs")
	if !strings.Contains(owner.last, "employee-join") || !strings.Contains(owner.last, "min_length") {
		t.Fatal("the form lacks the item's values")
	}
	for _, bad := range []string{"employee=" + emp + "\naccount=j kowalski\nfull_name=Jan\nmin_length=12", // against its rule
		"employee=" + emp + "\naccount=jk\nfull_name=Jan",                          // one missing
		"employee=" + emp + "\naccount=jk\nfull_name=Jan\nmin_length=12\nnote=x"} { // one it doesn't take
		if code, body := draftOf(join(bad)); code != http.StatusBadRequest || !strings.Contains(body, "The values aren") {
			t.Errorf("values refused (%q): %d", bad, code)
		}
	}
	if code, _ := draftOf(join(good)); code != http.StatusOK {
		t.Fatalf("a job with values: %d %.2000s", code, owner.last)
	}
	joinItem, _ := library.Find("employee-join")
	joinHash := sha256.Sum256(joinItem.Text)
	drafts, _ = statements.Drafts(context.Background(), e.panel.Store, account, acme)
	found = false
	for _, d := range drafts {
		full, _ := statements.DraftBody(context.Background(), e.panel.Store, account, acme, d.ID)
		var j struct {
			Script   string            `json:"script"`
			Item     string            `json:"item"`
			Values   map[string]string `json:"values"`
			ValidFor int               `json:"valid_for"`
		}
		if d.Type == "job" && jsonv2.Unmarshal(full.Body, &j) == nil && j.Script == hex.EncodeToString(joinHash[:]) {
			found = j.Item == "employee-join" && j.ValidFor == 7200 && maps.Equal(j.Values, map[string]string{"employee": emp,
				"account": "jkowalski", "full_name": "Jan Kowalski", "min_length": "12"})
		}
	}
	if !found {
		t.Fatal("the job with values: its item, values and life in the draft")
	}
	// The reset (v1.3, 31): no values, its item named all the same, for the server's mark
	if code, _ := draftOf(url.Values{"computers": {pc.id}, "library": {"reset"}, "run_as": {"system"}, "valid_hours": {"24"},
		"limit_minutes": {"10"}}); code != http.StatusOK {
		t.Fatalf("a reset's job: %d %.2000s", code, owner.last)
	}
	resetItem, _ := library.Find(statements.ResetItem)
	resetHash := sha256.Sum256(resetItem.Text)
	drafts, _ = statements.Drafts(context.Background(), e.panel.Store, account, acme)
	found = false
	for _, d := range drafts {
		full, _ := statements.DraftBody(context.Background(), e.panel.Store, account, acme, d.ID)
		var j struct {
			Script string            `json:"script"`
			Item   string            `json:"item"`
			Values map[string]string `json:"values"`
		}
		if d.Type == "job" && jsonv2.Unmarshal(full.Body, &j) == nil && j.Script == hex.EncodeToString(resetHash[:]) {
			found = j.Item == statements.ResetItem && j.Values == nil
		}
	}
	if !found {
		t.Fatal("the reset's job: its item in the draft")
	}
	// A person sees the jobs, makes none
	person.get("/c/" + acme + "/jobs")
	if strings.Contains(person.last, "Make the draft") {
		t.Fatal("a person sees the new job's form")
	}
	if code, _ := person.post("/c/"+acme+"/jobs/draft", url.Values{"groups": {"office"}}); code != http.StatusForbidden {
		t.Fatalf("a person's draft: %d", code)
	}
	// Signed (as wmanager-sign does), handed to the computers, told by one of them
	jobID := strings.Repeat("cd", 16)
	now := e.clock.now().UTC().Truncate(time.Second)
	raw, _ = verify.Marshal(verify.Job{Format: 1, Type: "job", SignedAt: now, Company: company, ID: jobID, Computers: []string{pc.id, pc2.id},
		Script: body.Script, RunAs: "system", Secrets: []string{"Wifi"}, StartAfter: now, Expires: now.Add(24 * time.Hour), Limit: 600})
	js, _ := anna.SignStatement(raw, softkey.Options{})
	if code, out := e.api("POST", "companies/"+acme+"/jobs", tok, map[string]any{"signed": js, "draft": jd.ID}); code != http.StatusOK {
		t.Fatalf("the job: %d %s", code, out)
	}
	agentPost := func(a *fakeAgent, path, body string) int {
		full := "/api/agent/v1/" + path
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+full, strings.NewReader(body))
		req.Header.Set("Authorization", a.authorization(http.MethodPost, full, e.clock.now(), []byte(body)))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c1, c2, c3 := agentPost(pc, "jobs/"+jobID+"/start", "{}"), agentPost(pc, "jobs/"+jobID+"/output", "hi <b>\n"),
		agentPost(pc, "jobs/"+jobID+"/end", `{"status":"done","exit_code":2,"took_ms":1500}`); c1 != 200 || c2 != 200 || c3 != 200 {
		t.Fatalf("the run told: %d %d %d", c1, c2, c3)
	}
	if code := agentPost(pc, "jobs/"+jobID+"/output", "late\n"); code != http.StatusConflict {
		t.Fatalf("output after the end: %d", code)
	}
	// The person sees the job and its runs with the right "data" for its computers (a person's rights: TestActionRuns)
	owner.get("/admin")
	personID := owner.idOf("person@example.com")
	owner.get("/c/" + acme + "/member/" + personID)
	if code, _ := owner.post("/c/"+acme+"/member/"+personID, url.Values{"rights": {"data"}, "computers": {pc.id, pc2.id}}); code != http.StatusOK {
		t.Fatalf("the person's rights: %d", code)
	}
	person.get("/c/" + acme + "/jobs")
	if !strings.Contains(person.last, "done: 1") || !strings.Contains(person.last, "waiting: 1") {
		t.Fatalf("the jobs' list: %.3000s", person.last)
	}
	person.get("/c/" + acme + "/jobs/" + jobID)
	for _, want := range []string{"OFFICE-03: done, exit code 2", "Took 1.5 s", "hi &lt;b&gt;", "OFFICE-04: waiting", `http-equiv="refresh"`,
		"?r=1", "Write-Output &#39;hi&#39;"} {
		if !strings.Contains(person.last, want) {
			t.Fatalf("the job's page lacks %q: %.3000s", want, person.last)
		}
	}
	person.get("/c/" + acme + "/jobs/" + jobID + "?r=" + strconv.Itoa(MaxReloads))
	if strings.Contains(person.last, `http-equiv="refresh"`) || !strings.Contains(person.last, "stopped reloading itself") {
		t.Fatal("the page reloads itself for ever")
	}
	// A stop's draft, by an administrator, of the runs that may still change
	if strings.Contains(person.last, "Make the stop") {
		t.Fatal("a person sees the stop's form")
	}
	owner.get("/c/" + acme + "/jobs/" + jobID)
	if !strings.Contains(owner.last, "Make the stop&#39;s draft") || !strings.Contains(owner.last, `value="`+pc2.id+`" checked`) ||
		strings.Contains(owner.last, `value="`+pc.id+`" checked`) {
		t.Fatalf("the stop's form: %.3000s", owner.last)
	}
	if code, _ := owner.post("/c/"+acme+"/jobs/"+jobID+"/stop", url.Values{"computers": {pc.id}}); code != http.StatusBadRequest {
		t.Fatalf("a stop of a run done: %d", code)
	}
	owner.get("/c/" + acme + "/jobs/" + jobID)
	if code, _ := owner.post("/c/"+acme+"/jobs/"+jobID+"/stop", url.Values{}); code != http.StatusOK || !strings.Contains(owner.last, "Choose the computers") {
		t.Fatalf("a stop of none: %d", code)
	}
	if code, _ := owner.post("/c/"+acme+"/jobs/"+jobID+"/stop", url.Values{"computers": {pc2.id}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "The stop&#39;s draft waits") {
		t.Fatalf("the stop's draft: %d %.2000s", code, owner.last)
	}
	drafts, _ = statements.Drafts(context.Background(), e.panel.Store, account, acme)
	var stopBody string
	for _, d := range drafts {
		if d.Type == "stop" {
			full, _ := statements.DraftBody(context.Background(), e.panel.Store, account, acme, d.ID)
			stopBody = string(full.Body)
		}
	}
	if stopBody != `{"computers":["`+pc2.id+`"],"job":"`+jobID+`"}` && stopBody != `{"job":"`+jobID+`","computers":["`+pc2.id+`"]}` {
		t.Fatalf("the stop's draft: %s", stopBody)
	}
	person.get("/c/" + acme + "/jobs/" + jobID)
	if code, _ := person.post("/c/"+acme+"/jobs/"+jobID+"/stop", url.Values{"computers": {pc2.id}}); code != http.StatusForbidden {
		t.Fatalf("a person's stop: %d", code)
	}
	if code, _ := person.get("/c/" + globex + "/jobs/" + jobID); code != http.StatusNotFound {
		t.Fatalf("a job under another company: %d", code)
	}
}

func TestNextStatePage(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "/c/"+acme+"/state") {
		t.Fatal("the company page doesn't link the next state")
	}
	// Without the server's agent: today's settings, but nothing to send
	owner.get("/c/" + acme + "/state")
	for _, want := range []string{"Not edited yet: the company has no state", "names no release certificate", "update_time",
		"&#34;12:00&#34;", "Drafts waiting for wmanager-sign: 0"} {
		if !strings.Contains(owner.last, want) {
			t.Errorf("the first draft's page lacks %q", want)
		}
	}
	seenBefore := seenRe.FindStringSubmatch(owner.last)[1]
	if code, body := owner.post("/c/"+acme+"/state/send", url.Values{"seen": {seenBefore}}); code != http.StatusConflict ||
		!strings.Contains(body, "be sent as it is") {
		t.Fatalf("a draft without a release sent: %d", code)
	}
	// With it: its certificate's hash and version, and sent
	e.panel.AgentDir = t.TempDir()
	cert := testCertificate(t, "wmanager test release")
	os.WriteFile(filepath.Join(e.panel.AgentDir, "release-certificate.cer"), cert, 0o644)
	os.WriteFile(filepath.Join(e.panel.AgentDir, "VERSION"), []byte("v1.2.3\n"), 0o644)
	sum := sha256.Sum256(cert)
	owner.get("/c/" + acme + "/state")
	if !strings.Contains(owner.last, hex.EncodeToString(sum[:])) || !strings.Contains(owner.last, "v1.2.3") ||
		strings.Contains(owner.last, "names no release certificate") {
		t.Fatal("the draft doesn't name the server's agent")
	}
	// What was seen before the agent came is another draft
	if code, _ := owner.post("/c/"+acme+"/state/send", url.Values{"seen": {seenBefore}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "changed the next state meanwhile") {
		t.Fatalf("what was seen before sent: %d", code)
	}
	// Saved: its revision and who saved it, what it holds
	owner.get("/c/" + acme + "/state")
	if _, err := statements.EditNext(context.Background(), e.panel.Store, me, acme, seenRe.FindStringSubmatch(owner.last)[1],
		e.panel.draftDefaults(), func(d *verify.StateDraft) error {
			d.Default = []string{"all"}
			d.Computers = []verify.Computer{{ID: strings.Repeat("cd", 32), Name: "OFFICE-03", Groups: []string{"office"}}}
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/state")
	for _, want := range []string{"Revision 1, saved by owner@example.com", "<code>all</code>", "OFFICE-03", "<code>cdcdcdcd</code>"} {
		if !strings.Contains(owner.last, want) {
			t.Errorf("the saved draft's page lacks %q", want)
		}
	}
	owner.post("/c/"+acme+"/state/send", url.Values{"seen": {seenRe.FindStringSubmatch(owner.last)[1]}})
	if !strings.Contains(owner.last, "Sent: an administrator signs it") || !strings.Contains(owner.last, "Drafts waiting for wmanager-sign: 1") {
		t.Fatalf("sent: %.500s", owner.last)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "state.sent") {
		t.Fatal("the audit log doesn't say the state was sent")
	}
	// A person of the company neither sees nor sends it
	person := e.person(owner, "person@example.com", acme, "person")
	if code, _ := person.get("/c/" + acme + "/state"); code != http.StatusForbidden {
		t.Fatalf("a person sees the next state: %d", code)
	}
	person.get("/c/" + acme)
	if code, _ := person.post("/c/"+acme+"/state/send", url.Values{"seen": {"x"}}); code != http.StatusForbidden {
		t.Fatalf("a person sends the next state: %d", code)
	}
	// Nor another company's administrator
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Other"}})
	stranger := e.person(owner, "stranger@example.com", owner.idOf("Other"), "admin")
	if code, _ := stranger.get("/c/" + acme + "/state"); code != http.StatusNotFound {
		t.Fatalf("another company's administrator sees the next state: %d", code)
	}
	stranger.get("/c/" + owner.idOf("Other"))
	if code, _ := stranger.post("/c/"+acme+"/state/send", url.Values{"seen": {"x"}}); code != http.StatusNotFound {
		t.Fatalf("another company's administrator sends the next state: %d", code)
	}
}

var seenRe = regexp.MustCompile(`name="seen" value="([0-9a-f]{64})"`)

func TestStateEditors(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL, e.panel.PollFor = "https://wm.example.com", time.Second
	e.panel.AgentDir = t.TempDir()
	os.WriteFile(filepath.Join(e.panel.AgentDir, "release-certificate.cer"), testCertificate(t, "wmanager test release"), 0o644)
	os.WriteFile(filepath.Join(e.panel.AgentDir, "VERSION"), []byte("v1.2.3\n"), 0o644)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	_, body := owner.post("/c/"+acme+"/token", url.Values{"days": {"7"}, "uses": {"3"}})
	pc := newAgent(t, e)
	if code, out := pc.enroll(tokenRe.FindStringSubmatch(body)[1], "OFFICE-03", e.clock.now()); code != http.StatusOK {
		t.Fatalf("enroll: %d %s", code, out)
	}
	base := "/c/" + acme + "/state"
	// post sends a form of the page just read, with what it showed
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		form.Set("seen", seenRe.FindStringSubmatch(owner.last)[1])
		return owner.post(base+path, form)
	}
	want := func(what string, wants ...string) {
		t.Helper()
		for _, w := range wants {
			if !strings.Contains(owner.last, w) {
				t.Errorf("%s: %q missing", what, w)
			}
		}
	}

	owner.get(base)
	want("the next state", base+"/groups", base+"/lists")
	owner.get(base + "/groups")
	want("no groups", "No groups yet.", "OFFICE-03", pc.id[:8])

	// A group made, with its list; not twice, regardless of case
	post("/groups/new", url.Values{"name": {"office"}})
	want("a group made", "<code>office</code>", "/state/list?group=office")
	if code, _ := post("/groups/new", url.Values{"name": {"OFFICE"}}); code != http.StatusBadRequest {
		t.Fatalf("a group twice: %d", code)
	}
	want("a group twice", "A group of that name exists")
	owner.get(base + "/groups")
	post("/groups/new", url.Values{"name": {"finance"}})

	// The computer listed with its groups in order; an unknown group refused
	if code, _ := post("/computer", url.Values{"computer": {pc.id}, "listed": {"on"}, "groups": {"office, nope"}}); code != http.StatusBadRequest {
		t.Fatalf("an unknown group given: %d", code)
	}
	want("an unknown group", "No such group")
	// A computer that isn't the company's isn't added
	if code, _ := post("/computer", url.Values{"computer": {strings.Repeat("ab", 32)}, "listed": {"on"}, "groups": {"office"}}); code != http.StatusBadRequest {
		t.Fatalf("a computer not enrolled added: %d", code)
	}
	want("a computer not enrolled", "No such computer is enrolled")
	if code, _ := post("/groups/new", url.Values{"name": {"bad name"}}); code != http.StatusBadRequest {
		t.Fatalf("a bad group name: %d", code)
	}
	want("a bad group name", "A group&#39;s name: a letter")
	owner.get(base + "/groups")
	post("/computer", url.Values{"computer": {pc.id}, "listed": {"on"}, "groups": {"finance, office"}})
	want("the computer listed", `value="finance, office"`, "checked")
	post("/groups/defaults", url.Values{"default": {"office"}, "default_new": {""}})
	want("the defaults", `name="default" value="office"`)

	// A list typed: refused as the payload refuses it, saved as it reads it
	owner.get(base + "/list?group=office")
	want("the group's list", "# The packages of the group office")
	if m := regexp.MustCompile(`href="[^"]*lang=pl"`).FindString(owner.last); m != `href="/c/`+acme+`/state/list?group=office&amp;lang=pl"` {
		t.Errorf("the language link: %s", m)
	}
	listSeen := seenRe.FindStringSubmatch(owner.last)[1]
	if code, _ := post("/list", url.Values{"group": {"office"}, "text": {"vlc\r\nVLC@3.0.21"}}); code != http.StatusBadRequest {
		t.Fatalf("a duplicate saved: %d", code)
	}
	want("a duplicate", "Line 2: the package &#34;VLC&#34; appears a second time (first in line 1)", "VLC@3.0.21",
		`name="seen" value="`+listSeen+`"`)

	post("/list", url.Values{"group": {"office"}, "text": {"vlc\r\n7zip@24.8.0 !noupdate"}})
	// Typed while another saved the list: the text is kept, the list as it is now shown, nothing replaced unseen
	if code, _ := owner.post(base+"/list", url.Values{"group": {"office"}, "text": {"opera"}, "seen": {listSeen}}); code != http.StatusConflict {
		t.Fatalf("a list typed on an older one: %d", code)
	}
	want("changed while typed", "The list as it is now", "7zip@24.8.0 !noupdate", ">opera\n<")
	owner.get(base + "/list")
	post("/list", url.Values{"group": {""}, "text": {"firefox\n7zip"}})
	owner.get(base + "/lists")
	want("what is installed", "OFFICE-03", "<code>firefox</code>", "<code>7zip</code>", "<code>24.8.0</code>",
		"7zip: the line of office replaces that of choco-reqs.txt.", "A computer not listed yet")
	n, err := statements.NextState(context.Background(), e.panel.Store, me, acme, e.panel.draftDefaults())
	if err != nil || n.Draft.Files["groups/office/choco-reqs.txt"] == "" || n.Draft.Files["choco-reqs.txt"] == "" ||
		!slices.Equal(n.Draft.Computers[0].Groups, []string{"finance", "office"}) || n.Draft.Computers[0].Name != "OFFICE-03" {
		t.Fatalf("the draft: %+v, %v", n.Draft, err)
	}
	h, _ := hex.DecodeString(n.Draft.Files["groups/office/choco-reqs.txt"])
	if content, _ := statements.File(context.Background(), e.panel.Store, me, acme, [32]byte(h)); string(content) != "vlc\n7zip@24.8.0 !noupdate\n" {
		t.Fatalf("the list saved: %q", content)
	}

	// From the catalog (requirement 41): a package's line at the end of the list, once; the list's own marked so;
	// none that isn't the catalog's
	owner.get(base + "/list?group=office")
	want("the catalog", "From the catalog", "Google Chrome", "<code>googlechrome !noupdate</code>", "in the list", `name="package" value="googlechrome"`)
	if strings.Contains(owner.last, `name="package" value="vlc"`) || strings.Contains(owner.last, `name="package" value="7zip"`) {
		t.Fatal("a package of the list offered again")
	}
	post("/list/add", url.Values{"group": {"office"}, "package": {"googlechrome"}})
	owner.get(base + "/list?group=office")
	post("/list/add", url.Values{"group": {"office"}, "package": {"googlechrome"}})
	n, _ = statements.NextState(context.Background(), e.panel.Store, me, acme, e.panel.draftDefaults())
	h, _ = hex.DecodeString(n.Draft.Files["groups/office/choco-reqs.txt"])
	if content, _ := statements.File(context.Background(), e.panel.Store, me, acme, [32]byte(h)); string(content) != "vlc\n7zip@24.8.0 !noupdate\ngooglechrome !noupdate\n" {
		t.Fatalf("the list with the catalog's package: %q", content)
	}
	owner.get(base + "/list?group=office")
	if code, _ := post("/list/add", url.Values{"group": {"office"}, "package": {"nothing"}}); code != http.StatusBadRequest {
		t.Fatalf("a package not in the catalog: %d", code)
	}

	// Renamed: its list goes with it; removed only with its name typed
	owner.get(base + "/groups")
	post("/groups/rename", url.Values{"group": {"office"}, "name": {"sales"}})
	want("renamed", "<code>sales</code>", `value="finance, sales"`)
	if code, _ := post("/groups/remove", url.Values{"group": {"finance"}, "confirm": {"fin"}}); code != http.StatusBadRequest {
		t.Fatalf("removed without its name: %d", code)
	}
	owner.get(base + "/groups")
	post("/groups/remove", url.Values{"group": {"finance"}, "confirm": {"finance"}})
	want("removed", `value="sales"`)
	if strings.Contains(owner.last, "<code>finance</code>") {
		t.Fatal("the group removed is still shown")
	}
	// The computer taken off the state
	post("/computer", url.Values{"computer": {pc.id}, "groups": {"sales"}})
	if n, _ := statements.NextState(context.Background(), e.panel.Store, me, acme, e.panel.draftDefaults()); len(n.Draft.Computers) != 0 {
		t.Fatalf("the computer still listed: %+v", n.Draft.Computers)
	}

	// What was seen before is refused
	if code, _ := owner.post(base+"/groups/new", url.Values{"name": {"x"}, "seen": {strings.Repeat("0", 64)}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "changed the next state meanwhile") {
		t.Fatalf("an edit of what was seen before: %d", code)
	}

	// A list that came with wmanager-sign add-file isn't kept as text: said so, not an error
	owner.get(base + "/groups")
	if _, err := statements.EditNext(context.Background(), e.panel.Store, me, acme, seenRe.FindStringSubmatch(owner.last)[1],
		e.panel.draftDefaults(), func(d *verify.StateDraft) error {
			d.Files["Choco-Reqs.txt"] = strings.Repeat("ab", 32)
			delete(d.Files, "choco-reqs.txt")
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	if code, _ := owner.get(base + "/lists"); code != http.StatusOK {
		t.Fatalf("the lists with one not kept as text: %d", code)
	}
	want("a list not kept as text", "came with wmanager-sign add-file")
	if code, _ := owner.get(base + "/list?group="); code != http.StatusOK {
		t.Fatalf("its editor: %d", code)
	}
	want("its editor", "came with wmanager-sign add-file")
	// ... and nothing added to it from the catalog, which would replace it with one line
	if strings.Contains(owner.last, `name="package"`) {
		t.Fatal("the catalog offered for a list not kept as text")
	}
	if code, _ := post("/list/add", url.Values{"group": {""}, "package": {"vlc"}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "came with wmanager-sign add-file") {
		t.Fatalf("a package added to a list not kept as text: %d", code)
	}
	if n, err := statements.NextState(context.Background(), e.panel.Store, me, acme, e.panel.draftDefaults()); err != nil ||
		n.Draft.Files["Choco-Reqs.txt"] != strings.Repeat("ab", 32) {
		t.Fatalf("the list not kept as text replaced: %v %v", n.Draft.Files, err)
	}

	// A person of the company neither sees nor edits it
	person := e.person(owner, "person@example.com", acme, "person")
	for _, path := range []string{"/groups", "/lists", "/list?group=sales"} {
		if code, _ := person.get(base + path); code != http.StatusForbidden {
			t.Errorf("a person sees %s: %d", path, code)
		}
	}
	person.get("/c/" + acme)
	for _, path := range []string{"/groups/new", "/groups/rename", "/groups/remove", "/groups/defaults", "/computer", "/list", "/list/add"} {
		if code, _ := person.post(base+path, url.Values{"name": {"x"}, "group": {"sales"}, "confirm": {"sales"}, "seen": {"x"},
			"package": {"nothing"}}); code != http.StatusForbidden {
			t.Errorf("a person posts %s: %d", path, code)
		}
	}
}

// Every way a list or a script's comment line can be refused has its message.
func TestListMessages(t *testing.T) {
	for _, k := range pkglist.Kinds {
		if _, ok := catalogs["en"]["editor.list."+k]; !ok {
			t.Errorf("no message for %s", k)
		}
	}
	for _, k := range scriptlines.Kinds {
		msg, ok := catalogs["en"]["editor.line."+k]
		if !ok {
			t.Errorf("no message for the line's %s", k)
		}
		// the messages naming the value are given it, the others aren't
		if strings.Contains(msg, "%[1]") != withValue[k] {
			t.Errorf("the line's %s: its message and whether it is given its value differ", k)
		}
	}
}

// A computer fetches its groups' files of the newest state, signed for; nothing else.
func TestAgentFiles(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL, e.panel.PollFor = "https://wm.example.com", time.Second
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	tok, account := owner.signIn()
	ctx := context.Background()
	token, _ := computers.CreateToken(ctx, e.panel.Store, account, acme, computers.DefaultTokenLife, 2, e.clock.now())
	pc, stranger := newAgent(t, e), newAgent(t, e)
	pc.enroll(token, "OFFICE-03", e.clock.now())
	stranger.enroll(token, "OFFICE-07", e.clock.now())
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	s1 := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, s1)
	script, other := []byte("Write-Output 'office'\n"), []byte("Write-Output 'finance'\n")
	big := bytes.Repeat([]byte("# a large list, more than the 1 MB sent at a time\n"), 60000)
	fresh := []byte("Write-Output 'new computers'\n")
	hs, ho, hb, hf := sha256.Sum256(script), sha256.Sum256(other), sha256.Sum256(big), sha256.Sum256(fresh)
	for _, c := range [][]byte{script, other, big, fresh} {
		if _, err := statements.PutFile(ctx, e.panel.Store, account, acme, c); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: hex.EncodeToString(func() []byte { x := s1.Hash(); return x[:] }()), Admins: 1, Serial: 1,
		Server: "https://wm.example.com", Release: strings.Repeat("ab", 32), Settings: verify.DefaultSettings(),
		Computers: []verify.Computer{{ID: pc.id, Name: "OFFICE-03", Groups: []string{"office"}}}, DefaultNew: []string{"new"},
		Files: map[string]string{"groups/office/hello.ps1": hex.EncodeToString(hs[:]), "groups/finance/x.ps1": hex.EncodeToString(ho[:]),
			"groups/office/choco-reqs.txt": hex.EncodeToString(hb[:]), "groups/new/hello.ps1": hex.EncodeToString(hf[:])},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if code, out := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": st}); code != http.StatusOK {
		t.Fatalf("a state: %d %s", code, out)
	}
	fetch := func(a *fakeAgent, hash string) (int, []byte) {
		path := "/api/agent/v1/files/" + hash
		return e.agentCall(http.MethodGet, "files/"+hash, a.authorization(http.MethodGet, path, e.clock.now(), nil), nil)
	}
	if code, body := fetch(pc, hex.EncodeToString(hs[:])); code != http.StatusOK || !bytes.Equal(body, script) {
		t.Fatalf("its group's file: %d %q", code, body)
	}
	if code, body := fetch(pc, hex.EncodeToString(hb[:])); code != http.StatusOK || !bytes.Equal(body, big) {
		t.Fatalf("a file of %d bytes: %d, %d bytes", len(big), code, len(body))
	}
	// A computer not listed gets default_new's
	if code, body := fetch(stranger, hex.EncodeToString(hf[:])); code != http.StatusOK || !bytes.Equal(body, fresh) {
		t.Fatalf("default_new's file: %d %q", code, body)
	}
	for name, c := range map[string]struct {
		a    *fakeAgent
		hash string
		want int
	}{
		"another group's file":  {pc, hex.EncodeToString(ho[:]), http.StatusNotFound},
		"a computer not listed": {stranger, hex.EncodeToString(hs[:]), http.StatusNotFound},
		"a file nobody has":     {pc, strings.Repeat("ab", 32), http.StatusNotFound},
		"a hash in upper case":  {pc, strings.ToUpper(hex.EncodeToString(hs[:])), http.StatusBadRequest},
		"not a hash":            {pc, "x", http.StatusBadRequest},
	} {
		if code, _ := fetch(c.a, c.hash); code != c.want {
			t.Errorf("%s: %d", name, code)
		}
	}
	// Unsigned: refused
	if code, _ := e.agentCall(http.MethodGet, "files/"+hex.EncodeToString(hs[:]), "", nil); code != http.StatusUnauthorized {
		t.Fatalf("an unsigned fetch: %d", code)
	}
	// A newer state without the file: it isn't sent any more
	raw, _ = verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: hex.EncodeToString(func() []byte { x := s1.Hash(); return x[:] }()), Admins: 1, Serial: 2,
		Server: "https://wm.example.com", Release: strings.Repeat("ab", 32), Settings: verify.DefaultSettings(),
		Computers: []verify.Computer{{ID: pc.id, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files:     map[string]string{"groups/office/choco-reqs.txt": hex.EncodeToString(hb[:])},
		Version:   verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ = anna.SignStatement(raw, softkey.Options{})
	if code, out := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": st}); code != http.StatusOK {
		t.Fatalf("a second state: %d %s", code, out)
	}
	if code, _ := fetch(pc, hex.EncodeToString(hs[:])); code != http.StatusNotFound {
		t.Fatalf("a file the newest state dropped: %d", code)
	}
}

// What a computer says it holds and has applied: kept and shown; what it holds counts for wmanager-sign only
// proven: a state the server has, or one the computer sends, checked against the chain (a backup restored).
func TestComputersReport(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL, e.panel.PollFor = "https://wm.example.com", 100*time.Millisecond
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	s1 := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, s1)
	company := hex.EncodeToString(func() []byte { x := s1.Hash(); return x[:] }())
	state := func(serial int64) verify.Signed {
		raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
			Company: company, Admins: 1, Serial: serial, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
			Settings: verify.DefaultSettings(), Computers: []verify.Computer{}, Files: map[string]string{},
			Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
		st, _ := anna.SignStatement(raw, softkey.Options{})
		return st
	}
	hashOf := func(s verify.Signed) string { h := s.Hash(); return hex.EncodeToString(h[:]) }
	st1, st2 := state(1), state(2)
	if code, out := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": st1}); code != http.StatusOK {
		t.Fatalf("state 1: %d %s", code, out)
	}
	token, _ := computers.CreateToken(context.Background(), e.panel.Store, account, acme, computers.DefaultTokenLife, 2, e.clock.now())
	pc, other := newAgent(t, e), newAgent(t, e)
	pc.enroll(token, "OFFICE-03", e.clock.now())
	other.enroll(token, "OFFICE-07", e.clock.now())
	report := func(a *fakeAgent, query string) (int, string) {
		t.Helper()
		e.clock.add(computers.ReportEvery) // a report is written at most this often
		path := "/api/agent/v1/poll?lists=1&" + query
		code, out := e.agentCall(http.MethodGet, strings.TrimPrefix(path, "/api/agent/v1/"), a.authorization(http.MethodGet, path, e.clock.now(), nil), nil)
		return code, string(out)
	}
	reported := func() string {
		t.Helper()
		_, out := e.api("GET", "companies/"+acme+"/state", tok, nil)
		return string(out)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "none yet") {
		t.Fatal("a computer without a state")
	}

	// A state the server has: proven, counted
	if code, out := report(pc, "admins=1&serial=1&held_hash="+hashOf(st1)+"&applied_admins=0&applied_serial=0"); code != http.StatusOK ||
		strings.Contains(out, "send_held") {
		t.Fatalf("a poll holding a state the server has: %d %s", code, out)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "holds 1, nothing applied yet") || strings.Contains(owner.last, "not a state the server has") {
		t.Fatalf("held, none applied: %.3000s", owner.last)
	}
	if !strings.Contains(reported(), `"reported":1`) {
		t.Fatalf("what wmanager-sign hears: %s", reported())
	}

	// A serial no state has (a key taken from a computer, say): shown, not counted; the state asked for, and one
	// that isn't it refused
	code, out := report(other, "admins=1&serial=9007199254740993&held_hash="+strings.Repeat("ab", 32)+"&applied_admins=1&applied_serial=1")
	if code != http.StatusOK || !strings.Contains(out, `"send_held":true`) {
		t.Fatalf("a poll holding a state the server doesn't have: %d %s", code, out)
	}
	if !strings.Contains(reported(), `"reported":1`) {
		t.Fatalf("a made-up serial counted: %s", reported())
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "not a state the server has") {
		t.Fatal("a report not proven isn't said so")
	}
	body, _ := jsonv2.Marshal(st1)
	if code, _ := e.agentCall(http.MethodPost, "held", other.authorization(http.MethodPost, "/api/agent/v1/held", e.clock.now(), body), st1); code != http.StatusBadRequest {
		t.Fatalf("another state sent as the one held: %d", code)
	}

	// A state the server lost (signed, kept, then the server restored from a backup before it): sent by the
	// computer when asked, checked against the chain, counted
	if code, out := report(pc, "admins=1&serial=2&held_hash="+hashOf(st2)+"&applied_admins=1&applied_serial=1"); code != http.StatusOK ||
		!strings.Contains(out, `"send_held":true`) {
		t.Fatalf("a poll holding a state the server lost: %d %s", code, out)
	}
	if !strings.Contains(reported(), `"reported":0`) { // the only one proven before holds another now
		t.Fatalf("a state not sent yet counted: %.200s", reported())
	}
	body, _ = jsonv2.Marshal(st2)
	if code, out := e.agentCall(http.MethodPost, "held", pc.authorization(http.MethodPost, "/api/agent/v1/held", e.clock.now(), body), st2); code != http.StatusOK {
		t.Fatalf("the state held, sent: %d %s", code, out)
	}
	if !strings.Contains(reported(), `"reported":2`) {
		t.Fatalf("the state sent not counted: %s", reported())
	}
	if code, out := report(pc, "admins=1&serial=2&held_hash="+hashOf(st2)+"&applied_admins=1&applied_serial=1"); code != http.StatusOK ||
		strings.Contains(out, "send_held") {
		t.Fatalf("asked again for the state sent: %d %s", code, out)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "holds 2, runs 1") {
		t.Fatalf("held 2, applied 1: %.3000s", owner.last)
	}

	// Across admin lists, both named; a report that doesn't read is left out, the poll goes on
	report(other, "admins=2&serial=1&held_hash="+strings.Repeat("cd", 32)+"&applied_admins=1&applied_serial=5")
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "holds 1 (admin list 2), runs 5 (admin list 1)") {
		t.Fatalf("across admin lists: %.3000s", owner.last)
	}
	// An agent before it (no hash) changes nothing
	report(other, "admins=1&serial=7")
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "holds 1 (admin list 2), runs 5 (admin list 1)") {
		t.Fatal("an agent before it changed the report")
	}
	if code, _ := report(pc, "admins=1&serial=2&held_hash=x&applied_admins=x&applied_serial=1"); code != http.StatusOK {
		t.Fatalf("a report that doesn't read: %d", code)
	}
}

func TestScriptsEditor(t *testing.T) {
	e := setup(t)
	e.panel.AgentDir = t.TempDir()
	os.WriteFile(filepath.Join(e.panel.AgentDir, "release-certificate.cer"), testCertificate(t, "wmanager test release"), 0o644)
	os.WriteFile(filepath.Join(e.panel.AgentDir, "VERSION"), []byte("v1.2.3\n"), 0o644)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state"
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		form.Set("seen", seenRe.FindStringSubmatch(owner.last)[1])
		return owner.post(base+path, form)
	}
	want := func(what string, wants ...string) {
		t.Helper()
		for _, w := range wants {
			if !strings.Contains(owner.last, w) {
				t.Errorf("%s: %q missing", what, w)
			}
		}
	}
	owner.get(base + "/groups")
	post("/groups/new", url.Values{"name": {"office"}})
	owner.get(base + "/scripts?group=office")
	want("no scripts", "a file of the group (not run)", "choco-reqs.txt", `<option value="jobs/daily">`)

	// A daily job: its time and secrets as the computers read them; saved as Windows PowerShell 5.1 reads it
	owner.get(base + "/script?group=office&folder=jobs/daily")
	job := "# wmanager-at: Mon-Fri 18:00\n# wmanager-secrets: Wifi\nWrite-Output 'zażółć'"
	if code, _ := post("/script", url.Values{"group": {"office"}, "folder": {"jobs/daily"}, "name": {"backup.ps1"},
		"text": {strings.Replace(job, "18:00", "24:00", 1)}}); code != http.StatusBadRequest {
		t.Fatalf("a bad time saved: %d", code)
	}
	want("a bad time", "# wmanager-at: &#34;Mon-Fri 24:00&#34; isn", "Mon-Fri 24:00")
	if code, _ := post("/script", url.Values{"group": {"office"}, "folder": {"jobs/daily"}, "name": {"bad name.ps1"}, "text": {job}}); code != http.StatusBadRequest {
		t.Fatalf("a bad name saved: %d", code)
	}
	post("/script", url.Values{"group": {"office"}, "folder": {"jobs/daily"}, "name": {"backup.ps1"}, "text": {job}})
	want("the job", "backup.ps1", "Jobs, every day", "At 18:00 on Monday, Tuesday, Wednesday, Thursday, Friday", "Runs as SYSTEM",
		"<code>Wifi</code>", "Not in the state&#39;s secrets: Wifi")
	n, _ := statements.NextState(context.Background(), e.panel.Store, me, acme, e.panel.draftDefaults())
	h, _ := hex.DecodeString(n.Draft.Files["groups/office/jobs/daily/backup.ps1"])
	content, _ := statements.File(context.Background(), e.panel.Store, me, acme, [32]byte(h))
	if string(content) != "\ufeff# wmanager-at: Mon-Fri 18:00\r\n# wmanager-secrets: Wifi\r\nWrite-Output 'zażółć'\r\n" {
		t.Fatalf("the job saved: %q", content)
	}
	// Not twice, regardless of case
	owner.get(base + "/script?group=office&folder=jobs/daily")
	if code, _ := post("/script", url.Values{"group": {"office"}, "folder": {"jobs/daily"}, "name": {"Backup.ps1"}, "text": {"x"}}); code != http.StatusBadRequest {
		t.Fatalf("a script twice: %d", code)
	}
	want("a script twice", "A file of that name is there")

	// An event script without events, and a weekly job with two days, refused; one with an event saved
	owner.get(base + "/script?group=office&folder=events")
	if code, _ := post("/script", url.Values{"group": {"office"}, "folder": {"events"}, "name": {"net.ps1"}, "text": {"Write-Output 1"}}); code != http.StatusBadRequest {
		t.Fatalf("an event script without events: %d", code)
	}
	want("no events", "An event script names its events")
	post("/script", url.Values{"group": {"office"}, "folder": {"events"}, "name": {"net.ps1"}, "text": {"# wmanager-event: network\nWrite-Output 1"}})
	want("the event script", "On these events, at most every 5 minutes:", "<code>network</code>")
	owner.get(base + "/script?group=office&folder=jobs/weekly")
	if code, _ := post("/script", url.Values{"group": {"office"}, "folder": {"jobs/weekly"}, "name": {"w.ps1"}, "text": {"# wmanager-at: Mon,Tue 18:00"}}); code != http.StatusBadRequest {
		t.Fatalf("a weekly job of two days: %d", code)
	}

	// Edited: what was seen before is refused, what is now shown with what was typed
	owner.get(base + "/script?group=office&path=groups/office/jobs/daily/backup.ps1")
	want("the job's editor", "Write-Output &#39;zażółć&#39;", "At 18:00 on Monday")
	old := seenRe.FindStringSubmatch(owner.last)[1]
	post("/script", url.Values{"group": {"office"}, "path": {"groups/office/jobs/daily/backup.ps1"}, "text": {"# wmanager-run-as: user\nWrite-Output 2"}})
	want("edited", "Runs as the user signed in")
	if code, _ := owner.post(base+"/script", url.Values{"group": {"office"}, "path": {"groups/office/jobs/daily/backup.ps1"},
		"text": {"Write-Output 3"}, "seen": {old}}); code != http.StatusConflict {
		t.Fatalf("an edit of what was seen before: %d", code)
	}
	want("changed meanwhile", "The script as it is now", "Write-Output 2", ">Write-Output 3\n<")

	// Removed only with its name typed
	owner.get(base + "/scripts?group=office")
	if code, _ := post("/script/remove", url.Values{"group": {"office"}, "path": {"groups/office/events/net.ps1"}, "confirm": {"x"}}); code != http.StatusBadRequest {
		t.Fatalf("removed without its name: %d", code)
	}
	owner.get(base + "/scripts?group=office")
	post("/script/remove", url.Values{"group": {"office"}, "path": {"groups/office/events/net.ps1"}, "confirm": {"NET.ps1"}})
	if strings.Contains(owner.last, "net.ps1") {
		t.Fatal("the script removed is still shown")
	}

	// Kept to its group: another group's script neither saved nor removed from here
	owner.get(base + "/groups")
	post("/groups/new", url.Values{"name": {"other"}})
	owner.get(base + "/script?group=other&folder=scripts")
	post("/script", url.Values{"group": {"other"}, "folder": {"scripts"}, "name": {"o.ps1"}, "text": {"Write-Output 'other'"}})
	owner.get(base + "/scripts?group=office")
	if code, _ := post("/script", url.Values{"group": {"office"}, "path": {"groups/other/scripts/o.ps1"}, "text": {"evil"}}); code != http.StatusBadRequest {
		t.Fatalf("another group's script saved: %d", code)
	}
	owner.get(base + "/scripts?group=office")
	if code, _ := post("/script/remove", url.Values{"group": {"office"}, "path": {"groups/other/scripts/o.ps1"}, "confirm": {"o.ps1"}}); code != http.StatusBadRequest {
		t.Fatalf("another group's script removed: %d", code)
	}
	// A comment line with an empty value says so; a sign-in script; a large one
	owner.get(base + "/script?group=office&folder=logon")
	if code, _ := post("/script", url.Values{"group": {"office"}, "folder": {"scripts"}, "name": {"r.ps1"}, "text": {"# wmanager-run-as:"}}); code != http.StatusBadRequest {
		t.Fatalf("an empty run-as saved: %d", code)
	}
	want("an empty value", "user or system, not &#34;&#34;")
	if strings.Contains(owner.last, "%[1]") {
		t.Fatal("a message's argument left in it")
	}
	post("/script", url.Values{"group": {"office"}, "folder": {"logon"}, "name": {"drive.ps1"},
		"text": {"# a large one\n" + strings.Repeat("Write-Output 'a long line of a sign-in script'\n", 3000)}})
	want("a large sign-in script", "drive.ps1", "At each sign-in, as the user")
	// A script in UTF-16, as Windows PowerShell 5.1's > writes one: said so, not shown as text
	utf16 := []byte{0xff, 0xfe, '#', 0, ' ', 0, 'x', 0}
	uh := sha256.Sum256(utf16)
	owner.get(base + "/scripts?group=office")
	if _, err := statements.EditNext(context.Background(), e.panel.Store, me, acme, seenRe.FindStringSubmatch(owner.last)[1],
		e.panel.draftDefaults(), func(d *verify.StateDraft) error {
			d.Files["groups/office/scripts/utf16.ps1"] = hex.EncodeToString(uh[:])
			return nil
		}, utf16); err != nil {
		t.Fatal(err)
	}
	owner.get(base + "/scripts?group=office")
	want("a UTF-16 script listed", "isn&#39;t UTF-8 text")
	if code, _ := owner.get(base + "/script?group=office&path=groups/office/scripts/utf16.ps1"); code != http.StatusOK {
		t.Fatalf("a UTF-16 script's editor: %d", code)
	}
	want("a UTF-16 script's editor", "isn&#39;t UTF-8 text", "what is typed and saved replaces it")
	if strings.Contains(owner.last, "\xff") {
		t.Fatal("a UTF-16 script shown as text")
	}
	// A script removed while it was typed: what was typed kept, to be saved again
	owner.get(base + "/script?group=office&path=groups/office/scripts/utf16.ps1")
	seenOld := seenRe.FindStringSubmatch(owner.last)[1]
	owner.get(base + "/scripts?group=office")
	post("/script/remove", url.Values{"group": {"office"}, "path": {"groups/office/scripts/utf16.ps1"}, "confirm": {"utf16.ps1"}})
	if code, _ := owner.post(base+"/script", url.Values{"group": {"office"}, "path": {"groups/office/scripts/utf16.ps1"},
		"text": {"Write-Output 'typed'"}, "seen": {seenOld}}); code != http.StatusConflict {
		t.Fatalf("a script removed while typed: %d", code)
	}
	want("removed while typed", "changed the next state meanwhile", `value="utf16.ps1"`, "Write-Output &#39;typed&#39;")
	if strings.Contains(owner.last, "The script as it is now") {
		t.Fatal("a script removed shown as it is now")
	}

	// A person of the company neither sees nor edits them
	person := e.person(owner, "person@example.com", acme, "person")
	if code, _ := person.get(base + "/scripts?group=office"); code != http.StatusForbidden {
		t.Fatalf("a person sees the scripts: %d", code)
	}
	person.get("/c/" + acme)
	for _, path := range []string{"/script", "/script/remove"} {
		if code, _ := person.post(base+path, url.Values{"group": {"office"}, "folder": {"scripts"}, "name": {"x.ps1"}, "text": {"x"}, "seen": {"x"}}); code != http.StatusForbidden {
			t.Errorf("a person posts %s: %d", path, code)
		}
	}
}

func TestLibraryInThePanel(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state"
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		form.Set("seen", seenRe.FindStringSubmatch(owner.last)[1])
		return owner.post(base+path, form)
	}
	owner.get(base + "/groups")
	post("/groups/new", url.Values{"name": {"office"}})
	owner.get(base + "/library?group=office")
	if !strings.Contains(owner.last, "<code>power</code>") || !strings.Contains(owner.last, "<code>system-report</code>") {
		t.Fatal("the library's items")
	}
	if defender, _ := library.Find("check-defender"); !strings.Contains(owner.last, fmt.Sprintf(`<code>check-defender</code> <span class="muted">(revision %d)</span>`, defender.Revision)) {
		t.Fatal("an item's revision isn't the library's")
	}
	// Copied as it is, where tools/groups.ps1 enable would put it; once
	post("/library/add", url.Values{"group": {"office"}, "name": {"power"}})
	post("/library/add", url.Values{"group": {"office"}, "name": {"system-report"}, "every": {"weekly"}})
	if !strings.Contains(owner.last, "groups/office/scripts/10-power.ps1") || !strings.Contains(owner.last, "groups/office/jobs/weekly/system-report.ps1") {
		t.Fatalf("the copies: %.3000s", owner.last)
	}
	n, _ := statements.NextState(context.Background(), e.panel.Store, me, acme, e.panel.draftDefaults())
	power, _ := library.Find("power")
	if h := sha256.Sum256(power.Text); n.Draft.Files["groups/office/scripts/10-power.ps1"] != hex.EncodeToString(h[:]) {
		t.Fatal("the copy isn't the library's item")
	}
	if code, _ := post("/library/add", url.Values{"group": {"office"}, "name": {"POWER"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "has a copy of this item already") {
		t.Fatalf("a second copy: %d", code)
	}
	// A copy of an older revision is said so
	old := bytes.Replace(power.Text, []byte(fmt.Sprintf("revision %d", power.Revision)), []byte("revision 0"), 1)
	oh := sha256.Sum256(old)
	owner.get(base + "/library?group=office")
	if _, err := statements.EditNext(context.Background(), e.panel.Store, me, acme, seenRe.FindStringSubmatch(owner.last)[1],
		e.panel.draftDefaults(), func(d *verify.StateDraft) error {
			d.Files["groups/office/scripts/10-power.ps1"] = hex.EncodeToString(oh[:])
			return nil
		}, old); err != nil {
		t.Fatal(err)
	}
	owner.get(base + "/library?group=office")
	if !strings.Contains(owner.last, fmt.Sprintf("revision 0; the library has revision %d", power.Revision)) {
		t.Fatal("an older copy isn't said so")
	}
	// An item the library hasn't, and a folder whose numbers are used up, are refused
	if code, _ := post("/library/add", url.Values{"group": {"office"}, "name": {"no-such-item"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "The library has no such item") {
		t.Fatalf("an unknown item: %d", code)
	}
	if _, err := statements.EditNext(context.Background(), e.panel.Store, me, acme, seenRe.FindStringSubmatch(owner.last)[1],
		e.panel.draftDefaults(), func(d *verify.StateDraft) error {
			d.Files["groups/office/logon/95-last.ps1"] = hex.EncodeToString(oh[:])
			return nil
		}, old); err != nil {
		t.Fatal(err)
	}
	owner.get(base + "/library?group=office")
	if code, _ := post("/library/add", url.Values{"group": {"office"}, "name": {"network-drive"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "reach number 99") {
		t.Fatalf("no number left: %d", code)
	}
	// A person sees nothing, and adds nothing
	person := e.person(owner, "person@example.com", acme, "person")
	if code, _ := person.get(base + "/library?group=office"); code != http.StatusForbidden {
		t.Fatalf("a person sees the library: %d", code)
	}
	if code, _ := person.post(base+"/library/add", url.Values{"group": {"office"}, "name": {"check-defender"}}); code != http.StatusForbidden {
		t.Fatalf("a person adds an item: %d", code)
	}
	n, _ = statements.NextState(context.Background(), e.panel.Store, me, acme, e.panel.draftDefaults())
	for p := range n.Draft.Files {
		if strings.Contains(p, "check-defender") || strings.Contains(p, "network-drive") {
			t.Fatalf("%s added", p)
		}
	}
}

// formOfPage is a page's form as a browser sends it: its inputs, checked boxes, text boxes and selected options.
func formOfPage(t *testing.T, page, action string) url.Values {
	t.Helper()
	start := strings.Index(page, `action="`+action+`"`)
	if start < 0 {
		t.Fatalf("no form for %s", action)
	}
	page = page[start:]
	page = page[:strings.Index(page, "</form>")]
	attr := func(tag, name string) (string, bool) {
		m := regexp.MustCompile(`\b` + name + `="([^"]*)"`).FindStringSubmatch(tag)
		if m == nil {
			return "", false
		}
		return html.UnescapeString(m[1]), true
	}
	v := url.Values{}
	for _, tag := range regexp.MustCompile(`<input[^>]*>`).FindAllString(page, -1) {
		name, ok := attr(tag, "name")
		if !ok {
			continue
		}
		value, _ := attr(tag, "value")
		if kind, _ := attr(tag, "type"); kind == "checkbox" && !strings.Contains(tag, " checked") {
			continue
		}
		v.Add(name, value)
	}
	for _, m := range regexp.MustCompile(`(?s)<textarea name="([^"]+)"[^>]*>(.*?)</textarea>`).FindAllStringSubmatch(page, -1) {
		v.Add(m[1], html.UnescapeString(m[2]))
	}
	for _, m := range regexp.MustCompile(`(?s)<select name="([^"]+)"[^>]*>(.*?)</select>`).FindAllStringSubmatch(page, -1) {
		chosen := ""
		if s := regexp.MustCompile(`<option value="([^"]*)" selected>`).FindStringSubmatch(m[2]); s != nil {
			chosen = html.UnescapeString(s[1])
		}
		v.Add(m[1], chosen)
	}
	return v
}

func TestSettingsEditor(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state/settings"
	ctx := context.Background()
	settings := func() verify.Settings {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n.Draft.Settings
	}
	// The page sent as it is changes nothing
	owner.get(base)
	if !strings.Contains(owner.last, `value="12:00"`) || !strings.Contains(owner.last, "googlechrome: chrome") {
		t.Fatal("the settings aren't shown")
	}
	before := settings()
	if code, _ := owner.post(base, formOfPage(t, owner.last, "/c/"+acme+"/state/settings")); code != http.StatusOK {
		t.Fatalf("the page sent as it is: %d", code)
	}
	if !reflect.DeepEqual(settings(), before) {
		t.Fatalf("the page sent as it is changed the settings:\n%+v\n%+v", settings(), before)
	}
	// Changed, each field
	owner.get(base)
	f := formOfPage(t, owner.last, "/c/"+acme+"/state/settings")
	f["days"] = []string{"Monday", "Friday"}
	f.Set("time", "08:30")
	f.Del("skip_running")
	f.Set("processes", "rustdesk:\r\nvlc: vlc, vlc helper\r\n")
	f["source_name"] = []string{"chocolatey", "company"}
	f["source_url"] = []string{"https://community.chocolatey.org/api/v2/", `\\files\choco`}
	f["source_priority"] = []string{"0", "1"}
	f["source_enabled"] = []string{"1"}
	f["source_user"] = []string{"", "builder"}
	f["source_password"] = []string{"", ""}
	f.Del("onedrive")
	f.Set("remove_appx", "Microsoft.BingNews\n\n  Microsoft.Xbox*  \n")
	f.Set("browser_package", "")
	f.Set("browser_name", "")
	f.Set("browser_progid", "")
	f.Set("admin_account", "wmadmin")
	f.Set("rustdesk_server", "rd.example.com")
	f.Set("install_url", "https://mirror.example.com/install.ps1")
	f.Set("install_sha256", " "+strings.Repeat("AB", 32)+" ")
	f.Set("log_days", "30")
	f.Set("script_timeout", "20")
	f.Set("job_timeout", "5")
	if code, _ := owner.post(base, f); code != http.StatusOK {
		t.Fatalf("saved: %d %.2000s", code, owner.last)
	}
	want := verify.DefaultSettings()
	want.UpdateDays, want.UpdateTime, want.SkipRunningPackages = []string{"Monday", "Friday"}, "08:30", false
	want.RunningProcessMap = map[string][]string{"rustdesk": {}, "vlc": {"vlc", "vlc helper"}}
	want.ChocolateySources = []verify.ChocolateySource{{Name: "chocolatey", URL: "https://community.chocolatey.org/api/v2/"},
		{Name: "company", URL: `\\files\choco`, Priority: 1, Enabled: true, User: "builder"}}
	want.Debloat.OneDrive = false
	want.RemoveAppx = []string{"Microsoft.BingNews", "Microsoft.Xbox*"}
	want.DefaultBrowser = verify.DefaultBrowser{}
	want.AdminAccount, want.LogRetentionDays, want.ScriptTimeoutMinutes, want.JobTimeoutMinutes = "wmadmin", 30, 20, 5
	want.RustDeskServer = "rd.example.com"
	want.ChocolateyInstallURL, want.ChocolateyInstallSHA256 = "https://mirror.example.com/install.ps1", strings.Repeat("AB", 32)
	if got := settings(); !reflect.DeepEqual(got, want) {
		t.Fatalf("the settings saved:\n%+v\nwant\n%+v", got, want)
	}
	// What's at fault is said by its field, what was typed kept
	saved := settings()
	for _, c := range []struct {
		edit func(url.Values)
		want []string
	}{
		{func(v url.Values) { v.Set("time", "25:00") }, []string{"Update time: HH:mm"}},
		{func(v url.Values) { v.Del("days") }, []string{"Update days: choose at least one"}},
		{func(v url.Values) { v["source_priority"] = []string{"0", "first"} }, []string{"priority: a whole number", "<code>company</code>"}},
		{func(v url.Values) { v["source_name"] = []string{"chocolatey", ""} }, []string{"A package source&#39;s name", "<code>#2</code>"}},
		{func(v url.Values) { v["source_password"] = []string{"", "NoSuchSecret"} }, []string{"isn&#39;t one of the state&#39;s secrets", "<code>company</code>"}},
		{func(v url.Values) { v.Set("processes", "vlc vlc") }, []string{"Processes: a line per package", "<code>vlc vlc</code>"}},
		{func(v url.Values) { v.Set("processes", "vlc: a\nVLC: b") }, []string{"Processes: a line per package", "<code>VLC: b</code>"}},
		{func(v url.Values) { v.Set("remove_appx", "a b") }, []string{"Apps to remove", "<code>a b</code>"}},
		{func(v url.Values) { v.Set("browser_name", "Chrome") }, []string{"Default browser: its package, name and ProgId"}},
		{func(v url.Values) { v.Set("admin_account", "admin.") }, []string{"Administrator account"}},
		{func(v url.Values) { v.Set("rustdesk_server", "rd.example.com:21116") }, []string{"The RustDesk server: a host"}},
		{func(v url.Values) { v.Set("install_sha256", "abc") }, []string{"SHA-256 of the install script: 64 hexadecimal digits"}},
		{func(v url.Values) { v.Set("log_days", "ninety") }, []string{"Days the logs are kept: a whole number"}},
		{func(v url.Values) { v.Set("job_timeout", "0") }, []string{"A job&#39;s time limit"}},
	} {
		owner.get(base)
		v := formOfPage(t, owner.last, "/c/"+acme+"/state/settings")
		v.Set("admin_account", "typed")
		c.edit(v)
		if code, _ := owner.post(base, v); code != http.StatusBadRequest {
			t.Errorf("%v: %d", c.want, code)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(owner.last, w) {
				t.Errorf("no %q:\n%.1500s", w, owner.last)
			}
		}
		if v.Get("admin_account") == "typed" && !strings.Contains(owner.last, `name="admin_account" value="typed"`) {
			t.Error("what was typed isn't kept")
		}
	}
	if !reflect.DeepEqual(settings(), saved) {
		t.Fatal("a refused form changed the settings")
	}
	// A refused form shows its sources and one row more, however often it is refused
	for range 3 {
		v := formOfPage(t, owner.last, "/c/"+acme+"/state/settings")
		v.Set("time", "25:00")
		owner.post(base, v)
	}
	if n := strings.Count(owner.last, `name="source_name"`); n != len(saved.ChocolateySources)+1 {
		t.Fatalf("%d source rows after refusals", n)
	}
	// Values the form doesn't write by default go back unchanged: a source off, with a user, a share, a password
	nexus := verify.ChocolateySource{Name: "nexus", URL: `\\files\choco share`, Priority: 2, User: "builder", PasswordSecret: "NexusPassword"}
	owner.get(base)
	if _, err := statements.EditNext(ctx, e.panel.Store, me, acme, seenRe.FindStringSubmatch(owner.last)[1], e.panel.draftDefaults(),
		func(d *verify.StateDraft) error {
			d.Secrets = append(d.Secrets, "NexusPassword")
			d.Settings.ChocolateySources = append(d.Settings.ChocolateySources, nexus)
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	before = settings()
	owner.get(base)
	if code, _ := owner.post(base, formOfPage(t, owner.last, "/c/"+acme+"/state/settings")); code != http.StatusOK {
		t.Fatalf("sent as it is: %d %.1500s", code, owner.last)
	}
	if !reflect.DeepEqual(settings(), before) {
		t.Fatalf("sent as it is:\n%+v\n%+v", settings(), before)
	}
	// A row emptied of its name and address removes its source, its user and password left as they were
	owner.get(base)
	v := formOfPage(t, owner.last, "/c/"+acme+"/state/settings")
	v["source_name"][2], v["source_url"][2] = "", ""
	owner.post(base, v)
	if s := settings(); len(s.ChocolateySources) != 2 || s.ChocolateySources[1].Name != "company" {
		t.Fatalf("the emptied row with its user: %+v", s.ChocolateySources)
	}
	// An emptied row removes its source; the defaults fill the form, saved only when sent
	owner.get(base)
	v = formOfPage(t, owner.last, "/c/"+acme+"/state/settings")
	v["source_name"], v["source_url"] = []string{"chocolatey", "company"}, []string{v["source_url"][0], `\\files\choco`}
	v["source_priority"], v["source_user"], v["source_password"] = []string{"0", "1"}, []string{"", ""}, []string{"", ""}
	owner.post(base, v)
	owner.get(base)
	v = formOfPage(t, owner.last, "/c/"+acme+"/state/settings")
	v["source_name"], v["source_url"], v["source_priority"], v["source_user"] = []string{"chocolatey", ""}, []string{v["source_url"][0], ""}, []string{"0", ""}, []string{"", ""}
	owner.post(base, v)
	if s := settings(); len(s.ChocolateySources) != 1 || s.ChocolateySources[0].Name != "chocolatey" {
		t.Fatalf("the emptied row: %+v", s.ChocolateySources)
	}
	owner.get(base + "?defaults=1")
	if !strings.Contains(owner.last, "today&#39;s defaults, not saved yet") || !strings.Contains(owner.last, `name="admin_account" value=""`) {
		t.Fatal("the defaults aren't filled in")
	}
	if settings().AdminAccount != "wmadmin" {
		t.Fatal("the defaults saved without sending them")
	}
	owner.post(base, formOfPage(t, owner.last, "/c/"+acme+"/state/settings"))
	if !reflect.DeepEqual(settings(), verify.DefaultSettings()) {
		t.Fatalf("the defaults sent: %+v", settings())
	}
	// A form of a state that changed since is refused, what was typed kept
	owner.get(base)
	v = formOfPage(t, owner.last, "/c/"+acme+"/state/settings")
	owner.get("/c/" + acme + "/state/groups")
	owner.post("/c/"+acme+"/state/groups/new", url.Values{"name": {"office"}, "seen": {seenRe.FindStringSubmatch(owner.last)[1]}})
	v.Set("admin_account", "late")
	if code, _ := owner.post(base, v); code != http.StatusConflict || !strings.Contains(owner.last, `value="late"`) ||
		!strings.Contains(owner.last, "what you typed is kept here") {
		t.Fatalf("a stale form: %d", code)
	}
	// A Chocolatey install script's SHA-256 only once every computer's agent takes a state with it (level 6); one the
	// draft has already is kept, the state's page saying which computers would refuse it
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-01')`, strings.Repeat("a1", 32), acme)
	mirror := func() url.Values {
		owner.get(base)
		v := formOfPage(t, owner.last, "/c/"+acme+"/state/settings")
		v.Set("install_url", "https://mirror.example.com/install.ps1")
		v.Set("install_sha256", strings.Repeat("cd", 32))
		return v
	}
	if code, _ := owner.post(base, mirror()); code != http.StatusConflict ||
		!strings.Contains(owner.last, "Not every computer&#39;s agent takes a state with the install script&#39;s SHA-256 yet") {
		t.Fatalf("a SHA-256 for an old agent: %d %.1500s", code, owner.last)
	}
	if settings().ChocolateyInstallSHA256 != "" {
		t.Fatal("a SHA-256 saved for an old agent")
	}
	exec(`UPDATE computers SET state_level = $1 WHERE company_id = $2`, verify.InstallHashLevel, acme)
	if code, _ := owner.post(base, mirror()); code != http.StatusOK || settings().ChocolateyInstallSHA256 != strings.Repeat("cd", 32) {
		t.Fatalf("a SHA-256 once every agent takes it: %d", code)
	}
	exec(`UPDATE computers SET state_level = $1 WHERE company_id = $2`, verify.NetworksLevel, acme)
	owner.get("/c/" + acme + "/state")
	if !strings.Contains(owner.last, "1 of 1 computers have an agent that doesn&#39;t take the install script&#39;s SHA-256 yet") {
		t.Fatalf("the state's page: %.3000s", owner.last)
	}
	owner.get(base)
	if code, _ := owner.post(base, formOfPage(t, owner.last, "/c/"+acme+"/state/settings")); code != http.StatusOK ||
		settings().ChocolateyInstallSHA256 != strings.Repeat("cd", 32) {
		t.Fatalf("the SHA-256 the draft has, sent again: %d", code)
	}
	// A person sees nothing, and saves nothing
	person := e.person(owner, "person@example.com", acme, "person")
	if code, _ := person.get(base); code != http.StatusForbidden {
		t.Fatalf("a person sees the settings: %d", code)
	}
	if code, _ := person.post(base, v); code != http.StatusForbidden {
		t.Fatalf("a person saves the settings: %d", code)
	}
}

// Each setting verify can name at fault has its message.
func TestSettingsMessages(t *testing.T) {
	for _, f := range verify.SettingFields {
		if _, ok := catalogs["en"]["settings.bad."+f]; !ok {
			t.Errorf("no message for the setting %s", f)
		}
	}
	for _, d := range verify.Days {
		if _, ok := catalogs["en"]["day."+d]; !ok {
			t.Errorf("no name for %s", d)
		}
	}
}

func TestSecretsEditor(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state"
	ctx := context.Background()
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		form.Set("seen", seenRe.FindStringSubmatch(owner.last)[1])
		return owner.post(base+path, form)
	}
	secrets := func() []string {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n.Draft.Secrets
	}
	owner.get(base + "/secrets")
	if !strings.Contains(owner.last, "The state has no secrets") {
		t.Fatal("no secrets")
	}
	// Scripts declaring secrets the state hasn't: said, one click adds each
	owner.get(base + "/groups")
	post("/groups/new", url.Values{"name": {"office"}})
	owner.get(base + "/script?group=office&folder=jobs/daily")
	post("/script", url.Values{"group": {"office"}, "folder": {"jobs/daily"}, "name": {"backup.ps1"},
		"text": {"# wmanager-secrets: BackupToken, Wifi\nWrite-Output 1"}})
	owner.get(base + "/script?group=office&folder=logon")
	post("/script", url.Values{"group": {"office"}, "folder": {"logon"}, "name": {"10-drive.ps1"}, "text": {"# wmanager-secrets: WIFI\nWrite-Output 2"}})
	owner.get(base + "/secrets")
	for _, w := range []string{"Declared by scripts, not in the state", "<code>BackupToken</code>", "groups/office/jobs/daily/backup.ps1",
		"groups/office/logon/10-drive.ps1"} {
		if !strings.Contains(owner.last, w) {
			t.Fatalf("no %q:\n%.3000s", w, owner.last)
		}
	}
	// A name declared in two spellings is said, and added, as the first script (by path) has it, every time
	for range 5 {
		owner.get(base + "/secrets")
		if !strings.Contains(owner.last, "<code>Wifi</code>") || strings.Contains(owner.last, "<code>WIFI</code>") {
			t.Fatalf("the spelling of a name missing:\n%.3000s", owner.last)
		}
	}
	post("/secrets/add", url.Values{"name": {"Wifi"}})
	post("/secrets/add", url.Values{"name": {"Nexus_Password"}})
	if got := secrets(); !reflect.DeepEqual(got, []string{"Nexus_Password", "Wifi"}) {
		t.Fatalf("%v", got)
	}
	// Wifi is declared by both scripts (regardless of case); Nexus_Password by none yet
	row := regexp.MustCompile(`(?s)<code>Wifi</code></td>.*?</tr>`).FindString(owner.last)
	if !strings.Contains(row, "groups/office/jobs/daily/backup.ps1") || !strings.Contains(row, "groups/office/logon/10-drive.ps1") ||
		!strings.Contains(owner.last, "nothing yet") {
		t.Fatalf("what uses each:\n%.3000s", owner.last)
	}
	// A stale form is refused
	stale := seenRe.FindStringSubmatch(owner.last)[1]
	post("/secrets/add", url.Values{"name": {"Other"}})
	if code, _ := owner.post(base+"/secrets/add", url.Values{"name": {"Late"}, "seen": {stale}}); code != http.StatusConflict {
		t.Fatalf("a stale form: %d", code)
	}
	owner.get(base + "/secrets")
	post("/secrets/remove", url.Values{"name": {"Other"}})
	for _, c := range []struct{ name, want string }{{"wifi", "has a secret of this name already"}, {"9lives", "A secret&#39;s name is a letter"}} {
		if code, _ := post("/secrets/add", url.Values{"name": {c.name}}); code != http.StatusBadRequest || !strings.Contains(owner.last, c.want) {
			t.Fatalf("%s: %d", c.name, code)
		}
	}
	// One a package source's password is stays, said so
	owner.get(base + "/settings")
	v := formOfPage(t, owner.last, base+"/settings")
	v["source_password"] = []string{"Nexus_Password", ""}
	owner.post(base+"/settings", v)
	owner.get(base + "/secrets")
	if !strings.Contains(owner.last, "the password of the package source chocolatey") {
		t.Fatal("the source's password isn't said")
	}
	if code, _ := post("/secrets/remove", url.Values{"name": {"Nexus_Password"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "password of the package source chocolatey: change") {
		t.Fatalf("a source's password removed: %d", code)
	}
	owner.get(base + "/secrets")
	post("/secrets/remove", url.Values{"name": {"WIFI"}})
	if got := secrets(); !reflect.DeepEqual(got, []string{"Nexus_Password"}) {
		t.Fatalf("%v", got)
	}
	// Removed while scripts declare it: it is among those missing again
	if missing := owner.last[strings.Index(owner.last, "Declared by scripts, not in the state"):]; !strings.Contains(missing, "<code>Wifi</code>") {
		t.Fatal("a name removed that scripts declare isn't said missing")
	}
	// A script that can't be read here (in UTF-16, which the computers read) is said, its secrets not listed
	utf16 := append([]byte{0xff, 0xfe}, []byte("#\x00 \x00w\x00")...)
	h := sha256.Sum256(utf16)
	if _, err := statements.EditNext(ctx, e.panel.Store, me, acme, seenRe.FindStringSubmatch(owner.last)[1], e.panel.draftDefaults(),
		func(d *verify.StateDraft) error {
			d.Files["groups/office/startup/wide.ps1"] = hex.EncodeToString(h[:])
			return nil
		}, utf16); err != nil {
		t.Fatal(err)
	}
	owner.get(base + "/secrets")
	if !strings.Contains(owner.last, "can&#39;t be read here") || !strings.Contains(owner.last, "<code>groups/office/startup/wide.ps1</code>") {
		t.Fatalf("an unread script:\n%.3000s", owner.last)
	}
	if code, _ := post("/secrets/remove", url.Values{"name": {"Wifi"}}); code != http.StatusBadRequest || !strings.Contains(owner.last, "no such secret") {
		t.Fatalf("removed twice: %d", code)
	}
	// A person sees and changes nothing
	seen := seenRe.FindStringSubmatch(owner.last)[1]
	person := e.person(owner, "person@example.com", acme, "person")
	if code, _ := person.get(base + "/secrets"); code != http.StatusForbidden {
		t.Fatalf("a person sees the secrets: %d", code)
	}
	if code, _ := person.post(base+"/secrets/add", url.Values{"name": {"Mine"}, "seen": {seen}}); code != http.StatusForbidden {
		t.Fatalf("a person adds a secret: %d", code)
	}
}

// postFile sends a form with a file, as a browser sends one (multipart).
func (b *browser) postFile(path string, form url.Values, field, name string, content []byte) (int, string) {
	b.e.t.Helper()
	if _, ok := form["csrf"]; !ok {
		if m := csrfRe.FindStringSubmatch(b.last); m != nil {
			form.Set("csrf", m[1])
		}
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, vs := range form {
		for _, v := range vs {
			mw.WriteField(k, v)
		}
	}
	fw, _ := mw.CreateFormFile(field, name)
	fw.Write(content)
	mw.Close()
	req, _ := http.NewRequest(http.MethodPost, b.e.srv.URL+path, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return b.do(req)
}

func testCertificate(t *testing.T, name string) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// The server's release is the SHA-256 of its certificate's DER, given as DER or PEM; a file that is no certificate (cut
// short, an error page saved under its name, a PEM with more after its block) is no release.
func TestServerRelease(t *testing.T) {
	cert := testCertificate(t, "wmanager test release")
	sum := sha256.Sum256(cert)
	want := hex.EncodeToString(sum[:])
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	s := &Server{AgentDir: t.TempDir()}
	if got := s.serverRelease(); got.Release != "" || s.CheckAgentDir() != nil {
		t.Fatalf("no file: %+v %v", got, s.CheckAgentDir())
	}
	for name, c := range map[string]struct {
		content []byte
		ok      bool
	}{
		"empty":            {nil, false},
		"text":             {[]byte("<html>Not found</html>"), false},
		"cut short":        {cert[:len(cert)/2], false},
		"another PEM":      {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: cert}), false},
		"two PEM blocks":   {append(slices.Clone(block), block...), false},
		"text after":       {append(slices.Clone(block), "and more"...), false},
		"DER":              {cert, true},
		"PEM":              {block, true},
		"PEM, text before": {append([]byte("Certificate:\n    Subject: CN=wmanager test release\n"), block...), true},
	} {
		os.WriteFile(filepath.Join(s.AgentDir, "release-certificate.cer"), c.content, 0o644)
		got, err := s.serverRelease(), s.CheckAgentDir()
		switch {
		case c.ok && (got.Release != want || got.Subject != "CN=wmanager test release" || err != nil):
			t.Errorf("%s: %+v %v", name, got, err)
		case !c.ok && (got.Release != "" || got.Subject != "" || err == nil):
			t.Errorf("%s: taken as a release: %+v %v", name, got, err)
		}
	}
}

func TestVersionEditor(t *testing.T) {
	e := setup(t)
	serverCert := testCertificate(t, "wmanager test release")
	e.panel.AgentDir = t.TempDir()
	os.WriteFile(filepath.Join(e.panel.AgentDir, "release-certificate.cer"), serverCert, 0o644)
	os.WriteFile(filepath.Join(e.panel.AgentDir, "VERSION"), []byte("v1.2.3\n"), 0o644)
	serverHash := fmt.Sprintf("%x", sha256.Sum256(serverCert))
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state/version"
	ctx := context.Background()
	draft := func() verify.StateDraft {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n.Draft
	}
	seen := func() url.Values { return url.Values{"seen": {seenRe.FindStringSubmatch(owner.last)[1]}} }
	with := func(v url.Values, kv ...string) url.Values {
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	owner.get(base)
	for _, want := range []string{"The state names the server&#39;s release and version", serverHash, "CN=wmanager test release", "valid until 2030-01-02"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("no %q:\n%.3000s", want, owner.last)
		}
	}
	// The company's version
	if code, _ := owner.post(base+"/name", with(seen(), "name", "1.3")); code != http.StatusBadRequest || !strings.Contains(owner.last, "A version is a release&#39;s tag") {
		t.Fatalf("a bad version: %d", code)
	}
	owner.get(base)
	owner.post(base+"/name", with(seen(), "name", "v1.3.0"))
	if d := draft(); d.Version.Name != "v1.3.0" || d.Release != serverHash {
		t.Fatalf("%+v %s", d.Version, d.Release)
	}
	if !strings.Contains(owner.last, "Use the server&#39;s release, v1.2.3") || strings.Contains(owner.last, "another release certificate") {
		t.Fatalf("the server's release, the version apart:\n%.3000s", owner.last)
	}
	// Another release, by its certificate (PEM) or its SHA-256 typed; neither refused
	other := testCertificate(t, "another release")
	otherHash := fmt.Sprintf("%x", sha256.Sum256(other))
	owner.postFile(base+"/release", seen(), "certificate", "release-certificate.cer", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other}))
	if d := draft(); d.Release != otherHash {
		t.Fatalf("the certificate given: %s", d.Release)
	}
	if !strings.Contains(owner.last, "another release certificate than the one of the server&#39;s agent") {
		t.Fatal("another certificate isn't said")
	}
	if code, _ := owner.postFile(base+"/release", seen(), "certificate", "x.cer", []byte("not a certificate")); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "Not a certificate") {
		t.Fatalf("not a certificate: %d", code)
	}
	owner.get(base)
	typed := strings.ToUpper(strings.Join(regexp.MustCompile("..").FindAllString(serverHash, -1), ":"))
	owner.post(base+"/release", with(seen(), "fingerprint", typed))
	if d := draft(); d.Release != serverHash {
		t.Fatalf("the SHA-256 typed: %s", d.Release)
	}
	if code, _ := owner.post(base+"/release", with(seen(), "fingerprint", "abc")); code != http.StatusBadRequest {
		t.Fatalf("a short SHA-256: %d", code)
	}
	// The server's release in one click: what the page showed, or nothing when the agent changed since
	owner.get(base)
	useServer := formOfPage(t, owner.last, base+"/release")
	os.WriteFile(filepath.Join(e.panel.AgentDir, "VERSION"), []byte("v1.2.4\n"), 0o644)
	if code, _ := owner.post(base+"/release", useServer); code != http.StatusConflict || !strings.Contains(owner.last, "changed since") {
		t.Fatalf("the server's agent changed meanwhile: %d", code)
	}
	if d := draft(); d.Version.Name != "v1.3.0" {
		t.Fatalf("set though changed: %+v", d.Version)
	}
	os.WriteFile(filepath.Join(e.panel.AgentDir, "VERSION"), []byte("v1.2.3\n"), 0o644)
	owner.get(base)
	owner.post(base+"/release", formOfPage(t, owner.last, base+"/release"))
	if d := draft(); d.Release != serverHash || d.Version.Name != "v1.2.3" || !strings.Contains(owner.last, "The state names the server&#39;s release and version") {
		t.Fatalf("the server's release: %+v", d.Version)
	}
	// A certificate as DER; a file too large (the agent's exe, say), or a PEM of another kind, isn't one
	owner.postFile(base+"/release", seen(), "certificate", "release-certificate.cer", other)
	if d := draft(); d.Release != otherHash {
		t.Fatalf("a DER certificate: %s", d.Release)
	}
	for name, content := range map[string][]byte{"wmanager-agent.exe": bytes.Repeat([]byte("MZ"), 40<<10),
		"key.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: other})} {
		if code, _ := owner.postFile(base+"/release", seen(), "certificate", name, content); code != http.StatusBadRequest ||
			!strings.Contains(owner.last, "Not a certificate") {
			t.Fatalf("%s: %d", name, code)
		}
	}
	// A file of some MB given slowly, for longer than the server's read timeout: read whole, and said not to be one
	owner.get(base)
	var slowForm bytes.Buffer
	mw := multipart.NewWriter(&slowForm)
	mw.WriteField("csrf", csrfRe.FindStringSubmatch(owner.last)[1])
	mw.WriteField("seen", seenRe.FindStringSubmatch(owner.last)[1])
	fw, _ := mw.CreateFormFile("certificate", "wmanager-agent.exe")
	fw.Write(bytes.Repeat([]byte("MZ"), 3<<20/2))
	mw.Close()
	if code, page, err := newSlowPanel(owner).do(http.MethodPost, base+"/release", mw.FormDataContentType(), slowForm.Bytes()); err != nil ||
		code != http.StatusBadRequest || !strings.Contains(string(page), "Not a certificate") {
		t.Fatalf("a file given slowly: %d %v", code, err)
	}
	owner.get(base)
	owner.post(base+"/release", formOfPage(t, owner.last, base+"/release"))
	// The groups' own versions
	owner.post(base+"/group", with(seen(), "group", "Pilot", "name", "v1.4.0"))
	owner.post(base+"/group", with(seen(), "group", "pilot", "name", "v1.4.1"))
	if d := draft(); !reflect.DeepEqual(d.Version.Groups, map[string]verify.GroupVersion{"Pilot": {Name: "v1.4.1", Files: map[string]string{}}}) {
		t.Fatalf("%+v", d.Version.Groups)
	}
	if !strings.Contains(owner.last, "<code>Pilot</code></td><td><code>v1.4.1</code>") {
		t.Fatal("the group's version isn't shown")
	}
	if code, _ := owner.post(base+"/group", with(seen(), "group", "a b", "name", "v1.0.0")); code != http.StatusBadRequest {
		t.Fatalf("a bad group: %d", code)
	}
	owner.get(base)
	owner.post(base+"/group/remove", with(seen(), "group", "PILOT"))
	if d := draft(); len(d.Version.Groups) != 0 {
		t.Fatalf("%+v", d.Version.Groups)
	}
	if code, _ := owner.post(base+"/group/remove", with(seen(), "group", "pilot")); code != http.StatusBadRequest || !strings.Contains(owner.last, "has no version of its own") {
		t.Fatalf("removed twice: %d", code)
	}
	// A stale form is refused; a person sees and sets nothing
	owner.get(base)
	stale := seen()
	owner.post(base+"/name", with(seen(), "name", "v2.0.0"))
	if code, _ := owner.post(base+"/name", with(stale, "name", "v2.0.1")); code != http.StatusConflict {
		t.Fatalf("a stale form: %d", code)
	}
	person := e.person(owner, "person@example.com", acme, "person")
	if code, _ := person.get(base); code != http.StatusForbidden {
		t.Fatalf("a person sees the version: %d", code)
	}
	if code, _ := person.post(base+"/release", with(stale, "use", "server")); code != http.StatusForbidden {
		t.Fatalf("a person sets the release: %d", code)
	}
	if d := draft(); d.Version.Name != "v2.0.0" {
		t.Fatalf("%+v", d.Version)
	}
	// The agent folder's certificate file not a certificate: no release of the server's, nothing set by its button
	owner.get(base)
	useServer = formOfPage(t, owner.last, base+"/release")
	os.WriteFile(filepath.Join(e.panel.AgentDir, "release-certificate.cer"), []byte("<html>Not found</html>"), 0o644)
	if err := e.panel.CheckAgentDir(); err == nil {
		t.Fatal("a file that is no certificate isn't said")
	}
	before := draft()
	if code, _ := owner.post(base+"/release", useServer); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "The server has no agent of a release") || strings.Contains(owner.last, `name="use"`) {
		t.Fatalf("the server's release, no certificate: %d\n%.3000s", code, owner.last)
	}
	if d := draft(); d.Release != before.Release || d.Version.Name != before.Version.Name {
		t.Fatalf("set though no certificate: %s %+v", d.Release, d.Version)
	}
	os.WriteFile(filepath.Join(e.panel.AgentDir, "release-certificate.cer"), serverCert, 0o644)
	// An agent whose VERSION isn't a release's tag: said, not taken as the state's
	os.WriteFile(filepath.Join(e.panel.AgentDir, "VERSION"), []byte("latest\n"), 0o644)
	owner.get(base)
	if !strings.Contains(owner.last, "VERSION isn&#39;t a release&#39;s tag") || strings.Contains(owner.last, "The state names the server&#39;s release") ||
		strings.Contains(owner.last, `name="use"`) {
		t.Fatalf("a bad VERSION:\n%.3000s", owner.last)
	}
	// No agent at all: a certificate given is the only way
	e.panel.AgentDir = ""
	owner.get(base)
	if !strings.Contains(owner.last, "The server has no agent of a release") {
		t.Fatal("no agent isn't said")
	}
}

func TestPeopleEditor(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com" // what a key's proof names
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	ctx := context.Background()
	// Bob, a person of the company, registers a key from his wmanager-sign
	person := e.person(owner, "bob@example.com", acme, "person")
	key, _ := softkey.New(verify.ES256)
	tok, bob := person.signIn()
	if code, out := e.registerKey(tok, bob, key); code != http.StatusOK {
		t.Fatalf("registering Bob's key: %d %s", code, out)
	}
	keyID := key.ID()
	base := "/c/" + acme + "/state"
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		form.Set("seen", seenRe.FindStringSubmatch(owner.last)[1])
		return owner.post(base+path, form)
	}
	draft := func() verify.StateDraft {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n.Draft
	}
	owner.get(base + "/groups")
	post("/groups/new", url.Values{"name": {"office"}})
	owner.get(base + "/people")
	if !strings.Contains(owner.last, "No people yet.") {
		t.Fatal("no people")
	}
	owner.get(base + "/person")
	fp := keyFingerprint(keyID)
	if !strings.Contains(owner.last, fp) || !strings.Contains(owner.last, "bob@example.com") {
		t.Fatalf("the registered key isn't offered:\n%.3000s", owner.last)
	}
	// Refused: no key, no right, a key no member registered, a bad name
	for _, c := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"name": {"Bob"}, "rights": {"jobs"}}, "Give the person a key"},
		{url.Values{"name": {"Bob"}, "keys": {keyID}}, "Give the person a right"},
		{url.Values{"name": {"Bob"}, "rights": {"jobs"}, "keys": {strings.Repeat("ab", 32)}}, "isn&#39;t one the company&#39;s members registered"},
		{url.Values{"name": {"Bo\u200bb"}, "rights": {"jobs"}, "keys": {keyID}}, "A person&#39;s name"},
	} {
		owner.get(base + "/person")
		if code, _ := post("/person", c.form); code != http.StatusBadRequest || !strings.Contains(owner.last, c.want) {
			t.Fatalf("%v: %d", c.form, code)
		}
	}
	if len(draft().People) != 0 {
		t.Fatal("a refused person saved")
	}
	// Saved: his key, his group, his right
	owner.get(base + "/person")
	if code, _ := post("/person", url.Values{"name": {"Bob"}, "rights": {"jobs"}, "keys": {keyID}, "groups": {"office"}}); code != http.StatusOK {
		t.Fatalf("saved: %d %.2000s", code, owner.last)
	}
	d := draft()
	if len(d.People) != 1 || d.People[0].Name != "Bob" || d.People[0].Keys[0].ID != keyID || !bytes.Equal(d.People[0].Keys[0].COSE, key.COSEKey()) ||
		!slices.Equal(d.People[0].Groups, []string{"office"}) || !slices.Equal(d.People[0].Rights, []string{"jobs"}) {
		t.Fatalf("%+v", d.People)
	}
	if !strings.Contains(owner.last, fp+" (bob@example.com)") || !strings.Contains(owner.last, "Single jobs") {
		t.Fatalf("the list:\n%.3000s", owner.last)
	}
	// Renamed, a second one refused by name regardless of case, removed
	owner.get(base + "/person?name=Bob")
	post("/person", url.Values{"was": {"Bob"}, "name": {"Robert"}, "rights": {"jobs"}, "keys": {keyID}})
	if d := draft(); len(d.People) != 1 || d.People[0].Name != "Robert" || len(d.People[0].Groups) != 0 {
		t.Fatalf("renamed: %+v", d.People)
	}
	key2, _ := softkey.New(verify.ES256)
	e.registerKey(tok, bob, key2)
	owner.get(base + "/person")
	if code, _ := post("/person", url.Values{"name": {"ROBERT"}, "rights": {"jobs"}, "keys": {key2.ID()}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "has a person of this name already") {
		t.Fatalf("a name twice: %d", code)
	}
	owner.get(base + "/people")
	post("/person/remove", url.Values{"name": {"Robert"}})
	if len(draft().People) != 0 {
		t.Fatal("not removed")
	}
	// The administrators' keys aren't offered, nor taken; nor their names; nor one person's key for another
	owner.get("/account")
	annaKey, _ := softkey.New(verify.ES256)
	tok2, ownerAccount := owner.signIn()
	e.registerKey(tok2, ownerAccount, annaKey)
	first := firstList(t, annaKey, e.clock.now().UTC())
	if code, out := e.api("POST", "companies/"+acme+"/chain", tok2, first); code != http.StatusOK {
		t.Fatalf("the first admin list: %d %s", code, out)
	}
	owner.get(base + "/person")
	if strings.Contains(owner.last, keyFingerprint(annaKey.ID())) {
		t.Fatal("an administrator's key offered to a person")
	}
	if code, _ := post("/person", url.Values{"name": {"Zoe"}, "rights": {"jobs"}, "keys": {annaKey.ID()}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "an administrator&#39;s, or another person&#39;s") {
		t.Fatalf("an administrator's key taken: %d", code)
	}
	owner.get(base + "/person")
	if code, _ := post("/person", url.Values{"name": {"OWNER"}, "rights": {"jobs"}, "keys": {keyID}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "An administrator has this name") {
		t.Fatalf("an administrator's name taken: %d", code)
	}
	owner.get(base + "/person")
	post("/person", url.Values{"name": {"Bob"}, "rights": {"jobs"}, "keys": {keyID}, "groups": {"office"}})
	owner.get(base + "/person")
	if strings.Contains(owner.last, `value="`+keyID+`"`) {
		t.Fatal("another person's key offered")
	}
	if code, _ := post("/person", url.Values{"name": {"Ann"}, "rights": {"jobs"}, "keys": {keyID}}); code != http.StatusBadRequest {
		t.Fatalf("one person's key for another: %d", code)
	}
	// A group ticked regardless of case: the defaults spelling it otherwise don't drop it from Bob
	owner.get(base + "/person?name=Bob")
	if !regexp.MustCompile(`name="groups" value="office" checked`).MatchString(owner.last) {
		t.Fatal("Bob's group isn't ticked")
	}
	// A person sees nothing, and saves nothing
	if code, _ := person.get(base + "/people"); code != http.StatusForbidden {
		t.Fatalf("a person sees the people: %d", code)
	}
	if code, _ := person.post(base+"/person", url.Values{"name": {"Mallory"}, "rights": {"jobs"}, "keys": {keyID},
		"seen": {seenRe.FindStringSubmatch(owner.last)[1]}}); code != http.StatusForbidden {
		t.Fatalf("a person saves a person: %d", code)
	}
}

// The actions approved in advance in the next state: a library action given groups, runs an hour and bounds within
// the library's; what is outside them refused; removed with its script.
func TestActionsEditor(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	ctx := context.Background()
	base := "/c/" + acme + "/state"
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		form.Set("seen", seenRe.FindStringSubmatch(owner.last)[1])
		return owner.post(base+path, form)
	}
	draft := func() verify.StateDraft {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n.Draft
	}
	owner.get(base + "/groups")
	post("/groups/new", url.Values{"name": {"office"}})
	owner.get(base + "/actions")
	for _, want := range []string{"restart", "defender-scan", "inventory-refresh", "update-now", `name="max_delay" value="240"`} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the actions page lacks %q", want)
		}
	}
	for _, c := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"name": {"restart"}, "per_hour": {"2"}, "min_delay": {"0"}, "max_delay": {"60"}}, "Choose the groups"},
		{url.Values{"name": {"restart"}, "groups": {"office"}, "per_hour": {"2"}, "min_delay": {"0"}, "max_delay": {"500"}}, "Bounds within the library"},
		{url.Values{"name": {"restart"}, "groups": {"office"}, "per_hour": {"61"}, "min_delay": {"0"}, "max_delay": {"60"}}, "Bounds within the library"},
		{url.Values{"name": {"defender-scan"}, "groups": {"office"}, "per_hour": {"1"}}, "Bounds within the library"},
		{url.Values{"name": {"restart"}, "groups": {"nowhere"}, "per_hour": {"2"}, "min_delay": {"0"}, "max_delay": {"60"}}, "group"},
	} {
		owner.get(base + "/actions")
		if code, _ := post("/action", c.form); code == http.StatusSeeOther || !strings.Contains(owner.last, c.want) {
			t.Errorf("%v: %d", c.form, code)
		}
	}
	owner.get(base + "/actions")
	if code, _ := post("/action", url.Values{"name": {"restart"}, "groups": {"office"}, "per_hour": {"3"}, "min_delay": {"5"}, "max_delay": {"60"}}); code != http.StatusOK {
		t.Fatalf("the restart: %d %.2000s", code, owner.last)
	}
	owner.get(base + "/actions")
	post("/action", url.Values{"name": {"defender-scan"}, "groups": {"office"}, "per_hour": {"1"}, "choice_type": {"quick"}})
	d := draft()
	if len(d.Actions) != 2 || d.Actions[0].Name != "restart" || *d.Actions[0].Params[0].Min != 5 || *d.Actions[0].Params[0].Max != 60 ||
		d.Actions[0].PerHour != 3 || d.Files["actions/restart.ps1"] == "" || strings.Join(d.Actions[1].Params[0].Choices, ",") != "quick" {
		t.Fatalf("the actions in the draft: %+v", d.Actions)
	}
	if !strings.Contains(owner.last, "in the next state") {
		t.Fatal("an action in the state isn't said to be")
	}
	owner.get(base + "/actions")
	post("/action/remove", url.Values{"name": {"restart"}})
	if d := draft(); len(d.Actions) != 1 || d.Files["actions/restart.ps1"] != "" {
		t.Fatalf("removed: %+v %v", d.Actions, d.Files)
	}
}

// The actions approved in advance started from the panel: for an administrator, each action of the newest state
// with the computers it is for; started on the computers chosen with its parameters, refused out of its bounds or
// for a computer not of its groups; the runs shown to the company's members.
func TestActionRuns(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	ctx := context.Background()
	pcs := []*fakeAgent{newAgent(t, e), newAgent(t, e)}
	tokOf, err := computers.CreateToken(ctx, e.panel.Store, me, acme, 24*time.Hour, 2, e.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	for i, pc := range pcs {
		if code, _ := pc.enroll(tokOf, fmt.Sprintf("OFFICE-0%d", i+3), e.clock.now()); code != http.StatusOK {
			t.Fatalf("enrolling: %d", code)
		}
	}
	h, _ := statements.PutFile(ctx, e.panel.Store, me, acme, []byte("shutdown /r\r\n"))
	company := hex.EncodeToString(func() []byte { x := first.Hash(); return x[:] }())
	lo, hi := int64(0), int64(60)
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: company, Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pcs[0].id, Name: "OFFICE-03", Groups: []string{"office"}},
			{ID: pcs[1].id, Name: "OFFICE-04", Groups: []string{"finance"}}},
		Files: map[string]string{"actions/restart.ps1": hex.EncodeToString(h[:])}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{}, Actions: []verify.Action{{Name: "restart", Script: "actions/restart.ps1", Groups: []string{"office"},
			RunAs: "system", Params: []verify.ActionParam{{Name: "delay", Min: &lo, Max: &hi}}, PerHour: 3, Limit: 120}}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if code, out := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": st}); code != http.StatusOK {
		t.Fatalf("the state: %d %s", code, out)
	}
	owner.get("/c/" + acme + "/actions")
	if !strings.Contains(owner.last, "OFFICE-03") || strings.Contains(owner.last, "OFFICE-04") || !strings.Contains(owner.last, `name="param_delay"`) {
		t.Fatalf("the action's form: %.3000s", owner.last)
	}
	for form, want := range map[string]string{
		"computers=" + pcs[1].id + "&param_delay=5":  "Choose computers the action is for",
		"computers=" + pcs[0].id + "&param_delay=61": "within the bounds",
	} {
		owner.get("/c/" + acme + "/actions")
		v, _ := url.ParseQuery(form + "&action=restart")
		if code, _ := owner.post("/c/"+acme+"/actions/run", v); code != http.StatusOK || !strings.Contains(owner.last, want) {
			t.Errorf("%s: %d", form, code)
		}
	}
	owner.get("/c/" + acme + "/actions")
	if code, _ := owner.post("/c/"+acme+"/actions/run", url.Values{"action": {"restart"}, "computers": {pcs[0].id}, "param_delay": {"5"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "Started") || !strings.Contains(owner.last, "delay=5") || !strings.Contains(owner.last, "waiting") {
		t.Fatalf("started: %d %.3000s", code, owner.last)
	}
	// The same computer twice: one run; the page reloads while it waits, MaxReloads times at most
	owner.get("/c/" + acme + "/actions")
	if code, _ := owner.post("/c/"+acme+"/actions/run", url.Values{"action": {"restart"}, "computers": {pcs[0].id, pcs[0].id}, "param_delay": {"1"}}); code != http.StatusOK ||
		strings.Count(owner.last, "delay=1") != 1 || !strings.Contains(owner.last, `http-equiv="refresh"`) {
		t.Fatalf("the same computer twice: %d %.3000s", code, owner.last)
	}
	m := regexp.MustCompile(`started=([0-9a-f]{32})`).FindStringSubmatch(owner.last)
	if m == nil {
		t.Fatal("no run started on the page")
	}
	owner.get("/c/" + acme + "/actions?started=" + m[1] + "&r=" + strconv.Itoa(MaxReloads))
	if strings.Contains(owner.last, `http-equiv="refresh"`) {
		t.Fatal("reloads past MaxReloads")
	}
	// The file a run left (the diagnostics bundle): its link and download for administrators; the server's limits
	run := m[1]
	if err := statements.ActionRuns.Start(ctx, e.panel.Store, acme, pcs[0].id, run, e.clock.now()); err != nil {
		t.Fatal(err)
	}
	bundle := []byte("PK\x03\x04 a zip, as far as the panel knows")
	sum := sha256.Sum256(bundle)
	if err := statements.PutActionFilePart(ctx, e.panel.Store, acme, pcs[0].id, run, 0, bundle, e.clock.now()); err != nil {
		t.Fatal(err)
	}
	if err := statements.EndActionFile(ctx, e.panel.Store, acme, pcs[0].id, run, int64(len(bundle)), hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	fileURL := "/c/" + acme + "/actions/" + run + "/" + pcs[0].id + "/file"
	owner.get("/c/" + acme + "/actions")
	if !strings.Contains(owner.last, fileURL) || !strings.Contains(owner.last, "Download the file it left") {
		t.Fatalf("no link to the file: %.3000s", owner.last)
	}
	if code, _ := owner.get(fileURL); code != http.StatusOK || owner.last != string(bundle) {
		t.Fatalf("the download: %d %q", code, owner.last)
	}
	// One of some MB, in two parts, read slowly, for longer than the server's read and write timeouts: it arrives whole
	// (its second part read from the database after the read timeout)
	large := bytes.Repeat([]byte("PK a diagnostics bundle "), 3<<20/24)
	if err := statements.PutActionFilePart(ctx, e.panel.Store, acme, pcs[0].id, run, 0, large[:2<<20], e.clock.now()); err != nil {
		t.Fatal(err)
	}
	if err := statements.PutActionFilePart(ctx, e.panel.Store, acme, pcs[0].id, run, 1, large[2<<20:], e.clock.now()); err != nil {
		t.Fatal(err)
	}
	largeSum := sha256.Sum256(large)
	if err := statements.EndActionFile(ctx, e.panel.Store, acme, pcs[0].id, run, int64(len(large)), hex.EncodeToString(largeSum[:])); err != nil {
		t.Fatal(err)
	}
	if code, got, err := newSlowPanel(owner).do(http.MethodGet, fileURL, "", nil); err != nil || code != http.StatusOK || !bytes.Equal(got, large) {
		t.Fatalf("a large file read slowly: %d, %d bytes of %d, %v", code, len(got), len(large), err)
	}
	// Past MaxActionFile, in parts of MaxActionFilePart: refused
	big := make([]byte, statements.MaxActionFilePart)
	var err2 error
	for n := 0; err2 == nil && n <= statements.MaxActionFile/statements.MaxActionFilePart; n++ {
		err2 = statements.PutActionFilePart(ctx, e.panel.Store, acme, pcs[0].id, run, n, big, e.clock.now())
	}
	if !errors.Is(err2, statements.ErrActionFile) {
		t.Fatalf("a file past its limit: %v", err2)
	}
	// Kept 14 days (the company's period of diagnostics by default)
	later := e.clock.now().Add(14*retention.Day + time.Minute)
	if files, err := statements.ActionFilesOf(ctx, e.panel.Store, me, acme, later); err != nil || len(files) != 0 {
		t.Fatalf("a file past its time listed: %v %v", files, err)
	}
	if err := statements.WriteActionFile(ctx, e.panel.Store, me, acme, run, pcs[0].id, later, func(int64) {}, io.Discard); !errors.Is(err, statements.ErrNoActionFile) {
		t.Fatalf("a file past its time downloaded: %v", err)
	}

	// A person without rights in the panel sees no runs and no computers, starts nothing, downloads no file
	person := e.person(owner, "person@example.com", acme, "person")
	person.get("/c/" + acme + "/actions")
	if strings.Contains(person.last, "delay=5") || strings.Contains(person.last, `name="param_delay"`) {
		t.Fatalf("a person's page without rights: %.3000s", person.last)
	}
	if code, _ := person.get(fileURL); code != http.StatusForbidden {
		t.Fatalf("a person downloads the file: %d", code)
	}
	if code, _ := person.post("/c/"+acme+"/actions/run", url.Values{"action": {"restart"}, "computers": {pcs[0].id}, "param_delay": {"5"}}); code != http.StatusForbidden {
		t.Fatalf("a person starts an action: %d", code)
	}
	if code, _ := person.get("/c/" + acme + "/computer/" + pcs[0].id); code != http.StatusNotFound {
		t.Fatalf("a person without rights sees a computer: %d", code)
	}
	person.get("/c/" + acme)
	if strings.Contains(person.last, "/computer/"+pcs[0].id) {
		t.Fatal("a person without rights sees the computers")
	}

	// Their rights in the panel (decided 2026-12-01), from an administrator: "data" and "actions" for the group
	// office, so OFFICE-03 (OFFICE-04 is in finance); a right that isn't one refused
	owner.get("/admin")
	pid := owner.idOf("person@example.com")
	owner.get("/c/" + acme + "/member/" + pid)
	if !strings.Contains(owner.last, `value="office"`) || !strings.Contains(owner.last, "OFFICE-04") {
		t.Fatalf("the rights' page: %.3000s", owner.last)
	}
	if code, _ := owner.post("/c/"+acme+"/member/"+pid, url.Values{"rights": {"everything"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "isn&#39;t one") {
		t.Fatalf("a right that isn't one: %d", code)
	}
	if code, _ := owner.post("/c/"+acme+"/member/"+pid, url.Values{"rights": {"data", "actions"}, "groups": {"office"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "Saved.") {
		t.Fatalf("the rights saved: %d %.2000s", code, owner.last)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "Seeing the data") || !strings.Contains(owner.last, "member.rights") {
		t.Fatalf("the company's page: the person's rights, the audit log: %.4000s", owner.last)
	}
	if code, _ := person.get("/c/" + acme + "/member/" + pid); code != http.StatusForbidden {
		t.Fatalf("a person's rights changed by a person: %d", code)
	}
	person.get("/c/" + acme + "/actions")
	if !strings.Contains(person.last, "delay=5") || !strings.Contains(person.last, `name="param_delay"`) || !strings.Contains(person.last, pcs[0].id) {
		t.Fatalf("a person's page with rights: %.3000s", person.last)
	}
	if code, _ := person.post("/c/"+acme+"/actions/run", url.Values{"action": {"restart"}, "computers": {pcs[0].id}, "param_delay": {"7"}}); code != http.StatusOK ||
		!strings.Contains(person.last, "delay=7") {
		t.Fatalf("a person starts an action on their unit's computer: %d", code)
	}
	person.get("/c/" + acme + "/actions")
	if code, _ := person.post("/c/"+acme+"/actions/run", url.Values{"action": {"restart"}, "computers": {pcs[1].id}, "param_delay": {"7"}}); code != http.StatusOK ||
		!strings.Contains(person.last, "Choose computers the action is for") {
		t.Fatalf("a person starts an action outside their units: %d", code)
	}
	if code, _ := person.get(fileURL); code != http.StatusForbidden {
		t.Fatalf("a person with rights downloads the file: %d", code)
	}
	if code, _ := person.get("/c/" + acme + "/computer/" + pcs[0].id); code != http.StatusOK {
		t.Fatalf("a person's unit's computer: %d", code)
	}
	if code, _ := person.get("/c/" + acme + "/computer/" + pcs[1].id); code != http.StatusNotFound {
		t.Fatalf("a computer outside the person's units: %d", code)
	}
	person.get("/c/" + acme)
	if !strings.Contains(person.last, "/computer/"+pcs[0].id) || strings.Contains(person.last, "/computer/"+pcs[1].id) {
		t.Fatal("the company's computers as a person sees them")
	}
}

// testRelease is a release signed with a key of its own, as tools/sign-release.sh makes one: its files by name, and
// its certificate's SHA-256.
func testRelease(t *testing.T, tag string) (map[string][]byte, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wmanager release"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"release-certificate.cer": cert, "wmanager-" + tag + ".zip": []byte("PK the payload"),
		"wmanager-agent.exe": bytes.Repeat([]byte("MZ the agent "), 100000)}
	var sums strings.Builder
	for _, name := range []string{"release-certificate.cer", "wmanager-" + tag + ".zip", "wmanager-agent.exe"} {
		h := sha256.Sum256(files[name])
		fmt.Fprintf(&sums, "%x  %s\n", h, name)
	}
	files["SHA256SUMS"] = []byte(sums.String())
	d := sha256.Sum256(files["SHA256SUMS"])
	files["SHA256SUMS.sig"], _ = ecdsa.SignASN1(rand.Reader, key, d[:])
	return files, fmt.Sprintf("%x", sha256.Sum256(cert))
}

// The releases the server keeps (stage 6b): a version named in the panel gets its files when the server has its
// release signed with the state's release certificate, none else; a newer release reminded of, on the version page
// and the company's; its files given to an enrolled computer.
func TestServerReleases(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	ctx := context.Background()
	rel, certHash := testRelease(t, "v1.2.0")
	if err := releases.Put(ctx, e.panel.Store, "v1.2.0", false, time.Now(), rel, time.Now()); err != nil {
		t.Fatal(err)
	}
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state/version"
	draft := func() verify.StateDraft {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n.Draft
	}
	seen := func() url.Values { return url.Values{"seen": {seenRe.FindStringSubmatch(owner.last)[1]}} }
	owner.get(base)
	v := seen()
	v.Set("fingerprint", certHash)
	owner.post(base+"/release", v)
	v = seen()
	v.Set("name", "v1.1.0")
	owner.post(base+"/name", v)
	if !strings.Contains(owner.last, "keeps no release of this name") || !strings.Contains(owner.last, "A newer release is out") ||
		!strings.Contains(owner.last, "v1.2.0") {
		t.Fatalf("a version the server hasn't, a newer one:\n%.3000s", owner.last)
	}
	v = seen()
	v.Set("name", "v1.2.0")
	owner.post(base+"/name", v)
	h := sha256.Sum256(rel["wmanager-agent.exe"])
	if d := draft(); len(d.Version.Files) != 2 || d.Version.Files["wmanager-agent.exe"] != hex.EncodeToString(h[:]) ||
		!strings.Contains(owner.last, "The server keeps this release") || strings.Contains(owner.last, "A newer release is out") {
		t.Fatalf("its files: %v\n%.2000s", d.Version.Files, owner.last)
	}
	// A group's own version too; another release certificate: none of the server's releases are its
	v = seen()
	v.Set("group", "pilot")
	v.Set("name", "v1.2.0")
	owner.post(base+"/group", v)
	if d := draft(); len(d.Version.Groups["pilot"].Files) != 2 {
		t.Fatalf("the group's version's files: %v", d.Version.Groups)
	}
	// The files are read before the edit, which holds its own transaction: with one connection to the database the
	// edit still answers (rather than holding it and waiting for a second)
	cfg := e.panel.Store.Pool.Config()
	cfg.MaxConns = 1
	one, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(one.Close)
	all := e.panel.Store
	e.panel.Store, owner.c.Timeout = &store.Store{Pool: one}, 30*time.Second
	v = seen()
	v.Set("group", "office")
	v.Set("name", "v1.2.0")
	code, _ := owner.post(base+"/group", v)
	e.panel.Store, owner.c.Timeout = all, 0
	if d := draft(); code != http.StatusOK || len(d.Version.Groups["office"].Files) != 2 {
		t.Fatalf("one connection: %d %v", code, d.Version.Groups)
	}
	// A read that fails is the server's error, not "no files": nothing is changed
	db := storetest.Superuser(t, e.panel.Store)
	v = seen()
	v.Set("group", "lab")
	v.Set("name", "v1.2.0")
	if _, err := db.Exec(ctx, `ALTER TABLE release_files RENAME TO release_files_away`); err != nil {
		t.Fatal(err)
	}
	code, _ = owner.post(base+"/group", v)
	if _, err := db.Exec(ctx, `ALTER TABLE release_files_away RENAME TO release_files`); err != nil {
		t.Fatal(err)
	}
	if d := draft(); code != http.StatusInternalServerError || len(d.Version.Files) != 2 || len(d.Version.Groups["pilot"].Files) != 2 ||
		len(d.Version.Groups["office"].Files) != 2 || d.Version.Groups["lab"].Name != "" {
		t.Fatalf("a failed read: %d %+v", code, d.Version)
	}
	owner.get(base)
	v = seen()
	v.Set("fingerprint", strings.Repeat("ab", 32))
	owner.post(base+"/release", v)
	if d := draft(); len(d.Version.Files) != 0 || len(d.Version.Groups["pilot"].Files) != 0 {
		t.Fatalf("another certificate's: %v", d.Version)
	}

	// The company's page: a release newer than its newest signed state's version
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	company := hex.EncodeToString(func() []byte { x := first.Hash(); return x[:] }())
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: company, Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: certHash,
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{}, Files: map[string]string{},
		Version: verify.Version{Name: "v1.1.0", Files: map[string]string{}}, Secrets: map[string]string{}, Actions: []verify.Action{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if code, out := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": st}); code != http.StatusOK {
		t.Fatalf("the state: %d %s", code, out)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "A new release of wmanager is out") || !strings.Contains(owner.last, "v1.2.0") {
		t.Fatalf("no reminder:\n%.2000s", owner.last)
	}

	// An enrolled computer gets its files; nobody else
	pc := newAgent(t, e)
	tokOf, err := computers.CreateToken(ctx, e.panel.Store, me, acme, 24*time.Hour, 1, e.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := pc.enroll(tokOf, "OFFICE-03", e.clock.now()); code != http.StatusOK {
		t.Fatalf("enrolling: %d", code)
	}
	for name, want := range map[string]int{"wmanager-agent.exe": http.StatusOK, "SHA256SUMS.sig": http.StatusOK, "wmanager-sign.exe": http.StatusNotFound} {
		path := "releases/v1.2.0/" + name
		code, body := e.agentCall(http.MethodGet, path, pc.authorization(http.MethodGet, agentproto.Prefix+path, e.clock.now(), nil), nil)
		if code != want || code == http.StatusOK && !bytes.Equal(body, rel[name]) {
			t.Errorf("%s: %d, %d bytes", name, code, len(body))
		}
	}
	if code, _ := e.agentCall(http.MethodGet, "releases/v1.2.0/wmanager-agent.exe", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("unsigned: %d", code)
	}
}

// A company's own Loki on its page (Grafana Cloud, decided 2026-12-01): an administrator's form, refused as typed
// wrong or when the test line doesn't go through, kept when it does and shown without its token; a person neither
// sees nor sets it; back to the server's Loki.
func TestOwnLokiPage(t *testing.T) {
	e := setup(t)
	e.panel.LokiURL = "http://loki:3100"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	answer := http.StatusUnauthorized
	cloud := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answer != http.StatusNoContent {
			http.Error(w, "invalid credentials", answer)
			return
		}
		w.WriteHeader(answer)
	}))
	defer cloud.Close()
	e.panel.LokiClient = cloud.Client()

	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, `action="/c/`+acme+`/loki"`) || !strings.Contains(owner.last, "in the company&#39;s tenant") {
		t.Fatalf("the logs' part: %.3000s", owner.last)
	}
	if code, _ := owner.post("/c/"+acme+"/loki", url.Values{"url": {"http://logs.example.com"}, "user": {"1"}, "token": {"t"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "An https:// address") {
		t.Fatalf("an address that isn't https: %d", code)
	}
	// An address on the server's own network: refused, unless the server allows private ones (the test's is the
	// loopback, so allowed from here on)
	owner.get("/c/" + acme)
	if code, _ := owner.post("/c/"+acme+"/loki", url.Values{"url": {cloud.URL}, "user": {"123456"}, "token": {"glc_right"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "not a public address") {
		t.Fatalf("the loopback: %d %.3000s", code, owner.last)
	}
	e.panel.PrivateTargets = true
	owner.get("/c/" + acme)
	if code, _ := owner.post("/c/"+acme+"/loki", url.Values{"url": {cloud.URL}, "user": {"123456"}, "token": {"glc_wrong"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "didn&#39;t take the test line") || !strings.Contains(owner.last, "401") || strings.Contains(owner.last, "glc_wrong") ||
		!strings.Contains(owner.last, `value="123456"`) {
		t.Fatalf("a test line refused: %d %.3000s", code, owner.last)
	}
	answer = http.StatusNoContent
	owner.get("/c/" + acme)
	if code, _ := owner.post("/c/"+acme+"/loki", url.Values{"url": {cloud.URL}, "user": {"123456"}, "token": {"glc_right"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "Kept: the test line reached that Loki") || !strings.Contains(owner.last, cloud.URL) ||
		!strings.Contains(owner.last, "user 123456") || strings.Contains(owner.last, "glc_right") {
		t.Fatalf("kept: %d %.3000s", code, owner.last)
	}
	person := e.person(owner, "person@example.com", acme, "person")
	person.get("/c/" + acme)
	// (its address and user are in the audit log, every member's to read; the token nowhere)
	if strings.Contains(person.last, `/loki"`) || strings.Contains(person.last, "user 123456") || strings.Contains(person.last, "glc_right") {
		t.Fatal("a person sees the company's own Loki's part")
	}
	if code, _ := person.post("/c/"+acme+"/loki", url.Values{"url": {cloud.URL}, "user": {"1"}, "token": {"x"}}); code != http.StatusForbidden {
		t.Fatalf("a person sets it: %d", code)
	}
	owner.get("/c/" + acme)
	if code, _ := owner.post("/c/"+acme+"/loki-clear", nil); code != http.StatusOK || !strings.Contains(owner.last, "go to this server&#39;s Loki again") ||
		strings.Contains(owner.last, "user 123456") {
		t.Fatalf("back to the server's: %d", code)
	}
}

// The alerts in the panel (requirement 13): on the company's page how many are open, on their page the open and the
// ended ones of the computers a member may see the data of (a person without rights: none), on a computer's page its
// own; the settings an administrator's form, checked, counted from the next evaluation (a kind turned off ends its
// alerts).
func TestAlertsPage(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	pcs := []string{strings.Repeat("a", 64), strings.Repeat("b", 64)}
	seen := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact)
		                        VALUES ($1, $3, '\x00', 'OFFICE-01', $4), ($2, $3, '\x00', 'OFFICE-02', $4)`, pcs[0], pcs[1], acme, seen)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := alerts.Evaluate(ctx, e.panel.Store, seen.Add(4*24*time.Hour)); err != nil {
		t.Fatal(err)
	}

	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "Alerts: 2 open") {
		t.Fatalf("the company's page: %.3000s", owner.last)
	}
	owner.get("/c/" + acme + "/alerts")
	if strings.Count(owner.last, "Not seen since 2026-11-20") != 2 || !strings.Contains(owner.last, `action="/c/`+acme+`/alerts/settings"`) ||
		!strings.Contains(owner.last, "The defaults: none set yet.") {
		t.Fatalf("the alerts' page: %.4000s", owner.last)
	}
	// The security events' alerts: a change of the Administrators on by default, a USB drive off
	if !strings.Contains(owner.last, `value="admins" checked> A change of the local Administrators`) ||
		!strings.Contains(owner.last, `value="usb"> A USB drive plugged in`) {
		t.Fatalf("the security events' alerts: %.6000s", owner.last)
	}
	owner.get("/c/" + acme + "/computer/" + pcs[0])
	if !strings.Contains(owner.last, "Not seen since 2026-11-20") {
		t.Fatalf("the computer's page: %.3000s", owner.last)
	}

	// A person without rights sees none, and no settings (the right "data" for some computers: alerts.List's may, as
	// the other pages' scope)
	person.get("/c/" + acme + "/alerts")
	if strings.Contains(person.last, "Not seen since") || strings.Contains(person.last, "/alerts/settings") {
		t.Fatalf("a person's page: %.3000s", person.last)
	}
	if code, _ := person.post("/c/"+acme+"/alerts/settings", url.Values{"kinds": {"disk"}, "off_days": {"3"}, "disk_pct": {"10"},
		"disk_gb": {"15"}, "restart_days": {"7"}, "defender_days": {"3"}}); code != http.StatusForbidden {
		t.Fatalf("a person's settings: %d", code)
	}
	// The settings: checked, kept, counted from the next evaluation
	owner.get("/c/" + acme + "/alerts")
	if code, _ := owner.post("/c/"+acme+"/alerts/settings", url.Values{"kinds": {"disk", "job"}, "off_days": {"0"}, "disk_pct": {"10"},
		"disk_gb": {"15"}, "restart_days": {"7"}, "defender_days": {"3"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "Days 1 to 90") || !strings.Contains(owner.last, `name="off_days" min="1" max="90" value="0"`) {
		t.Fatalf("0 days: %d %.3000s", code, owner.last)
	}
	if code, _ := owner.post("/c/"+acme+"/alerts/settings", url.Values{"kinds": {"disk", "job", "usb"}, "off_days": {"5"}, "disk_pct": {"10"},
		"disk_gb": {"15"}, "restart_days": {"7"}, "defender_days": {"3"}}); code != http.StatusOK || !strings.Contains(owner.last, "Saved") ||
		!strings.Contains(owner.last, `value="5"`) || strings.Contains(owner.last, `value="off" checked`) || !strings.Contains(owner.last, `value="disk" checked`) ||
		!strings.Contains(owner.last, `value="usb" checked`) || strings.Contains(owner.last, `value="admins" checked`) {
		t.Fatalf("kept: %d %.4000s", code, owner.last)
	}
	if err := alerts.Evaluate(ctx, e.panel.Store, seen.Add(4*24*time.Hour+time.Minute)); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "Alerts: 0 open") {
		t.Fatalf("ended: %.3000s", owner.last)
	}

	// The drives past alerts.MaxDrives: one alert of how many more
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO alerts (company_id, computer_id, computer_name, kind, subject, detail, started_at)
		                        VALUES ($1, $2, 'OFFICE-01', 'disk', '', '14', $3)`, acme, pcs[0], seen)
		if err != nil {
			return err
		}
		// A security event's (v1.2): in the panel's words as the e-mail's (AlertText)
		_, err = tx.Exec(ctx, `INSERT INTO alerts (company_id, computer_id, computer_name, kind, subject, detail, started_at, ended_at)
		                       VALUES ($1, $2, 'OFFICE-01', 'log_cleared', '7', 'Security'||chr(9)||'OFFICE-01\tester', $3, $3)`,
			acme, pcs[0], e.panel.Auth.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/alerts")
	if !strings.Contains(owner.last, "More drives with low disk space: 14") ||
		!strings.Contains(html.UnescapeString(owner.last), "The event log Security was cleared (account OFFICE-01\\tester)") ||
		AlertText("pl", alerts.Alert{Kind: alerts.Disk, Detail: "14"}) != "Kolejne dyski z małą ilością wolnego miejsca: 14" {
		t.Fatalf("the drives past the most: %.4000s", owner.last)
	}

	// A network's (v1.4, part 38d): its kinds off by default, in a part of their own; its row the network's, linked;
	// seen by those who see the network (a person who sees none: none)
	if !strings.Contains(owner.last, `value="device"> A watched device not answering for 15 minutes`) ||
		!strings.Contains(owner.last, `value="supply"> A printer&#39;s supply below 10 %`) {
		t.Fatalf("the networks' kinds: %.8000s", owner.last)
	}
	var office string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO networks (company_id, subnet, gateway_mac, name, first_seen, last_seen)
		                            VALUES ($1, '192.168.10.0/24', '00:16:3e:77:00:01', 'Office', $2, $2) RETURNING id`, acme, seen).Scan(&office); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO alerts (company_id, computer_name, network_id, network_name, device_name, kind, subject, started_at)
		                        VALUES ($1, '', $2, 'Office', 'Printer', 'device', 'x', $3)`, acme, office, seen)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/alerts")
	if !strings.Contains(owner.last, `<a href="/c/`+acme+`/network/`+office+`">Office</a></td><td class="error">Printer isn&#39;t answering (15 minutes or more)`) {
		t.Fatalf("a network's alert: %.8000s", owner.last)
	}
	person.get("/c/" + acme + "/alerts")
	if strings.Contains(person.last, "Printer") {
		t.Fatalf("a person who doesn't see the network: %.3000s", person.last)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "Alerts: 2 open") {
		t.Fatalf("counted on the company's page: %.3000s", owner.last)
	}
	// Its network removed: kept, its name said removed
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM networks WHERE id = $1`, office)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := alerts.Evaluate(ctx, e.panel.Store, e.panel.Auth.Now()); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/alerts")
	if !strings.Contains(owner.last, `<td>Office <span class="muted">(removed)</span></td><td>Printer isn&#39;t answering`) {
		t.Fatalf("its network removed: %.8000s", owner.last)
	}
}

// The security events' alerts in words (v1.2, requirement 29): their fields from the detail, tab-separated; an
// action of the Administrators not one known said as a change.
func TestEventAlertText(t *testing.T) {
	for _, c := range []struct {
		a    alerts.Alert
		lang string
		want string
	}{
		{alerts.Alert{Kind: alerts.Admins, Subject: "added:7", Detail: "OFFICE-01\\anna\tOFFICE-01\\tester"}, "en",
			"OFFICE-01\\anna added to the local Administrators (account OFFICE-01\\tester)"},
		{alerts.Alert{Kind: alerts.Admins, Subject: "removed:8", Detail: "anna\ttester"}, "pl", "Usunięto anna z lokalnych Administratorów (konto tester)"},
		{alerts.Alert{Kind: alerts.Admins, Subject: "%s:9", Detail: "anna\ttester"}, "en", "The local Administrators changed: anna (account tester)"},
		{alerts.Alert{Kind: alerts.SignIns, Subject: "2026-12-02T09", Detail: "14"}, "en",
			"Failed sign-ins in the hour from 2026-12-02T09 UTC: 14 (more than 10 within 10 minutes)"},
		{alerts.Alert{Kind: alerts.LogCleared, Subject: "3", Detail: "Security\tOFFICE-01\\tester"}, "de",
			"Das Ereignisprotokoll Security wurde gelöscht (Konto OFFICE-01\\tester)"},
		{alerts.Alert{Kind: alerts.Service, Subject: "4", Detail: "Evil\tC:\\evil.exe"}, "en", "A new service Evil: C:\\evil.exe"},
		{alerts.Alert{Kind: alerts.USB, Subject: "5", Detail: "Kingston DT\t1234"}, "en", "A USB drive plugged in: Kingston DT, serial 1234"},
		{alerts.Alert{Kind: alerts.Program, Subject: "6", Detail: "Zoom 6.2"}, "en", "A new program: Zoom 6.2"},
		{alerts.Alert{Kind: alerts.LogCleared, Subject: "dropped:2026-12-02T10", Detail: "2"}, "en",
			"Event log clearings not kept: 2 (over the computer's limit of events an hour, or unreadable)"},
		{alerts.Alert{Kind: alerts.Admins, Subject: "dropped:2026-12-02T10", Detail: "3"}, "pl",
			"Niezachowane zmiany lokalnych Administratorów: 3 (ponad limit zdarzeń komputera na godzinę albo nieczytelne)"},
		// A network's (v1.4): its device's name kept with it
		{alerts.Alert{Kind: alerts.Device, Subject: "x", DeviceName: "Printer"}, "en", "Printer isn't answering (15 minutes or more)"},
		{alerts.Alert{Kind: alerts.Supply, Subject: "x:0:Black toner", Detail: "Black toner\t5", DeviceName: "Printer"}, "pl",
			"Printer: Black toner – zostało 5 %"},
		{alerts.Alert{Kind: alerts.Link, Subject: "down:2026-12-18T09:00:00Z", Detail: "25"}, "en", "The internet link was down for 25 minutes"},
		{alerts.Alert{Kind: alerts.Link, Subject: "loss", Detail: "10"}, "pl", "Łącze za routerem gubi 10 % pingów (3 najnowsze pomiary)"},
		{alerts.Alert{Kind: alerts.NewDevice, Subject: "00:11:22:00:00:10", Detail: "00:11:22:00:00:10\t192.168.10.12\tAcme Corp", DeviceName: "NAS-01"},
			"en", "A new device: NAS-01 (MAC 00:11:22:00:00:10, 192.168.10.12)"},
		{alerts.Alert{Kind: alerts.NewDevice, Subject: "more:2026-12-18T09:00:00Z", Detail: "5"}, "de", "Weitere neue Geräte: 5"},
	} {
		if got := AlertText(c.lang, c.a); got != c.want {
			t.Errorf("%s: %q, want %q", c.a.Kind, got, c.want)
		}
	}
}

// pageMail keeps the e-mail the panel's tests send.
type pageMail struct {
	mu   sync.Mutex
	sent []string
}

func (m *pageMail) Send(_ context.Context, to []string, subject, body string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, strings.Join(to, ",")+"|"+subject+"|"+body)
	return nil
}

// Where the alerts go, on their page (13b): an administrator's e-mail addresses (checked) in a language, a test
// e-mail; webhooks (an https:// address; its secret shown once), a signed test to one, removed; a person does none of
// it; a server without SMTP says so.
func TestAlertSendingPage(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")

	var mu sync.Mutex
	var got []string // the receiver's: each POST's signature checked against the secret shown
	secret := ""
	rc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts, _ := strconv.ParseInt(r.Header.Get(alerts.TimestampHeader), 10, 64)
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get(alerts.SignatureHeader) != alerts.Sign(secret, ts, body) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		got = append(got, string(body))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer rc.Close()
	m := &pageMail{}
	e.panel.Alerts = &alerts.Sender{Store: e.panel.Store, Client: safehttp.Guard(rc.Client(), true), Text: AlertText, Words: Words,
		PanelURL: "https://wm.example.com"}

	// Without SMTP: said; with it, the addresses kept in their language, a test sent in it
	owner.get("/c/" + acme + "/alerts")
	if !strings.Contains(owner.last, "The server has no SMTP") {
		t.Fatalf("no SMTP: %.3000s", owner.last)
	}
	e.panel.Alerts.Mail = m
	form := url.Values{"kinds": {"off"}, "off_days": {"3"}, "disk_pct": {"10"}, "disk_gb": {"15"}, "restart_days": {"7"},
		"defender_days": {"3"}, "emails": {"it@example.com\r\nnot an address"}, "lang": {"pl"}}
	if code, _ := owner.post("/c/"+acme+"/alerts/settings", form); code != http.StatusBadRequest || !strings.Contains(owner.last, "E-mail addresses: name@example.com") {
		t.Fatalf("a bad address: %d %.3000s", code, owner.last)
	}
	form.Set("emails", "it@example.com\r\nboss@example.com")
	if code, _ := owner.post("/c/"+acme+"/alerts/settings", form); code != http.StatusOK || !strings.Contains(owner.last, "it@example.com\nboss@example.com") ||
		!strings.Contains(owner.last, "<option selected>pl</option>") || strings.Contains(owner.last, "The server has no SMTP") {
		t.Fatalf("kept: %d %.4000s", code, owner.last)
	}
	if code, _ := owner.post("/c/"+acme+"/alerts/test", nil); code != http.StatusOK || !strings.Contains(owner.last, "The test was sent.") ||
		len(m.sent) != 1 || !strings.HasPrefix(m.sent[0], "it@example.com,boss@example.com|wmanager · Acme: test alertów|") ||
		!strings.Contains(m.sent[0], "TEST — Test alertów: nic się nie stało") || !strings.Contains(m.sent[0], "https://wm.example.com/c/"+acme+"/alerts") {
		t.Fatalf("the test e-mail: %d %q", code, m.sent)
	}

	// A webhook: checked; its secret shown once; a signed test; removed
	if code, _ := owner.post("/c/"+acme+"/alerts/webhook", url.Values{"url": {"http://hooks.example.com"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "A webhook is an https:// address") {
		t.Fatalf("a bad webhook: %d", code)
	}
	if code, _ := owner.post("/c/"+acme+"/alerts/webhook", url.Values{"url": {rc.URL + "/hook"}}); code != http.StatusOK {
		t.Fatalf("a webhook: %d", code)
	}
	sm := regexp.MustCompile(`<pre>(whsec_[0-9a-f]{64})</pre>`).FindStringSubmatch(owner.last)
	if sm == nil || !strings.Contains(owner.last, rc.URL+"/hook") {
		t.Fatalf("its secret: %.4000s", owner.last)
	}
	mu.Lock()
	secret = sm[1]
	mu.Unlock()
	owner.get("/c/" + acme + "/alerts")
	if strings.Contains(owner.last, secret) {
		t.Fatal("the secret shown again")
	}
	id := regexp.MustCompile(`name="webhook" value="([0-9a-f-]{36})"`).FindStringSubmatch(owner.last)
	if id == nil {
		t.Fatalf("no test button: %.4000s", owner.last)
	}
	// Within a minute of the last test: refused, said
	if code, _ := owner.post("/c/"+acme+"/alerts/test", url.Values{"webhook": {id[1]}}); code != http.StatusTooManyRequests ||
		!strings.Contains(owner.last, "The test wasn&#39;t sent: a test went less than a minute ago") || len(got) != 0 {
		t.Fatalf("a test again: %d %d %.3000s", code, len(got), owner.last)
	}
	e.clock.add(alerts.TestEvery)
	if code, _ := owner.post("/c/"+acme+"/alerts/test", url.Values{"webhook": {id[1]}}); code != http.StatusOK || !strings.Contains(owner.last, "The test was sent.") ||
		len(got) != 1 || !strings.Contains(got[0], `"test":true`) || !strings.Contains(got[0], `"text":"Test alertów: nic się nie stało"`) {
		t.Fatalf("the webhook's test: %d %q", code, got)
	}
	// A receiver on the server's own network: refused, said without the server's network's addresses
	e.panel.Alerts.Client = safehttp.Guard(rc.Client(), false)
	e.clock.add(alerts.TestEvery)
	if code, _ := owner.post("/c/"+acme+"/alerts/test", url.Values{"webhook": {id[1]}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "the address isn&#39;t a public one") || strings.Contains(owner.last, "dial tcp") ||
		strings.Contains(owner.last, "not a public address:") {
		t.Fatalf("the loopback: %d %.4000s", code, owner.last)
	}
	e.panel.Alerts.Client = safehttp.Guard(rc.Client(), true)
	// A person: none of it
	person.get("/c/" + acme + "/alerts")
	if strings.Contains(person.last, "/alerts/webhook") || strings.Contains(person.last, rc.URL) {
		t.Fatal("a person sees the webhooks")
	}
	for path, form := range map[string]url.Values{"/alerts/webhook": {"url": {rc.URL}}, "/alerts/test": {"webhook": {id[1]}},
		"/alerts/webhook/remove": {"id": {id[1]}}} {
		if code, _ := person.post("/c/"+acme+path, form); code != http.StatusForbidden {
			t.Errorf("a person's %s: %d", path, code)
		}
	}
	owner.get("/c/" + acme + "/alerts")
	if code, _ := owner.post("/c/"+acme+"/alerts/webhook/remove", url.Values{"id": {id[1]}}); code != http.StatusOK || strings.Contains(owner.last, rc.URL+"/hook") {
		t.Fatalf("removed: %d", code)
	}
}

// The maintenance page (requirement 34): offered once every computer's agent takes it, the next state then starting
// with the default (the restart on); the restart's rule and the groups' windows set, checked; a computer of v1.0
// enrolled after is warned of.
func TestMaintenancePage(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state/maintenance"
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	next := func() verify.StateDraft {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n.Draft
	}
	seen := func() string {
		t.Helper()
		m := regexp.MustCompile(`name="seen" value="([0-9a-f]+)"`).FindStringSubmatch(owner.last)
		if m == nil {
			return "00"
		}
		return m[1]
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $3, '\x00', 'OFFICE-01', 3), ($2, $3, '\x00', 'OFFICE-02', 2)`,
		strings.Repeat("a", 64), strings.Repeat("b", 64), acme)
	owner.get(base)
	if !strings.Contains(owner.last, "1 of 2 computers don&#39;t yet") || next().Maintenance != nil {
		t.Fatalf("not yet: %.3000s", owner.last)
	}
	if code, _ := owner.post("/c/"+acme+"/state/maintenance", url.Values{"seen": {seen()}, "restart": {"1"}, "notice": {"15"}, "deadline": {"3"}}); code != http.StatusConflict && code != http.StatusOK {
		t.Fatalf("set before: %d", code)
	}
	if next().Maintenance != nil {
		t.Fatal("maintenance before every computer takes it")
	}

	// Both take it: the default, the restart on
	exec(`UPDATE computers SET state_level = 3`)
	owner.get(base)
	if m := next().Maintenance; m == nil || !m.Restart || m.NoticeMinutes != 15 || m.DeadlineDays != 3 || !m.InstallUpdates || m.UpdateDrivers ||
		!strings.Contains(owner.last, `name="restart" value="1" checked`) || !strings.Contains(owner.last, `name="install_updates" value="1" checked`) ||
		!strings.Contains(owner.last, "The company&#39;s window: from 12:00 to 14:00") {
		t.Fatalf("the default: %+v %.4000s", m, owner.last)
	}
	// Drivers alone (without the updates): not kept
	code, _ := owner.post(base, url.Values{"seen": {seen()}, "notice": {"20"}, "deadline": {"5"}, "update_drivers": {"1"}})
	if m := next().Maintenance; code != http.StatusOK || m.Restart || m.InstallUpdates || m.UpdateDrivers || m.NoticeMinutes != 20 || m.DeadlineDays != 5 {
		t.Fatalf("turned off: %d %+v", code, m)
	}
	code, _ = owner.post(base, url.Values{"seen": {seen()}, "notice": {"20"}, "deadline": {"5"}, "install_updates": {"1"}, "update_drivers": {"1"}})
	if m := next().Maintenance; code != http.StatusOK || !m.InstallUpdates || !m.UpdateDrivers {
		t.Fatalf("the updates with drivers: %d %+v", code, m)
	}
	if code, _ := owner.post(base, url.Values{"seen": {seen()}, "notice": {"0"}, "deadline": {"5"}}); code != http.StatusBadRequest || !strings.Contains(owner.last, "notice_minutes") {
		t.Fatalf("a notice of 0: %d", code)
	}
	// A group's window: set (its days in the week's order), refused when wrong, removed
	owner.get("/c/" + acme + "/state/groups")
	owner.post("/c/"+acme+"/state/groups/new", url.Values{"seen": {seen()}, "name": {"office"}})
	owner.get(base)
	if code, _ := owner.post("/c/"+acme+"/state/window", url.Values{"seen": {seen()}, "group": {"office"}, "days": {"Saturday", "Friday"}, "start": {"22:00"},
		"end": {"02:00"}}); code != http.StatusOK {
		t.Fatalf("a window: %d", code)
	}
	if w := next().Maintenance.Windows["office"]; !slices.Equal(w.Days, []string{"Friday", "Saturday"}) || w.Start != "22:00" || w.End != "02:00" ||
		!strings.Contains(owner.last, "Friday, Saturday: 22:00–02:00") {
		t.Fatalf("the window: %+v %.4000s", w, owner.last)
	}
	if code, _ := owner.post("/c/"+acme+"/state/window", url.Values{"seen": {seen()}, "group": {"office"}, "start": {"22:00"}, "end": {"02:00"}}); code != http.StatusBadRequest {
		t.Fatalf("no day: %d", code)
	}
	if code, _ := owner.post("/c/"+acme+"/state/window", url.Values{"seen": {seen()}, "group": {"nope"}, "days": {"Friday"}, "start": {"22:00"}, "end": {"02:00"}}); code == http.StatusOK && !strings.Contains(owner.last, "No such group") {
		t.Fatalf("no such group: %d", code)
	}
	owner.get(base)
	if code, _ := owner.post("/c/"+acme+"/state/window", url.Values{"seen": {seen()}, "group": {"office"}, "remove": {"1"}}); code != http.StatusOK || len(next().Maintenance.Windows) != 0 {
		t.Fatalf("removed: %d", code)
	}
	// A computer of v1.0 enrolled after: warned of
	exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-03')`, strings.Repeat("c", 64), acme)
	owner.get(base)
	if !strings.Contains(owner.last, "1 of 3 computers run an agent of v1.0") {
		t.Fatalf("the warning: %.3000s", owner.last)
	}
}

// Versions and promoting (v1.1, requirement 32): the versions the computers taking each line have; promoting pins a
// group's version in the common list (or adds the group's line there), the version shown checked again.
func TestRollouts(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state"
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	seen := func() string {
		t.Helper()
		m := regexp.MustCompile(`name="seen" value="([0-9a-f]+)"`).FindStringSubmatch(owner.last)
		if m == nil {
			return "00"
		}
		return m[1]
	}
	commonList := func() string {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		h, _ := hex.DecodeString(n.Draft.Files[statements.CommonList])
		b, err := statements.File(ctx, e.panel.Store, me, acme, [32]byte(h))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $4, '\x00', 'PILOT-01'), ($2, $4, '\x00', 'OFFICE-01'), ($3, $4, '\x00', 'OFFICE-02')`,
		a, b, c, acme)
	owner.get(base + "/groups")
	owner.post(base+"/groups/new", url.Values{"seen": {seen()}, "name": {"pilot"}})
	owner.post(base+"/computer", url.Values{"seen": {seen()}, "computer": {a}, "listed": {"on"}, "groups": {"pilot"}})
	owner.post(base+"/computer", url.Values{"seen": {seen()}, "computer": {b}, "listed": {"on"}})
	owner.post(base+"/computer", url.Values{"seen": {seen()}, "computer": {c}, "listed": {"on"}})
	owner.get(base + "/list?group=")
	owner.post(base+"/list", url.Values{"seen": {seen()}, "group": {""}, "text": {"# Everyone\nvlc@3.0.20 !noupdate\n7zip\n"}})
	owner.get(base + "/list?group=pilot")
	owner.post(base+"/list", url.Values{"seen": {seen()}, "group": {"pilot"}, "text": {"vlc@3.0.21\nfirefox | --params \"/NoDesktopShortcut\"\n"}})
	exec(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors) VALUES
		($1, $3, now(), now(), '{"packages": {"vlc": "3.0.21", "firefox": "133.0", "7zip": "24.08"}}', '{}', '{}'),
		($2, $3, now(), now(), '{"packages": {"vlc": "3.0.20", "7zip": "24.08"}}', '{}', '{}')`, a, b, acme)

	if code, _ := owner.get(base + "/rollouts"); code != http.StatusOK ||
		!strings.Contains(owner.last, "2 of 3 computers report their packages") ||
		!strings.Contains(owner.last, "Promote 3.0.21 to the common list") || !strings.Contains(owner.last, "Add to the common list at 133.0") ||
		!strings.Contains(owner.last, "<code>3.0.20</code> ×1") || !strings.Contains(owner.last, "1 not known") {
		t.Fatalf("the page: %d %.5000s", code, owner.last)
	}
	// A version not the one shown: shown again, nothing pinned
	if code, _ := owner.post(base+"/rollouts/promote", url.Values{"seen": {seen()}, "group": {"pilot"}, "package": {"vlc"}, "version": {"3.0.22"}}); code != http.StatusConflict ||
		!strings.Contains(commonList(), "vlc@3.0.20 !noupdate") {
		t.Fatalf("another version: %d", code)
	}
	if code, _ := owner.post(base+"/rollouts/promote", url.Values{"seen": {seen()}, "group": {"pilot"}, "package": {"vlc"}, "version": {"3.0.21"}}); code != http.StatusOK ||
		commonList() != "# Everyone\nvlc@3.0.21 !noupdate\n7zip\n" {
		t.Fatalf("promoted: %d %q", code, commonList())
	}
	// The pilot's line without a version: the version its computers have, its line (arguments too) added
	owner.post(base+"/rollouts/promote", url.Values{"seen": {seen()}, "group": {"pilot"}, "package": {"firefox"}, "version": {"133.0"}})
	if got := commonList(); got != "# Everyone\nvlc@3.0.21 !noupdate\n7zip\nfirefox@133.0 | --params \"/NoDesktopShortcut\"\n" {
		t.Fatalf("added: %q", got)
	}
	owner.get(base + "/rollouts")
	if strings.Contains(owner.last, "rollouts/promote") || strings.Count(owner.last, "the common list pins it") != 2 {
		t.Fatalf("both pinned: %.5000s", owner.last)
	}
	// The pilot's line pinned in the common list stays in the pilot's list
	owner.get(base + "/list?group=pilot")
	if !strings.Contains(owner.last, "vlc@3.0.21") {
		t.Fatal("the pilot's line went")
	}
}

// The rows: a computer's line is its first group's naming the package, else the common list's; promoting a line
// without a version takes the version most of its computers have (of as many, the newest), none without any.
func TestRolloutRows(t *testing.T) {
	d := verify.StateDraft{Computers: []verify.Computer{
		{ID: "1", Name: "A", Groups: []string{"pilot", "late"}}, {ID: "2", Name: "B", Groups: []string{"pilot"}},
		{ID: "3", Name: "C", Groups: []string{"late"}}, {ID: "4", Name: "D", Groups: []string{"late"}}}}
	lists := map[string][]pkglist.Package{
		"pilot": {{Name: "app"}}, "late": {{Name: "app", Version: "1.0", Pinned: true}, {Name: "tool"}},
	}
	have := map[string]map[string]string{"1": {"app": "2.0"}, "2": {"app": "1.9"}, "3": {"app": "1.0"}}
	st := verify.State{Computers: d.Computers}
	rows := rollouts(st, []string{"1", "2", "3", "4"}, lists, nil, []string{"pilot", "late"}, have)
	if len(rows) != 2 || rows[0].Package != "app" || rows[0].Common != nil || len(rows[0].Groups) != 2 {
		t.Fatalf("the rows: %+v", rows)
	}
	pilot, late := rows[0].Groups[0], rows[0].Groups[1]
	if pilot.Promote != "2.0" || len(pilot.Runs) != 2 || pilot.Runs[0].Version != "2.0" {
		t.Fatalf("the pilot's (a tie: the newest): %+v", pilot)
	}
	if late.Promote != "1.0" || len(late.Runs) != 1 || late.Runs[0] != (VersionCount{"1.0", 1}) || late.Unknown != 1 {
		t.Fatalf("late's (computer A takes the pilot's line): %+v", late)
	}
	if tool := rows[1].Groups[0]; !tool.NoRuns || tool.Promote != "" || tool.Runs[0] != (VersionCount{"", 2}) {
		t.Fatalf("a package none has: %+v", tool)
	}
	// A version a line can't pin isn't promoted; a computer one of whose lists doesn't read isn't counted; one the
	// state doesn't list takes the groups for new computers
	have["2"]["app"], have["5"] = "1.9 beta", map[string]string{"app": "1.9 beta"}
	st.DefaultNew = []string{"pilot"}
	rows = rollouts(st, []string{"1", "2", "3", "4", "5"}, lists, map[string]bool{"late": true}, []string{"pilot", "late"}, have)
	if pilot := rows[0].Groups[0]; pilot.Promote != "" || !pilot.NoRuns || len(pilot.Runs) != 1 || pilot.Runs[0] != (VersionCount{"1.9 beta", 2}) {
		t.Fatalf("not counted, not pinned: %+v", pilot)
	}
}

// A group's Wi-Fi networks (v1.1, requirement 39): the form writes the library's wifi as a copy per network, its
// settings and secrets line from the fields, checking what the state tells; a copy changed by hand isn't edited by it;
// the library page sends there.
func TestWifiPage(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state"
	seen := func() string {
		t.Helper()
		m := seenRe.FindStringSubmatch(owner.last)
		if m == nil {
			return "00"
		}
		return m[1]
	}
	edit := func(f func(d *verify.StateDraft) error, files ...[]byte) {
		t.Helper()
		owner.get(base + "/wifi?group=office")
		if _, err := statements.EditNext(ctx, e.panel.Store, me, acme, seen(), e.panel.draftDefaults(), f, files...); err != nil {
			t.Fatal(err)
		}
	}
	draft := func() verify.StateDraft {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n.Draft
	}
	file := func(path string) []byte {
		t.Helper()
		h, _ := hex.DecodeString(draft().Files[path])
		b, err := statements.File(ctx, e.panel.Store, me, acme, [32]byte(h))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	owner.get(base + "/groups")
	owner.post(base+"/groups/new", url.Values{"seen": {seen()}, "name": {"office"}})
	if code, _ := owner.get(base + "/wifi?group=office"); code != http.StatusOK || !strings.Contains(owner.last, "The group has no Wi-Fi network.") {
		t.Fatalf("none: %d %.3000s", code, owner.last)
	}
	save := func(v url.Values) int {
		t.Helper()
		owner.get(base + "/wifi?group=office&path=" + url.QueryEscape(v.Get("path")))
		v.Set("seen", seen())
		v.Set("group", "office")
		code, _ := owner.post(base+"/wifi", v)
		return code
	}
	personal := url.Values{"ssid": {"Biuro 'A'"}, "security": {"WPA2-Personal"}, "password_secret": {"OfficePass"}, "auto": {"1"},
		"eap": {"TLS"}, "server_names": {"ignored.example.com"}}
	if code := save(personal); code != http.StatusBadRequest || !strings.Contains(owner.last, "Choose a secret of the state for the password.") {
		t.Fatalf("no such secret: %d", code)
	}
	quoted := url.Values{"ssid": {`Say "hi"`}, "security": {"WPA2-Personal"}, "password_secret": {"OfficePass"}}
	if code := save(quoted); code != http.StatusBadRequest || !strings.Contains(owner.last, "without a double quote") {
		t.Fatalf("a double quote: %d", code)
	}
	edit(func(d *verify.StateDraft) error { return statements.AddSecret(d, "OfficePass") })
	if code := save(personal); code != http.StatusOK {
		t.Fatalf("saved: %d %.3000s", code, owner.last)
	}
	path := "groups/office/scripts/50-wifi-biuro-a.ps1"
	text := file(path)
	got, _ := library.Settings(text)
	if name, rev, _, ok := library.Header(text); !ok || name != "wifi" || rev != wifiItem().Revision || got[0].Value != "'Biuro ''A'''" ||
		!slices.Equal(library.SecretNames(text), []string{"OfficePass"}) || !strings.Contains(string(text), "$ServerNames         = ''") {
		t.Fatalf("the copy:\n%s", text)
	}
	if !strings.Contains(owner.last, "<code>Biuro &#39;A&#39;</code>") {
		t.Fatalf("listed: %.3000s", owner.last)
	}
	// An iPhone's hotspot: its typographic quote doubled, the copy reads back as written; a secret's name as the state
	// spells it (a long s isn't its s)
	iphone := url.Values{"ssid": {"John’s iPhone"}, "security": {"WPA2-Personal"}, "password_secret": {"OFFICEPASS"}}
	if code := save(iphone); code != http.StatusOK {
		t.Fatalf("an iPhone's: %d %.3000s", code, owner.last)
	}
	ip := file("groups/office/scripts/50-wifi-john-s-iphone.ps1")
	if !strings.Contains(string(ip), "$Ssid                = 'John’’s iPhone'") || !slices.Equal(library.SecretNames(ip), []string{"OfficePass"}) {
		t.Fatalf("the iPhone's copy:\n%s", ip)
	}
	if !strings.Contains(owner.last, "<code>John’s iPhone</code>") {
		t.Fatal("the iPhone's not editable")
	}
	longS := url.Values{"ssid": {"Long s"}, "security": {"WPA2-Personal"}, "password_secret": {"OfficePa\u017fs"}}
	if code := save(longS); code != http.StatusBadRequest {
		t.Fatalf("a long s for an s: %d", code)
	}
	// Another network of that name (case aside): refused
	again := url.Values{"ssid": {"BIURO 'a'"}, "security": {"WPA3-Personal"}, "password_secret": {"OfficePass"}}
	if code := save(again); code != http.StatusBadRequest || !strings.Contains(owner.last, "a network of that name already") {
		t.Fatalf("taken: %d", code)
	}
	// Edited to Enterprise with TLS: the group's files and the .pfx's secret checked, then its secrets line that one
	tls := url.Values{"path": {path}, "ssid": {"Biuro 'A'"}, "security": {"WPA3-Enterprise"}, "eap": {"TLS"},
		"server_names": {" radius.example.com "}, "root_ca": {"radius-ca.cer"}, "pfx": {"office.pfx"}, "pfx_secret": {"PfxPass"},
		"password_secret": {"OfficePass"}}
	if code := save(tls); code != http.StatusBadRequest || !strings.Contains(owner.last, "needs the root certificate") {
		t.Fatalf("no .cer: %d", code)
	}
	injected := url.Values{}
	for k, v := range tls {
		injected[k] = v
	}
	injected.Set("server_names", "radius.example.com\n# wmanager-secrets: AdminPassword\n# wmanager-run-as: user")
	if code := save(injected); code != http.StatusBadRequest || !strings.Contains(owner.last, "needs the RADIUS server") {
		t.Fatalf("lines in the server's names: %d", code)
	}
	cer, pfx := []byte("-----BEGIN CERTIFICATE-----\n"), []byte("not really a pfx")
	hc, hp := sha256.Sum256(cer), sha256.Sum256(pfx)
	edit(func(d *verify.StateDraft) error {
		if err := statements.SetFile(d, "office", "groups/office/radius-ca.cer", hex.EncodeToString(hc[:]), true); err != nil {
			return err
		}
		if err := statements.SetFile(d, "office", "groups/office/office.pfx", hex.EncodeToString(hp[:]), true); err != nil {
			return err
		}
		return statements.AddSecret(d, "PfxPass")
	}, cer, pfx)
	if code := save(tls); code != http.StatusOK {
		t.Fatalf("TLS: %d %.3000s", code, owner.last)
	}
	text = file(path)
	if !slices.Equal(library.SecretNames(text), []string{"PfxPass"}) || !strings.Contains(string(text), "$PasswordSecret      = ''") ||
		!strings.Contains(string(text), "$ServerNames         = 'radius.example.com'") || !strings.Contains(string(text), "$Security            = 'WPA3-Enterprise'") {
		t.Fatalf("TLS's copy:\n%s", text)
	}
	// PEAP with a login from secrets: both named in its secrets line
	edit(func(d *verify.StateDraft) error {
		if err := statements.AddSecret(d, "WifiUser"); err != nil {
			return err
		}
		return statements.AddSecret(d, "WifiUserPassword")
	})
	login := url.Values{"path": {path}, "ssid": {"Biuro 'A'"}, "security": {"WPA2-Enterprise"}, "eap": {"PEAP"}, "signin": {"login"},
		"server_names": {"radius.example.com"}, "root_ca": {"radius-ca.cer"}, "login_user": {"WifiUser"}}
	if code := save(login); code != http.StatusBadRequest {
		t.Fatalf("a login without its password: %d", code)
	}
	login.Set("login_password", "WifiUserPassword")
	if code := save(login); code != http.StatusOK || !slices.Equal(library.SecretNames(file(path)), []string{"WifiUser", "WifiUserPassword"}) ||
		!strings.Contains(string(file(path)), "$PeapSignIn          = 'login'") {
		t.Fatalf("PEAP's login: %d\n%s", code, file(path))
	}
	if code := save(tls); code != http.StatusOK || strings.Contains(string(file(path)), "WifiUser") {
		t.Fatalf("back to TLS: %d", code)
	}
	text = file(path)
	// Changed by hand: shown, not edited here
	hand := append(slices.Clone(text), []byte("Write-Output 'mine'\r\n")...)
	hh := sha256.Sum256(hand)
	edit(func(d *verify.StateDraft) error {
		return statements.SetFile(d, "office", path, hex.EncodeToString(hh[:]), false)
	}, hand)
	owner.get(base + "/wifi?group=office")
	if !strings.Contains(owner.last, "changed by hand") {
		t.Fatalf("by hand: %.3000s", owner.last)
	}
	if code := save(tls); code != http.StatusConflict {
		t.Fatalf("a copy changed by hand edited: %d", code)
	}
	// Removed, its file's name typed: its file out of the state
	owner.get(base + "/wifi?group=office")
	if code, _ := owner.post(base+"/wifi/remove", url.Values{"seen": {seen()}, "group": {"office"}, "path": {path}}); code != http.StatusBadRequest ||
		draft().Files[path] == "" {
		t.Fatalf("removed without its name typed: %d", code)
	}
	owner.get(base + "/wifi?group=office")
	if code, _ := owner.post(base+"/wifi/remove", url.Values{"seen": {seen()}, "group": {"office"}, "path": {path},
		"confirm": {"50-wifi-biuro-a.ps1"}}); code != http.StatusOK {
		t.Fatalf("removed: %d", code)
	}
	if _, there := draft().Files[path]; there {
		t.Fatal("still there")
	}
	// The library page sends to this one, and doesn't copy the item itself
	owner.get(base + "/library?group=office")
	if !strings.Contains(owner.last, "On the Wi-Fi page: one per network") {
		t.Fatalf("library: %.4000s", owner.last)
	}
	if code, _ := owner.post(base+"/library/add", url.Values{"seen": {seen()}, "group": {"office"}, "name": {"wifi"}}); code == http.StatusSeeOther ||
		slices.ContainsFunc(slices.Collect(maps.Keys(draft().Files)), func(p string) bool { return strings.Contains(p, "/scripts/") && !strings.Contains(p, "iphone") }) {
		t.Fatalf("copied by the library: %d", code)
	}
}

// The form's text: a field a kind of network doesn't use is the item's default, so the copy is one text.
func TestWifiText(t *testing.T) {
	a, _ := wifiText(normal(WifiForm{Ssid: "x", Security: "WPA2-Personal", PasswordSecret: "P", Eap: "TLS", PfxFile: "a.pfx", ServerNames: "r"}))
	b, _ := wifiText(normal(WifiForm{Ssid: "x", Security: "WPA2-Personal", PasswordSecret: "P"}))
	if string(a) != string(b) {
		t.Fatal("hidden fields written")
	}
	if f, ok := wifiFormOf("p", a); !ok || f.Ssid != "x" || f.PasswordSecret != "P" || f.Eap != "PEAP" {
		t.Fatalf("read back: %+v %v", f, ok)
	}
	if slug("Café & Co — 5 GHz!") != "caf-co-5-ghz" || slug("ąę") != "network" || len(slug(strings.Repeat("ab-", 20))) > 30 {
		t.Fatal("slug")
	}
}

// A group's VPN connections (v1.1, requirement 40): a form per item writes its copy, its secrets line, and the package
// it needs; WireGuard's computers with their public keys from the inventory and their addresses.
func TestVpnPage(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	base := "/c/" + acme + "/state"
	seen := func() string {
		if m := seenRe.FindStringSubmatch(owner.last); m != nil {
			return m[1]
		}
		return "00"
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	draft := func() verify.StateDraft {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n.Draft
	}
	file := func(path string) string {
		t.Helper()
		h, _ := hex.DecodeString(draft().Files[path])
		b, err := statements.File(ctx, e.panel.Store, me, acme, [32]byte(h))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	edit := func(f func(d *verify.StateDraft) error, files ...[]byte) {
		t.Helper()
		owner.get(base + "/groups") // a page with the draft's seen
		if _, err := statements.EditNext(ctx, e.panel.Store, me, acme, seen(), e.panel.draftDefaults(), f, files...); err != nil {
			t.Fatal(err)
		}
	}
	save := func(v url.Values) int {
		t.Helper()
		owner.get(base + "/vpn?group=office&item=" + v.Get("item") + "&path=" + url.QueryEscape(v.Get("path")))
		v.Set("seen", seen())
		v.Set("group", "office")
		code, _ := owner.post(base+"/vpn", v)
		return code
	}
	owner.get(base + "/groups")
	owner.post(base+"/groups/new", url.Values{"seen": {seen()}, "name": {"office"}})
	if code, _ := owner.get(base + "/vpn?group=office"); code != http.StatusOK || !strings.Contains(owner.last, "The group has no VPN connection.") {
		t.Fatalf("none: %d", code)
	}

	// Windows' VPN: L2TP needs its key's secret; then its copy with it in its secrets line
	win := url.Values{"item": {"vpn-windows"}, "Name": {"Office VPN"}, "Server": {"vpn.example.com"}, "Protocol": {"L2TP"},
		"Authentication": {"MSChapv2"}, "Routes": {"10.0.0.0/8; 192.168.1.0/24"}, "SplitTunneling": {"1"}, "RememberCredential": {"1"}}
	if code := save(win); code != http.StatusBadRequest || !strings.Contains(owner.last, "PskSecret is needed.") {
		t.Fatalf("no key: %d", code)
	}
	edit(func(d *verify.StateDraft) error { return statements.AddSecret(d, "VpnPsk") })
	win.Set("PskSecret", "vpnpsk")
	if code := save(win); code != http.StatusOK {
		t.Fatalf("saved: %d %.3000s", code, owner.last)
	}
	path := "groups/office/scripts/50-vpn-windows-office-vpn.ps1"
	if got := file(path); !strings.Contains(got, "# wmanager-secrets: VpnPsk") || !strings.Contains(got, "$Protocol            = 'L2TP'") ||
		!strings.Contains(got, "$SplitTunneling      = $true") || !strings.Contains(got, "$Routes              = '10.0.0.0/8; 192.168.1.0/24'") {
		t.Fatalf("the copy:\n%s", got)
	}
	win.Set("Server", "vpn.example.com:443")
	win.Set("path", path)
	if code := save(win); code != http.StatusBadRequest || !strings.Contains(owner.last, "Server isn&#39;t valid") {
		t.Fatalf("a port: %d", code)
	}
	// IKEv2: no key (its secret taken off the line)
	win.Set("Server", "vpn.example.com")
	win.Set("Protocol", "IKEv2")
	win.Set("Authentication", "EAP")
	if code := save(win); code != http.StatusOK || len(library.SecretNames([]byte(file(path)))) != 0 || !strings.Contains(file(path), "$PskSecret           = ''") {
		t.Fatalf("IKEv2: %d\n%s", code, file(path))
	}

	// WireGuard: the group's computers, their keys from the inventory; the package added to the group's list
	a := strings.Repeat("a", 64)
	exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'PC-01')`, a, acme)
	owner.get(base + "/groups")
	owner.post(base+"/computer", url.Values{"seen": {seen()}, "computer": {a}, "listed": {"on"}, "groups": {"office"}})
	exec(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors) VALUES
		($1, $2, now(), now(), '{"wireguard": {"office": "eiK3k3OOUl24+cHR1wuXLZW+aZtRp19rV/vhpTGGuDo="}}', '{}', '{}')`, a, acme)
	owner.get(base + "/vpn?group=office&item=vpn-wireguard")
	if !strings.Contains(owner.last, "<code>PC-01</code>") || !strings.Contains(owner.last, "eiK3k3OOUl24&#43;cHR1wuXLZW&#43;aZtRp19rV/vhpTGGuDo=") ||
		!strings.Contains(owner.last, "take them from wmanager-sign wireguard &lt;company&gt;") {
		t.Fatalf("the computers: %.5000s", owner.last)
	}
	wg := url.Values{"item": {"vpn-wireguard"}, "Name": {"office"}, "PeerPublicKey": {"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="},
		"Endpoint": {"vpn.example.com:51820"}, "AllowedIPs": {"0.0.0.0/0"}, "Keepalive": {"25"},
		"addr_name": {"PC-01", "PC-GONE"}, "addr_value": {"10.8.0.2/32", ""}}
	if code := save(wg); code != http.StatusBadRequest || !strings.Contains(owner.last, "AllowedIPs isn&#39;t valid") {
		t.Fatalf("a /0: %d", code)
	}
	wg.Set("AllowedIPs", "10.8.0.0/24")
	crafted := maps.Clone(wg)
	crafted["addr_name"] = []string{"PC-01=10.8.0.99/32;X"}
	crafted["addr_value"] = []string{"10.8.0.5/32"}
	if code := save(crafted); code != http.StatusBadRequest || !strings.Contains(owner.last, "Addresses isn&#39;t valid") {
		t.Fatalf("a crafted computer's name: %d", code)
	}
	if code := save(wg); code != http.StatusOK {
		t.Fatalf("WireGuard: %d %.3000s", code, owner.last)
	}
	if got := file("groups/office/scripts/50-vpn-wireguard-office.ps1"); !strings.Contains(got, "$Addresses           = 'PC-01=10.8.0.2/32'") {
		t.Fatalf("WireGuard's copy:\n%s", got)
	}
	if got := file("groups/office/choco-reqs.txt"); !strings.Contains(got, "\nwireguard\n") && !strings.HasPrefix(got, "wireguard\n") {
		t.Fatalf("the package: %q", got)
	}

	// OpenVPN: its .ovpn from the group's folder; Mode user takes no login
	ovpn := []byte("client\nremote 203.0.113.10 1194\n")
	ho := sha256.Sum256(ovpn)
	edit(func(d *verify.StateDraft) error {
		return statements.SetFile(d, "office", "groups/office/office.ovpn", hex.EncodeToString(ho[:]), true)
	}, ovpn)
	ov := url.Values{"item": {"vpn-openvpn"}, "Name": {"office"}, "ConfigFile": {"other.ovpn"}, "Mode": {"user"}, "LoginUserSecret": {"VpnPsk"}}
	if code := save(ov); code != http.StatusBadRequest || !strings.Contains(owner.last, "ConfigFile: choose a file") {
		t.Fatalf("no such file: %d", code)
	}
	ov.Set("ConfigFile", "OFFICE.ovpn")
	if code := save(ov); code != http.StatusOK {
		t.Fatalf("OpenVPN: %d %.3000s", code, owner.last)
	}
	if got := file("groups/office/scripts/50-vpn-openvpn-office.ps1"); !strings.Contains(got, "$ConfigFile          = 'office.ovpn'") ||
		len(library.SecretNames([]byte(got))) != 0 {
		t.Fatalf("OpenVPN's copy:\n%s", got)
	}
	if got := file("groups/office/choco-reqs.txt"); !strings.Contains(got, "openvpn") || strings.Count(got, "wireguard") != 1 {
		t.Fatalf("the packages: %q", got)
	}

	// Edited, then removed with its file's name typed
	owner.get(base + "/vpn?group=office&path=" + url.QueryEscape(path))
	if !strings.Contains(owner.last, `name="Name" value="Office VPN"`) {
		t.Fatalf("edit: %.3000s", owner.last)
	}
	owner.get(base + "/vpn?group=office")
	if code, _ := owner.post(base+"/vpn/remove", url.Values{"seen": {seen()}, "group": {"office"}, "path": {path}, "confirm": {"50-vpn-windows-office-vpn.ps1"}}); code != http.StatusOK || draft().Files[path] != "" {
		t.Fatalf("removed: %d", code)
	}
}

// The items themselves, read and written by the form: as they are.
func TestVpnText(t *testing.T) {
	for _, it := range vpnItems {
		lib, ok := library.Find(it.Name)
		if !ok {
			t.Fatalf("no item %s", it.Name)
		}
		v, editable := vpnValues(it, lib.Text)
		if !editable || v["Name"] == "" {
			t.Fatalf("%s not read as it is: %v", it.Name, v)
		}
		for _, f := range it.Fields {
			if _, ok := v[f.Setting]; !ok {
				t.Fatalf("%s has no setting %s", it.Name, f.Setting)
			}
		}
	}
}

// The checks the computers would make: no /0 however written, a network's length as they take it, an address's row
// only for a computer's name, an .ovpn's content.
func TestVpnChecks(t *testing.T) {
	wg, _ := vpnItemOf("vpn-wireguard")
	base := map[string]string{"Name": "office", "PeerPublicKey": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "Endpoint": "v.example.com:51820",
		"Keepalive": "25", "Addresses": "PC-01=10.8.0.2/32", "AllowedIPs": "10.8.0.0/24"}
	for _, bad := range []string{"0.0.0.0/0;10.0.0.0/8", "0.0.0.0/0 10.0.0.0/8", "::/0;10.0.0.0/8", "0.0.0.0/00", "10.0.0.0/08"} {
		v := maps.Clone(base)
		v["AllowedIPs"] = bad
		if setting, key := checkVpn(wg, v, nil, nil); setting != "AllowedIPs" || key != "vpn.invalid" {
			t.Errorf("%q: %s %s", bad, setting, key)
		}
	}
	v := maps.Clone(base)
	v["AllowedIPs"] = "0.0.0.0/1, 128.0.0.0/1"
	if _, key := checkVpn(wg, v, nil, nil); key != "" {
		t.Fatalf("everything without a /0: %s", key)
	}
	v = maps.Clone(base)
	v["Addresses"] = "PC-02=10.8.0.99/32;X=10.8.0.5/32 x"
	if setting, _ := checkVpn(wg, v, nil, nil); setting != "Addresses" {
		t.Fatalf("a crafted name: %s", setting)
	}
	v = maps.Clone(base)
	v["PeerPublicKey"] = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dh=" // base64 wg doesn't take: bits past the key's
	if setting, _ := checkVpn(wg, v, nil, nil); setting != "PeerPublicKey" {
		t.Fatalf("a key not in canonical base64: %s", setting)
	}
	for _, c := range []struct {
		text, mode string
		login      bool
		want       string
	}{{"client\nremote v 1194\n", "auto", false, ""}, {"dev tun\n", "user", false, "vpn.ovpn.client"},
		{"client\nca ca.crt\n", "user", false, "vpn.ovpn.files"}, {"client\ntls-crypt [inline]\n", "user", false, ""},
		{"client\nauth-user-pass\n", "auto", false, "vpn.ovpn.login"}, {"client\nauth-user-pass\n", "auto", true, ""},
		{"client\nauth-user-pass\n", "user", false, ""}} {
		if key, _ := checkOvpn(c.text, c.mode, c.login); key != c.want {
			t.Errorf("%q %s: %s", c.text, c.mode, key)
		}
	}
}

// The security events in the panel (v1.2, requirement 29): the company's list, the newest first, by computer and kind,
// page by page; a person sees those of the computers they have the right "data" for, an administrator all (a removed
// computer's too); the computer's page shows its newest, and what wasn't kept or was lost.
func TestEventsPage(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	// Two computers in the signed state (a person's units are of it)
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	agents := []*fakeAgent{newAgent(t, e), newAgent(t, e)}
	tokOf, err := computers.CreateToken(ctx, e.panel.Store, me, acme, 24*time.Hour, 2, e.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	pcs := []string{}
	for i, pc := range agents {
		if code, _ := pc.enroll(tokOf, fmt.Sprintf("OFFICE-0%d", i+1), e.clock.now()); code != http.StatusOK {
			t.Fatalf("enrolling: %d", code)
		}
		pcs = append(pcs, pc.id)
	}
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: hex.EncodeToString(func() []byte { x := first.Hash(); return x[:] }()), Admins: 1, Serial: 1, Server: "https://wm.example.com",
		Release: strings.Repeat("ab", 32), Settings: verify.DefaultSettings(),
		Computers: []verify.Computer{{ID: pcs[0], Name: "OFFICE-01"}, {ID: pcs[1], Name: "OFFICE-02"}},
		Files:     map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if code, out := e.api("POST", "companies/"+acme+"/states", tok, map[string]any{"signed": st}); code != http.StatusOK {
		t.Fatalf("the state: %d %s", code, out)
	}
	gone := strings.Repeat("9", 64)
	at := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for i, ev := range []struct {
			pc, name, kind, log string
			id                  int
			fields              string
		}{
			{pcs[0], "OFFICE-01", "admins", "Security", 4732, `{"action":"added","member":"OFFICE-01\\anna","by":"OFFICE-01\\tester"}`},
			{pcs[0], "OFFICE-01", "signin_failed", "Security", 4625, `{"account":"(not an account)","logon_type":"3","address":"10.0.0.7","sub_status":"0xC0000064"}`},
			{pcs[1], "OFFICE-02", "usb", "Microsoft-Windows-Partition/Diagnostic", 1006, `{"maker":"Kingston","model":"DT","serial":"1234","size":"15502147584"}`},
			{gone, "OLD-PC", "service", "System", 7045, `{"name":"Evil","program":"C:\\evil.exe","account":"LocalSystem"}`},
			{pcs[0], "OFFICE-01", "signin_failed", "Security", 4625, `{"account":"OFFICE-01\\bob","logon_type":"2","status":"0xC0000234","sub_status":"0x0"}`},
			{pcs[1], "OFFICE-02", "usb", "Microsoft-Windows-Partition/Diagnostic", 1006, `{"maker":"","model":"Tiny","serial":"9","size":"32000000"}`},
		} {
			if _, err := tx.Exec(ctx, `INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
			                           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, acme, ev.pc, ev.name, ev.kind, at.Add(time.Duration(i)*time.Minute),
				ev.log, ev.id, i+1, ev.fields, e.panel.Auth.Now()); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO security_event_drops (company_id, computer_id, hour, kind, count) VALUES ($1, $2, $3, 'signin_failed', 40)`,
			acme, pcs[0], e.panel.Auth.Now().Truncate(time.Hour)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO security_event_gaps (company_id, computer_id, log, first, last, received_at)
		                        VALUES ($1, $2, 'Security', 100, 900, $4), ($1, $2, 'System', 51, $3, $4)`,
			acme, pcs[1], int64(1)<<40-1, e.panel.Auth.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}

	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, `href="/c/`+acme+`/events"`) {
		t.Fatalf("the company's page: %.3000s", owner.last)
	}
	owner.get("/c/" + acme + "/events")
	for _, want := range []string{
		"OFFICE-01\\anna added to the local Administrators (account OFFICE-01\\tester)",
		"Failed sign-in as (not an account), over the network, from 10.0.0.7: no such account",
		"A USB drive plugged in: Kingston DT, serial 1234, 15.5 GB",
		"Failed sign-in as OFFICE-01\\bob, at the computer: the account locked out", "A USB drive plugged in: Tiny, serial 9, 32 MB",
		"A new service Evil: C:\\evil.exe, as LocalSystem", "OLD-PC",
		"Failed sign-in: 40 (over the computer's limit an hour, or unreadable)",
		"records 100 to 900 of the log Security lost", "the log System was made anew: its records from 51 on",
	} {
		if !strings.Contains(html.UnescapeString(owner.last), want) {
			t.Fatalf("the list wants %q: %.6000s", want, owner.last)
		}
	}
	// The newest first; by kind; by computer
	if i, j := strings.Index(owner.last, "Evil"), strings.Index(owner.last, "Kingston"); i < 0 || j < 0 || i > j {
		t.Fatal("not the newest first")
	}
	owner.get("/c/" + acme + "/events?kind=usb")
	if !strings.Contains(owner.last, "Kingston") || strings.Contains(owner.last, "Evil") {
		t.Fatalf("by kind: %.4000s", owner.last)
	}
	owner.get("/c/" + acme + "/events?computer=" + pcs[0])
	if !strings.Contains(owner.last, "no such account") || strings.Contains(owner.last, "Kingston") {
		t.Fatalf("by computer: %.4000s", owner.last)
	}
	// The computer's page
	owner.get("/c/" + acme + "/computer/" + pcs[1])
	if !strings.Contains(owner.last, "Kingston DT") || strings.Contains(owner.last, "Evil") || !strings.Contains(owner.last, "records 100 to 900") ||
		!strings.Contains(owner.last, `/events?computer=`+pcs[1]) {
		t.Fatalf("the computer's page: %.6000s", owner.last)
	}

	// A person: none without rights; those of OFFICE-02 with the right "data" for it; another computer's not found
	if code, body := person.get("/c/" + acme + "/events"); code != http.StatusOK || strings.Contains(body, "Kingston") || strings.Contains(body, "Evil") ||
		!strings.Contains(body, "No events.") {
		t.Fatalf("a person without rights: %d %.4000s", code, body)
	}
	owner.get("/admin")
	personID := owner.idOf("person@example.com")
	owner.get("/c/" + acme + "/member/" + personID)
	if code, _ := owner.post("/c/"+acme+"/member/"+personID, url.Values{"rights": {"data"}, "computers": {pcs[1]}}); code != http.StatusOK {
		t.Fatalf("the person's rights: %d", code)
	}
	person.get("/c/" + acme + "/events")
	if !strings.Contains(person.last, "Kingston") || strings.Contains(person.last, "Evil") || strings.Contains(person.last, "anna") ||
		strings.Contains(person.last, "Failed sign-in: 40") {
		t.Fatalf("a person's list: %.4000s", person.last)
	}
	if code, _ := person.get("/c/" + acme + "/events?computer=" + pcs[0]); code != http.StatusNotFound {
		t.Fatalf("another computer's: %d", code)
	}
	// OFFICE-02 removed (the signed state keeps it until the next): the person sees its events no more; an
	// administrator does, under its name
	owner.get("/c/" + acme)
	if code, _ := owner.post("/c/"+acme+"/computer-remove", url.Values{"computer": {pcs[1]}}); code != http.StatusOK {
		t.Fatalf("removing: %d", code)
	}
	if _, body := person.get("/c/" + acme + "/events"); strings.Contains(body, "Kingston") || strings.Contains(body, "records 100 to 900") {
		t.Fatalf("a removed computer's, to a person: %.4000s", body)
	}
	if code, _ := person.get("/c/" + acme + "/events?computer=" + pcs[1]); code != http.StatusNotFound {
		t.Fatalf("a removed computer's chosen, by a person: %d", code)
	}
	if _, body := owner.get("/c/" + acme + "/events?kind=usb"); !strings.Contains(body, "Kingston") || !strings.Contains(body, "OFFICE-02") {
		t.Fatalf("a removed computer's, to an administrator: %.4000s", body)
	}

	// Page by page: EventsShown, then the older ones
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
		                        SELECT $1, $2, 'OFFICE-01', 'signin_failed', $3::timestamptz - n * interval '1 second', 'Security', 4625, 100 + n,
		                               '{"account":"bob","logon_type":"2"}', $3 FROM generate_series(1, $4) n`, acme, pcs[0], at, EventsShown+5)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/events?kind=signin_failed")
	i := strings.Index(owner.last, `/events?before=`)
	if strings.Count(owner.last, "Failed sign-in as") != EventsShown || i < 0 {
		t.Fatalf("the first page: %d", strings.Count(owner.last, "Failed sign-in as"))
	}
	next := html.UnescapeString(owner.last[i : i+strings.Index(owner.last[i:], `"`)])
	owner.get("/c/" + acme + next)
	if n := strings.Count(owner.last, "Failed sign-in as"); n != 7 || strings.Contains(owner.last, "Older events") {
		t.Fatalf("the next page: %d %.3000s", n, owner.last)
	}
	if code, _ := owner.get("/c/" + acme + "/events?before=yesterday&seq=1"); code != http.StatusBadRequest {
		t.Fatalf("a place not one: %d", code)
	}
}

// The compliance report in the panel (v1.2, requirement 14): each check's counts and each computer's results in
// words; an administrator sets the settings (checked, kept, the checks shown as set), a person can't; a person sees
// only the computers they may see the data of (none without rights).
func TestCompliancePage(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	pc := strings.Repeat("a", 64)
	now := e.panel.Auth.Now()
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'OFFICE-01', $3)`,
			pc, acme, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	g, err := inventory.Parse([]byte(`{"version":1,"inventory":{"system":{"build":"26100.7171","edition":"Professional"},` +
		`"security":{"tpm_present":true,"secure_boot":"unsupported","firewall":{"Domain":true,"Private":true,"Public":false}},` +
		`"defender":{"mode":"Normal","realtime":true},"local_admins":["OFFICE-01\\Administrator","OFFICE-01\\anna"]},` +
		`"now":{"defender":{"signature_age_days":1},"updates":{"waiting":{}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inventory.Take(ctx, e.panel.Store, computers.Computer{ID: pc, Company: acme, Name: "OFFICE-01"}, g, now, time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, `href="/c/`+acme+`/compliance">Compliance report</a>`) || strings.Contains(owner.last, "Security events ·") {
		t.Fatalf("the company's page: %.3000s", owner.last)
	}
	owner.get("/c/" + acme + "/compliance")
	for _, want := range []string{"OFFICE-01", "off: Public", "not supported", "Windows 11 24H2, updates ended 2026-10-13", "the allowed ones not set",
		"not reported", "Windows&#39; support table of " + compliance.Table.Checked, `action="/c/` + acme + `/compliance/settings"`} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the report wants %q: %.6000s", want, owner.last)
		}
	}
	// The settings: a bad one shown as typed; kept; the admins check then fails for anna
	if code, _ := owner.post("/c/"+acme+"/compliance/settings", url.Values{"checks": {"admins"}, "signature_days": {"0"}, "update_days": {"14"},
		"contact_days": {"7"}}); code != http.StatusBadRequest || !strings.Contains(owner.last, "Days within their ranges") {
		t.Fatalf("a bad setting: %d %.3000s", code, owner.last)
	}
	owner.get("/c/" + acme + "/compliance")
	if code, _ := owner.post("/c/"+acme+"/compliance/settings", url.Values{"checks": {"admins", "firewall"}, "signature_days": {"3"},
		"update_days": {"14"}, "contact_days": {"7"}, "admins": {"Administrator\r\n"}, "win10_esu": {"on"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "Saved.") || !strings.Contains(owner.last, "others: OFFICE-01\\anna") ||
		strings.Contains(owner.last, "Secure Boot</th>") || !strings.Contains(owner.last, `name="win10_esu" checked`) {
		t.Fatalf("kept: %d %.6000s", code, owner.last)
	}
	// A person: no settings, and no computer without rights
	if code, _ := person.post("/c/"+acme+"/compliance/settings", url.Values{"checks": {"tpm"}, "signature_days": {"3"}, "update_days": {"14"},
		"contact_days": {"7"}}); code != http.StatusForbidden {
		t.Fatalf("a person's settings: %d", code)
	}
	if code, body := person.get("/c/" + acme + "/compliance"); code != http.StatusOK || strings.Contains(body, "OFFICE-01") ||
		strings.Contains(body, "/compliance/settings") || !strings.Contains(body, "No computer.") {
		t.Fatalf("a person's report: %d %.4000s", code, body)
	}
	// The files: CSV and PDF, of the computers each may see
	if code, body := owner.get("/c/" + acme + "/compliance.csv"); code != http.StatusOK || !strings.Contains(body, "OFFICE-01,Local administrators,Failed,others: OFFICE-01\\anna") {
		t.Fatalf("the CSV: %d %.2000s", code, body)
	}
	if code, body := owner.get("/c/" + acme + "/compliance.pdf"); code != http.StatusOK || !strings.HasPrefix(body, "%PDF-") {
		t.Fatalf("the PDF: %d %.20q", code, body)
	}
	if code, body := person.get("/c/" + acme + "/compliance.csv"); code != http.StatusOK || strings.Contains(body, "OFFICE-01") {
		t.Fatalf("a person's CSV: %d %.2000s", code, body)
	}
	// The monthly reports kept: listed for an administrator, their files theirs only
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO compliance_reports (company_id, month, made_at, lang, pdf, csv, send_error)
		                        VALUES ($1, '2026-11-01', $2, 'en', '%PDF-kept', 'a,b', 'alerts.err.mail')`, acme, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/compliance")
	if !strings.Contains(owner.last, "/compliance/monthly/2026-11.pdf") || !strings.Contains(owner.last, "not sent: the server&#39;s e-mail didn&#39;t go") ||
		!strings.Contains(owner.last, `name="monthly"`) {
		t.Fatalf("the history: %.6000s", owner.last)
	}
	if code, body := owner.get("/c/" + acme + "/compliance/monthly/2026-11.pdf"); code != http.StatusOK || body != "%PDF-kept" {
		t.Fatalf("a kept PDF: %d %q", code, body)
	}
	for path, want := range map[string]int{"/compliance/monthly/2026-10.csv": http.StatusNotFound, "/compliance/monthly/x.pdf": http.StatusNotFound,
		"/compliance/monthly/2026-11.exe": http.StatusNotFound} {
		if code, _ := owner.get("/c/" + acme + path); code != want {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code, _ := person.get("/c/" + acme + "/compliance/monthly/2026-11.pdf"); code != http.StatusForbidden {
		t.Fatalf("a person's kept PDF: %d", code)
	}
	if _, body := person.get("/c/" + acme + "/compliance"); strings.Contains(body, "Monthly reports") || strings.Contains(body, "2026-11.pdf") {
		t.Fatal("a person sees the history")
	}
}
