// Package api is wmanager-sign's side of the server's sign API (/api/sign/v1/). Nothing the server says is
// trusted: chains are checked against the fingerprint wmanager-sign keeps, and messages are shown with show.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/lechup/wmanager/internal/serveraddr"
	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/verify"
)

// Prefix is where the API lives on the server.
const Prefix = "/api/sign/v1/"

// MaxAnswer is the largest answer read: a long chain of admin lists.
const MaxAnswer = 64 << 20

// Client talks to one server.
type Client struct {
	Server string // https://host[:port]
	Token  string
	HTTP   *http.Client
	// Upload is for add-file's uploads, which may last long (HTTP when nil).
	Upload *http.Client
}

// Error is the server's refusal.
type Error struct {
	Status  int
	Message string // as the server said it; show it with show.Clip
}

func (e *Error) Error() string {
	return fmt.Sprintf("the server answered %d: %s", e.Status, show.Clip(e.Message, 200))
}

// Status is the HTTP status of a refusal, or 0.
func Status(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// ErrBadServer refuses an address that isn't https://host[:port].
var ErrBadServer = serveraddr.ErrBad

// Normalize is the server's address as wmanager-sign keeps it and key proofs name it (serveraddr.Normalize).
func Normalize(raw string) (string, error) { return serveraddr.Normalize(raw) }

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Server+Prefix+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.send(req, out)
}

// send sends a request with the token, and reads its JSON answer into out.
func (c *Client) send(req *http.Request, out any) error {
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer+1))
	if err != nil {
		return err
	}
	if len(raw) > MaxAnswer {
		return errors.New("the server's answer is too large")
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) != nil || e.Error == "" {
			e.Error = http.StatusText(resp.StatusCode)
		}
		return &Error{Status: resp.StatusCode, Message: e.Error}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("the server's answer is not what this call gives: %w", err)
	}
	return nil
}

// Login is a code exchanged for a token.
type Login struct {
	Token   string    `json:"token"`
	Account string    `json:"account"`
	Expires time.Time `json:"expires"`
}

// Login exchanges a code from the panel for a token.
func (c *Client) Login(ctx context.Context, code string) (Login, error) {
	var l Login
	err := c.do(ctx, http.MethodPost, "login", map[string]string{"code": code}, &l)
	if err == nil && (l.Token == "" || l.Account == "") {
		err = errors.New("the server gave no token")
	}
	return l, err
}

// Time is the server's clock.
func (c *Client) Time(ctx context.Context) (time.Time, error) {
	var t struct {
		Now time.Time `json:"now"`
	}
	err := c.do(ctx, http.MethodGet, "time", nil, &t)
	return t.Now, err
}

// Company is a company as the server lists it. The fingerprint is the server's word only.
type Company struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	Fingerprint string `json:"fingerprint"`
	// ClosedAt: the server says its owner closed it (v1.3, requirement 26c), deleted after DeletedAfter unless opened
	// again; SSORequired: it requires a sign-in through its SSO, the token's code not from such a session. Either:
	// nothing is signed for it
	ClosedAt     time.Time `json:"closed_at,omitzero"`
	DeletedAfter time.Time `json:"deleted_after,omitzero"`
	SSORequired  bool      `json:"sso_required,omitzero"`
}

// Me is the account and its companies.
type Me struct {
	Account   string    `json:"account"`
	Companies []Company `json:"companies"`
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Me is who the token is for. A company id that isn't one refuses the whole answer.
func (c *Client) Me(ctx context.Context) (Me, error) {
	var m Me
	if err := c.do(ctx, http.MethodGet, "me", nil, &m); err != nil {
		return m, err
	}
	for _, co := range m.Companies {
		if !uuidRe.MatchString(co.ID) {
			return Me{}, fmt.Errorf("the server lists a company with an id that isn't one (%s)", show.Clip(co.ID, 40))
		}
	}
	return m, nil
}

func companyPath(id, rest string) string { return "companies/" + url.PathEscape(id) + "/" + rest }

// Chain is a company's chain as the server holds it.
func (c *Client) Chain(ctx context.Context, company string) ([]verify.Signed, error) {
	var ch struct {
		Lists []verify.Signed `json:"lists"`
	}
	err := c.do(ctx, http.MethodGet, companyPath(company, "chain"), nil, &ch)
	return ch.Lists, err
}

// Append gives the server the company's next admin list.
func (c *Client) Append(ctx context.Context, company string, next verify.Signed) error {
	return c.do(ctx, http.MethodPost, companyPath(company, "chain"), next, nil)
}

// Key is a signing key a member of the company registered. The e-mail is the server's word only.
type Key struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	COSE  []byte `json:"cose"`
}

// CompanyKeys is the keys the company's members registered.
func (c *Client) CompanyKeys(ctx context.Context, company string) ([]Key, error) {
	var ks struct {
		Keys []Key `json:"keys"`
	}
	err := c.do(ctx, http.MethodGet, companyPath(company, "keys"), nil, &ks)
	return ks.Keys, err
}

// RegisterKey registers a new signing key with its proof.
func (c *Client) RegisterKey(ctx context.Context, cose []byte, proof verify.Signed) (string, error) {
	var r struct {
		ID string `json:"id"`
	}
	err := c.do(ctx, http.MethodPost, "keys", map[string]any{"cose": cose, "proof": proof}, &r)
	return r.ID, err
}

// Draft is a change made in the panel, waiting to be signed. Nothing in it is taken without being shown.
type Draft struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Body      []byte    `json:"body"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	Batch     string    `json:"batch"` // the drafts made together by one action of the panel; "" for one alone
}

// Drafts is the company's drafts waiting to be signed.
func (c *Client) Drafts(ctx context.Context, company string) ([]Draft, error) {
	var ds struct {
		Drafts []Draft `json:"drafts"`
	}
	err := c.do(ctx, http.MethodGet, companyPath(company, "drafts"), nil, &ds)
	return ds.Drafts, err
}

// ErrFileHash is a file the server gave that doesn't match the hash asked for.
var ErrFileHash = errors.New("the server gave a file that doesn't match its hash")

// File is a file of the company by its SHA-256, checked against it.
func (c *Client) File(ctx context.Context, company string, hash [32]byte) ([]byte, error) {
	var f struct {
		Content []byte `json:"content"`
	}
	if err := c.do(ctx, http.MethodGet, companyPath(company, "files/"+hex.EncodeToString(hash[:])), nil, &f); err != nil {
		return nil, err
	}
	if sha256.Sum256(f.Content) != hash {
		return nil, ErrFileHash
	}
	return f.Content, nil
}

// State is the company's newest signed state as the server has it (nil for none), and the highest serial its
// computers report. Both are the server's word: wmanager-sign checks the state, and bounds the serial.
func (c *Client) State(ctx context.Context, company string) (*verify.Signed, int64, error) {
	var st struct {
		State    *verify.Signed `json:"state"`
		Reported int64          `json:"reported"`
	}
	err := c.do(ctx, http.MethodGet, companyPath(company, "state"), nil, &st)
	return st.State, st.Reported, err
}

// Secret is a secret's value typed in wmanager-sign, with its salt.
type Secret struct {
	Name  string `json:"name"`
	Salt  []byte `json:"salt"`
	Value []byte `json:"value"`
}

// SubmitState gives the server a signed state, the draft it was signed from (or ""), and the secrets' values
// typed for it.
func (c *Client) SubmitState(ctx context.Context, company string, signed verify.Signed, draft string, secrets []Secret) (int64, error) {
	var r struct {
		Serial int64 `json:"serial"`
	}
	err := c.do(ctx, http.MethodPost, companyPath(company, "states"),
		map[string]any{"signed": signed, "draft": draft, "secrets": secrets}, &r)
	return r.Serial, err
}

// Draft is one waiting draft, whole.
func (c *Client) Draft(ctx context.Context, company, id string) (Draft, error) {
	var d Draft
	err := c.do(ctx, http.MethodGet, companyPath(company, "drafts/"+url.PathEscape(id)), nil, &d)
	return d, err
}

// SecretHash is a secret's value the server says it has, by its name and hash.
type SecretHash struct {
	Name string `json:"name"`
	Hash string `json:"hash"`
}

// SecretHashes is which secrets' values the server says it has. A lie only makes the server refuse a state.
func (c *Client) SecretHashes(ctx context.Context, company string) ([]SecretHash, error) {
	var r struct {
		Secrets []SecretHash `json:"secrets"`
	}
	err := c.do(ctx, http.MethodGet, companyPath(company, "secrets"), nil, &r)
	return r.Secrets, err
}

// SubmitJob gives the server a signed job, with the draft it was signed from (or "").
func (c *Client) SubmitJob(ctx context.Context, company string, signed verify.Signed, draft string) error {
	return c.do(ctx, http.MethodPost, companyPath(company, "jobs"), map[string]any{"signed": signed, "draft": draft}, nil)
}

// SubmitStop gives the server a signed stop, with the draft it was signed from (or "").
func (c *Client) SubmitStop(ctx context.Context, company string, signed verify.Signed, draft string) error {
	return c.do(ctx, http.MethodPost, companyPath(company, "stops"), map[string]any{"signed": signed, "draft": draft}, nil)
}

// SubmitMark gives the server a signed lost or found mark, with the draft it was signed from (or "").
func (c *Client) SubmitMark(ctx context.Context, company string, signed verify.Signed, draft string) error {
	return c.do(ctx, http.MethodPost, companyPath(company, "marks"), map[string]any{"signed": signed, "draft": draft}, nil)
}

// Marks are the company's computers' lost and found marks, as the server has them (unchecked).
func (c *Client) Marks(ctx context.Context, company string) ([]verify.Signed, error) {
	var ms struct {
		Marks []verify.Signed `json:"marks"`
	}
	err := c.do(ctx, http.MethodGet, companyPath(company, "marks"), nil, &ms)
	return ms.Marks, err
}

// Jobs is the company's newest signed jobs, as the server has them.
func (c *Client) Jobs(ctx context.Context, company string) ([]verify.Signed, error) {
	var js struct {
		Jobs []verify.Signed `json:"jobs"`
	}
	err := c.do(ctx, http.MethodGet, companyPath(company, "jobs"), nil, &js)
	return js.Jobs, err
}

// AuditAnchor is the last entry cut off the start of a company's audit log (v1.3, 26b), as the server says: its
// number and hash, which the first entry after it links to.
type AuditAnchor struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"` // hex
}

// AuditAfter is the company's audit entries after seq, as the server stores them, and its anchor when the log was
// cut (nil otherwise): wmanager-sign links them itself.
func (c *Client) AuditAfter(ctx context.Context, company string, seq int64) (*AuditAnchor, [][]byte, error) {
	var a struct {
		Anchor  *AuditAnchor `json:"anchor"`
		Entries [][]byte     `json:"entries"`
	}
	err := c.do(ctx, http.MethodGet, companyPath(company, "audit")+"?after="+strconv.FormatInt(seq, 10), nil, &a)
	return a.Anchor, a.Entries, err
}

// WireGuardKey is a computer's WireGuard tunnel's public key as the server passes it on: the computer's id and public
// key (SPKI, DER), and its signature of the key and the time it signed it. All of it is the server's word until
// checked against a signed state.
type WireGuardKey struct {
	Computer    string    `json:"computer"`
	ComputerKey []byte    `json:"computer_key"`
	Tunnel      string    `json:"tunnel"`
	Key         string    `json:"key"`
	SignedAt    string    `json:"signed_at"`
	Signature   []byte    `json:"signature"`
	GivenAt     time.Time `json:"given_at"`
}

// WireGuardKeys are the public keys of the company's computers' WireGuard tunnels, each as its computer signed it.
func (c *Client) WireGuardKeys(ctx context.Context, company string) ([]WireGuardKey, error) {
	var r struct {
		Keys []WireGuardKey `json:"keys"`
	}
	err := c.do(ctx, http.MethodGet, companyPath(company, "wireguard"), nil, &r)
	return r.Keys, err
}

// Job is a signed job of the company by its id, as the server has it: its signature is checked before it is used.
func (c *Client) Job(ctx context.Context, company, id string) (verify.Signed, error) {
	var j verify.Signed
	err := c.do(ctx, http.MethodGet, companyPath(company, "jobs/"+url.PathEscape(id)), nil, &j)
	return j, err
}

// UploadFile gives the server a file added with add-file, read from r (size bytes), under its SHA-256, which the
// server checks.
func (c *Client) UploadFile(ctx context.Context, company string, hash [32]byte, r io.Reader, size int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.Server+Prefix+companyPath(company, "files/"+hex.EncodeToString(hash[:])), r)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	up := *c
	if c.Upload != nil {
		up.HTTP = c.Upload
	}
	return up.send(req, nil)
}
