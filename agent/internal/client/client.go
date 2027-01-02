// Package client is wmanager-agent's side of the server's agent API (docs/agent.md): the company a token enrolls in,
// the enrollment itself, the long poll and a state's files, each request signed with the computer's key. Nothing
// the server says is trusted: what the agent acts on is checked against the company's admin chain and the state's
// hashes (package agent).
package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/serveraddr"
	"github.com/lechup/wmanager/verify"
)

// MaxAnswer is the largest answer read: a company's whole admin chain, and a state.
const MaxAnswer = 32 << 20

// Signer is the computer's key: in the TPM on Windows (internal/tpmkey), in memory in tests.
type Signer interface {
	Public() *ecdsa.PublicKey
	// SignDigest signs a SHA-256 digest; the signature in ASN.1 form.
	SignDigest(digest []byte) ([]byte, error)
}

// How long a request may wait: for the answer to begin (a poll waits up to 50 seconds on the server), and between
// two parts of it once it has begun (a state of several MB comes slowly on a slow line, but comes). A server that
// takes a request and never answers, or stops in the middle (a peer stuck behind a proxy), mustn't hold the agent
// for ever.
var (
	AnswerTimeout = 80 * time.Second
	StallTimeout  = 60 * time.Second
)

// Client talks to one server as one computer.
type Client struct {
	Server string // https://host[:port], as serveraddr.Normalize writes it
	Key    Signer
	HTTP   *http.Client     // New makes it: Timeout, no redirect followed
	Now    func() time.Time // time.Now when nil
}

// New is a client of the server (its address normalized) with the computer's key. It follows no redirect: one
// would send the token, or a signed request, to another address (perhaps not https).
func New(server string, key Signer) (*Client, error) {
	s, err := serveraddr.Normalize(server)
	if err != nil {
		return nil, err
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = AnswerTimeout
	hc := &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{Server: s, Key: key, HTTP: hc}, nil
}

// Error is the server's refusal.
type Error struct {
	Status  int
	Message string // as the server said it: not trusted, shown clipped
	// ClockOff is how far the computer's clock is from the server's, when the server's answer says its time (its
	// Date header) and the two are more than a minute apart: a signed request is taken only within 5 minutes.
	ClockOff time.Duration
}

func (e *Error) Error() string {
	msg := e.Message
	if len(msg) > 200 {
		msg = msg[:200] + "..."
	}
	s := fmt.Sprintf("the server answered %d: %q", e.Status, msg)
	if e.ClockOff != 0 {
		// To the minute: the Date header says the server's time to the second only
		s += fmt.Sprintf(" (this computer's clock is %s off the server's)", e.ClockOff.Round(time.Minute))
	}
	return s
}

// Status is the HTTP status of a refusal, or 0.
func Status(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// SPKI is the computer's public key in its PKIX form, which its id is the hash of.
func (c *Client) SPKI() ([]byte, error) {
	return x509.MarshalPKIXPublicKey(c.Key.Public())
}

// ID is the computer's id: the SHA-256 of its public key, in hex.
func (c *Client) ID() (string, error) {
	spki, err := c.SPKI()
	if err != nil {
		return "", err
	}
	return agentproto.ID(spki), nil
}

// Company is what an enrollment token enrolls in, as the server says: checked only once its lists are checked
// against the fingerprint typed at the computer.
type Company struct {
	ID    string          `json:"company"`
	Name  string          `json:"name"`
	Lists []verify.Signed `json:"lists"`
}

// Company asks which company the token enrolls in, with its admin lists. The computer's public key goes with it: a
// used-up token answers only the computer it enrolled.
func (c *Client) Company(ctx context.Context, token string) (*Company, error) {
	spki, err := c.SPKI()
	if err != nil {
		return nil, err
	}
	var out Company
	if err := c.call(ctx, http.MethodPost, "company", struct {
		Token     string `json:"token"`
		PublicKey []byte `json:"public_key"`
	}{token, spki}, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Enrolled is the server's answer to an enrollment.
type Enrolled struct {
	Computer string `json:"computer"`
	Company  string `json:"company"`
}

// Enroll enrolls the computer with the token, under the name typed at it.
func (c *Client) Enroll(ctx context.Context, token, name string) (Enrolled, error) {
	spki, err := c.SPKI()
	if err != nil {
		return Enrolled{}, err
	}
	at := c.now().UTC().Format(agentproto.TimeFormat)
	th := agentproto.TokenHash(token)
	d := agentproto.EnrollDigest(c.Server, hex.EncodeToString(th[:]), agentproto.ID(spki), name, at)
	proof, err := c.Key.SignDigest(d[:])
	if err != nil {
		return Enrolled{}, fmt.Errorf("signing the enrollment: %w", err)
	}
	var out Enrolled
	err = c.call(ctx, http.MethodPost, "enroll", struct {
		Token     string `json:"token"`
		PublicKey []byte `json:"public_key"`
		Name      string `json:"name"`
		Time      string `json:"time"`
		Proof     []byte `json:"proof"`
	}{token, spki, name, at, proof}, false, &out)
	if err != nil {
		return Enrolled{}, err
	}
	if out.Computer != agentproto.ID(spki) {
		return Enrolled{}, fmt.Errorf("the server enrolled another computer (%.16s)", out.Computer)
	}
	return out, nil
}

// News is a poll's answer: the admin lists after those held and a newer state, unchecked.
type News struct {
	Lists []verify.Signed `json:"lists"`
	State *verify.Signed  `json:"state"`
	// SendHeld asks for the state the computer holds, which the server doesn't have (SendHeld).
	SendHeld bool `json:"send_held"`
	// Jobs are the signed jobs waiting for the computer after the one handed last (Poll's jobsAfter), unchecked.
	Jobs []Delivery `json:"jobs"`
	// Stops are the signed stops naming the computer after the one handed last (Poll's stopsAfter), unchecked.
	Stops []Delivery `json:"stops"`
	// Actions are the runs of actions approved in advance waiting for the computer (Poll's actionsAfter), unchecked.
	Actions []ActionDelivery `json:"actions"`
	// BitLockerHeld are the ids of the recovery keys the server holds of the computer (v1.2, requirement 27): nil
	// when the server didn't say (a server before v1.2, or not known), empty when it holds none.
	BitLockerHeld []string `json:"bitlocker_held"`
	// BIOSPassword is the id of the computer's own BIOS password the server holds ("" none; v1.4, part 33c-2): nil
	// when the server didn't say (a server before v1.4, not known, or a computer marked lost).
	BIOSPassword *string `json:"bios_password"`
	// Mark is the computer's newest lost or found mark, signed after the one held (v1.2, requirement 30), unchecked
	Mark *verify.Signed `json:"mark"`
	// Work is the networks' work picked for the computer, after the one handed last (v1.4)
	Work []agentproto.Work `json:"work"`
	Time time.Time         `json:"time"` // the server's, for logs only
}

// ActionDelivery is a run of an action approved in advance handed to the computer: its place in the order, its id,
// the action's name and its parameters, as the panel asked (the agent checks them against its verified state).
type ActionDelivery struct {
	Seq         int64             `json:"seq"`
	ID          string            `json:"id"`
	Action      string            `json:"action"`
	Params      map[string]string `json:"params"`
	RequestedAt time.Time         `json:"requested_at"`
}

// Delivery is a job handed to the computer: its place in the order the jobs came (what the next poll asks after),
// and the job, signed.
type Delivery struct {
	Seq    int64         `json:"seq"`
	Signed verify.Signed `json:"signed"`
}

// SendHeld gives the server the state the computer holds, signed, when it asked for it: checked there against the
// company's chain, it proves what the computer reports.
func (c *Client) SendHeld(ctx context.Context, s verify.Signed) error {
	var out struct{}
	return c.call(ctx, http.MethodPost, "held", s, true, &out)
}

// Poll waits for news, with the number of admin lists and the position of the state the computer holds (its admin
// list and serial), and of the one its verified copy has (for the panel): the server answers at once when it has
// something newer, else after up to 50 seconds with nothing.
// heldHash is the hash of the held state's statement ("" for none), which proves the report once the server has it.
// markAfter is the signing time of the newest lost or found mark the computer holds (zero: none; nil: marks not asked
// for, by an agent that doesn't act on them, which would otherwise get the same one at every poll).
// now is the signed networks the computer is in now, and its power (v1.4; nil: not told, which the server takes as
// in none); workAfter the networks' work handed last (v1.4; -1: an agent that does none, handed none).
func (c *Client) Poll(ctx context.Context, lists int, held verify.Position, heldHash string, applied verify.Position, jobsAfter, stopsAfter, actionsAfter int64,
	markAfter *time.Time, now *agentproto.Now, workAfter int64) (*News, error) {
	var out News
	path := "poll?lists=" + strconv.Itoa(lists) + "&admins=" + strconv.FormatInt(held.Admins, 10) + "&serial=" +
		strconv.FormatInt(held.Serial, 10) + "&applied_admins=" + strconv.FormatInt(applied.Admins, 10) +
		"&applied_serial=" + strconv.FormatInt(applied.Serial, 10) +
		"&level=" + strconv.Itoa(verify.StateLevel) + // the state's format it takes (verify.StateLevel)
		"&bitlocker" + // the recovery keys the server holds, which it gives again when one is missing (v1.2)
		"&bios" // the BIOS password the server holds, which it gives again when it differs (v1.4)
	if markAfter != nil { // the newest lost or found mark after the one held (v1.2)
		path += "&mark_after=" + markAfterOf(*markAfter)
	}
	if jobsAfter >= 0 { // an agent that runs jobs: those after the one handed last, and the stops
		path += "&jobs=" + strconv.FormatInt(jobsAfter, 10) + "&stops=" + strconv.FormatInt(stopsAfter, 10) +
			"&actions=" + strconv.FormatInt(actionsAfter, 10)
	}
	if heldHash != "" {
		path += "&held_hash=" + heldHash
	}
	if workAfter >= 0 { // the networks' work after the one handed last (v1.4)
		path += "&work=" + strconv.FormatInt(workAfter, 10)
	}
	if now != nil { // the signed networks it is in now (v1.4): ids and kinds only, nothing to escape
		path += "&networks=" + agentproto.NetworksParam(now.Networks)
		if len(now.Networks) > 0 && now.Mains {
			path += "&mains=1"
		} else if len(now.Networks) > 0 {
			path += "&mains=0"
		}
	}
	if err := c.call(ctx, http.MethodGet, path, nil, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SendEvents gives the server the computer's security events (v1.2, requirement 29), the counts it dropped over its
// limit by kind, and the stretches of its logs it lost: the counts the server kept and dropped.
// send is the send's id (32 lower-case hex), the same when the send is given again: the server counts it once.
func (c *Client) SendEvents(ctx context.Context, send string, evs []agentproto.SecurityEvent, dropped map[string]int, lost []agentproto.LostEvents) (int, map[string]int, error) {
	if evs == nil {
		evs = []agentproto.SecurityEvent{}
	}
	if dropped == nil {
		dropped = map[string]int{}
	}
	if lost == nil {
		lost = []agentproto.LostEvents{}
	}
	var out struct {
		Kept    int            `json:"kept"`
		Dropped map[string]int `json:"dropped"`
	}
	if err := c.call(ctx, http.MethodPost, "events", map[string]any{"send": send, "events": evs, "dropped": dropped, "lost": lost}, true, &out); err != nil {
		return 0, nil, err
	}
	return out.Kept, out.Dropped, nil
}

// SendActivity gives the server a day of the statistics of the computer's use (v1.5, part 44c-2): whether it kept it
// (false: it has the day as made later, or keeps none of it).
func (c *Client) SendActivity(ctx context.Context, send agentproto.ActivitySend) (bool, error) {
	var out struct {
		Kept bool `json:"kept"`
	}
	if err := c.call(ctx, http.MethodPost, "activity", send, true, &out); err != nil {
		return false, err
	}
	return out.Kept, nil
}

// SendMarkStep tells the server a step of the computer's acting on one of its marks (its statement's hash, hex; v1.2,
// requirement 30): shutdown, locking, locked, relocked, found, wiping, wipefallback or failed, with what it says.
func (c *Client) SendMarkStep(ctx context.Context, mark, step, detail string) error {
	b, err := json.Marshal(map[string]string{"mark": mark, "step": step, "detail": detail})
	if err != nil {
		return err
	}
	return c.post(ctx, "mark-step", b)
}

// GiveWork gives the server what came of a network's work handed to the computer (v1.4): what it found, or why it
// didn't do it.
func (c *Client) GiveWork(ctx context.Context, id string, res agentproto.WorkResult) error {
	var out struct{}
	return c.call(ctx, http.MethodPost, "work/"+id, res, true, &out)
}

// Health makes a request to the server's /healthz, unsigned (v1.4, part 38c: a network's link's measurement times
// it), from the computer's address given, on a connection of its own (Windows sends it through the adapter with that
// address); no address: as any request. Nil when the server answers that it is well.
func (c *Client) Health(ctx context.Context, local netip.Addr) error {
	if c.HTTP == nil {
		return errors.New("client: made without New")
	}
	hc := c.HTTP
	if t, ok := c.HTTP.Transport.(*http.Transport); ok && local.IsValid() {
		t = t.Clone()
		d := &net.Dialer{Timeout: 30 * time.Second, LocalAddr: &net.TCPAddr{IP: local.AsSlice()}}
		t.DialContext, t.DisableKeepAlives = d.DialContext, true
		defer t.CloseIdleConnections()
		hc = &http.Client{Transport: t, CheckRedirect: c.HTTP.CheckRedirect}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Server+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return c.refusal(resp, raw)
	}
	return nil
}

// SendOutages gives the server the stretches of time the computer couldn't reach it, in signed networks (v1.4, part
// 38c).
func (c *Client) SendOutages(ctx context.Context, outages []agentproto.Outage) error {
	b, err := json.Marshal(struct {
		Outages []agentproto.Outage `json:"outages"`
	}{outages})
	if err != nil {
		return err
	}
	return c.post(ctx, "outages", b)
}

// markAfterOf is a mark's signing time as the poll says it ("0" for none).
func markAfterOf(t time.Time) string {
	if t.IsZero() {
		return "0"
	}
	return url.QueryEscape(t.UTC().Format(time.RFC3339Nano))
}

// SendInventory gives the server the computer's daily inventory, as the payload writes it (lib\Inventory.ps1).
// Kept says whether the server kept it: not one given sooner than it takes them (once an hour), or the same again.
func (c *Client) SendInventory(ctx context.Context, report []byte) (kept bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, AnswerTimeout+StallTimeout)
	defer cancel()
	resp, err := c.send(ctx, http.MethodPost, "inventory", report, true, true)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return false, err
	}
	if resp.StatusCode != http.StatusOK {
		return false, c.refusal(resp, raw)
	}
	var out struct {
		Kept *bool `json:"kept"`
	}
	if json.Unmarshal(raw, &out) != nil || out.Kept == nil {
		return true, nil // a server that doesn't say: as before, taken
	}
	return *out.Kept, nil
}

// SignWireGuardKey is a WireGuard tunnel's public key signed with the computer's key at the time given, as the
// server and wmanager-sign check it (agentproto.WireGuardDigest).
func (c *Client) SignWireGuardKey(tunnel, key string, at time.Time) (agentproto.WireGuardKey, error) {
	id, err := c.ID()
	if err != nil {
		return agentproto.WireGuardKey{}, err
	}
	signedAt := at.UTC().Format(agentproto.WireGuardTimeFormat)
	d := agentproto.WireGuardDigest(id, tunnel, key, signedAt)
	sig, err := c.Key.SignDigest(d[:])
	if err != nil {
		return agentproto.WireGuardKey{}, fmt.Errorf("signing the WireGuard key: %w", err)
	}
	return agentproto.WireGuardKey{Tunnel: tunnel, Key: key, SignedAt: signedAt, Signature: sig}, nil
}

// SendWireGuardKeys gives the server the public keys of all the computer's WireGuard tunnels, signed (none: it has
// none now), in place of those given before.
func (c *Client) SendWireGuardKeys(ctx context.Context, keys []agentproto.WireGuardKey) error {
	if keys == nil {
		keys = []agentproto.WireGuardKey{}
	}
	b, err := json.Marshal(struct {
		Keys []agentproto.WireGuardKey `json:"keys"`
	}{keys})
	if err != nil {
		return err
	}
	return c.post(ctx, "wireguard", b)
}

// SignSealKey signs the computer's sealing key (its public key, PKIX DER) with the computer's key at the time (v1.5,
// part 45a-3; agentproto.SealKeyDigest).
func (c *Client) SignSealKey(key []byte, at time.Time) (agentproto.SealKey, error) {
	id, err := c.ID()
	if err != nil {
		return agentproto.SealKey{}, err
	}
	k := agentproto.SealKey{Key: base64.StdEncoding.EncodeToString(key), SignedAt: at.UTC().Format(agentproto.WireGuardTimeFormat)}
	d := agentproto.SealKeyDigest(id, k.Key, k.SignedAt)
	if k.Signature, err = c.Key.SignDigest(d[:]); err != nil {
		return agentproto.SealKey{}, fmt.Errorf("signing the sealing key: %w", err)
	}
	return k, nil
}

// SendSealKey gives the server the computer's sealing key, signed, in place of the one given before.
func (c *Client) SendSealKey(ctx context.Context, k agentproto.SealKey) error {
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return c.post(ctx, "seal-key", b)
}

// SealKeys are the sealing keys the server has of those computers of the company, unchecked: the server's word,
// which seal.CheckKey checks against the ids the verified state names.
func (c *Client) SealKeys(ctx context.Context, computers []string) ([]agentproto.SignedSealKey, error) {
	var out struct {
		Keys []agentproto.SignedSealKey `json:"keys"`
	}
	if err := c.call(ctx, http.MethodPost, "seal-keys", struct {
		Computers []string `json:"computers"`
	}{computers}, true, &out); err != nil {
		return nil, err
	}
	return out.Keys, nil
}

// SendBitLockerKeys gives the server the recovery passwords of the computer's fixed drives (v1.2, requirement 27), all
// of them, in place of those it gave before, with the drives whose keys couldn't be read (theirs kept) and when they
// were read (the server takes no set read before the one it took last), and answers the ids the server then holds.
// Never logged.
func (c *Client) SendBitLockerKeys(ctx context.Context, keys []agentproto.BitLockerKey, unread []string, readAt time.Time) ([]string, error) {
	if keys == nil {
		keys = []agentproto.BitLockerKey{}
	}
	if unread == nil {
		unread = []string{}
	}
	var out struct {
		Held []string `json:"held"`
	}
	if err := c.call(ctx, http.MethodPost, "bitlocker-keys", struct {
		Keys   []agentproto.BitLockerKey `json:"keys"`
		Unread []string                  `json:"unread"`
		ReadAt time.Time                 `json:"read_at"`
	}{keys, unread, readAt.UTC()}, true, &out); err != nil {
		return nil, err
	}
	if out.Held == nil {
		out.Held = []string{}
	}
	return out.Held, nil
}

// SendBIOSPassword gives the server the computer's own BIOS password (v1.4, part 33c-2): a new one before it is set,
// the one the BIOS took, or asks for the server's; the answer says the ids the server holds, and gives the server's
// when it asked or the agent's current one is older. Neither the body nor the answer is ever logged.
func (c *Client) SendBIOSPassword(ctx context.Context, in agentproto.BIOSPasswordSend) (agentproto.BIOSPasswordAnswer, error) {
	var out agentproto.BIOSPasswordAnswer
	err := c.call(ctx, http.MethodPost, "bios-password", in, true, &out)
	return out, err
}

// SendBIOSUpdate gives the server the BIOS update's state (v1.4, part 33d-3c-2): where the job bios-update's mark
// stands, the BIOS fetched or installed, the agent's last outcome.
func (c *Client) SendBIOSUpdate(ctx context.Context, s agentproto.BIOSUpdateState) error {
	var out struct{}
	return c.call(ctx, http.MethodPost, "bios-update", s, true, &out)
}

// SendLogs gives the server a batch of the payload's lines, in Loki's push format as the payload writes it: the
// server passes it to the company's tenant in Loki, the host and computer labels its own.
func (c *Client) SendLogs(ctx context.Context, batch []byte) error {
	return c.post(ctx, "logs", batch)
}

// post gives the server a JSON body, signed, and takes its answer of nothing.
func (c *Client) post(ctx context.Context, path string, body []byte) error {
	ctx, cancel := context.WithTimeout(ctx, AnswerTimeout+StallTimeout)
	defer cancel()
	resp, err := c.send(ctx, http.MethodPost, path, body, true, true)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return c.refusal(resp, raw)
	}
	return nil
}

// Secret is a secret's value as the server gives it, unchecked: the agent checks it against the hash of the state it
// holds (verify.SecretHash).
type Secret struct {
	Name  string `json:"name"`
	Salt  []byte `json:"salt"`
	Value []byte `json:"value"`
}

// Secrets are the values of the secrets the computer's scripts declare in the company's newest state, unchecked.
func (c *Client) Secrets(ctx context.Context) ([]Secret, error) {
	var out struct {
		Secrets []Secret `json:"secrets"`
	}
	if err := c.call(ctx, http.MethodGet, "secrets", nil, true, &out); err != nil {
		return nil, err
	}
	return out.Secrets, nil
}

// JobSecrets are the values of the secrets a job of the computer's names, unchecked.
func (c *Client) JobSecrets(ctx context.Context, job string) ([]Secret, error) {
	var out struct {
		Secrets []Secret `json:"secrets"`
	}
	if err := c.call(ctx, http.MethodGet, "secrets?job="+url.QueryEscape(job), nil, true, &out); err != nil {
		return nil, err
	}
	return out.Secrets, nil
}

// WorkSecrets are the values of the secrets a network's work handed to the computer names (a monitoring's SNMP
// credentials, v1.4 part 38b), unchecked.
func (c *Client) WorkSecrets(ctx context.Context, work string) ([]Secret, error) {
	var out struct {
		Secrets []Secret `json:"secrets"`
	}
	if err := c.call(ctx, http.MethodGet, "secrets?work="+url.QueryEscape(work), nil, true, &out); err != nil {
		return nil, err
	}
	return out.Secrets, nil
}

// RunEnd is how a run of a job ended, as the computer tells the server.
type RunEnd struct {
	Status   string `json:"status"` // done, failed or refused
	ExitCode *int   `json:"exit_code,omitempty"`
	TookMs   int64  `json:"took_ms"`
	Reason   string `json:"reason,omitempty"`
}

// StartRun tells the server the computer starts running a job: Status 409 when the server doesn't have it waiting
// (expired there, or not this computer's).
func (c *Client) StartRun(ctx context.Context, job string) error { return c.StartRunOf(ctx, Jobs, job) }

// The kinds of runs a computer tells of: a signed job's, or an action's approved in advance.
const (
	Jobs    = "jobs"
	Actions = "actions"
)

// StartRunOf tells the server the computer starts a run of the kind.
func (c *Client) StartRunOf(ctx context.Context, kind, id string) error {
	return c.post(ctx, kind+"/"+url.PathEscape(id)+"/start", []byte("{}"))
}

// RunOutput gives the server output of a job's run (at most 64 KB at once).
func (c *Client) RunOutput(ctx context.Context, job, text string) error {
	return c.RunOutputOf(ctx, Jobs, job, text)
}

// RunOutputOf gives the server output of a run of the kind.
func (c *Client) RunOutputOf(ctx context.Context, kind, id, text string) error {
	ctx, cancel := context.WithTimeout(ctx, AnswerTimeout+StallTimeout)
	defer cancel()
	resp, err := c.send(ctx, http.MethodPost, kind+"/"+url.PathEscape(id)+"/output", []byte(text), false, true)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return c.refusal(resp, raw)
	}
	return nil
}

// FilePart is how much of an action's file one call gives (the server takes up to 4 MB): small enough for a slow link
// within a call's time.
const FilePart = 1 << 20

// PutFilePart gives the server part n of the file a run of an action left (the diagnostics bundle), while it runs.
func (c *Client) PutFilePart(ctx context.Context, id string, n int, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, AnswerTimeout+StallTimeout)
	defer cancel()
	resp, err := c.send(ctx, http.MethodPost, Actions+"/"+url.PathEscape(id)+"/file?part="+strconv.Itoa(n), data, false, true)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return c.refusal(resp, raw)
	}
	return nil
}

// EndFile tells the server the file's size and SHA-256 (hex), which it checks against the parts given.
func (c *Client) EndFile(ctx context.Context, id string, size int64, sha256 string) error {
	var out struct{}
	return c.call(ctx, http.MethodPost, Actions+"/"+url.PathEscape(id)+"/file/end",
		struct {
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		}{size, sha256}, true, &out)
}

// EndRun tells the server how a run of a job ended.
func (c *Client) EndRun(ctx context.Context, job string, e RunEnd) error {
	return c.EndRunOf(ctx, Jobs, job, e)
}

// EndRunOf tells the server how a run of the kind ended.
func (c *Client) EndRunOf(ctx context.Context, kind, id string, e RunEnd) error {
	var out struct{}
	return c.call(ctx, http.MethodPost, kind+"/"+url.PathEscape(id)+"/end", e, true, &out)
}

// call sends a request (signed when sign is set) and reads its JSON answer into out.
func (c *Client) call(ctx context.Context, method, path string, in any, sign bool, out any) error {
	var body []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = b
	}
	// The answer is ended when it stops coming for StallTimeout
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stall := time.AfterFunc(AnswerTimeout+StallTimeout, cancel)
	defer stall.Stop()
	resp, err := c.send(ctx, method, path, body, in != nil, sign)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	stall.Reset(StallTimeout)
	raw, err := io.ReadAll(io.LimitReader(&progress{r: resp.Body, stall: stall}, MaxAnswer+1))
	if err != nil {
		return err
	}
	if len(raw) > MaxAnswer {
		return errors.New("the server's answer is too large")
	}
	if resp.StatusCode != http.StatusOK {
		return c.refusal(resp, raw)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("the server's answer is not what this call gives: %w", err)
	}
	return nil
}

// send sends a request (signed when sign is set) and returns the answer, its body still to read.
func (c *Client) send(ctx context.Context, method, path string, body []byte, isJSON, sign bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.Server+agentproto.Prefix+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if isJSON {
		req.Header.Set("Content-Type", "application/json")
	}
	if sign {
		id, err := c.ID()
		if err != nil {
			return nil, err
		}
		at := c.now().UTC().Format(agentproto.TimeFormat)
		d := agentproto.RequestDigest(c.Server, method, req.URL.RequestURI(), at, body)
		sig, err := c.Key.SignDigest(d[:])
		if err != nil {
			return nil, fmt.Errorf("signing the request: %w", err)
		}
		req.Header.Set("Authorization", agentproto.Authorization(id, at, sig))
	}
	if c.HTTP == nil {
		return nil, errors.New("client: made without New")
	}
	return c.HTTP.Do(req)
}

// refusal is the server's answer that isn't 200, as an Error.
func (c *Client) refusal(resp *http.Response, raw []byte) error {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &e) != nil || e.Error == "" {
		e.Error = http.StatusText(resp.StatusCode)
	}
	ce := &Error{Status: resp.StatusCode, Message: e.Error}
	if t, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		if off := c.now().Sub(t); off.Abs() > time.Minute {
			ce.ClockOff = off
		}
	}
	return ce
}

// MaxFile is the largest file fetched: as large as one added with wmanager-sign add-file.
const MaxFile = 4 << 30

// ErrFileHash is a file whose content isn't its hash: the server, or something on the way, changed it.
var ErrFileHash = errors.New("the file the server sent doesn't match its hash")

// MinPace is the least a file comes at, on average, after its first minutes: a server dribbling it out byte by byte
// doesn't hold the agent for days.
const MinPace = 64 << 10 // a second

// File fetches a file of the company's state by its SHA-256 (in hex) into w, and checks it is that file: what was
// written is the file only when it returns nil. It comes for as long as it keeps coming (StallTimeout at most
// between two parts, MinPace on average after 10 minutes), its size said before it comes, up to MaxFile.
func (c *Client) File(ctx context.Context, hash string, w io.Writer) (int64, error) {
	return c.FileUpTo(ctx, hash, MaxFile, w)
}

// ErrFileTooLarge is a file larger than what is fetched for its use.
var ErrFileTooLarge = errors.New("the server's file is too large")

// FileUpTo is File for a file of at most max bytes (a job's script, kept in memory): one the server says is larger
// is refused before any of it is read (ErrFileTooLarge, its size named), one that comes larger cut there.
func (c *Client) FileUpTo(ctx context.Context, hash string, max int64, w io.Writer) (int64, error) {
	max = min(max, MaxFile)
	want, err := hex.DecodeString(hash)
	if err != nil || len(want) != sha256.Size || hex.EncodeToString(want) != hash {
		return 0, fmt.Errorf("not a file's hash: %.70q", hash)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stall := time.AfterFunc(AnswerTimeout+StallTimeout, cancel)
	defer stall.Stop()
	resp, err := c.send(ctx, http.MethodGet, "files/"+hash, nil, false, true)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	stall.Reset(StallTimeout)
	body := &progress{r: resp.Body, stall: stall}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(body, 16<<10))
		return 0, c.refusal(resp, raw)
	}
	if resp.ContentLength < 0 {
		return 0, errors.New("the server's file has no size")
	}
	if resp.ContentLength > max {
		return 0, fmt.Errorf("%w: %d bytes, larger than %d", ErrFileTooLarge, resp.ContentLength, max)
	}
	all := time.AfterFunc(10*time.Minute+time.Duration(resp.ContentLength/MinPace)*time.Second, cancel)
	defer all.Stop()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(body, max+1))
	switch {
	case err != nil:
		return n, err
	case n > max:
		return n, ErrFileTooLarge
	case !bytes.Equal(h.Sum(nil), want):
		return n, ErrFileHash
	}
	return n, nil
}

// progress reads an answer, putting its stall timer off each time a part comes.
type progress struct {
	r     io.Reader
	stall *time.Timer
}

func (p *progress) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.stall.Reset(StallTimeout)
	}
	return n, err
}

// MaxRelease is the largest file of a release fetched (the payload's ZIP, the agent).
const MaxRelease = 64 << 20

// ReleaseFile fetches a file of a release the server keeps (stage 6c) into w, as it comes (as File, StallTimeout at
// most between two parts), up to max bytes. Nothing is checked here: the agent checks it against its signed state.
func (c *Client) ReleaseFile(ctx context.Context, tag, name string, max int64, w io.Writer) (int64, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stall := time.AfterFunc(AnswerTimeout+StallTimeout, cancel)
	defer stall.Stop()
	resp, err := c.send(ctx, http.MethodGet, "releases/"+url.PathEscape(tag)+"/"+url.PathEscape(name), nil, false, true)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	stall.Reset(StallTimeout)
	body := &progress{r: resp.Body, stall: stall}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(body, 16<<10))
		return 0, c.refusal(resp, raw)
	}
	if resp.ContentLength < 0 || resp.ContentLength > max {
		return 0, fmt.Errorf("the release's file has no size, or is larger than %d bytes", max)
	}
	n, err := io.Copy(w, io.LimitReader(body, max+1))
	if err == nil && n > max {
		err = errors.New("the release's file is too large")
	}
	return n, err
}
