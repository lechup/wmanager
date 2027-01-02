// Package agent is what wmanager-agent does with its server: enroll the computer once its company's admin chain
// checks against the fingerprint typed at it, then wait for news and keep only what checks against that chain (the
// admin lists that extend it, a state newer than the one held, naming this server). Nothing the server says is
// trusted (docs/agent.md, docs/architecture.md: "What a hacked server can and can't do").
//
// Its data is in one folder (on Windows, C:\ProgramData\wmanager\state\agent, SYSTEM's only): identity.json (the
// server, the computer, its company) and held.json (the checked admin lists and state). The computer's key is not
// there: it is in the TPM.
package agent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/agent/internal/firmware"
	"github.com/lechup/wmanager/agent/internal/snmp"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/verify"
)

// Identity is what the computer is to its server.
type Identity struct {
	Server        string    `json:"server"`         // https://host[:port]
	Computer      string    `json:"computer"`       // its id: the SHA-256 of its public key, in hex
	Name          string    `json:"name"`           // as typed when it enrolled; a signed state names it for good
	Company       string    `json:"company"`        // the company's id in its chain: the hash of its first admin list
	ServerCompany string    `json:"server_company"` // the server's id of the company
	EnrolledAt    time.Time `json:"enrolled_at"`
	// KeyStore is where the computer's key is (on Windows, the TPM's provider; the software one only for an identity
	// made before a TPM was needed, or by the tests).
	KeyStore string `json:"key_store,omitempty"`
}

// Held is what the agent holds of its company, every part checked.
type Held struct {
	Lists []verify.Signed `json:"lists"`           // the admin chain, from the first list
	State *verify.Signed  `json:"state,omitempty"` // the newest state
	// Admins and Serial are the held state's position (the admin list it is signed under, its serial): a state is
	// taken only after it, and only under the newest list. The state is checked again under the list it names when
	// the agent starts: a later list may drop the key that signed it, and the state stays what the computer holds
	// until one signed under the newest list comes.
	Admins int64 `json:"admins,omitzero"`
	Serial int64 `json:"serial"`
	// Checked is when news was last checked and taken.
	Checked time.Time `json:"checked,omitzero"`
}

// File names in the agent's folder.
const (
	IdentityFile = "identity.json"
	HeldFile     = "held.json"
)

// Errors.
var (
	ErrEnrolled    = errors.New("this computer is enrolled already")
	ErrNotEnrolled = errors.New("this computer is not enrolled")
	ErrCompany     = errors.New("the server enrolled the computer in another company than the token's")
	// ErrRefused is news that didn't check: the agent keeps what it held.
	ErrRefused = errors.New("refused what the server sent")
	// ErrKeep is news that checked but couldn't be written: it is taken again from the next poll.
	ErrKeep = errors.New("couldn't keep what was taken")
)

// Offer is what an enrollment token enrolls in, as the server says it.
type Offer struct {
	Company *client.Company
}

// Discover asks the server which company the token enrolls in, with its admin lists: shown at the computer (the
// name as the server says it), and checked against the fingerprint typed there before anything is enrolled.
func Discover(ctx context.Context, c *client.Client, token string) (*Offer, error) {
	co, err := c.Company(ctx, token)
	if err != nil {
		return nil, err
	}
	return &Offer{Company: co}, nil
}

// Check checks the company's admin chain against the fingerprint typed at the computer.
func (o *Offer) Check(fingerprint string) (*verify.Chain, error) {
	return verify.VerifyChain(fingerprint, o.Company.Lists)
}

// Enroll enrolls the computer with the token under the name typed at it, in the company whose chain was checked,
// and keeps its identity and the chain in dir. A computer enrolled already (its folder has an identity) isn't
// enrolled again.
func Enroll(ctx context.Context, dir string, c *client.Client, o *Offer, chain *verify.Chain, token, name, keyStore string) (*Identity, error) {
	if _, err := os.Stat(filepath.Join(dir, IdentityFile)); err == nil {
		return nil, ErrEnrolled
	}
	if err := verify.CheckName("a computer's name", name); err != nil {
		return nil, err
	}
	got, err := c.Enroll(ctx, token, name)
	if err != nil {
		return nil, err
	}
	if got.Company != o.Company.ID {
		return nil, fmt.Errorf("%w (%.36s, not %.36s)", ErrCompany, got.Company, o.Company.ID)
	}
	id := &Identity{Server: c.Server, Computer: got.Computer, Name: name, Company: chain.CompanyID(),
		ServerCompany: got.Company, EnrolledAt: time.Now().UTC(), KeyStore: keyStore}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// The chain first: an identity without it would be a computer that trusts nothing.
	if err := write(dir, HeldFile, &Held{Lists: chain.Signed}); err != nil {
		return nil, err
	}
	if err := write(dir, IdentityFile, id); err != nil {
		return nil, err
	}
	return id, nil
}

// Agent is an enrolled computer's agent.
type Agent struct {
	Dir      string
	Identity Identity
	Held     Held
	Client   *client.Client
	Log      *slog.Logger
	// Managed is the verified copy's folder ("" writes none); MakeDir makes it (os.MkdirAll when nil); SwapLock,
	// when set, is held while the copy is swapped (the payload's lock, on Windows).
	Managed  string
	MakeDir  func(string) error
	SwapLock func() (func(), error)
	// Inventory is where the payload writes the computer's daily inventory (state\inventory.json), for the agent to
	// give the server ("" gives none).
	Inventory string
	// Outbox is where the payload leaves its runs' lines as Loki batches (logs\outbox), for the agent to give the
	// server ("" gives none).
	Outbox string
	// Protect and Unprotect seal and unseal the secrets' values kept in the folder (DPAPI, SYSTEM's, on Windows);
	// nil keeps them as they are.
	Protect   func([]byte) ([]byte, error)
	Unprotect func([]byte) ([]byte, error)
	// Runner runs the signed jobs (stage 5a); nil runs none, and the server hands none.
	Runner Runner
	// Clock is the agent's time for the jobs' checks (time.Now when nil; tests set it).
	Clock func() time.Time
	// SelfUpdate replaces the agent's program with the one at the path given and arranges its restart and check
	// (winagent); SelfHash is the running program's SHA-256. Without them the agent doesn't update itself.
	SelfUpdate func(path string, u *Update) error
	SelfHash   string
	// ReadBitLocker reads the recovery passwords of the computer's fixed drives and the drives whose keys couldn't be
	// read (winagent; v1.2, requirement 27); nil reads none, and none are given.
	ReadBitLocker func(context.Context) ([]agentproto.BitLockerKey, []string, error)
	// LockBIOS takes the lock of the kept BIOS password, which the service and the command wmanager-agent
	// bios-password both change, waiting at most the time given, and returns its release (a named mutex on Windows;
	// nil: none)
	LockBIOS func(time.Duration) (func(), error)
	// ActOnMark acts on the computer's standing lost or found mark (nil: none stands) when it changes and at the
	// start (winagent; v1.2, requirement 30); nil: the agent asks for no marks, as one that can't act on them
	// (mark: its statement's hash, hex, read with it; "" none)
	ActOnMark func(ctx context.Context, m *verify.Mark, mark string) error
	// Lost is the platform's steps on a lost computer's system drive, for ActLost (winagent)
	Lost LostSteps
	// ReadEvents reads the security events after the bookmarks, at most max (winagent; v1.2, requirement 29); nil
	// reads none, and none are given
	ReadEvents func(ctx context.Context, bookmarks map[string]int64, max int) (EventsRead, error)
	// ActivityDir is the folder of the statistics' days (agent/internal/activity's Store; v1.5, part 44c-2), given
	// the server; "" gives none
	ActivityDir string
	// ReadAdapters reads the computer's connected physical network adapters by their MAC address (winagent; v1.4),
	// put into the inventory's now.adapters as a report is given; nil reads none, and the report goes as written
	ReadAdapters func() (map[string]agentproto.Adapter, error)
	// OnMains says whether the computer runs on mains power (winagent; v1.4), told with the signed networks it is in;
	// nil: on mains
	OnMains func() (bool, error)
	// BIOSPower says whether the computer's power lets its BIOS be updated (winagent; v1.4, part 33d-2): on mains
	// power, its battery charged to BIOSMinCharge at least (as Install-BiosUpdate.ps1 checks); nil: OnMains
	BIOSPower func() (bool, error)
	// Isolated says whether the computer is isolated (winagent; v1.4: an isolated computer does no network work, so it
	// tells it is in no network); nil: never
	Isolated func() (bool, error)
	// Discover does a discovery of a signed network's devices from the computer's address there (winagent:
	// discover.Run; v1.4, part 16b); nil does none, and is handed none
	Discover func(ctx context.Context, local netip.Addr, subnet netip.Prefix) (agentproto.Discovery, error)
	// Check checks a signed network's watched devices from the computer's address there (winagent: discover.Check;
	// v1.4, part 38a); nil checks none, and a monitoring handed is refused
	Check func(ctx context.Context, local netip.Addr, ws []agentproto.Watched) ([]agentproto.Check, error)
	// MeasureLink measures a signed network's internet link from the computer's address there, the request given
	// timed (v1.4, part 38c; winagent: Link; nil: none measured, a monitoring without devices refused)
	MeasureLink func(ctx context.Context, local netip.Addr, subnet netip.Prefix, host string, request func(context.Context) error) (agentproto.Link, error)
	// SendWake sends a wake's magic packet from the computer's address in a signed network to its broadcast address,
	// WakeTimes times, saying how many went (v1.4, part 17; nil: SendWake, which works on any system)
	SendWake func(ctx context.Context, local netip.Addr, to netip.AddrPort, packet []byte) (int, error)
	// ReadSNMP reads a watched device over SNMP (v1.4, part 38b; nil: snmp.Read, which works on any system)
	ReadSNMP func(ctx context.Context, t snmp.Target, s agentproto.SNMPSecret) agentproto.SNMPRead
	// ReadComputer reads from Windows what the makers' catalogs are matched with (winagent; v1.4, part 33a); nil reads
	// no catalog, and the inventory has no now.firmware
	ReadComputer func(context.Context) (firmware.Computer, error)
	// Unpack checks a maker's cabinet's Authenticode signature, by one of the signers named, and unpacks it into dir
	// (winagent: Windows' own; nil: Dell's and HP's catalogs not read)
	Unpack func(ctx context.Context, cabinet, dir string, signers []string) error
	// FirmwareTransport is the makers' catalogs' transport (nil: one of its own, as the server's; tests set it)
	FirmwareTransport http.RoundTripper
	// CheckSigned checks a maker's BIOS file's Authenticode signature with Windows, by one of the signers named (winagent;
	// v1.4, part 33d-1; nil: none fetched)
	CheckSigned func(ctx context.Context, file string, signers []string) error
	// RunUnpack runs a checked file of a maker with the command line given after its name, in dir, to unpack it (a
	// Lenovo's package, an HP's SoftPaq), and gives its exit code (an error: it didn't run or end; winagent; nil: none
	// unpacked)
	RunUnpack func(ctx context.Context, dir, file, args string) (int, error)
	// LockBIOSUpdate takes the lock of the BIOS update's folder, waiting at most the time given, and returns its release
	// (winagent; nil: none, the tests' agents)
	LockBIOSUpdate func(time.Duration) (func(), error)
	// RunBIOSInstall runs the payload's Install-BiosUpdate.ps1 for the update fetched, as SYSTEM, and gives its exit
	// code and output (an error: it didn't run or end; v1.4, part 33d-2; winagent; nil: none installed)
	RunBIOSInstall func(ctx context.Context, u BIOSUpdate) (code int, out string, err error)
	// MarkBoot makes Windows' volatile mark of the BIOS update's install, gone at Windows' next start, and BootMarked
	// says whether it is there: the restart after the install, whatever the clock says (nil or an error: BootedAt;
	// winagent)
	MarkBoot   func() error
	BootMarked func() (bool, error)
	// BootedAt is when Windows last started (nil: an install is taken as never restarted after; winagent)
	BootedAt func() time.Time
	// Legal is Windows' legal notice at the sign-in, where the statistics' notice is shown (v1.5, part 44e-3; nil: no
	// notice, nothing gathered); SignIns the sign-in times of the employees' sessions signed in now, the notice seen
	// at the first after it was set; OnGathering is told when gathering turns on or off (Gathering), or the helper's
	// notice comes or goes (NoticeToShow)
	Legal       LegalNotice
	SignIns     func() ([]time.Time, error)
	OnGathering func()
	// SealKey opens the computer's sealing key in its TPM, or makes it (v1.5, part 45a; winagent.SealKey), and gives
	// its public part (PKIX DER); made says it was made now, replaced why the key of its name before wasn't taken
	// ("": there was none). nil: none given the server
	SealKey func() (key []byte, made bool, replaced string, err error)
	// biosFlash keeps the agent's own update from replacing its program while a BIOS update installs, and an install
	// from starting once it has; biosInstalling says one runs (the service's stop waits for it)
	biosFlash      sync.Mutex
	biosInstalling atomic.Bool
	biosWaited     atomic.Bool // the BIOS update waited last: its battery's charge no longer asked (BIOSWaiting)
	// firmware is what the makers' catalogs listed, for the inventory
	firmware firmwareShared
	// work is the networks' work handed and being done
	work workState
	// outages: Run's polls that got no answer, in signed networks (v1.4, part 38c)
	outages outages
	// networksNow is what the last poll told of the networks, read at networksAt from the state networksOf
	networksNow *agentproto.Now
	networksAt  time.Time
	networksOf  *verify.State
	// merged is the report written at mergedAt with its adapters, until the server has it
	merged     []byte
	mergedAt   time.Time
	eventsAt   time.Time // when the logs were last read
	activityAt time.Time // when the statistics' days were last looked at
	// noticeNow is the statistics' notice kept (ActivityNoticeFile; nil: none), noticeLoaded: read since the agent
	// started; gatheringWas: Gathering at the last round (syncNotice)
	noticeNow    atomic.Pointer[noticeKept]
	noticeMu     sync.Mutex // the notice's rounds (syncNotice) and the helper's OK (NoticeOK)
	noticeLoaded bool
	noticeNote   string // what reading it said, logged at the loop's first round
	noticeAhead  bool   // set or shown ahead of the clock, as last told
	gatheringWas bool
	// helperNoticeWas: the helper's notice to show (NoticeToShow) at the last round
	helperNoticeWas bool
	refusedMu       sync.Mutex // RefusedFile's
	// mark is the newest mark taken (nil: none), signed at markAt; markStands: it checks against the chain held now;
	// markDue: it is to be acted on (it changed, or the agent started with a lost), markGen counting the changes;
	// markWait: at the start, until when a poll is waited for before a lost is acted on again (polled: one answered);
	// markNote: what loading it said, logged once Run starts; markFloor: its signing time (Unix), for the jobs' checks
	mark                        *verify.Signed
	markAt, markWait            time.Time
	markStands, markDue, polled bool
	markGen                     int
	markNote                    string
	markFloor                   atomic.Int64
	markActing                  sync.Mutex
	// bitlockerRead are the ids of the keys last read, bitlockerGiven those given the server last (nil: none yet since
	// the agent started), bitlockerRefused a set it refused (nil: none), bitlockerAt when they were last read (zero:
	// never since the agent started); bitlockerLacking: the server said it lacks one
	bitlockerRead, bitlockerGiven, bitlockerRefused []string
	// bitlockerHeld are the ids the server said it holds at the last poll that said them (nil: none said yet)
	bitlockerHeld    []string
	bitlockerAt      time.Time
	bitlockerLacking bool
	// biosHeld is the id of the BIOS password the server said it holds at the last poll (nil: not said); biosAt when
	// the service last read its own (v1.4, part 33c-2)
	biosHeld *string
	biosAt   time.Time
	// biosUpdateTold is the BIOS update's state last given the server (JSON; "" none since the agent started),
	// biosUpdateAgain when one not given is tried again (part 33d-3c-2)
	biosUpdateTold  string
	biosUpdateAgain time.Time
	// resetAt is when a run of the library's reset started (Unix nanoseconds, zero: none since the agent started):
	// the keys aren't given for ResetKeysFor after it (v1.3, requirement 31)
	resetAt atomic.Int64
	// zipRetry and agentRetry: the version's ZIP, and its agent, that couldn't be fetched, and when each is tried
	// again (apart: in one round both may fail, each waiting its own time)
	zipRetry, agentRetry retry
	// wireguard is the keys of the computer's WireGuard tunnels, by tunnel, in the newest report (nil: none read since
	// the agent started), wireguardRead that report's time; wireguardGiven those given the server signed (nil: none
	// yet), at wireguardAt
	wireguard, wireguardGiven  map[string]string
	wireguardRead, wireguardAt time.Time
	// sealGiven is the sealing key given the server signed, at sealAt (nil: none since the agent started); sealTry
	// when it is tried again after a failure, set at sealFrom (zero: at once), sealErr the failure logged last
	sealGiven                 []byte
	sealAt, sealTry, sealFrom time.Time
	sealErr                   string

	shipAt   time.Time  // when the outbox was last given the server
	reported time.Time  // the time of the inventory last given the server (its file's)
	notKept  time.Time  // the time of an inventory the server didn't keep (given sooner than it takes them)
	retryAt  time.Time  // when that one is given again
	mu       sync.Mutex // one Step at a time
	chain    *verify.Chain
	sentHeld string // the held state given to the server when it asked, once each
	// view is the chain and the state held, for the jobs' checks without the poll's lock
	view     atomic.Pointer[heldView]
	jobsOnce sync.Once
	jobs     *jobs
}

// heldView is the chain and the state held (nil when none), as last taken.
type heldView struct {
	chain *verify.Chain
	state *verify.State
}

// setView keeps the chain and the state held for the jobs' checks.
func (a *Agent) setView(chain *verify.Chain, held Held) {
	v := &heldView{chain: chain}
	if held.State != nil {
		v.state, _ = verify.ParseState(held.State.Statement)
	}
	a.view.Store(v)
}

// JobsRunning says whether a signed job or an action runs now (the restart waits for it).
func (a *Agent) JobsRunning() bool {
	j := a.jobsState() // the restart's goroutine asks it while the poll's makes it: through the sync.Once only
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.running) > 0 || j.actionsRunning > 0
}

// Maintenance is the held state's maintenance for this computer: its window and the restart's rule (nil for a state
// without, v1.0's, or none held).
func (a *Agent) Maintenance() *verify.ComputerMaintenance {
	v := a.view.Load()
	if v == nil || v.state == nil {
		return nil
	}
	return v.state.ViewOf(a.Identity.Computer).Maintenance
}

// Load reads the agent's folder and checks what it holds again: the chain from its first list (the company's id),
// and the state against it.
func Load(dir string, key client.Signer) (*Agent, error) {
	if key == nil {
		return nil, errors.New("no key to load the agent with")
	}
	a := &Agent{Dir: dir, Log: slog.New(slog.DiscardHandler)}
	id, err := ReadIdentity(dir)
	if err != nil {
		return nil, err
	}
	a.Identity = *id
	if err := read(dir, HeldFile, &a.Held); err != nil {
		return nil, err
	}
	if len(a.Held.Lists) == 0 {
		return nil, fmt.Errorf("%s holds no admin list", HeldFile)
	}
	chain, err := verify.VerifyChain(verify.Fingerprint(a.Held.Lists[0].Hash()), a.Held.Lists)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", HeldFile, err)
	}
	if chain.CompanyID() != a.Identity.Company {
		return nil, fmt.Errorf("%s holds another company's chain", HeldFile)
	}
	if a.Held.State != nil {
		st, err := chain.CheckState(*a.Held.State)
		if err == nil && st.Server != a.Identity.Server {
			err = fmt.Errorf("the state names the server %q, not this one", st.Server)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", HeldFile, err)
		}
		if st.Position() != (verify.Position{Admins: a.Held.Admins, Serial: a.Held.Serial}) {
			return nil, fmt.Errorf("%s: the state's position is %d under admin list %d, not %d under %d", HeldFile,
				st.Serial, st.Admins, a.Held.Serial, a.Held.Admins)
		}
	}
	a.chain = chain
	a.setView(chain, a.Held)
	a.loadMark()
	a.loadNotice() // the statistics' notice, for the gathering started before the agent's loop
	c, err := client.New(a.Identity.Server, key)
	if err != nil {
		return nil, err
	}
	if id, err := c.ID(); err != nil || id != a.Identity.Computer {
		return nil, fmt.Errorf("the computer's key is not the one it enrolled with (%.8s)", a.Identity.Computer)
	}
	a.Client = c
	return a, nil
}

// ReadIdentity reads what the computer is to its server, unchecked: for a status, or to know which key to open
// before Load checks it all.
func ReadIdentity(dir string) (*Identity, error) {
	var id Identity
	if err := read(dir, IdentityFile, &id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotEnrolled
		}
		return nil, err
	}
	return &id, nil
}

// Chain is the company's admin chain the agent holds.
func (a *Agent) Chain() *verify.Chain { return a.chain }

// checkState checks a state to take against the chain: signed under its newest admin list by one of its keys, of its
// company, after the position held, and naming this server.
func (a *Agent) checkState(chain *verify.Chain, s verify.Signed, held verify.Position) (*verify.State, error) {
	st, err := chain.VerifyState(s, held)
	if err != nil {
		return nil, err
	}
	if st.Server != a.Identity.Server {
		return nil, fmt.Errorf("the state names the server %q, not this one", st.Server)
	}
	return st, nil
}

// Step asks for news once (waiting up to the server's poll time) and takes what checks, saying whether it took
// anything. It returns ErrRefused, wrapped with the reason, when the server sent something that didn't: the rest of
// the answer is still taken when it checks on its own.
func (a *Agent) Step(ctx context.Context) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var ap Applied
	if read(a.Dir, AppliedFile, &ap) != nil || ap.Admins < 0 || ap.Serial < 0 {
		ap = Applied{} // none yet: nothing applied
	}
	heldHash := ""
	if a.Held.State != nil {
		heldHash = statementHash(*a.Held.State)
	}
	n, err := a.Client.Poll(ctx, len(a.Held.Lists), verify.Position{Admins: a.Held.Admins, Serial: a.Held.Serial}, heldHash,
		verify.Position{Admins: ap.Admins, Serial: ap.Serial}, a.jobsAfter(), a.stopsAfter(), a.actionsAfter(), a.markAfter(),
		a.inNetworks(), a.workAfter())
	if err != nil {
		return false, err
	}
	a.polled = true // a poll answered: a lost held is acted on again only after what it brought
	if n.SendHeld && a.Held.State != nil && a.sentHeld != heldHash {
		// The server doesn't have the state this computer holds (a backup restored?): given once, it counts there;
		// asked again after a failure
		if err := a.Client.SendHeld(ctx, *a.Held.State); err != nil {
			a.Log.Warn("couldn't give the server the state held", "err", err)
		} else {
			a.sentHeld = heldHash
		}
	}
	a.noteBitLockerHeld(n.BitLockerHeld)
	a.noteBIOSPassword(n.BIOSPassword)
	took, err := a.take(n)
	// The jobs after what came with them (a new admin list, a state with the person's rights) is taken
	a.takeJobs(ctx, n.Jobs)
	a.takeStops(ctx, n.Stops)
	a.takeActions(ctx, n.Actions)
	a.takeWork(ctx, n.Work)
	return took, err
}

// NetworksEvery is how often the agent reads which of the state's networks it is in, at most (its adapters, each
// gateway's MAC address asked for by ARP when the table hasn't it): read again sooner only for another state.
const NetworksEvery = time.Minute

// inNetworks is the held state's networks the computer is in now, and its power, for the poll (v1.4): none for a
// state without networks, an isolated computer (one whose isolation can't be read counts as one) or adapters that
// can't be read.
func (a *Agent) inNetworks() *agentproto.Now {
	var st *verify.State
	if v := a.view.Load(); v != nil {
		st = v.state
	}
	if st == nil || len(st.Networks) == 0 || a.ReadAdapters == nil {
		return &agentproto.Now{Networks: []agentproto.InNetwork{}}
	}
	if d := a.now().Sub(a.networksAt); a.networksNow != nil && a.networksOf == st && d >= 0 && d < NetworksEvery {
		return a.networksNow
	}
	now := &agentproto.Now{Networks: []agentproto.InNetwork{}}
	if isolated, err := a.isolated(); err != nil || isolated {
		if err != nil {
			a.Log.Warn("couldn't read whether the computer is isolated: in no network", "err", err)
		}
	} else if adapters, err := a.ReadAdapters(); err != nil {
		a.Log.Warn("couldn't read the network adapters: in no network", "err", err)
	} else {
		now.Networks = agentproto.InNetworks(st.Networks, adapters)
	}
	if len(now.Networks) > 0 { // the power only with networks
		now.Mains = true // no way to read it: on mains
		if a.OnMains != nil {
			mains, err := a.OnMains()
			if err != nil {
				a.Log.Warn("couldn't read the computer's power: on a battery", "err", err)
			}
			now.Mains = mains && err == nil
		}
	}
	a.networksNow, a.networksAt, a.networksOf = now, a.now(), st
	return now
}

func (a *Agent) isolated() (bool, error) {
	if a.Isolated == nil {
		return false, nil
	}
	return a.Isolated()
}

// take takes the news that checks, and keeps it: the chain and what is held change only once it is written.
func (a *Agent) take(n *client.News) (bool, error) {
	var refused []error
	chain := &verify.Chain{Company: a.chain.Company, Lists: slices.Clone(a.chain.Lists), Signed: slices.Clone(a.chain.Signed)}
	held := a.Held
	changed := false
	for _, s := range n.Lists {
		if err := chain.Extend(s); err != nil {
			refused = append(refused, fmt.Errorf("admin list %d: %w", len(chain.Signed)+1, err))
			a.noteRefused(RefusedAdmins, s, fmt.Sprintf("admin list %d: %v", len(chain.Signed)+1, err))
			break // the lists after it can't extend the chain either
		}
		changed = true
	}
	held.Lists = chain.Signed
	if n.State != nil {
		st, err := a.checkState(chain, *n.State, verify.Position{Admins: held.Admins, Serial: held.Serial})
		if err != nil {
			refused = append(refused, fmt.Errorf("state: %w", err))
			if a.Held.State == nil || statementHash(*n.State) != statementHash(*a.Held.State) { // not the one held, again
				a.noteRefused(RefusedState, *n.State, err.Error())
			}
		} else {
			s := *n.State
			held.State, held.Admins, held.Serial = &s, st.Admins, st.Serial
			changed = true
		}
	}
	if changed {
		held.Checked = time.Now().UTC()
		if err := write(a.Dir, HeldFile, &held); err != nil {
			return false, fmt.Errorf("%w: %w", ErrKeep, err)
		}
		a.recheckMark(chain)
		if len(held.Lists) > len(a.Held.Lists) {
			a.Log.Info("admin lists taken", "from", len(a.Held.Lists)+1, "to", len(held.Lists))
		}
		if held.Serial != a.Held.Serial || held.Admins != a.Held.Admins {
			a.Log.Info("state taken", "serial", held.Serial, "admins", held.Admins)
		}
		a.chain, a.Held = chain, held
		a.setView(chain, held)
	}
	// The computer's mark, checked with the lists of the same answer (once they are kept)
	if n.Mark != nil && a.ActOnMark != nil {
		if err := a.takeMark(a.chain, *n.Mark); errors.Is(err, ErrKeep) {
			return changed, err
		} else if err != nil {
			refused = append(refused, fmt.Errorf("mark: %w", err))
			if a.mark == nil || statementHash(*n.Mark) != statementHash(*a.mark) { // not the one held, again
				a.noteRefused(RefusedMark, *n.Mark, err.Error())
			}
		} else {
			changed = true
		}
	}
	if len(refused) > 0 {
		return changed, fmt.Errorf("%w: %w", ErrRefused, errors.Join(refused...))
	}
	return changed, nil
}

// StopJobsWait is how long Run waits, stopping, for the jobs running to end and tell the server.
const StopJobsWait = 20 * time.Second

// How long Run waits after a failure: a refused answer would come again at once, a server down or overloaded
// shouldn't be asked again and again.
var (
	// WaitEmpty is the least time between polls that bring nothing: a server that answers at once with nothing
	// (one misconfigured, or hacked) isn't asked again and again.
	WaitEmpty   = 10 * time.Second
	WaitRefused = time.Minute
	WaitFirst   = 5 * time.Second
	WaitMost    = 5 * time.Minute
	// WaitInNetworks is the most the agent waits after a failure while in signed networks: the end of an outage
	// (v1.4, part 38c-2b) known to a minute or so, a router's restart not taken for the link down (decided
	// 2026-12-18; as many requests as its long polls make)
	WaitInNetworks = time.Minute
	WaitUnknown    = 5 * time.Minute // the server doesn't know the computer (removed?), or the clock is off
	WaitTooMany    = time.Minute
)

// afterFailure is the wait after fails failures in a row of reaching the server: twice as long each time,
// WaitInNetworks at most while in signed networks.
func afterFailure(fails int, inNetworks bool) time.Duration {
	d := min(WaitFirst<<min(fails, 10), WaitMost)
	if inNetworks {
		d = min(d, WaitInNetworks)
	}
	return d
}

// inSignedNetworks says whether the last poll told signed networks the computer is in.
func (a *Agent) inSignedNetworks() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.networksNow != nil && len(a.networksNow.Networks) > 0
}

// jitter is d give or take a half, so that a room of computers doesn't ask all at once.
func jitter(d time.Duration) time.Duration { return d/2 + rand.N(d+1) }

// sleep waits d, or until ctx ends.
func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// ErrUpdated ends Run when the agent's program was replaced: the platform starts the new one (stage 6c).
var ErrUpdated = errors.New("the agent's program was replaced: start it again")

// Run asks for news until ctx ends, and logs what it takes and what it refuses. A state held is applied before
// each poll while it isn't yet; one that can't be (a file the server withholds, a disk full) is tried again,
// twice as long after each failure, while the polls go on: a newer state may come in its place.
func (a *Agent) Run(ctx context.Context) error {
	// Stopping, the jobs running are ended and tell it (a while for that)
	defer a.waitJobs(StopJobsWait)
	defer a.waitWork(StopJobsWait)
	if a.markNote != "" {
		a.Log.Warn(a.markNote)
	}
	// A lost held is acted on again at the start once a poll answers, or MarkStartWait passes whatever the loop waits on
	go func() {
		sleep(ctx, MarkStartWait)
		a.actOnMark(ctx)
	}()
	// The maker's catalog, once a day (v1.4, part 33a), ended with Run
	if a.ReadComputer != nil {
		a.loadFirmware() // what it found before, in the first report
		fctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); a.watchFirmware(fctx) }()
		defer func() {
			stop()
			select {
			case <-done:
			case <-time.After(StopJobsWait):
			}
		}()
	}
	// The jobs, actions and networks' work the polls start run under a context of their own: ended at a stop, and when
	// the agent's own update ends Run (the waits deferred above wait for them to end and tell it)
	jctx, stopJobs := context.WithCancel(ctx)
	defer stopJobs()
	fails, applyFails := 0, 0
	var applyAt time.Time
	failedFor := "" // the state the waiting is for: a newer one is tried at once
	for ctx.Err() == nil {
		a.syncNotice() // first: what changed at the sign-in while the service was stopped, or since the last round
		if a.Due() && failedFor != statementHash(*a.Held.State) {
			applyAt, applyFails = time.Time{}, 0
		}
		if a.Due() && !time.Now().Before(applyAt) {
			if _, err := a.Apply(ctx); err != nil && ctx.Err() == nil {
				wait := afterFailure(applyFails, false)
				applyFails++
				applyAt, failedFor = time.Now().Add(wait), statementHash(*a.Held.State)
				if errors.Is(err, ErrKeep) {
					a.Log.Error("the copy of the state held is in place but couldn't be recorded; trying again", "err", err,
						"in", wait.Round(time.Second))
				} else {
					a.Log.Error("couldn't apply the state held; keeping the one applied before", "err", err,
						"again in", wait.Round(time.Second))
				}
			} else {
				applyFails = 0
			}
		}
		a.shipLogs(ctx)
		a.shipInventory(ctx)
		a.shipBitLocker(ctx)
		a.shipBIOSPassword(ctx)
		a.shipBIOSUpdate(ctx)
		a.shipEvents(ctx)
		a.shipOutages(ctx)
		a.shipActivity(ctx)
		a.shipSealKey(ctx)
		a.prepareRelease(ctx)
		if a.updateSelf(ctx, stopJobs) {
			return ErrUpdated // the platform starts the new program; no install starts before (the lock kept)
		}
		start := time.Now()
		took, err := a.Step(jctx)
		a.syncNotice() // a state that turns gathering off, at once
		// The mark, after the poll: at the start, a newer one the server holds comes first
		a.actOnMark(ctx)
		a.notePoll(ctx, err)
		var wait time.Duration
		switch {
		case err == nil && (took || time.Since(start) >= WaitEmpty):
			fails = 0
			continue
		case err == nil:
			fails = 0
			wait = WaitEmpty
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, ErrRefused):
			a.Log.Error("refused what the server sent; keeping what was held", "err", err)
			wait = WaitRefused
		case errors.Is(err, ErrKeep):
			wait = afterFailure(fails, false)
			fails++
			a.Log.Error("couldn't write the agent's folder; trying again", "err", err, "in", wait.Round(time.Second))
		case client.Status(err) == http.StatusUnauthorized:
			a.Log.Error("the server doesn't take this computer's requests: removed, or its clock is off", "err", err)
			wait = WaitUnknown
		case client.Status(err) == http.StatusForbidden && strings.Contains(err.Error(), agentproto.CompanyClosed):
			// Its company closed on the server (the owner may open it again): the last signed state kept; another 403
			// (a proxy's) is one more failure
			a.Log.Error("the server refuses this computer: its company is closed; keeping what was held", "err", err)
			wait = WaitUnknown
		case client.Status(err) == http.StatusTooManyRequests:
			a.Log.Warn("the server asks to wait", "err", err)
			wait = WaitTooMany
		default:
			wait = afterFailure(fails, a.inSignedNetworks() && unreached(err)) // (a server's 5xx: waited as it was)
			fails++
			a.Log.Warn("the server can't be reached; trying again", "err", err, "in", wait.Round(time.Second))
		}
		sleep(ctx, jitter(wait))
	}
	return nil
}

// updateSelf hands the agent of the version the state names to the platform (prepareSelfUpdate) only while nothing
// the agent runs would be cut off by its end: not while a BIOS update installs (its install would end with the
// program), nor while a job or an action runs or a network's work is done (their processes would go on unwatched, past
// their time limits, and be told "cut short" by the new agent). Jobs waiting for their time or for a sign-in don't
// count. True when Run ends for it: one started meanwhile (a job whose time came while the agent was fetched) is ended
// through stop and told, as at a stop; the BIOS update's lock is kept, so that no install starts before the end.
func (a *Agent) updateSelf(ctx context.Context, stop context.CancelFunc) bool {
	if a.JobsRunning() || a.workRunning() || !a.biosFlash.TryLock() {
		return false
	}
	if !a.prepareSelfUpdate(ctx) {
		a.biosFlash.Unlock()
		return false
	}
	stop()
	return true
}

// write writes a file of the folder whole or not at all (a power cut leaves the old one).
func write(dir, name string, v any) error {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return err
	}
	return writeRaw(dir, name, b)
}

// writeRaw writes a file of the folder whole or not at all, as write does.
func writeRaw(dir, name string, b []byte) error {
	f, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

func read(dir, name string, v any) error {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}
