package agent

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/agent/internal/snmp"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/verify"
)

// A signed network's work (v1.4, docs/v1.4.md "Which computer does the work"): the server hands it in the poll, the
// computer it picked does it only when its verified state lists the network with that work on, it is in the network
// at that moment (its adapters read again), it isn't isolated, it is doing no other, and its last discovery was
// DiscoveryEvery ago at least (its last monitoring of that network, CheckEvery: part 38a); else it says why not. A
// hacked server, changing computers, can ask more often than that of the network; of one computer, never. A
// monitoring reads over SNMP the devices it names a secret for (part 38b), each only with credentials the state lists
// for the network, at its own MAC address, once in SNMPEvery at most.

// WorkFile keeps when the computer's last discovery started (in the agent's folder): its limit holds across restarts.
const WorkFile = "work.json"

// The networks' work's limits.
const (
	// DiscoveryEvery is how often at most the computer does a discovery, of any network
	DiscoveryEvery = 10 * time.Minute
	// DiscoveryFor is how long a discovery may take at most (one of a /24 takes some 15 seconds; an ARP table of 4096
	// devices some 90)
	DiscoveryFor = 5 * time.Minute
	// CheckEvery is how often at most the computer checks a network's watched devices (a device: once a minute)
	CheckEvery = time.Minute
	// CheckFor is how long a monitoring's checks may take at most (agentproto.MaxWatched devices, 8 at a time, each
	// a ping of 2 seconds and an ARP request of 3 at most: some 65 to 80 seconds), its SNMP reads within it (one cut
	// short by it: agentproto.SNMPNoTime)
	CheckFor = 2 * time.Minute
	// SNMPEvery is how often at most the computer reads a device over SNMP (the server asks every 15 minutes)
	SNMPEvery = 5 * time.Minute
	// SNMPAtOnce is how many devices are read over SNMP at once at most
	SNMPAtOnce = 8
)

// workState is the networks' work: the seq of the one handed last (the poll's "work"; from 0 at each start: work
// handed once isn't handed again), the one being done ("" none), when the last discovery started (WorkFile's, read
// once), when each network's last monitoring started, and when each device was last read over SNMP (by its network
// and MAC address; both since the agent started).
type workState struct {
	mu       sync.Mutex
	seq      int64
	running  string
	lastDone time.Time
	loaded   bool
	checked  map[string]time.Time
	snmp     map[string]time.Time
	wg       sync.WaitGroup
}

// workKept is WorkFile's.
type workKept struct {
	LastDiscovery time.Time `json:"last_discovery"`
}

// workAfter is the poll's "work": -1 for an agent that can't do a discovery (no Discover), handed none.
func (a *Agent) workAfter() int64 {
	if a.Discover == nil {
		return -1
	}
	a.work.mu.Lock()
	defer a.work.mu.Unlock()
	return a.work.seq
}

// workRunning says whether a network's work is being done.
func (a *Agent) workRunning() bool {
	a.work.mu.Lock()
	defer a.work.mu.Unlock()
	return a.work.running != ""
}

// takeWork takes the networks' work a poll handed: each checked, then done in the background, or told refused.
func (a *Agent) takeWork(ctx context.Context, ws []agentproto.Work) {
	if a.Discover == nil {
		return
	}
	for _, w := range ws {
		a.work.mu.Lock()
		if w.Seq > a.work.seq {
			a.work.seq = w.Seq
		}
		a.work.mu.Unlock()
		if !verify.ValidNetworkID(w.ID) { // not the server's id: not even told (it names the call)
			a.Log.Warn("a network's work with an id that isn't one: refused", "kind", w.Kind)
			continue
		}
		a.work.mu.Lock()
		same := a.work.running == w.ID
		a.work.mu.Unlock()
		if same { // handed again while it is being done (two polls at once): done once
			continue
		}
		local, subnet, why := a.checkWork(w)
		if why != "" {
			a.Log.Info("a network's work refused", "kind", w.Kind, "network", w.Network, "why", why)
			res := agentproto.WorkResult{Refused: why}
			if why == agentproto.RefusedFailed {
				res.Error = "the devices to check aren't valid"
			}
			a.giveWork(ctx, w, res)
			continue
		}
		a.work.mu.Lock()
		if !a.work.loaded && a.Dir != "" {
			var k workKept
			if err := read(a.Dir, WorkFile, &k); err == nil {
				a.work.lastDone = k.LastDiscovery
			}
			a.work.loaded = true
		}
		last := a.work.lastDone
		every := DiscoveryEvery
		if w.Kind == agentproto.WorkMonitor {
			last, every = a.work.checked[w.Network], CheckEvery
		}
		switch {
		case a.work.running != "":
			why = agentproto.RefusedBusy
		case !last.IsZero() && a.now().Sub(last).Abs() < every: // a clock put back too
			why = agentproto.RefusedTooSoon
		case w.Kind == agentproto.WorkMonitor:
			if a.work.checked == nil {
				a.work.checked = map[string]time.Time{}
			}
			a.work.running, a.work.checked[w.Network] = w.ID, a.now()
			a.work.wg.Add(1)
		default:
			a.work.running, a.work.lastDone = w.ID, a.now()
			a.work.wg.Add(1)
			if a.Dir != "" {
				if err := write(a.Dir, WorkFile, workKept{LastDiscovery: a.work.lastDone}); err != nil {
					a.Log.Warn("couldn't keep when the last discovery started", "err", err)
				}
			}
		}
		a.work.mu.Unlock()
		if why != "" {
			a.Log.Info("a network's work refused", "kind", w.Kind, "network", w.Network, "why", why)
			a.giveWork(ctx, w, agentproto.WorkResult{Refused: why})
			continue
		}
		if w.Kind == agentproto.WorkMonitor {
			go a.doMonitor(ctx, w, local, subnet)
		} else {
			go a.doWork(ctx, w, local, subnet)
		}
	}
}

// checkWork checks a network's work against the verified state and the computer now: the network's address of the
// computer and the subnet, or why not (RefusedFailed only for a monitoring's devices not valid for the network).
func (a *Agent) checkWork(w agentproto.Work) (netip.Addr, netip.Prefix, string) {
	var st *verify.State
	if v := a.view.Load(); v != nil {
		st = v.state
	}
	var n *verify.Network
	if st != nil {
		n = st.Network(w.Network)
	}
	if n == nil || !slices.ContainsFunc(st.Computers, func(c verify.Computer) bool { return c.ID == a.Identity.Computer }) {
		return netip.Addr{}, netip.Prefix{}, agentproto.RefusedNotInState // (a computer only enrolled does no network's work)
	}
	switch w.Kind {
	case agentproto.WorkDiscovery:
		if !n.Discovery {
			return netip.Addr{}, netip.Prefix{}, agentproto.RefusedNotInState
		}
	case agentproto.WorkMonitor:
		if !n.Monitoring || a.Check == nil || len(w.Devices) == 0 && a.MeasureLink == nil {
			return netip.Addr{}, netip.Prefix{}, agentproto.RefusedNotInState
		}
	default: // a kind this agent doesn't know: nothing on
		return netip.Addr{}, netip.Prefix{}, agentproto.RefusedNotInState
	}
	subnet, err := netip.ParsePrefix(n.Subnet)
	if err != nil {
		return netip.Addr{}, netip.Prefix{}, agentproto.RefusedNotInState
	}
	if w.Kind == agentproto.WorkMonitor && !agentproto.ValidWatched(w.Devices, subnet) {
		return netip.Addr{}, netip.Prefix{}, agentproto.RefusedFailed
	}
	if isolated, err := a.isolated(); err != nil || isolated { // isolation that can't be read: as isolated
		return netip.Addr{}, netip.Prefix{}, agentproto.RefusedIsolated
	}
	if a.ReadAdapters == nil {
		return netip.Addr{}, netip.Prefix{}, agentproto.RefusedNotIn
	}
	adapters, err := a.ReadAdapters() // now, not the poll's minute-old reading
	if err != nil {
		return netip.Addr{}, netip.Prefix{}, agentproto.RefusedNotIn
	}
	local, ok := agentproto.LocalIn(*n, adapters)
	if !ok {
		return netip.Addr{}, netip.Prefix{}, agentproto.RefusedNotIn
	}
	return local, subnet, ""
}

// doWork does a discovery and gives back what it found, or that it failed.
func (a *Agent) doWork(ctx context.Context, w agentproto.Work, local netip.Addr, subnet netip.Prefix) {
	defer a.work.wg.Done()
	defer func() {
		a.work.mu.Lock()
		a.work.running = ""
		a.work.mu.Unlock()
	}()
	a.Log.Info("a network's discovery", "network", w.Network, "subnet", subnet.String(), "address", local.String())
	dctx, cancel := context.WithTimeout(ctx, DiscoveryFor)
	found, err := a.Discover(dctx, local, subnet)
	cancel()
	res := agentproto.WorkResult{Discovery: &found}
	switch {
	case ctx.Err() != nil: // the agent stopping: the server gives it to another in a while
		return
	case err != nil:
		res = agentproto.WorkResult{Refused: agentproto.RefusedFailed, Error: workError(err.Error())}
	case !found.Valid(subnet):
		res = agentproto.WorkResult{Refused: agentproto.RefusedFailed, Error: "the discovery's result isn't valid"}
	}
	if res.Discovery != nil {
		a.Log.Info("a network's discovery done", "network", w.Network, "devices", len(found.Devices), "random", found.Random)
	} else {
		a.Log.Warn("a network's discovery failed", "network", w.Network, "err", res.Error)
	}
	a.giveWork(ctx, w, res)
}

// doMonitor checks a monitoring's watched devices, measures the network's link meanwhile (part 38c), and gives back
// their checks and the link, or that it failed.
func (a *Agent) doMonitor(ctx context.Context, w agentproto.Work, local netip.Addr, subnet netip.Prefix) {
	defer a.work.wg.Done()
	defer func() {
		a.work.mu.Lock()
		a.work.running = ""
		a.work.mu.Unlock()
	}()
	cctx, cancel := context.WithTimeout(ctx, CheckFor)
	var link *agentproto.Link
	var measured sync.WaitGroup
	if a.MeasureLink != nil {
		host := ""
		if u, err := url.Parse(a.Client.Server); err == nil {
			host = u.Hostname()
		}
		request := func(ctx context.Context) error { return a.Client.Health(ctx, local) }
		measured.Go(func() {
			if l, err := a.MeasureLink(cctx, local, subnet, host, request); err == nil {
				link = &l
			} else {
				a.Log.Debug("a network's link not measured", "network", w.Network, "err", err)
			}
		})
	}
	checks, err := a.Check(cctx, local, w.Devices)
	late := errors.Is(cctx.Err(), context.DeadlineExceeded)   // (the SNMP reads cut short by it are told so)
	if err == nil && !late && len(checks) == len(w.Devices) { // (else not valid, below)
		a.readSNMP(cctx, w, local, checks)
	}
	measured.Wait()
	cancel()
	res := agentproto.WorkResult{Checks: checks, Link: link}
	switch {
	case ctx.Err() != nil: // the agent stopping: the server asks again in a while
		return
	case late:
		res = agentproto.WorkResult{Refused: agentproto.RefusedFailed, Error: "the checks took more than " + CheckFor.String()}
	case err != nil:
		res = agentproto.WorkResult{Refused: agentproto.RefusedFailed, Error: workError(err.Error())}
	case !res.Valid(agentproto.WorkMonitor, subnet, w.Devices):
		res = agentproto.WorkResult{Refused: agentproto.RefusedFailed, Error: "the checks' result isn't valid"}
	}
	if res.Refused != "" {
		a.Log.Warn("a network's monitoring failed", "network", w.Network, "err", res.Error)
	} else { // every few minutes: not in the logs Loki gets
		present := 0
		for _, c := range checks {
			if c.Answered || c.MAC != "" {
				present++
			}
		}
		a.Log.Debug("a network's devices checked", "network", w.Network, "devices", len(checks), "present", present)
		if link != nil {
			a.Log.Debug("a network's link measured", "network", w.Network, "target", link.Target, "answered", link.Answered,
				"rtt_ms", link.RTT, "dns", link.DNS, "request", link.Request)
		}
	}
	a.giveWork(ctx, w, res)
}

// readSNMP reads over SNMP the devices a monitoring names a secret for, SNMPAtOnce at a time, each into its check:
// only with a secret the verified state lists for the network, whose value the server gave with the work and the
// state's hash checks, that is SNMP's credentials; only when the check found the device's own MAC address at its
// address (else nothing is sent: DHCP may have given the address to another device); once in SNMPEvery at most, by
// its network and MAC address. The values are asked only when a device is to be read. Each read not started or cut
// short when ctx ends is told so.
func (a *Agent) readSNMP(ctx context.Context, w agentproto.Work, local netip.Addr, checks []agentproto.Check) {
	if !slices.ContainsFunc(w.Devices, func(d agentproto.Watched) bool { return d.SNMP != "" }) {
		return
	}
	var st *verify.State
	if v := a.view.Load(); v != nil {
		st = v.state
	}
	var n *verify.Network
	if st != nil {
		n = st.Network(w.Network)
	}
	if n == nil { // (checked when taken: a state replaced meanwhile)
		for i, d := range w.Devices {
			if d.SNMP != "" {
				checks[i].SNMP = &agentproto.SNMPRead{Error: agentproto.SNMPNotAllowed}
			}
		}
		return
	}
	now := a.now()
	// The limit is the device's by its network and MAC address (checked at its address), not by the ids the server
	// gives: new ids for the same device are still too soon
	key := func(d agentproto.Watched) string { return w.Network + " " + d.MAC }
	soon := func(d agentproto.Watched) bool {
		a.work.mu.Lock()
		defer a.work.mu.Unlock()
		maps.DeleteFunc(a.work.snmp, func(_ string, at time.Time) bool { return now.Sub(at).Abs() >= SNMPEvery }) // (a clock put back too)
		_, ok := a.work.snmp[key(d)]
		return ok
	}
	creds := map[string]agentproto.SNMPSecret{}
	for i, d := range w.Devices {
		if d.SNMP != "" && checks[i].ID == d.ID && checks[i].MAC == d.MAC && slices.Contains(n.SNMP, d.SNMP) && !soon(d) {
			creds = a.workCredentials(ctx, w, st, n)
			break
		}
	}
	read := a.ReadSNMP
	if read == nil {
		read = snmp.Read
	}
	slots := make(chan struct{}, SNMPAtOnce)
	var wg sync.WaitGroup
	for i, d := range w.Devices {
		if d.SNMP == "" || checks[i].ID != d.ID { // (another's check: not valid, in doMonitor)
			continue
		}
		r := &agentproto.SNMPRead{}
		checks[i].SNMP = r
		cred, ok := creds[d.SNMP]
		switch {
		case !slices.Contains(n.SNMP, d.SNMP):
			r.Error = agentproto.SNMPNotAllowed
			continue
		case checks[i].MAC != d.MAC:
			r.Error = agentproto.SNMPOtherDevice
			continue
		case soon(d):
			r.Error = agentproto.SNMPTooSoon
			continue
		case !ok:
			r.Error = agentproto.SNMPBadSecret
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			r.Error = agentproto.SNMPNoTime
			continue
		}
		a.work.mu.Lock()
		_, taken := a.work.snmp[key(d)] // (the same device twice in the work)
		if !taken {
			if a.work.snmp == nil {
				a.work.snmp = map[string]time.Time{}
			}
			a.work.snmp[key(d)] = now
		}
		a.work.mu.Unlock()
		if taken {
			<-slots
			r.Error = agentproto.SNMPTooSoon
			continue
		}
		address, _ := netip.ParseAddr(d.Address) // (valid: agentproto.ValidWatched)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			*r = read(ctx, snmp.Target{Local: local, Address: address}, cred)
			if ctx.Err() != nil && r.Error == "" && r.Uptime == 0 && r.Interfaces == nil && r.Supplies == nil && r.Volumes == nil {
				*r = agentproto.SNMPRead{Error: agentproto.SNMPNoTime}
			}
		}()
	}
	wg.Wait()
}

// workCredentials are the SNMP credentials a monitoring's secrets give, by name: the values the server gives with the
// work, each checked against the state's hash, each a secret the state lists for the network, each SNMP's
// credentials; the others left out and said once (their devices read with none: agentproto.SNMPBadSecret). Asked
// only when a device is to be read.
func (a *Agent) workCredentials(ctx context.Context, w agentproto.Work, st *verify.State, n *verify.Network) map[string]agentproto.SNMPSecret {
	out := map[string]agentproto.SNMPSecret{}
	given, err := a.Client.WorkSecrets(ctx, w.ID)
	if err != nil {
		a.Log.Warn("couldn't get a monitoring's SNMP secrets", "network", w.Network, "err", err)
		return out
	}
	kept, report := keepSecrets(st, "", nil, given)
	var notSNMP []string
	for name, k := range kept {
		if !slices.Contains(n.SNMP, name) {
			continue
		}
		s, err := agentproto.ParseSNMPSecret(k.Value)
		if err != nil {
			notSNMP = append(notSNMP, name)
			continue
		}
		out[name] = s
	}
	if report.unknown > 0 || len(report.refused) > 0 || len(report.notText) > 0 || len(notSNMP) > 0 {
		slices.Sort(notSNMP)
		a.Log.Warn("a monitoring's SNMP secrets left out", "network", w.Network, "unknown", report.unknown,
			"not_the_states", strings.Join(report.refused, ","), "not_text", strings.Join(report.notText, ","),
			"not_snmp", strings.Join(notSNMP, ","))
	}
	return out
}

// GiveWorkWait is how long the agent waits to give back a network's work again when the server is taking many (429).
var GiveWorkWait = 15 * time.Second

// giveWork gives the server what came of a network's work: again a few times when the server is taking many, else
// once (the server gives the work to another computer when nothing comes back in time).
func (a *Agent) giveWork(ctx context.Context, w agentproto.Work, res agentproto.WorkResult) {
	for try := 0; ; try++ {
		err := a.Client.GiveWork(ctx, w.ID, res)
		if err == nil {
			return
		}
		if client.Status(err) != http.StatusTooManyRequests || try == 3 {
			a.Log.Warn("couldn't give the server what came of a network's work", "network", w.Network, "err", err)
			return
		}
		sleep(ctx, GiveWorkWait)
	}
}

// workError is an error as a refusal says it: valid UTF-8, at most agentproto.MaxWorkError bytes.
func workError(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if s == "" {
		s = "failed"
	}
	for len(s) > agentproto.MaxWorkError {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// waitWork waits up to d for the network's work being done to end (the agent stopping: it is ended).
func (a *Agent) waitWork(d time.Duration) {
	done := make(chan struct{})
	go func() { a.work.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
	}
}
