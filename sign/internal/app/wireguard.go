package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/sign/internal/api"
	"github.com/lechup/wmanager/verify"
)

// The VPN server's peers (v1.1, requirement 40; decided 2026-12-03). Each computer of a group with the library's
// vpn-wireguard makes its own WireGuard key; its public key, added on the company's VPN server, lets in whoever has
// the private key as that computer. It reaches the administrator through the server, so a hacked server could show
// a key of its own: the computer signs it with its own key, whose id (the SHA-256 of its public key) the signed
// state names, with the time (again at least once in 20 hours). wmanager-sign prints a key only when that signature
// checks with the key of a computer of the state verified here and is no older than 7 days (a key the computer had
// before a new one can't be passed off as its key for longer), with the computer's address from the group's copy of
// the item, signed in that state.

// wgCheck is a computer's key of a tunnel as checked: the tunnel's name as given, the key and when the computer
// signed it, and, for one not printed, the section's comment on it (wireguard.refusedkey, stalekey, twicekey or
// clonedkey).
type wgCheck struct {
	tunnel, key string
	at          time.Time
	note        string
}

// wireguard prints the WireGuard server's peers of the company's computers: for each group's copy of vpn-wireguard
// in the state verified here, a section to paste into the VPN server's configuration. Everything else it says goes
// to the warnings (Err), so what it prints is that configuration only.
func (a *App) wireguard(ctx context.Context, which string) error {
	s, err := a.connected()
	if err != nil {
		return err
	}
	// What is said while the company and its state are brought up to the server's goes to the warnings too
	out := a.Out
	a.Out = a.errOut()
	c, h, ch, err := a.held(ctx, s, which)
	var b *base
	switch {
	case err == nil && c.Role != "admin": // the server gives the keys to the company's administrators only
		err = a.fail("err.notadmin", show.Visible(h.Name))
	case err == nil:
		b, err = a.loadState(ctx, s, c, h, ch)
	}
	a.Out = out
	if err != nil {
		return err
	}
	st := b.st
	if st == nil {
		return a.fail("wireguard.nostate", show.Visible(h.Name))
	}
	// A removed key's state names the computers of its groups as it liked: none of it is taken for the VPN server
	if b.foreign {
		return a.fail("wireguard.foreign", show.Visible(h.Name), show.Visible(b.foreignBy))
	}
	keys, err := s.client.WireGuardKeys(ctx, c.ID)
	if err != nil {
		return a.apiErr(s, err)
	}
	// A computer marked lost (v1.2, requirement 30) is no peer until its found: its key only as a comment, to be
	// taken off the VPN server
	marks, err := a.checkedMarks(ctx, s, c, h, ch)
	if err != nil {
		return err
	}
	lost := lostComputers(marks)
	names := map[string]string{}
	for _, co := range st.Computers {
		names[co.ID] = co.Name
	}
	for _, id := range slices.Sorted(maps.Keys(lost)) {
		if f := unprovenFound(marks[id]); f != nil {
			a.warn("wireguard.unproven", computerLabel(id, names), a.when(f.mark.SignedAt), show.Visible(f.signer))
		}
	}
	// By computer, by the tunnel's name in lower case (a file's, on Windows): each key as checked, one that checks
	// before one that doesn't
	checked := map[string]map[string]*wgCheck{}
	now := a.Now()
	for _, k := range keys {
		t := strings.ToLower(k.Tunnel)
		at, why, note := a.checkWireGuard(k, names, now)
		if why != "" {
			a.warn("wireguard.refused", computerLabel(k.Computer, names), show.Clip(k.Tunnel, 40), why)
		}
		if checked[k.Computer] == nil {
			checked[k.Computer] = map[string]*wgCheck{}
		}
		switch prev := checked[k.Computer][t]; {
		case prev == nil, note == "" && prev.note != "" && prev.note != "wireguard.twicekey":
			checked[k.Computer][t] = &wgCheck{tunnel: k.Tunnel, key: k.Key, at: at, note: note}
		case note == "" && prev.note == "" && prev.key != k.Key:
			// The server keeps one: it gives another one the computer signed too (before a new one)
			prev.note = "wireguard.twicekey"
			a.warn("wireguard.refused", computerLabel(k.Computer, names), k.Tunnel, a.t("wireguard.why.twice"))
		}
	}
	// One key signed by two computers (a copy of one's disk): which of them it lets in isn't known, so neither
	owners := map[string][]string{} // computers by key
	for _, id := range slices.Sorted(maps.Keys(checked)) {
		for _, k := range checked[id] {
			if k.note == "" && !slices.Contains(owners[k.key], id) {
				owners[k.key] = append(owners[k.key], id)
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(checked)) {
		for _, t := range slices.Sorted(maps.Keys(checked[id])) {
			k := checked[id][t]
			if k.note != "" || len(owners[k.key]) < 2 {
				continue
			}
			var others []string
			for _, o := range owners[k.key] {
				if o != id {
					others = append(others, computerLabel(o, names))
				}
			}
			k.note = "wireguard.clonedkey"
			a.warn("wireguard.refused", computerLabel(id, names), k.tunnel, a.t("wireguard.why.cloned", strings.Join(others, ", ")))
		}
	}

	signer := ""
	if ad, ok := ch.AdminKeys()[b.signed.Key]; ok {
		signer = ad.Name
	} else if signer = formerSigner(ch, *b.signed); signer == "" {
		signer = "?"
	}
	copies, sections := 0, 0
	for _, p := range slices.Sorted(maps.Keys(st.Files)) {
		if library.KindOf(p) != "script" { // groups/<group>/scripts/<file>.ps1
			continue
		}
		text, err := a.fetch(ctx, s, c, st.Files[p])
		if err != nil {
			a.warn("wireguard.unread", show.Visible(p), err.Error())
			continue
		}
		if item, _, _, ok := library.Header(text); !ok || !strings.EqualFold(item, "vpn-wireguard") {
			continue
		}
		copies++
		tunnel, addresses, ok := wireGuardSettings(text)
		if !ok {
			a.warn("wireguard.settings", show.Visible(p))
			continue
		}
		group := strings.Split(p, "/")[1]
		var members []verify.Computer
		for _, co := range st.Computers {
			if slices.ContainsFunc(st.ViewOf(co.ID).Groups, func(g string) bool { return strings.EqualFold(g, group) }) {
				members = append(members, co)
			}
		}
		slices.SortStableFunc(members, func(x, y verify.Computer) int {
			return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name))
		})
		// The section: what isn't a peer first, as comments, then the peers
		var notes, peers []string
		if len(members) == 0 {
			notes = append(notes, a.t("wireguard.nocomputers"))
		}
		for _, co := range members {
			name := show.Visible(co.Name)
			k := checked[co.ID][strings.ToLower(tunnel)]
			switch {
			case k == nil:
				notes = append(notes, a.t("wireguard.nokey", name))
				continue
			case k.note == "wireguard.stalekey":
				notes = append(notes, a.t(k.note, name, a.when(k.at)))
				continue
			case k.note != "":
				notes = append(notes, a.t(k.note, name))
				continue
			case lost[co.ID]:
				notes = append(notes, a.t("wireguard.lostkey", name, k.key))
				continue
			}
			switch ips, raw := wireGuardAddress(addresses, co.Name); {
			case raw == "":
				notes = append(notes, a.t("wireguard.noaddress", name, k.key))
			case ips == "":
				notes = append(notes, a.t("wireguard.badaddress", name, show.Visible(raw), k.key))
			default:
				peers = append(peers, fmt.Sprintf("[Peer]\n# %s\nPublicKey = %s\nAllowedIPs = %s\n",
					a.t("wireguard.peer", name, a.when(k.at)), k.key, ips))
			}
		}
		if sections++; sections > 1 {
			fmt.Fprintln(a.Out)
		}
		fmt.Fprintln(a.Out, "# "+a.t("wireguard.head", show.Visible(h.Name), show.Visible(group), tunnel, st.Serial,
			a.when(st.SignedAt), show.Visible(signer)))
		for _, n := range notes {
			fmt.Fprintln(a.Out, "# "+n)
		}
		for i, peer := range peers {
			if i > 0 || len(notes) > 0 {
				fmt.Fprintln(a.Out)
			}
			fmt.Fprint(a.Out, peer)
		}
	}
	if copies == 0 {
		a.warn("wireguard.none", show.Visible(h.Name), st.Serial)
	}
	return nil
}

// checkWireGuard is when the computer signed a key the server gives, and why it isn't printed with the section's
// comment on it ("" when it checks): the computer's key the server gives must be the one its id is the hash of, an
// ECDSA P-256 key, of a computer of the state verified here; its signature of the tunnel's name, the key and the
// time must check with it, and the time be within agentproto.WireGuardMaxAge before now (agentproto.WireGuardAhead
// after it at most, as clocks differ).
func (a *App) checkWireGuard(k api.WireGuardKey, names map[string]string, now time.Time) (at time.Time, why, note string) {
	refused := func(why string) (time.Time, string, string) { return time.Time{}, why, "wireguard.refusedkey" }
	if agentproto.ID(k.ComputerKey) != k.Computer {
		return refused(a.t("wireguard.why.id"))
	}
	if _, ok := names[k.Computer]; !ok {
		return refused(a.t("wireguard.why.notinstate"))
	}
	pub, err := x509.ParsePKIXPublicKey(k.ComputerKey)
	key, ok := pub.(*ecdsa.PublicKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return refused(a.t("wireguard.why.computerkey"))
	}
	at, timeOK := agentproto.ParseWireGuardTime(k.SignedAt)
	if !agentproto.ValidTunnel(k.Tunnel) || !agentproto.ValidWireGuardKey(k.Key) || !timeOK {
		return refused(a.t("wireguard.why.form"))
	}
	d := agentproto.WireGuardDigest(k.Computer, k.Tunnel, k.Key, k.SignedAt)
	if !ecdsa.VerifyASN1(key, d[:], k.Signature) {
		return refused(a.t("wireguard.why.signature"))
	}
	switch {
	case at.Sub(now) > agentproto.WireGuardAhead:
		return at, a.t("wireguard.why.future", a.when(at)), "wireguard.refusedkey"
	case now.Sub(at) > agentproto.WireGuardMaxAge:
		return at, a.t("wireguard.why.stale", a.when(at)), "wireguard.stalekey"
	}
	return at, "", ""
}

// computerLabel is a computer as a warning names it: its name in the state, or the start of the id the server gave.
func computerLabel(id string, names map[string]string) string {
	if n, ok := names[id]; ok {
		return show.Visible(n) + " (" + id[:8] + ")"
	}
	return "? (" + show.Visible(id[:min(len(id), 8)]) + ")"
}

// wireGuardSettings are a copy's tunnel's name and its list of addresses, as the library's item has them in its
// settings; ok false for a copy whose settings don't read so (changed by hand otherwise).
func wireGuardSettings(text []byte) (tunnel, addresses string, ok bool) {
	set, err := library.Settings(text)
	if err != nil {
		return "", "", false
	}
	var name, list string
	var haveName, haveList bool
	for _, s := range set { // PowerShell's variables regardless of case; the last one counts
		switch {
		case strings.EqualFold(s.Name, "Name"):
			name, haveName = library.Unquote(s.Value)
		case strings.EqualFold(s.Name, "Addresses"):
			list, haveList = library.Unquote(s.Value)
		}
	}
	if !haveName || !haveList || !agentproto.ValidTunnel(name) {
		return "", "", false
	}
	return name, list, true
}

var addressSplit = regexp.MustCompile(`[,\s]+`)

// wireGuardAddress is a computer's address in a copy's list "NAME=10.8.0.2/32; OTHER=10.8.0.3/32,fd00::3/128" as
// the computer finds it (lib\WireGuard.ps1: its name regardless of case, the first entry that has it), as the VPN
// server's AllowedIPs: each address alone (/32, /128), whatever the network the computer's interface takes with it.
// raw is the entry's value ("" none); ips is "" when one of it isn't an address with its length.
func wireGuardAddress(list, computer string) (ips, raw string) {
	for _, e := range strings.Split(list, ";") {
		name, value, _ := strings.Cut(e, "=")
		if value == "" || !strings.EqualFold(strings.TrimSpace(name), computer) {
			continue
		}
		var out []string
		for _, v := range addressSplit.Split(value, -1) {
			if v == "" {
				continue
			}
			p, err := netip.ParsePrefix(v)
			if err != nil {
				return "", strings.TrimSpace(value)
			}
			out = append(out, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()).String())
		}
		if len(out) == 0 {
			return "", strings.TrimSpace(value)
		}
		return strings.Join(out, ", "), strings.TrimSpace(value)
	}
	return "", ""
}
