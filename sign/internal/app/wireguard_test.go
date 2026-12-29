package app

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/sign/internal/api"
	"github.com/lechup/wmanager/verify"
)

// wgKey is a WireGuard key, as wg.exe writes one.
func wgKey(i int) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i)}, 32)) }

// The VPN server's peers: each computer of a group with a copy of vpn-wireguard in the state verified here, with
// its key only when the computer of that state signed it within 7 days, and its address from the copy. A key the
// server changed, one signed by another computer's key or given with a key that isn't the computer's, one signed
// long ago (a key the computer had before) or later than now, one two computers signed (a copied disk), and one of a
// computer not in the state are warned of, never printed.
func TestWireGuardPeers(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	if _, err := w.anna.run("", "wireguard", "Acme"); err == nil || !strings.Contains(err.Error(), "No state of Acme is verified here yet") {
		t.Fatalf("no state: %v", err)
	}

	privs, ids := map[string]*ecdsa.PrivateKey{}, map[string]string{}
	var computers []verify.Computer
	for _, c := range []struct{ name, group string }{{"PC-01", "office"}, {"pc-02", "office"}, {"PC-03", "office"},
		{"PC-04", "office"}, {"PC-05", "office"}, {"PC-06", "office"}, {"PC-07", "office"}, {"PC-08", "finance"},
		{"PC-10", "office"}, {"PC-11", "office"}, {"PC-12", "office"}, {"PC-13", "office"}} {
		privs[c.name], ids[c.name] = srv.EnrollComputer(w.anna.account, acme, c.name)
		computers = append(computers, verify.Computer{ID: ids[c.name], Name: c.name, Groups: []string{c.group}})
	}
	privs["PC-09"], ids["PC-09"] = srv.EnrollComputer(w.anna.account, acme, "PC-09") // enrolled, not in the state
	item, ok := library.Find("vpn-wireguard")
	if !ok {
		t.Fatal("no vpn-wireguard in the library")
	}
	office, err := library.WithSettings(item.Text, map[string]string{"Name": library.Quote("office"),
		"Addresses": library.Quote("PC-01=10.8.0.2/32; PC-02 = 10.8.0.3/24, fd00::3/128; PC-04=10.8.0.4/32; PC-05=10.8.0.5/32; " +
			"PC-06=10.8.0.6/32; PC-07=10.8.0.7/32; PC-08=10.8.0.8/32; PC-09=10.8.0.9/32; PC-10=10.8.0.10/32; " +
			"PC-11=10.8.0.11/32; PC-12=10.8.0.12/32; PC-13=10.8.0.13/32")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	lab, err := library.WithSettings(item.Text, map[string]string{"Name": library.Quote("lab"), "Addresses": library.Quote("PC-08=10.9.0.8/32")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.Draft(w.anna.account, acme, "state", draft(computers, map[string]string{
		"groups/office/scripts/10-hello.ps1":                srv.File(w.anna.account, acme, []byte("Write-Output 'hello'\r\n")),
		"groups/office/scripts/50-vpn-wireguard-office.ps1": srv.File(w.anna.account, acme, office),
		"groups/finance/scripts/50-vpn-wireguard-lab.ps1":   srv.File(w.anna.account, acme, lab)}))
	input := "1\n"
	for _, c := range computers {
		input += typedID(c.ID) + "\n"
	}
	w.anna.must(input+"yes\n", "sign", "Acme")
	stateAt := srv.NewestState(acme).SignedAt

	// The computers give their keys, signed now (PC-04 none yet; PC-11 and PC-12 the same, one's disk a copy of the
	// other's)
	for name, given := range map[string]map[string]string{
		"PC-01": {"office": wgKey(1)}, "pc-02": {"office": wgKey(2)}, "PC-03": {"office": wgKey(3)}, "PC-05": {"office": wgKey(5)},
		"PC-06": {"office": wgKey(6)}, "PC-07": {"office": wgKey(7)}, "PC-08": {"lab": wgKey(8), "office": wgKey(18)},
		"PC-09": {"office": wgKey(9)}, "PC-10": {"office": wgKey(10)}, "PC-11": {"office": wgKey(20)},
		"PC-12": {"office": wgKey(20)}, "PC-13": {"office": wgKey(13)},
	} {
		if err := srv.GiveWireGuardKeys(ids[name], privs[name], srv.Now(), given); err != nil {
			t.Fatal(err)
		}
	}
	keyAt := srv.Now()
	// A hacked server puts a key of its own in three computers' place: PC-05's changed, PC-06's signed by another
	// computer's key (PC-01's), PC-07's given with a key of the server's as the computer's. It gives PC-10's key of
	// before a new one, signed 8 days ago, and PC-13's signed 10 minutes later than now (a computer with its clock off).
	evil := wgKey(66)
	server, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverSPKI, err := x509.MarshalPKIXPublicKey(&server.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(k *ecdsa.PrivateKey, computer, key string, at time.Time) (string, []byte) {
		signedAt := at.UTC().Format(agentproto.WireGuardTimeFormat)
		d := agentproto.WireGuardDigest(computer, "office", key, signedAt)
		sig, err := ecdsa.SignASN1(rand.Reader, k, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return signedAt, sig
	}
	before, later := srv.Now().Add(-8*24*time.Hour), srv.Now().Add(10*time.Minute)
	lie := func(keys []api.WireGuardKey) []api.WireGuardKey {
		for i, k := range keys {
			switch k.Computer {
			case ids["PC-05"]:
				keys[i].Key = evil
			case ids["PC-06"]:
				keys[i].Key = evil
				keys[i].SignedAt, keys[i].Signature = signed(privs["PC-01"], k.Computer, evil, srv.Now())
			case ids["PC-07"]:
				keys[i].Key, keys[i].ComputerKey = evil, serverSPKI
				keys[i].SignedAt, keys[i].Signature = signed(server, k.Computer, evil, srv.Now())
			case ids["PC-10"]:
				keys[i].Key = wgKey(40)
				keys[i].SignedAt, keys[i].Signature = signed(privs["PC-10"], k.Computer, wgKey(40), before)
			case ids["PC-13"]:
				keys[i].SignedAt, keys[i].Signature = signed(privs["PC-13"], k.Computer, wgKey(13), later)
			}
		}
		return keys
	}

	// Bob takes the new state as he runs it: said beside the output, which is the configuration only
	w.bob.rewriteWireGuard = lie
	out := w.bob.must("", "wireguard", "Acme")
	when := func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }
	want := "# Acme · group finance · tunnel lab · state 1 signed " + when(stateAt) + " by Anna\n" +
		"[Peer]\n# PC-08 · key signed " + when(keyAt) + "\nPublicKey = " + wgKey(8) + "\nAllowedIPs = 10.9.0.8/32\n" +
		"\n" +
		"# Acme · group office · tunnel office · state 1 signed " + when(stateAt) + " by Anna\n" +
		"# PC-03: no address in the copy's Addresses (add it there); its public key: " + wgKey(3) + "\n" +
		"# PC-04: no key of this tunnel signed by the computer yet (it makes it at the item's first run and gives it with its inventory)\n" +
		"# PC-05: its key of this tunnel doesn't check, not printed (see the warning)\n" +
		"# PC-06: its key of this tunnel doesn't check, not printed (see the warning)\n" +
		"# PC-07: its key of this tunnel doesn't check, not printed (see the warning)\n" +
		"# PC-10: its key of this tunnel was signed " + when(before) + ", more than 7 days ago: not printed until the computer signs it again (within a day once it is on)\n" +
		"# PC-11: its key of this tunnel is another computer's too, each signing it (a copy of one computer's disk?): not printed\n" +
		"# PC-12: its key of this tunnel is another computer's too, each signing it (a copy of one computer's disk?): not printed\n" +
		"# PC-13: its key of this tunnel doesn't check, not printed (see the warning)\n" +
		"\n" +
		"[Peer]\n# PC-01 · key signed " + when(keyAt) + "\nPublicKey = " + wgKey(1) + "\nAllowedIPs = 10.8.0.2/32\n" +
		"\n" +
		"[Peer]\n# pc-02 · key signed " + when(keyAt) + "\nPublicKey = " + wgKey(2) + "\nAllowedIPs = 10.8.0.3/32, fd00::3/128\n"
	if out != want {
		t.Fatalf("the peers:\n%s\nnot:\n%s", out, want)
	}
	errs := w.bob.errs.String()
	label := func(name string) string { return name + " (" + ids[name][:8] + ")" }
	for _, warning := range []string{
		"New state 1, signed by Anna",
		"Warning: the key of " + label("PC-05") + ", tunnel office, isn't printed: it isn't signed by the computer's key.",
		"Warning: the key of " + label("PC-06") + ", tunnel office, isn't printed: it isn't signed by the computer's key.",
		"Warning: the key of " + label("PC-07") + ", tunnel office, isn't printed: the computer's key the server gives isn't the one its id is the hash of.",
		"Warning: the key of ? (" + ids["PC-09"][:8] + "), tunnel office, isn't printed: the computer isn't in the state verified here.",
		"Warning: the key of " + label("PC-10") + ", tunnel office, isn't printed: signed " + when(before) +
			": older than 7 days; the computer signs it again within a day once it is on.",
		"Warning: the key of " + label("PC-11") + ", tunnel office, isn't printed: the same key is signed by " + label("PC-12") +
			" too (a copy of one computer's disk?): neither is printed.",
		"Warning: the key of " + label("PC-12") + ", tunnel office, isn't printed: the same key is signed by " + label("PC-11") + " too",
		"Warning: the key of " + label("PC-13") + ", tunnel office, isn't printed: signed " + when(later) +
			": more than 5 minutes after this computer's time (a clock is off).",
	} {
		if !strings.Contains(errs, warning) {
			t.Errorf("no %q:\n%s", warning, errs)
		}
	}
	for _, k := range []string{evil, wgKey(9), wgKey(10), wgKey(13), wgKey(18), wgKey(20), wgKey(40)} {
		if strings.Contains(out, "PublicKey = "+k) {
			t.Fatalf("a key that doesn't check, of a computer not in the state, or not of the group's tunnel, printed (%s):\n%s", k, out)
		}
	}

	// Two keys of a tunnel the computer signed (an old one given again, within the 7 days): neither printed
	w.bob.rewriteWireGuard = func(keys []api.WireGuardKey) []api.WireGuardKey {
		spki, _ := x509.MarshalPKIXPublicKey(&privs["PC-01"].PublicKey)
		at, sig := signed(privs["PC-01"], ids["PC-01"], wgKey(11), srv.Now().Add(-6*24*time.Hour))
		return append(keys, api.WireGuardKey{Computer: ids["PC-01"], ComputerKey: spki, Tunnel: "office", Key: wgKey(11),
			SignedAt: at, Signature: sig})
	}
	out = w.bob.must("", "wireguard", "Acme")
	if !strings.Contains(out, "# PC-01: the server gives two keys of this tunnel, each signed by the computer: neither is printed\n") ||
		strings.Contains(out, wgKey(1)) || strings.Contains(out, wgKey(11)) ||
		!strings.Contains(w.bob.errs.String(), "the server gives two keys of the tunnel, each signed by the computer") {
		t.Fatalf("two keys:\n%s%s", out, w.bob.errs.String())
	}

	// A computer marked lost is no peer until its found: its key as a comment only (v1.2, requirement 30)
	w.bob.rewriteWireGuard = nil
	srv.Draft(w.anna.account, acme, "lost", map[string]any{"computer": ids["pc-02"], "action": "lock", "message": ""})
	w.anna.must("1\n"+ids["pc-02"][:8]+"\nyes\n", "sign", "Acme")
	out = w.bob.must("", "wireguard", "Acme")
	if !strings.Contains(out, "# pc-02 is marked lost: its key "+wgKey(2)+" is no peer until its found (take it off the VPN server)\n") ||
		strings.Contains(out, "PublicKey = "+wgKey(2)) || !strings.Contains(out, "PublicKey = "+wgKey(1)) {
		t.Fatalf("a lost computer's key:\n%s", out)
	}
	srv.Advance(time.Minute)
	srv.Draft(w.anna.account, acme, "found", map[string]any{"computer": ids["pc-02"]})
	w.anna.must("1\n"+ids["pc-02"][:8]+"\nyes\n", "sign", "Acme")
	if out := w.bob.must("", "wireguard", "Acme"); !strings.Contains(out, "PublicKey = "+wgKey(2)) {
		t.Fatalf("found, its key not printed again:\n%s", out)
	}

	// The server gives them to the company's administrators only: a person of it is told so
	carol := newPerson(t, srv, srv.Person("carol@example.com", acme, "person"))
	carol.connect()
	carol.must(w.fp+"\n", "company", "trust", "Acme")
	if out, err := carol.run("", "wireguard", "Acme"); err == nil || !strings.Contains(err.Error(), "You are not an administrator of Acme") {
		t.Fatalf("a person: %v\n%s", err, out)
	}
}

// A found signed with a key a later admin list dropped ends the lost only when it was seen here while it stood: one
// first seen after the list (its holder dates it as they like) leaves the computer no peer, said in a warning.
func TestWireGuardFoundUnseen(t *testing.T) {
	w := setup(t)
	srv, acme := w.srv, w.company
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	privs, ids := map[string]*ecdsa.PrivateKey{}, map[string]string{}
	var computers []verify.Computer
	input := "1\n"
	for _, name := range []string{"PC-01", "PC-02"} {
		privs[name], ids[name] = srv.EnrollComputer(w.anna.account, acme, name)
		computers = append(computers, verify.Computer{ID: ids[name], Name: name, Groups: []string{"office"}})
		input += typedID(ids[name]) + "\n"
	}
	item, _ := library.Find("vpn-wireguard")
	office, err := library.WithSettings(item.Text, map[string]string{"Name": library.Quote("office"),
		"Addresses": library.Quote("PC-01=10.8.0.1/32; PC-02=10.8.0.2/32")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.Draft(w.anna.account, acme, "state", draft(computers, map[string]string{
		"groups/office/scripts/50-vpn-wireguard-office.ps1": srv.File(w.anna.account, acme, office)}))
	w.anna.must(input+"yes\n", "sign", "Acme")
	for i, name := range []string{"PC-01", "PC-02"} {
		if err := srv.GiveWireGuardKeys(ids[name], privs[name], srv.Now(), map[string]string{"office": wgKey(i + 1)}); err != nil {
			t.Fatal(err)
		}
		srv.Draft(w.anna.account, acme, "lost", map[string]any{"computer": ids[name], "action": "lock", "message": ""})
		w.anna.must("1\n"+ids[name][:8]+"\nyes\n", "sign", "Acme")
	}
	// PC-02's found by Bob, seen here while his key stands
	srv.Advance(time.Minute)
	srv.Draft(w.bob.account, acme, "found", map[string]any{"computer": ids["PC-02"]})
	w.bob.must("1\n"+ids["PC-02"][:8]+"\nyes\n", "sign", "Acme")
	if out := w.anna.must("", "wireguard", "Acme"); !strings.Contains(out, "PublicKey = "+wgKey(2)) || strings.Contains(out, "PublicKey = "+wgKey(1)) {
		t.Fatalf("before the list:\n%s", out)
	}
	// Bob's key dropped; whoever holds it signs PC-01's found, dated a second after its lost
	srv.Advance(time.Minute)
	w.anna.must("2\nyes\nno\n", "admins", "remove", "Acme")
	lost := srv.Marks(w.anna.account, acme, ids["PC-01"])[0]
	forged := forgedFound(t, w, w.bob, ids["PC-01"], lost.SignedAt.Add(time.Second))
	w.anna.rewriteMarks = func(ms []verify.Signed) []verify.Signed { return append(ms, forged) }
	out := w.anna.must("", "wireguard", "Acme")
	if !strings.Contains(out, "# PC-01 is marked lost: its key "+wgKey(1)+" is no peer until its found") ||
		strings.Contains(out, "PublicKey = "+wgKey(1)) || !strings.Contains(out, "PublicKey = "+wgKey(2)) {
		t.Fatalf("a found first seen after its key was dropped took a lost computer's key as a peer:\n%s", out)
	}
	if !strings.Contains(w.anna.errs.String(), "Warning: PC-01 ("+ids["PC-01"][:8]+") stays marked lost: its found signed ") {
		t.Fatalf("not warned: %s", w.anna.errs.String())
	}
}

// Nor are they taken from a removed administrator's state, which names the computers of its groups as it liked; a
// copy whose settings don't read as the library writes them is said, its peers not printed.
func TestWireGuardRefusals(t *testing.T) {
	w, o3, _ := withState(t)
	srv, acme := w.srv, w.company
	item, _ := library.Find("vpn-wireguard")
	byHand := strings.Replace(string(item.Text), "$Name                = 'office'", "$Name                = \"office\"", 1)
	if byHand == string(item.Text) {
		t.Fatal("the item's $Name line isn't as the test knows it")
	}
	srv.Draft(w.anna.account, acme, "state", draft([]verify.Computer{o3}, map[string]string{
		"groups/office/scripts/50-vpn-wireguard-office.ps1": srv.File(w.anna.account, acme, []byte(byHand))}))
	w.anna.must("1\nyes\n", "sign", "Acme")
	out := w.anna.must("", "wireguard", "Acme")
	if out != "" || !strings.Contains(w.anna.errs.String(),
		"Warning: the settings of groups/office/scripts/50-vpn-wireguard-office.ps1 don't read as the library's vpn-wireguard writes them") {
		t.Fatalf("a copy changed by hand:\n%s%s", out, w.anna.errs.String())
	}

	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv.Draft(w.bob.account, acme, "state", draft([]verify.Computer{o3}, map[string]string{}))
	w.bob.must("1\nyes\n", "sign", "Acme")
	w.anna.must("", "")
	w.anna.must("2\nyes\n", "admins", "remove", "Acme")
	if out, err := w.anna.run("", "wireguard", "Acme"); err == nil || !strings.Contains(err.Error(), "aren't taken for the VPN server") {
		t.Fatalf("a removed admin's state: %v\n%s", err, out)
	}
}

// The addresses in a copy's list, as the computer finds its own: regardless of case and of spaces, the first entry
// that names it; each alone for the VPN server.
func TestWireGuardAddress(t *testing.T) {
	list := "PC-01=10.8.0.2/32; pc-02 = 10.8.0.3/24 ,fd00::3/64;PC-03=;PC-04=10.8.0.4;PC-05=10.8.0.5/32;PC-05=10.8.0.50/32; =10.8.0.9/32"
	for computer, want := range map[string][2]string{
		"PC-01": {"10.8.0.2/32", "10.8.0.2/32"},
		"PC-02": {"10.8.0.3/32, fd00::3/128", "10.8.0.3/24 ,fd00::3/64"},
		"PC-03": {"", ""},
		"PC-04": {"", "10.8.0.4"},
		"pc-05": {"10.8.0.5/32", "10.8.0.5/32"},
		"PC-06": {"", ""},
	} {
		if ips, raw := wireGuardAddress(list, computer); ips != want[0] || raw != want[1] {
			t.Errorf("%s: %q %q", computer, ips, raw)
		}
	}
}
