package discover

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/lechup/wmanager/internal/agentproto"
)

// udpFake answers each datagram at addr with what answer gives (nil none), keeping who asked.
func udpFake(t *testing.T, addr string, answer func(q []byte) []byte) (netip.AddrPort, func() []netip.Addr) {
	t.Helper()
	c, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatalf("a loopback address %s: %v", addr, err)
	}
	t.Cleanup(func() { c.Close() })
	var mu sync.Mutex
	var asked []netip.Addr
	go func() {
		b := make([]byte, 9000)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			mu.Lock()
			asked = append(asked, from.(*net.UDPAddr).AddrPort().Addr())
			mu.Unlock()
			if a := answer(b[:n]); a != nil {
				c.WriteTo(a, from)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort(), func() []netip.Addr {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(asked)
	}
}

func nodeStatusAnswer(names ...string) []byte {
	b := append([]byte{0x12, 0x34, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0}, nbQuery[12:46]...)
	b = append(b, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 0, byte(len(names)))
	for _, n := range names {
		group := strings.HasPrefix(n, "*") // a group's name: not given
		e := append([]byte((strings.TrimPrefix(n, "*") + strings.Repeat(" ", 15))[:15]), 0x00, 0, 0)
		if group {
			e[16] = 0x80
		}
		b = append(b, e...)
	}
	return b
}

func ptrAnswer(t *testing.T, names map[netip.Addr]string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x7777, Response: true, Authoritative: true})
	b.StartAnswers()
	for a, name := range names {
		b.PTRResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(reverseName(a)), Class: dnsmessage.ClassINET, TTL: 120},
			dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(name)})
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func listenTCP(t *testing.T, addr string, h http.HandlerFunc) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l
}

// A /24 swept and its ARP table read: the printer named by NetBIOS, mDNS and its UPnP description, with its printing
// port open; a device that says nothing listed by its MAC address and address alone, the name the printer's mDNS
// gives it not taken; a phone's random MAC address counted, nothing asked of it; an address outside the subnet, the
// computer's own and a broadcast left out.
func TestRun(t *testing.T) {
	printer, quiet, phone, local := netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.5"),
		netip.MustParseAddr("127.0.0.4"), netip.MustParseAddr("127.0.0.1")
	nb, nbAsked := udpFake(t, "127.0.0.2:0", func([]byte) []byte { return nodeStatusAnswer("PRN-OFFICE", "*WORKGROUP") })
	port := strconv.Itoa(int(nb.Port()))
	udpFake(t, "127.0.0.5:"+port, func([]byte) []byte { return []byte{0x12, 0x34, 0x84} }) // garbage
	_, phoneAsked := udpFake(t, "127.0.0.4:"+port, func([]byte) []byte { return nodeStatusAnswer("ANNAS-PHONE") })
	md, _ := udpFake(t, "127.0.0.2:0", func([]byte) []byte {
		return ptrAnswer(t, map[netip.Addr]string{printer: "prn-office.local.", quiet: "not-its-name.local."})
	})
	web := listenTCP(t, "127.0.0.2:0", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<?xml version="1.0" encoding="ISO-8859-1"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
			<friendlyName>Office printer` + "\x07" + `</friendlyName><manufacturer>Brother</manufacturer><modelName>HL-L2350DW` + "\xae" + `</modelName>
			</device></root>`))
	})
	ss, _ := udpFake(t, "127.0.0.2:0", func([]byte) []byte {
		return []byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: http://" + web.Addr().String() + "/desc.xml\r\n\r\n")
	})
	// The printer's port 9100 open; every other refused
	var mu sync.Mutex
	var dialled []netip.AddrPort
	dial := func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, to)
		mu.Unlock()
		if to == netip.AddrPortFrom(printer, 9100) {
			return net.Dial("tcp4", web.Addr().String())
		}
		return nil, errors.New("refused")
	}
	var pinged sync.Map
	env := Env{Local: local, rate: 5000, netbiosPort: int(nb.Port()), mdnsTo: md, ssdpTo: ss, dial: dial,
		Ping: func(to netip.Addr, _ time.Duration) bool { pinged.Store(to, true); return to == printer },
		Neighbours: func() (map[netip.Addr]string, error) {
			return map[netip.Addr]string{printer: "00:80:77:12:34:56", quiet: "00:16:3E:00:00:05", phone: "da:a1:19:00:00:04",
				netip.MustParseAddr("127.0.0.255"): "ff:ff:ff:ff:ff:ff", netip.MustParseAddr("10.0.0.1"): "00:16:3e:00:00:09",
				local: "00:16:3e:00:00:01"}, nil
		}}
	subnet := netip.MustParsePrefix("127.0.0.0/24")
	got, err := Run(context.Background(), env, subnet)
	if err != nil {
		t.Fatal(err)
	}
	want := agentproto.Discovery{Swept: true, Random: 1, Devices: []agentproto.Found{
		{MAC: "00:80:77:12:34:56", IPv4: []string{"127.0.0.2"}, Ports: []int{9100}, Maker: "Brother", Model: "HL-L2350DW®",
			Names: []agentproto.FoundName{{Source: "netbios", Name: "PRN-OFFICE"}, {Source: "mdns", Name: "prn-office.local"},
				{Source: "ssdp", Name: "Office printer"}}},
		{MAC: "00:16:3e:00:00:05", IPv4: []string{"127.0.0.5"}, Ports: []int{}, Names: []agentproto.FoundName{}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	if !got.Valid(subnet) {
		t.Fatal("not valid")
	}
	n := 0
	pinged.Range(func(k, _ any) bool {
		if k.(netip.Addr) == local {
			t.Error("pinged itself")
		}
		n++
		return true
	})
	if n != 253 {
		t.Errorf("pinged %d addresses", n)
	}
	mu.Lock()
	for _, d := range dialled {
		if d.Addr() == phone || !slices.Contains(agentproto.DiscoveryPorts, int(d.Port())) {
			t.Errorf("dialled %s", d)
		}
	}
	mu.Unlock()
	if a := phoneAsked(); len(a) != 0 {
		t.Errorf("a random MAC address's device asked: %v", a)
	}
	for _, a := range nbAsked() {
		if a != local {
			t.Errorf("asked from %s", a)
		}
	}

	// A subnet above /24: not swept, the ARP table only
	pinged = sync.Map{}
	got, err = Run(context.Background(), env, netip.MustParsePrefix("127.0.0.0/16"))
	pinged.Range(func(any, any) bool { t.Error("swept a /16"); return false })
	if err != nil || got.Swept || len(got.Devices) != 2 {
		t.Fatalf("a /16: %v %+v", err, got)
	}
	// No ARP table, or a subnet a state doesn't take: an error
	for _, p := range []string{"0.0.0.0/0", "127.0.0.0/31", "127.0.0.1/32", "fd00::/64"} {
		if _, err := Run(context.Background(), env, netip.MustParsePrefix(p)); !errors.Is(err, ErrSubnet) {
			t.Errorf("%s: %v", p, err)
		}
	}
	env.Neighbours = func() (map[netip.Addr]string, error) { return nil, errors.New("GetIpNetTable") }
	if _, err := Run(context.Background(), env, subnet); !errors.Is(err, ErrNoNeighbours) {
		t.Fatalf("no ARP table: %v", err)
	}
}

// At most Rate addresses a second in all: each device gets its NetBIOS query and its ports at one tick of the pace,
// nothing of the next device before the next tick; the multicast queries aren't sent without the network's adapter.
func TestPace(t *testing.T) {
	var mu sync.Mutex
	at := map[netip.Addr]int{}
	note := func(a netip.Addr) {
		mu.Lock()
		at[a]++
		mu.Unlock()
	}
	count := func(a netip.Addr) int {
		mu.Lock()
		defer mu.Unlock()
		return at[a]
	}
	nb, _ := udpFake(t, "127.0.0.1:0", func([]byte) []byte { return nil })
	table := map[netip.Addr]string{}
	var devices []netip.Addr
	for i := 17; i < 27; i++ {
		a := netip.AddrFrom4([4]byte{127, 0, 0, byte(i)})
		devices = append(devices, a)
		table[a] = "00:16:3e:00:01:" + strconv.FormatInt(int64(i), 16)
		udpFake(t, a.String()+":"+strconv.Itoa(int(nb.Port())), func([]byte) []byte { note(a); return nil })
	}
	ticks := make(chan time.Time)
	env := Env{Local: netip.MustParseAddr("127.0.0.1"), ticks: ticks, netbiosPort: int(nb.Port()),
		Neighbours: func() (map[netip.Addr]string, error) { return table, nil },
		dial: func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			note(to.Addr())
			return nil, errors.New("refused")
		}}
	type result struct {
		d   agentproto.Discovery
		err error
	}
	done := make(chan result, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		d, err := Run(ctx, env, netip.MustParsePrefix("127.0.0.16/28"))
		done <- result{d, err}
	}()
	each := 1 + len(agentproto.DiscoveryPorts)
	for i, a := range devices {
		ticks <- time.Now()
		for deadline := time.Now().Add(5 * time.Second); count(a) < each && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		if n := count(a); n != each {
			t.Fatalf("%s at its tick: %d queries", a, n)
		}
		for _, later := range devices[i+1:] {
			if n := count(later); n != 0 {
				t.Fatalf("%s before its tick: %d queries", later, n)
			}
		}
	}
	r := <-done
	if r.err != nil || len(r.d.Devices) != 10 || r.d.Swept {
		t.Fatalf("%v %+v", r.err, r.d)
	}
	for _, a := range devices {
		if n := count(a); n != each {
			t.Errorf("%s: %d queries", a, n)
		}
	}
}

// What devices answer is read as untrusted: short or malformed answers give nothing, a description elsewhere, on a
// printing port, too large or redirected isn't taken.
func TestUntrusted(t *testing.T) {
	if nodeStatus(nil) != nil || nodeStatus(make([]byte, 56)) != nil || nodeStatus(nodeStatusAnswer("A")[:60]) != nil {
		t.Error("a short node status")
	}
	b := nodeStatusAnswer("A")
	b[56] = 200 // more names than it has
	if got := nodeStatus(b); !reflect.DeepEqual(got, []string{"A"}) {
		t.Errorf("a count too large: %q", got)
	}
	for _, bad := range [][]byte{nil, {1, 2, 3}, make([]byte, 12)} {
		if len(ptrAnswers(bad)) != 0 {
			t.Errorf("ptrAnswers(%v)", bad)
		}
	}
	a := netip.MustParseAddr("192.168.10.7")
	full := ptrAnswer(t, map[netip.Addr]string{a: "x.local."})
	if got := ptrAnswers(full); got[a] != "x.local" {
		t.Errorf("an answer: %v", got)
	}
	for i := range len(full) - 1 {
		ptrAnswers(full[:i]) // no panic
	}
	if _, ok := fromReverse("7.10.168.192.in-addr.arpa."); !ok {
		t.Error("a reverse name")
	}
	for _, bad := range []string{"in-addr.arpa.", "1.2.3.in-addr.arpa.", "a.b.c.d.in-addr.arpa.", "300.1.1.1.in-addr.arpa."} {
		if _, ok := fromReverse(bad); ok {
			t.Errorf("fromReverse(%q)", bad)
		}
	}
	from := netip.MustParseAddr("192.168.10.7")
	for loc, ok := range map[string]bool{"http://192.168.10.7:80/d.xml": true, "http://192.168.10.7/d.xml": true,
		"http://192.168.10.7:8080/d.xml": true, "http://192.168.10.7:49152/d.xml": true, "http://[::ffff:192.168.10.7]:5000/": true,
		"http://192.168.10.7:9100/": false, "http://192.168.10.7:9102/": false, "http://192.168.10.7:631/": false,
		"http://192.168.10.7:515/": false, "http://192.168.10.7:22/": false, "http://192.168.10.7:65536/": false,
		"http://192.168.10.7:x/": false, "https://192.168.10.7/d.xml": false, "http://192.168.10.8/d.xml": false,
		"http://printer.local/d.xml": false, "http://u:p@192.168.10.7/": false, "file:///etc/passwd": false} {
		if ownURL(loc, from) != ok {
			t.Errorf("ownURL(%q)", loc)
		}
	}
	if location([]byte("NOTIFY * HTTP/1.1\r\nLOCATION: http://x/\r\n")) != "" ||
		location([]byte("HTTP/1.1 200 OK\r\nLocation: http://192.168.10.7/d.xml\r\n")) != "http://192.168.10.7/d.xml" {
		t.Error("location")
	}

	// A description too large, redirecting elsewhere, or in a charset not read: not taken
	web := listenTCP(t, "127.0.0.2:0", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/large":
			w.Write([]byte("<root><device><friendlyName>"))
			w.Write(make([]byte, maxFetch))
		case "/moved":
			http.Redirect(w, r, "http://127.0.0.3/d.xml", http.StatusFound)
		case "/charset":
			w.Write([]byte(`<?xml version="1.0" encoding="Shift_JIS"?><root><device><friendlyName>x</friendlyName></device></root>`))
		}
	})
	env := Env{Local: netip.MustParseAddr("127.0.0.1")}
	for _, p := range []string{"/large", "/moved", "/charset"} {
		if u, ok := description(context.Background(), env, "http://"+web.Addr().String()+p); ok && u.Name != "" {
			t.Errorf("%s taken: %+v", p, u)
		}
	}
}

func TestHosts(t *testing.T) {
	for p, want := range map[string][2]string{"192.168.10.0/24": {"192.168.10.1", "192.168.10.254"},
		"10.0.0.0/8": {"10.0.0.1", "10.255.255.254"}, "192.168.10.4/30": {"192.168.10.5", "192.168.10.6"}} {
		f, l := hosts(netip.MustParsePrefix(p))
		if f.String() != want[0] || l.String() != want[1] {
			t.Errorf("%s: %s %s", p, f, l)
		}
	}
}
