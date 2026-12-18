package snmp

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/lechup/wmanager/internal/agentproto"
)

// The credentials map to gosnmp's: v2c's community; v3's user, authentication and privacy (none: authNoPriv).
func TestClient(t *testing.T) {
	ctx := context.Background()
	target := Target{Local: netip.MustParseAddr("192.168.10.20"), Address: netip.MustParseAddr("192.168.10.7")}
	g, err := client(ctx, target, agentproto.SNMPSecret{Version: "2c", Community: "public-ish"})
	if err != nil || g.Version != gosnmp.Version2c || g.Community != "public-ish" || g.Port != Port || g.Target != "192.168.10.7" ||
		g.LocalAddr != "192.168.10.20:0" || g.Timeout != Timeout || g.Retries != Retries {
		t.Fatalf("v2c: %+v %v", g, err)
	}
	for _, c := range []struct {
		auth, priv string
		a          gosnmp.SnmpV3AuthProtocol
		p          gosnmp.SnmpV3PrivProtocol
		flags      gosnmp.SnmpV3MsgFlags
	}{
		{"sha1", "", gosnmp.SHA, gosnmp.NoPriv, gosnmp.AuthNoPriv},
		{"sha256", "aes128", gosnmp.SHA256, gosnmp.AES, gosnmp.AuthPriv},
		{"sha512", "aes256", gosnmp.SHA512, gosnmp.AES256, gosnmp.AuthPriv},
		{"sha512", "aes256c", gosnmp.SHA512, gosnmp.AES256C, gosnmp.AuthPriv},
	} {
		s := agentproto.SNMPSecret{Version: "3", User: "wm", Auth: c.auth, AuthPass: "auth-pass", Priv: c.priv}
		if c.priv != "" {
			s.PrivPass = "priv-pass"
		}
		g, err := client(ctx, Target{Address: target.Address, Port: 1161}, s)
		usm, _ := g.SecurityParameters.(*gosnmp.UsmSecurityParameters)
		if err != nil || g.Version != gosnmp.Version3 || g.MsgFlags != c.flags || usm == nil || usm.UserName != "wm" ||
			usm.AuthenticationProtocol != c.a || usm.PrivacyProtocol != c.p || g.Port != 1161 || g.LocalAddr != "" ||
			usm.AuthenticationPassphrase != "auth-pass" || usm.PrivacyPassphrase != s.PrivPass {
			t.Fatalf("%s %s: %+v %+v %v", c.auth, c.priv, g, usm, err)
		}
	}
	for _, s := range []agentproto.SNMPSecret{{Version: "1", Community: "x"}, {Version: "3", User: "wm", Auth: "md5"},
		{Version: "3", User: "wm", Auth: "sha1", Priv: "des"}} {
		if _, err := client(ctx, target, s); err == nil {
			t.Fatalf("%+v taken", s)
		}
	}
}

// Nothing read: no answer in time; the monitoring's time up (its context ended); an error answered.
func TestReason(t *testing.T) {
	ctx := context.Background()
	done, cancel := context.WithCancel(ctx)
	cancel()
	for err, want := range map[error]string{
		gosnmp.ErrMaxRetriesExceeded:                       agentproto.SNMPNoAnswer,
		context.DeadlineExceeded:                           agentproto.SNMPNoAnswer,
		errors.New("request timeout (after 1 retries)"):    agentproto.SNMPNoAnswer,
		errors.New("wrong digest"):                         agentproto.SNMPRefused,
		errors.New("unknown user name (usmStatsUnknown…)"): agentproto.SNMPRefused,
	} {
		if got := reason(ctx, err); got != want {
			t.Errorf("%v: %s, not %s", err, got, want)
		}
		if got := reason(done, err); got != agentproto.SNMPNoTime {
			t.Errorf("%v when the time is up: %s", err, got)
		}
	}
}

// A device that doesn't answer: nothing read, no answer; read with the monitoring's time up: no time.
func TestReadNoAnswer(t *testing.T) {
	quiet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	port := uint16(quiet.LocalAddr().(*net.UDPAddr).Port)
	target := Target{Address: netip.MustParseAddr("127.0.0.1"), Port: port}
	s := agentproto.SNMPSecret{Version: "2c", Community: "wm-test"}
	start := time.Now()
	if r := Read(context.Background(), target, s); r.Error != agentproto.SNMPNoAnswer || !r.Valid() {
		t.Fatalf("not answered: %+v", r)
	}
	if took := time.Since(start); took > time.Duration(Retries+1)*Timeout+time.Second {
		t.Fatalf("waited %v", took)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if r := Read(ctx, target, s); r.Error != agentproto.SNMPNoTime {
		t.Fatalf("the time up: %+v", r)
	}
}

// fakeDevice is an SNMP v2c agent of a test's objects on 127.0.0.1: GET and GETBULK, a GET of more than most objects
// answered tooBig (as a printer whose messages are small). It counts the GETs answered so.
type fakeDevice struct {
	conn    net.PacketConn
	mib     map[string]gosnmp.SnmpPDU
	most    int
	tooBigs atomic.Int32
}

func newFakeDevice(t *testing.T, most int, mib map[string]gosnmp.SnmpPDU) *fakeDevice {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	d := &fakeDevice{conn: conn, mib: mib, most: most}
	go d.serve()
	return d
}

func (d *fakeDevice) target() Target {
	return Target{Address: netip.MustParseAddr("127.0.0.1"), Port: uint16(d.conn.LocalAddr().(*net.UDPAddr).Port)}
}

// oidLess orders OIDs as SNMP does, by their numbers.
func oidLess(a, b string) bool {
	as, bs := strings.Split(strings.TrimPrefix(a, "."), "."), strings.Split(strings.TrimPrefix(b, "."), ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, _ := strconv.Atoi(as[i])
		y, _ := strconv.Atoi(bs[i])
		if x != y {
			return x < y
		}
	}
	return len(as) < len(bs)
}

func (d *fakeDevice) serve() {
	dec := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: "wm-test", Logger: gosnmp.NewLogger(nil)}
	oids := slices.Collect(maps.Keys(d.mib))
	slices.SortFunc(oids, func(a, b string) int {
		if oidLess(a, b) {
			return -1
		}
		return 1
	})
	buf := make([]byte, 65536)
	for {
		n, from, err := d.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		req, err := dec.SnmpDecodePacket(buf[:n])
		if err != nil || req.Community != "wm-test" {
			continue
		}
		res := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: req.Community, PDUType: gosnmp.GetResponse,
			RequestID: req.RequestID, Logger: gosnmp.NewLogger(nil)}
		switch req.PDUType {
		case gosnmp.GetRequest:
			if len(req.Variables) > d.most {
				d.tooBigs.Add(1)
				res.Error = gosnmp.TooBig
				break
			}
			for _, v := range req.Variables {
				pdu, ok := d.mib[v.Name]
				if !ok {
					pdu = gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.NoSuchInstance}
				}
				res.Variables = append(res.Variables, pdu)
			}
		case gosnmp.GetBulkRequest:
			from := req.Variables[0].Name
			for _, o := range oids {
				if oidLess(from, o) && len(res.Variables) < int(req.MaxRepetitions) {
					res.Variables = append(res.Variables, d.mib[o])
				}
			}
			if len(res.Variables) == 0 {
				res.Variables = []gosnmp.SnmpPDU{{Name: from, Type: gosnmp.EndOfMibView}}
			}
		default:
			continue
		}
		out, err := res.MarshalMsg()
		if err == nil {
			d.conn.WriteTo(out, from)
		}
	}
}

// A device's objects as read: GETs answered tooBig asked again in halves; an interface whose state isn't given left
// out (not told down); a supply's level out of the MIB's range unknown; a disk in bytes, other storage left out; the
// names cleaned of formatting characters; the uptime at its most.
func TestReadObjects(t *testing.T) {
	pdu := func(oid string, typ gosnmp.Asn1BER, v any) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: typ, Value: v}
	}
	mib := map[string]gosnmp.SnmpPDU{}
	for _, p := range []gosnmp.SnmpPDU{
		pdu(oidUptime, gosnmp.TimeTicks, uint32(1<<32-1)),
		pdu(oidIfDescr+".1", gosnmp.OctetString, []byte("eth0")),
		pdu(oidIfDescr+".2", gosnmp.OctetString, []byte("eth1")),
		pdu(oidIfDescr+".3", gosnmp.OctetString, []byte("wlan0\u202e")),
		pdu(oidIfOper+".1", gosnmp.Integer, 1),
		pdu(oidIfOper+".3", gosnmp.Integer, 2),
		pdu(oidSupplyDescr+".1.1", gosnmp.OctetString, []byte("Black\u200bToner\x00")),
		pdu(oidSupplyMax+".1.1", gosnmp.Integer, 100),
		pdu(oidSupplyLevel+".1.1", gosnmp.Counter64, uint64(1<<40)),
		pdu(oidStorageType+".1", gosnmp.ObjectIdentifier, typeFixedDisk),
		pdu(oidStorageType+".2", gosnmp.ObjectIdentifier, ".1.3.6.1.2.1.25.2.1.2"), // hrStorageRam
		pdu(oidStorageDescr+".1", gosnmp.OctetString, []byte("/volume1")),
		pdu(oidStorageUnits+".1", gosnmp.Integer, 4096),
		pdu(oidStorageSize+".1", gosnmp.Integer, 1000),
		pdu(oidStorageUsed+".1", gosnmp.Integer, 500),
		pdu(oidStorageDescr+".2", gosnmp.OctetString, []byte("Physical memory")),
	} {
		mib[p.Name] = p
	}
	d := newFakeDevice(t, 2, mib)
	r := Read(context.Background(), d.target(), agentproto.SNMPSecret{Version: "2c", Community: "wm-test"})
	want := agentproto.SNMPRead{Uptime: agentproto.MaxUptime,
		Interfaces: []agentproto.Interface{{Name: "eth0", Up: true}, {Name: "wlan0"}},
		Supplies:   []agentproto.Supply{{Name: "Black Toner", Level: -2, Max: 100}},
		Volumes:    []agentproto.Volume{{Name: "/volume1", Size: 4096 * 1000, Used: 4096 * 500}}}
	if !reflect.DeepEqual(r, want) || !r.Valid() {
		t.Fatalf("read %+v, not %+v", r, want)
	}
	if d.tooBigs.Load() == 0 {
		t.Fatal("no GET answered tooBig")
	}
	// A community the device doesn't take: no answer
	r = Read(context.Background(), d.target(), agentproto.SNMPSecret{Version: "2c", Community: "other"})
	if r.Error != agentproto.SNMPNoAnswer {
		t.Fatalf("another community: %+v", r)
	}
}

// The tests' device (tests/snmp, WMANAGER_TEST_SNMP its address and port): read with each version and protocol, its
// uptime, interfaces, the printer's supplies (a level and most the MIB leaves unknown, kept so) and its disks; a wrong
// community gets no answer, a wrong password or user an error.
func TestReadDevice(t *testing.T) {
	addr := os.Getenv("WMANAGER_TEST_SNMP")
	if addr == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("WMANAGER_TEST_SNMP is not set on CI")
		}
		t.Skip("WMANAGER_TEST_SNMP is not set (tests/snmp/README.md)")
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Address: ap.Addr(), Port: ap.Port()}
	ctx := context.Background()
	for name, s := range map[string]agentproto.SNMPSecret{
		"v2c":           {Version: "2c", Community: "wm-test-v2c"},
		"sha1":          {Version: "3", User: "wmsha1", Auth: "sha1", AuthPass: "wm-test-auth-sha1"},
		"sha256 aes128": {Version: "3", User: "wmsha256", Auth: "sha256", AuthPass: "wm-test-auth-256", Priv: "aes128", PrivPass: "wm-test-priv-128"},
		"sha512 aes256": {Version: "3", User: "wmsha512", Auth: "sha512", AuthPass: "wm-test-auth-512", Priv: "aes256", PrivPass: "wm-test-priv-256"},
	} {
		r := Read(ctx, target, s)
		if r.Error != "" || !r.Valid() || r.Uptime < 0 || len(r.Interfaces) == 0 || len(r.Volumes) == 0 {
			t.Fatalf("%s: %+v", name, r)
		}
		t.Logf("%s: %+v", name, r)
		if !slices.ContainsFunc(r.Interfaces, func(i agentproto.Interface) bool { return i.Name == "lo" && i.Up }) {
			t.Errorf("%s: no lo up: %+v", name, r.Interfaces)
		}
		if !slices.Equal(r.Supplies, []agentproto.Supply{{Name: "Black Toner Cartridge", Level: 7, Max: 100}, {Name: "Imaging Drum", Level: -2, Max: -1}}) {
			t.Errorf("%s: supplies %+v", name, r.Supplies)
		}
		for _, v := range r.Volumes {
			if v.Name == "" || v.Size <= 0 || v.Used < 0 || v.Used > v.Size {
				t.Errorf("%s: a volume %+v", name, v)
			}
		}
	}
	start := time.Now()
	if r := Read(ctx, target, agentproto.SNMPSecret{Version: "2c", Community: "not-the-community"}); r.Error != agentproto.SNMPNoAnswer {
		t.Fatalf("a wrong community: %+v", r)
	}
	t.Logf("a wrong community: no answer after %v", time.Since(start).Round(time.Millisecond))
	for name, s := range map[string]agentproto.SNMPSecret{
		"a wrong password": {Version: "3", User: "wmsha256", Auth: "sha256", AuthPass: "not-the-password", Priv: "aes128", PrivPass: "wm-test-priv-128"},
		"an unknown user":  {Version: "3", User: "nobody", Auth: "sha256", AuthPass: "wm-test-auth-256", Priv: "aes128", PrivPass: "wm-test-priv-128"},
	} {
		start := time.Now()
		r := Read(ctx, target, s)
		if r.Error != agentproto.SNMPRefused && r.Error != agentproto.SNMPNoAnswer {
			t.Fatalf("%s: %+v", name, r)
		}
		t.Logf("%s: %s after %v", name, r.Error, time.Since(start).Round(time.Millisecond))
	}
}
