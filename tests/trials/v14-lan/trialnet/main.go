// Command trialnet is the v1.4 trial of the network work (docs/trials.md), run as SYSTEM on a test machine whose
// second adapter is on the trials' network (tests/trials/v14-lan): what a Go service finds there through Windows'
// own calls, as the agent would. A module of its own, so the repository's module doesn't take its dependencies.
//
//	trialnet <adapter's IPv4 address> <v2c community> <v3 user> <v3 auth pass> <v3 priv pass> <MAC to wake>
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/gosnmp/gosnmp"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/windows"
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	procSendARP     = iphlpapi.NewProc("SendARP")
	procIcmpCreate  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSend    = iphlpapi.NewProc("IcmpSendEcho")
	procIcmpClose   = iphlpapi.NewProc("IcmpCloseHandle")
	procGetIpNetTab = iphlpapi.NewProc("GetIpNetTable")
)

func say(format string, a ...any) { fmt.Printf(format+"\n", a...) }

func ip4(s string) uint32 { b := net.ParseIP(s).To4(); return binary.LittleEndian.Uint32(b) }

// sendARP asks the address's MAC address (ARP, or the cache)
func sendARP(dst, src string) (net.HardwareAddr, error) {
	mac := make([]byte, 8)
	n := uint32(len(mac))
	r, _, _ := procSendARP.Call(uintptr(ip4(dst)), uintptr(ip4(src)), uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&n)))
	if r != 0 {
		return nil, windows.Errno(r)
	}
	return net.HardwareAddr(mac[:n]), nil
}

// ping sends one ICMP echo through IcmpSendEcho (no raw socket, no administrator needed)
func ping(dst string, timeout time.Duration) bool {
	h, _, _ := procIcmpCreate.Call()
	if h == uintptr(windows.InvalidHandle) {
		return false
	}
	defer procIcmpClose.Call(h)
	data := []byte("wmanager")
	reply := make([]byte, 28+len(data)+8+64)
	r, _, _ := procIcmpSend.Call(h, uintptr(ip4(dst)), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout.Milliseconds()))
	return r > 0 && binary.LittleEndian.Uint32(reply[4:8]) == 0
}

// arpTable is the IPv4 neighbours Windows holds (GetIpNetTable: address, MAC, type)
func arpTable() map[string]string {
	size := uint32(4096)
	var buf []byte
	for tries := 0; ; tries++ {
		buf = make([]byte, size)
		r, _, _ := procGetIpNetTab.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1)
		if r == 0 {
			break
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || tries == 5 { // the table grew between two calls: again
			say("arp table: %v", windows.Errno(r))
			return nil
		}
	}
	n := binary.LittleEndian.Uint32(buf[0:4])
	out := map[string]string{}
	for i := uint32(0); i < n && 4+(i+1)*24 <= uint32(len(buf)); i++ {
		row := buf[4+i*24 : 4+(i+1)*24] // MIB_IPNETROW: index, physlen, phys[8], addr, type
		l := binary.LittleEndian.Uint32(row[4:8])
		addr := net.IP(row[16:20]).String()
		typ := binary.LittleEndian.Uint32(row[20:24])
		if l == 6 && typ != 2 { // 2 invalid
			out[addr] = fmt.Sprintf("%s (type %d)", net.HardwareAddr(row[8:14]), typ)
		}
	}
	return out
}

func adapters() {
	var size uint32 = 15000
	for {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			say("adapters: %v", err)
			return
		}
		for a := first; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
				continue
			}
			var addrs, gws []string
			for u := a.FirstUnicastAddress; u != nil; u = u.Next {
				addrs = append(addrs, fmt.Sprintf("%s/%d", u.Address.IP(), u.OnLinkPrefixLength))
			}
			for g := a.FirstGatewayAddress; g != nil; g = g.Next {
				gws = append(gws, g.Address.IP().String())
			}
			say("adapter %q type %d mac %s addresses %v gateways %v dns suffix %q", windows.UTF16PtrToString(a.FriendlyName),
				a.IfType, net.HardwareAddr(a.PhysicalAddress[:a.PhysicalAddressLength]), addrs, gws, windows.UTF16PtrToString(a.DnsSuffix))
		}
		return
	}
}

func nbName(addr string) string {
	c, err := net.DialTimeout("udp4", addr+":137", time.Second)
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	q := append([]byte{0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20}, []byte("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")...)
	q = append(q, 0, 0, 0x21, 0, 1)
	c.Write(q)
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	r := make([]byte, 1500)
	n, err := c.Read(r)
	if err != nil || n < 57 {
		return fmt.Sprintf("none (%v)", err)
	}
	var names []string
	for i := 0; i < int(r[56]) && 57+i*18+18 <= n; i++ {
		o := 57 + i*18
		names = append(names, fmt.Sprintf("%s<%02X>", strings.TrimSpace(string(r[o:o+15])), r[o+15]))
	}
	return strings.Join(names, ",")
}

// multicast sends q to group:port from the adapter's address (its interface set for the multicast) and collects the
// answers for wait: an mDNS legacy unicast query, an SSDP M-SEARCH
func multicast(local, group string, port int, q []byte, wait time.Duration) [][2]string {
	c, err := net.ListenPacket("udp4", local+":0")
	if err != nil {
		say("multicast: %v", err)
		return nil
	}
	defer c.Close()
	p := ipv4.NewPacketConn(c)
	ifi := ifaceOf(local)
	if err := p.SetMulticastInterface(ifi); err != nil {
		say("multicast interface: %v", err)
	}
	if _, err := c.WriteTo(q, &net.UDPAddr{IP: net.ParseIP(group), Port: port}); err != nil {
		say("multicast send: %v", err)
	}
	var got [][2]string
	end := time.Now().Add(wait)
	for {
		c.SetReadDeadline(end)
		b := make([]byte, 9000)
		n, from, err := c.ReadFrom(b)
		if err != nil {
			return got
		}
		got = append(got, [2]string{from.String(), string(b[:n])})
	}
}

func ifaceOf(addr string) *net.Interface {
	ifs, _ := net.Interfaces()
	for i := range ifs {
		as, _ := ifs[i].Addrs()
		for _, a := range as {
			if strings.HasPrefix(a.String(), addr+"/") {
				return &ifs[i]
			}
		}
	}
	return nil
}

func dnsQuery(name string, typ uint16) []byte {
	q := []byte{0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, byte(typ>>8), byte(typ), 0, 1)
}

// dnsNames reads the answers' names and data (a device's answer is parsed as untrusted: dnsmessage checks bounds)
func dnsNames(b []byte) []string {
	var p dnsmessage.Parser
	if _, err := p.Start(b); err != nil {
		return []string{"bad answer: " + err.Error()}
	}
	if err := p.SkipAllQuestions(); err != nil {
		return []string{"bad answer: " + err.Error()}
	}
	var out []string
	for {
		h, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			// mDNS puts the address records in the additional section
			if err = p.SkipAllAuthorities(); err == nil {
				for {
					if h, err = p.AdditionalHeader(); err != nil {
						break
					}
					out = append(out, record(&p, h, true))
				}
			}
			return out
		}
		if err != nil {
			return append(out, "bad answer: "+err.Error())
		}
		out = append(out, record(&p, h, false))
	}
}

func record(p *dnsmessage.Parser, h dnsmessage.ResourceHeader, additional bool) string {
	var v string
	var err error
	switch h.Type {
	case dnsmessage.TypePTR:
		var r dnsmessage.PTRResource
		if r, err = p.PTRResource(); err == nil {
			v = r.PTR.String()
		}
	case dnsmessage.TypeA:
		var r dnsmessage.AResource
		if r, err = p.AResource(); err == nil {
			v = net.IP(r.A[:]).String()
		}
	default:
		if additional {
			err = p.SkipAdditional()
		} else {
			err = p.SkipAnswer()
		}
		v = h.Type.String()
	}
	if err != nil {
		v = "bad record: " + err.Error()
	}
	return strings.TrimSuffix(h.Name.String(), ".") + " -> " + strings.TrimSuffix(v, ".")
}

func main() {
	if len(os.Args) != 7 {
		say("usage: trialnet <address> <community> <v3 user> <v3 auth> <v3 priv> <mac to wake>")
		os.Exit(2)
	}
	local, community, user, auth, priv, wake := os.Args[1], os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6]
	adapters()
	base := local[:strings.LastIndex(local, ".")]
	gw := base + ".1"
	start := time.Now()
	mac, err := sendARP(gw, local)
	say("gateway %s MAC by SendARP: %s %v (%s)", gw, mac, err, time.Since(start).Round(time.Millisecond))

	// The sweep: ICMP echo, 50 at once, then ARP of the addresses that didn't answer
	start = time.Now()
	var mu sync.Mutex
	var pinged, arped []string
	sem := make(chan struct{}, 50)
	var wg sync.WaitGroup
	for i := 1; i < 255; i++ {
		a := fmt.Sprintf("%s.%d", base, i)
		if a == local {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if ping(a, 800*time.Millisecond) {
				mu.Lock()
				pinged = append(pinged, a)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	say("ping sweep: %s, answered %v", time.Since(start).Round(time.Millisecond), pinged)
	start = time.Now()
	for i := 1; i < 255; i++ {
		a := fmt.Sprintf("%s.%d", base, i)
		if a == local {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if m, err := sendARP(a, local); err == nil {
				mu.Lock()
				arped = append(arped, a+" "+m.String())
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Strings(arped)
	say("ARP sweep: %s, answered %v", time.Since(start).Round(time.Millisecond), arped)
	table := arpTable()
	var keys []string
	for k := range table {
		if strings.HasPrefix(k, base+".") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		say("arp table: %s %s", k, table[k])
	}

	found := []string{gw}
	for _, k := range keys {
		if k != gw && !strings.HasSuffix(k, ".255") {
			found = append(found, k)
		}
	}
	for _, a := range found {
		say("netbios %s: %s", a, nbName(a))
	}
	for _, r := range multicast(local, "224.0.0.251", 5353, dnsQuery("_services._dns-sd._udp.local", 12), 2500*time.Millisecond) {
		say("mdns services from %s: %v", r[0], dnsNames([]byte(r[1])))
	}
	for _, a := range found {
		p := strings.Split(a, ".")
		rev := p[3] + "." + p[2] + "." + p[1] + "." + p[0] + ".in-addr.arpa"
		for _, r := range multicast(local, "224.0.0.251", 5353, dnsQuery(rev, 12), 2500*time.Millisecond) {
			say("mdns name of %s from %s: %v", a, r[0], dnsNames([]byte(r[1])))
		}
	}
	msearch := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"
	for _, r := range multicast(local, "239.255.255.250", 1900, []byte(msearch), 3*time.Second) {
		loc := regexp.MustCompile(`(?im)^LOCATION:\s*(\S+)`).FindStringSubmatch(r[1])
		say("ssdp from %s: %v", r[0], loc)
		if len(loc) == 2 {
			host, _, _ := net.SplitHostPort(r[0])
			if !strings.Contains(loc[1], "//"+host+":") && !strings.Contains(loc[1], "//"+host+"/") {
				say("ssdp: not the device's own address, not fetched")
				continue
			}
			cl := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			if resp, err := cl.Get(loc[1]); err == nil {
				b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
				resp.Body.Close()
				fn := regexp.MustCompile(`<friendlyName>([^<]*)`).FindStringSubmatch(string(b))
				say("ssdp description: %v", fn)
			} else {
				say("ssdp description: %v", err)
			}
		}
	}
	for _, a := range found {
		var open []int
		for _, p := range []int{9100, 631, 445, 80, 443, 22, 3389, 8080} {
			if c, err := net.DialTimeout("tcp4", fmt.Sprintf("%s:%d", a, p), 700*time.Millisecond); err == nil {
				open = append(open, p)
				c.Close()
			}
		}
		say("ports %s: %v", a, open)
	}

	// SNMP: v2c, then v3 (SHA-256, AES-128): the description and a printer's supply
	oids := []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.43.11.1.1.6.1.1", "1.3.6.1.2.1.43.11.1.1.8.1.1", "1.3.6.1.2.1.43.11.1.1.9.1.1"}
	v2 := &gosnmp.GoSNMP{Target: gw, Port: 161, Community: community, Version: gosnmp.Version2c, Timeout: 2 * time.Second, Retries: 1}
	if err := v2.Connect(); err != nil {
		say("snmp v2c: %v", err)
	} else {
		r, err := v2.Get(oids)
		say("snmp v2c: %v", snmpValues(r, err))
		v2.Conn.Close()
	}
	v3 := &gosnmp.GoSNMP{Target: gw, Port: 161, Version: gosnmp.Version3, Timeout: 2 * time.Second, Retries: 1,
		SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.AuthPriv,
		SecurityParameters: &gosnmp.UsmSecurityParameters{UserName: user, AuthenticationProtocol: gosnmp.SHA256,
			AuthenticationPassphrase: auth, PrivacyProtocol: gosnmp.AES, PrivacyPassphrase: priv}}
	if err := v3.Connect(); err != nil {
		say("snmp v3: %v", err)
	} else {
		r, err := v3.Get(oids)
		say("snmp v3: %v", snmpValues(r, err))
		v3.Conn.Close()
	}
	wrong := &gosnmp.GoSNMP{Target: gw, Port: 161, Community: "not-the-community", Version: gosnmp.Version2c, Timeout: 2 * time.Second, Retries: 0}
	if err := wrong.Connect(); err != nil {
		say("snmp v2c, a wrong community: %v", err)
	} else {
		r, err := wrong.Get(oids[:1])
		say("snmp v2c, a wrong community: %v", snmpValues(r, err))
		wrong.Conn.Close()
	}

	// Wake-on-LAN: the magic packet to the network's broadcast address, UDP 9, three times
	hw, err := net.ParseMAC(wake)
	if err == nil {
		pkt := append([]byte{}, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)
		for i := 0; i < 16; i++ {
			pkt = append(pkt, hw...)
		}
		c, err := net.ListenPacket("udp4", local+":0")
		if err == nil {
			sc, _ := c.(*net.UDPConn).SyscallConn()
			sc.Control(func(fd uintptr) {
				windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_BROADCAST, 1)
			})
			for i := 0; i < 3; i++ {
				_, err = c.WriteTo(pkt, &net.UDPAddr{IP: net.ParseIP(base + ".255"), Port: 9})
			}
			c.Close()
		}
		say("wake %s: sent to %s.255:9, %v", hw, base, err)
	}
	say("done")
}

func snmpValues(r *gosnmp.SnmpPacket, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	var out []string
	for _, v := range r.Variables {
		switch b := v.Value.(type) {
		case []byte:
			out = append(out, fmt.Sprintf("%s=%q", v.Name, b))
		default:
			out = append(out, fmt.Sprintf("%s=%v", v.Name, b))
		}
	}
	return strings.Join(out, " ")
}
