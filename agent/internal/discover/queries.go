package discover

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

// listen is a UDP socket at the computer's address in the network, for queries whose answers come back to it.
func listen(env Env) (*net.UDPConn, error) {
	la := &net.UDPAddr{}
	if env.Local.IsValid() {
		la.IP = env.Local.AsSlice()
	}
	return net.ListenUDP("udp4", la)
}

// asking is a UDP socket at the computer's address in the network whose answers one goroutine reads until finish; to
// is where its queries go. A nil one sends nothing.
type asking struct {
	ctx  context.Context
	c    *net.UDPConn
	to   netip.AddrPort
	done chan struct{}
	stop func() bool
}

// ask opens one for queries to `to` (a multicast group's out of the network's adapter only, at that TTL: nil without
// it); take gets each answer with its sender, from the reading goroutine only. A context done ends the reading.
func ask(ctx context.Context, env Env, to netip.AddrPort, ttl int, take func(from netip.Addr, b []byte)) *asking {
	c, err := listen(env)
	if err != nil {
		return nil
	}
	if to.Addr().IsMulticast() {
		p := ipv4.NewPacketConn(c)
		if env.Iface == nil || p.SetMulticastInterface(env.Iface) != nil || p.SetMulticastTTL(ttl) != nil {
			c.Close()
			return nil
		}
		p.SetMulticastLoopback(false)
	}
	a := &asking{ctx: ctx, c: c, to: to, done: make(chan struct{})}
	a.stop = context.AfterFunc(ctx, func() { c.SetReadDeadline(time.Now()) })
	go func() {
		defer close(a.done)
		buf := make([]byte, 9000)
		for fails := 0; fails < 100; { // an error each read (not a deadline's) ends it too
			k, from, err := c.ReadFromUDPAddrPort(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				fails++
				continue
			}
			fails = 0
			take(from.Addr().Unmap(), buf[:k])
		}
	}()
	return a
}

func (a *asking) send(to netip.AddrPort, b []byte) {
	if a != nil {
		a.c.WriteToUDPAddrPort(b, to)
	}
}

// finish reads the answers for wait more (none once the context is done), then closes the socket.
func (a *asking) finish(wait time.Duration) {
	if a == nil {
		return
	}
	if a.ctx.Err() != nil {
		wait = 0
	}
	a.c.SetReadDeadline(time.Now().Add(wait))
	<-a.done
	a.stop()
	a.c.Close()
}

// --- NetBIOS: a node status query to each address (RFC 1002, 4.2.17), its unique workstation and server names

var nbQuery = append(append([]byte{0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20},
	"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"...), 0, 0, 0x21, 0, 1) // "*", NBSTAT, IN

func (a *asking) netbios(env Env, to netip.Addr) {
	port := uint16(netbiosPort)
	if env.netbiosPort > 0 {
		port = uint16(env.netbiosPort)
	}
	a.send(netip.AddrPortFrom(to, port), nbQuery)
}

// nodeStatus is a node status answer's unique names of a workstation (suffix 0x00) and a server (0x20): after the
// header (12 bytes), the name asked (34), its type, class, TTL and length (10), the count of names, 18 bytes each.
func nodeStatus(b []byte) []string {
	if len(b) < 57 || b[0] != nbQuery[0] || b[1] != nbQuery[1] || b[2]&0x80 == 0 {
		return nil
	}
	var out []string
	for i := 0; i < int(b[56]) && 57+(i+1)*18 <= len(b); i++ {
		e := b[57+i*18 : 57+(i+1)*18]
		if e[16]&0x80 != 0 || e[15] != 0x00 && e[15] != 0x20 { // a group's name, or another service's
			continue
		}
		if name := strings.TrimRight(string(e[:15]), " \x00"); name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// --- mDNS: of each address, the name naming it (a PTR query of its reverse name), asked of the link's responders as a
// "legacy unicast" query: from a port of the agent's own, so the answer comes back there and Windows' firewall lets it
// in. Only a device's own answer names it.

func mdnsTo(env Env) netip.AddrPort {
	if env.mdnsTo.IsValid() {
		return env.mdnsTo
	}
	return mdnsGroup
}

func (a *asking) mdns(to netip.Addr) {
	if a == nil {
		return
	}
	if q, err := ptrQuery(to); err == nil {
		a.send(a.to, q)
	}
}

// reverseName is an IPv4 address's name in in-addr.arpa.
func reverseName(a netip.Addr) string {
	b := a.As4()
	return strconv.Itoa(int(b[3])) + "." + strconv.Itoa(int(b[2])) + "." + strconv.Itoa(int(b[1])) + "." +
		strconv.Itoa(int(b[0])) + ".in-addr.arpa."
}

func ptrQuery(a netip.Addr) ([]byte, error) {
	name, err := dnsmessage.NewName(reverseName(a))
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x7777})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	return b.Finish()
}

// ptrAnswers is the names an answer gives addresses (its PTR records of reverse names, in its answers and additional
// records), read as untrusted: dnsmessage checks every bound; a record that doesn't read ends the reading.
func ptrAnswers(b []byte) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || !h.Response || p.SkipAllQuestions() != nil {
		return out
	}
	take := func(rh dnsmessage.ResourceHeader, skip func() error) bool {
		if rh.Type != dnsmessage.TypePTR {
			return skip() == nil
		}
		r, err := p.PTRResource()
		if err != nil {
			return false
		}
		if a, ok := fromReverse(rh.Name.String()); ok {
			if name := strings.TrimSuffix(r.PTR.String(), "."); name != "" {
				out[a] = name
			}
		}
		return true
	}
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if !take(rh, p.SkipAnswer) {
			return out
		}
	}
	if p.SkipAllAuthorities() != nil {
		return out
	}
	for {
		rh, err := p.AdditionalHeader()
		if err != nil || !take(rh, p.SkipAdditional) {
			return out
		}
	}
}

// fromReverse is the address of a name in in-addr.arpa ("4.3.2.1.in-addr.arpa." is 1.2.3.4).
func fromReverse(name string) (netip.Addr, bool) {
	rest, ok := strings.CutSuffix(strings.ToLower(name), ".in-addr.arpa.")
	parts := strings.Split(rest, ".")
	if !ok || len(parts) != 4 {
		return netip.Addr{}, false
	}
	slices.Reverse(parts)
	a, err := netip.ParseAddr(strings.Join(parts, "."))
	return a, err == nil && a.Is4()
}

// --- SSDP: one M-SEARCH to the link (a TTL of 1: no router carries it to another network), and of each device that
// answers from its own address the UPnP description it points to there

type upnp struct{ Name, Maker, Model string }

const msearch = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"

// ssdp sends the M-SEARCH, putting in locs the description's address each device answered with, by its first address.
func ssdp(ctx context.Context, env Env, firstOf map[netip.Addr]netip.Addr, locs map[netip.Addr]string) *asking {
	to := env.ssdpTo
	if !to.IsValid() {
		to = ssdpGroup
	}
	a := ask(ctx, env, to, 1, func(from netip.Addr, b []byte) {
		first, ok := firstOf[from]
		if !ok || locs[first] != "" {
			return
		}
		if loc := location(b); loc != "" && ownURL(loc, from) {
			locs[first] = loc
		}
	})
	a.send(to, []byte(msearch))
	return a
}

// location is an SSDP answer's LOCATION ("" none): an HTTP 200 answer's header.
func location(b []byte) string {
	lines := strings.Split(string(b), "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "HTTP/1.") || !strings.Contains(lines[0], " 200") {
		return ""
	}
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(strings.TrimRight(l, "\r"), ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "location") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ownURL says whether a description's address is one to fetch: http, at the address the device answered from, on
// port 80 or one of 1024 and above but a raw printing port's (9100 to 9102: a request there would be printed). A
// forged answer can still name another port of the device: only one where a GET is harmless.
func ownURL(loc string, from netip.Addr) bool {
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" {
		return false
	}
	a, err := netip.ParseAddr(u.Hostname())
	if err != nil || a.Zone() != "" || a.Unmap() != from {
		return false
	}
	port := 80
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return false
		}
	}
	return port == 80 || port >= 1024 && port <= 65535 && (port < 9100 || port > 9102)
}

// description is what a UPnP description says of the device: its friendly name, maker and model. Fetched from the
// device's own address only, without redirects, a proxy or compression, in 2 seconds, at most 64 KB.
func description(ctx context.Context, env Env, loc string) (upnp, bool) {
	u, err := url.Parse(loc)
	if err != nil {
		return upnp{}, false
	}
	host, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return upnp{}, false
	}
	d := net.Dialer{Timeout: fetchWait}
	if env.Local.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: env.Local.AsSlice()}
	}
	client := &http.Client{Timeout: fetchWait,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				ap, err := netip.ParseAddrPort(addr)
				if err != nil || ap.Addr().Unmap() != host.Unmap() { // the device's own address only
					return nil, errors.New("discover: not the device's address")
				}
				return d.DialContext(ctx, "tcp4", addr)
			}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
	if err != nil {
		return upnp{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return upnp{}, false
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFetch+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(b) > maxFetch {
		return upnp{}, false
	}
	// A control character XML doesn't allow (a device's sloppy name) is a space, not a description refused: byte by
	// byte, as in UTF-8 and ISO-8859-1 alike such a byte is the character
	for i, c := range b {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			b[i] = ' '
		}
	}
	var doc struct {
		Device struct {
			FriendlyName string `xml:"friendlyName"`
			Manufacturer string `xml:"manufacturer"`
			ModelName    string `xml:"modelName"`
		} `xml:"device"`
	}
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.CharsetReader = latin1 // some devices' descriptions say ISO-8859-1
	if dec.Decode(&doc) != nil {
		return upnp{}, false
	}
	return upnp{Name: doc.Device.FriendlyName, Maker: doc.Device.Manufacturer, Model: doc.Device.ModelName}, true
}

// latin1 reads ISO-8859-1 (and ASCII, its part) as UTF-8; another charset isn't read.
func latin1(label string, in io.Reader) (io.Reader, error) {
	switch strings.ToLower(label) {
	case "iso-8859-1", "iso8859-1", "latin1", "us-ascii", "ascii":
	default:
		return nil, errors.New("discover: a description's charset " + strconv.Quote(label))
	}
	b, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(b))
	for _, c := range b {
		out = utf8.AppendRune(out, rune(c))
	}
	return bytes.NewReader(out), nil
}
