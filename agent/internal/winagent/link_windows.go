package winagent

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/discover"
	"github.com/lechup/wmanager/internal/agentproto"
)

// A network's internet link's calls into Windows (v1.4, part 38c): an ICMP echo with a TTL through IcmpSendEcho2Ex
// (as a discovery's: no raw socket), the hop whose time ran out told by its IP_TTL_EXPIRED_TRANSIT; the server's name
// looked up by DnsQuery past the DNS client's cache.

const (
	ipTTLExpiredTransit = 11013 // IP_TTL_EXPIRED_TRANSIT: a hop on the way answered that the TTL ran out
	dnsQueryBypassCache = 0x8   // DNS_QUERY_BYPASS_CACHE
	dnsFreeRecordList   = 1     // DnsFreeRecordList
	dnsInfoNoRecords    = 9501  // DNS_INFO_NO_RECORDS: the name is there, without an IPv4 address
	dnsSectionAnswer    = 1     // DNS_RECORD's Flags.S.Section of the answer's records
)

// ProbeFrom sends one ICMP echo with that TTL from the computer's address given to the address: the address that
// answered within the time given, in how long (Windows tells it in milliseconds), and whether it was the address
// itself (reached) or a hop whose time ran out; ok false: no answer.
func ProbeFrom(from, to netip.Addr, ttl int, timeout time.Duration) (netip.Addr, time.Duration, bool, bool) {
	h, _, _ := procIcmpCreateFile.Call()
	if h == uintptr(windows.InvalidHandle) {
		return netip.Addr{}, 0, false, false
	}
	defer procIcmpCloseHandle.Call(h)
	data := []byte("wmanager")
	// ICMP_ECHO_REPLY (40 bytes on 64 bits), the data, an ICMP error's 8 and the IP header it quotes, an IO_STATUS_BLOCK
	reply := make([]byte, 256)
	// IP_OPTION_INFORMATION: the TTL, the TOS, the flags, no options (their size and pointer: 16 bytes on 64 bits)
	options := make([]byte, 16)
	options[0] = byte(ttl)
	f, b := from.As4(), to.As4()
	r, _, callErr := procIcmpSendEcho2Ex.Call(h, 0, 0, 0, uintptr(binary.LittleEndian.Uint32(f[:])),
		uintptr(binary.LittleEndian.Uint32(b[:])), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)),
		uintptr(unsafe.Pointer(&options[0])), uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout.Milliseconds()))
	// A hop's answer: the reply's status says so, or the call fails with it (its reply still filled in)
	status := binary.LittleEndian.Uint32(reply[4:8])
	var errno windows.Errno
	if r == 0 {
		if !errors.As(callErr, &errno) || errno != ipTTLExpiredTransit {
			return netip.Addr{}, 0, false, false
		}
		status = ipTTLExpiredTransit
	}
	var a [4]byte
	copy(a[:], reply[0:4])
	answered := netip.AddrFrom4(a)
	rtt := time.Duration(binary.LittleEndian.Uint32(reply[8:12])) * time.Millisecond
	switch {
	case status == 0 && answered == to: // IP_SUCCESS
		return answered, rtt, true, true
	case status == ipTTLExpiredTransit && !answered.IsUnspecified():
		return answered, rtt, false, true
	}
	return netip.Addr{}, 0, false, false
}

// LookupFresh looks a name's IPv4 addresses up by DNS (the hosts file too), past the DNS client's cache: the answer's
// records only; none for a name without one.
func LookupFresh(ctx context.Context, name string) ([]netip.Addr, error) {
	type answer struct {
		addrs []netip.Addr
		err   error
	}
	done := make(chan answer, 1)
	go func() { // DnsQuery waits on its own: the measurement doesn't wait past ctx
		var recs *windows.DNSRecord
		if err := windows.DnsQuery(name, windows.DNS_TYPE_A, dnsQueryBypassCache, nil, &recs, nil); err != nil {
			var errno windows.Errno
			if errors.As(err, &errno) && errno == dnsInfoNoRecords {
				err = nil
			}
			done <- answer{err: err}
			return
		}
		defer windows.DnsRecordListFree(recs, dnsFreeRecordList)
		var out []netip.Addr
		for r := recs; r != nil; r = r.Next {
			if r.Type == windows.DNS_TYPE_A && r.Length >= 4 && r.Dw&3 == dnsSectionAnswer {
				out = append(out, netip.AddrFrom4([4]byte(r.Data[:4])))
			}
		}
		done <- answer{addrs: out}
	}()
	select {
	case a := <-done:
		return a.addrs, a.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Link measures the internet link of the network the computer has that address in (v1.4, part 38c): the server's
// host looked up (by the DNS servers Windows asks, a VPN's maybe), the probes from that address, the request made
// (from that address too). Without an adapter with that address, none.
func Link(ctx context.Context, local netip.Addr, subnet netip.Prefix, host string, request func(context.Context) error) (agentproto.Link, error) {
	if _, ok := DiscoveryEnv(local); !ok {
		return agentproto.Link{}, fmt.Errorf("no adapter has the address %s", local)
	}
	return discover.MeasureLink(ctx, discover.LinkEnv{
		Probe: func(to netip.Addr, ttl int, timeout time.Duration) (netip.Addr, time.Duration, bool, bool) {
			return ProbeFrom(local, to, ttl, timeout)
		},
		Lookup:  LookupFresh,
		Request: request,
	}, host, subnet), nil
}
