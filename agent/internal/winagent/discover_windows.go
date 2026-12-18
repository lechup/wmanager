package winagent

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/discover"
	"github.com/lechup/wmanager/internal/agentproto"
)

// A network's discovery's calls into Windows (v1.4, agent/internal/discover), as trial 43 made them: an ICMP echo
// through IcmpSendEcho2Ex (no raw socket), the ARP table through GetIpNetTable.
var (
	procIcmpCreateFile   = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho2Ex  = iphlpapi.NewProc("IcmpSendEcho2Ex")
	procDeleteIpNetEntry = iphlpapi.NewProc("DeleteIpNetEntry")
	procIcmpCloseHandle  = iphlpapi.NewProc("IcmpCloseHandle")
	procGetIpNetTable    = iphlpapi.NewProc("GetIpNetTable")
)

// DiscoveryEnv is what a discovery needs of this Windows in the network the computer has that address in: its
// adapter there, and that adapter's part of the ARP table only (not another adapter's, a VPN's whose subnet is the
// same). Without such an adapter, nothing to discover.
func DiscoveryEnv(local netip.Addr) (discover.Env, bool) {
	ifs, _ := net.Interfaces()
	for i := range ifs {
		addrs, _ := ifs[i].Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == local {
				index := ifs[i].Index
				return discover.Env{Local: local, Iface: &ifs[i], Ping: Ping,
					Neighbours: func() (map[netip.Addr]string, error) { return Neighbours(index) }}, true
			}
		}
	}
	return discover.Env{}, false
}

// Discover does a discovery of a network's devices from the computer's address there (v1.4, part 16b): through the
// adapter that has it, none without one.
func Discover(ctx context.Context, local netip.Addr, subnet netip.Prefix) (agentproto.Discovery, error) {
	env, ok := DiscoveryEnv(local)
	if !ok {
		return agentproto.Discovery{}, fmt.Errorf("no adapter has the address %s", local)
	}
	return discover.Run(ctx, env, subnet)
}

// Ping sends one ICMP echo to the address, saying whether it was answered within the time given.
func Ping(to netip.Addr, timeout time.Duration) bool {
	_, ok := EchoFrom(netip.IPv4Unspecified(), to, timeout)
	return ok
}

// EchoFrom sends one ICMP echo to the address from the computer's own address given (0.0.0.0: the one Windows
// picks), saying whether it was answered within the time given, and in how long (Windows tells it in milliseconds).
func EchoFrom(from, to netip.Addr, timeout time.Duration) (time.Duration, bool) {
	h, _, _ := procIcmpCreateFile.Call()
	if h == uintptr(windows.InvalidHandle) {
		return 0, false
	}
	defer procIcmpCloseHandle.Call(h)
	data := []byte("wmanager")
	reply := make([]byte, 64+len(data)+8) // ICMP_ECHO_REPLY (40 bytes on 64 bits), the data, an ICMP error's 8
	f, b := from.As4(), to.As4()
	// No event or APC routine: it answers when the reply came, or the time is up
	r, _, _ := procIcmpSendEcho2Ex.Call(h, 0, 0, 0, uintptr(binary.LittleEndian.Uint32(f[:])), uintptr(binary.LittleEndian.Uint32(b[:])),
		uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0, uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)),
		uintptr(timeout.Milliseconds()))
	if r == 0 || binary.LittleEndian.Uint32(reply[4:8]) != 0 { // IP_SUCCESS
		return 0, false
	}
	// ICMP_ECHO_REPLY: the address, the status, the round trip in milliseconds
	return time.Duration(binary.LittleEndian.Uint32(reply[8:12])) * time.Millisecond, true
}

// dropNeighbour drops the address's entry of the ARP table of the adapter of that index (none: nothing), so the next
// SendARP asks the network anew.
func dropNeighbour(index int, a netip.Addr) {
	// MIB_IPNETROW: the adapter's index, the MAC's length, the MAC (8), the address, the type
	row := make([]byte, 24)
	binary.LittleEndian.PutUint32(row[0:4], uint32(index))
	b := a.As4()
	copy(row[16:20], b[:])
	procDeleteIpNetEntry.Call(uintptr(unsafe.Pointer(&row[0])))
}

// Resolve is the MAC address that has the address on the link of the adapter with the computer's address given, from
// the ARP table or asked by ARP; fresh, the table's entry dropped first, so asked anew ("" nothing answered).
func Resolve(local, to netip.Addr, fresh bool) string {
	if fresh {
		if env, ok := DiscoveryEnv(local); ok {
			dropNeighbour(env.Iface.Index, to)
		}
	}
	mac, err := sendARP(to, local)
	if err != nil {
		return ""
	}
	return mac
}

// Check checks a monitoring's watched devices from the computer's address in their network (v1.4, part 38a): each
// pinged from that address, then asked by ARP there (its adapter's link). Without an adapter with that address,
// before or after (the computer gone from the network meanwhile: its checks would all say down), none.
func Check(ctx context.Context, local netip.Addr, ws []agentproto.Watched) ([]agentproto.Check, error) {
	if _, ok := DiscoveryEnv(local); !ok {
		return nil, fmt.Errorf("no adapter has the address %s", local)
	}
	checks, err := discover.Check(ctx, discover.CheckEnv{
		Echo:    func(to netip.Addr, timeout time.Duration) (time.Duration, bool) { return EchoFrom(local, to, timeout) },
		Resolve: func(to netip.Addr, fresh bool) string { return Resolve(local, to, fresh) },
	}, ws)
	if err != nil {
		return nil, err
	}
	if _, ok := DiscoveryEnv(local); !ok {
		return nil, fmt.Errorf("the computer's address %s went during the checks", local)
	}
	return checks, nil
}

// Neighbours is the computer's ARP table (of the adapter of that index, 0 every adapter's): each IPv4 address's MAC
// address (not an invalid entry's), as agentproto.NormalMAC gives it.
func Neighbours(index int) (map[netip.Addr]string, error) {
	size := uint32(16 << 10)
	var buf []byte
	for tries := 0; ; tries++ {
		buf = make([]byte, size)
		r, _, _ := procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if r == 0 {
			break
		}
		if r == uintptr(windows.ERROR_NO_DATA) {
			return map[netip.Addr]string{}, nil
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || tries == 5 { // a table grown between two calls: again
			return nil, windows.Errno(r)
		}
	}
	out := map[netip.Addr]string{}
	n := binary.LittleEndian.Uint32(buf[0:4])
	for i := uint32(0); i < n && 4+(i+1)*24 <= uint32(len(buf)); i++ {
		// MIB_IPNETROW: index, the MAC's length, the MAC (8), the address, the type (2: invalid)
		row := buf[4+i*24 : 4+(i+1)*24]
		if binary.LittleEndian.Uint32(row[4:8]) != 6 || binary.LittleEndian.Uint32(row[20:24]) == 2 ||
			index != 0 && binary.LittleEndian.Uint32(row[0:4]) != uint32(index) {
			continue
		}
		if mac, ok := agentproto.NormalMAC(net.HardwareAddr(row[8:14]).String()); ok {
			out[netip.AddrFrom4([4]byte(row[16:20]))] = mac
		}
	}
	return out, nil
}
