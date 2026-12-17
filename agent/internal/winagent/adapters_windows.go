package winagent

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/internal/agentproto"
)

// The computer's network adapters (v1.4, internal/agentproto "Adapter"), read through Windows' own functions, as
// trial 43 did: GetAdaptersAddresses, GetIfEntry2Ex (a physical adapter: one with a connector, as Get-NetAdapter
// -Physical takes it), SendARP for the gateway's MAC address, and WLAN's current connection for a Wi-Fi's name.

var (
	iphlpapi               = windows.NewLazySystemDLL("iphlpapi.dll")
	procSendARP            = iphlpapi.NewProc("SendARP")
	wlanapi                = windows.NewLazySystemDLL("wlanapi.dll")
	procWlanOpenHandle     = wlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle    = wlanapi.NewProc("WlanCloseHandle")
	procWlanQueryInterface = wlanapi.NewProc("WlanQueryInterface")
	procWlanFreeMemory     = wlanapi.NewProc("WlanFreeMemory")
)

const (
	// ifConnectorPresent is MIB_IF_ROW2's InterfaceAndOperStatusFlags.ConnectorPresent (its third bit): the adapter
	// has a connector, which a VPN's, a tunnel's or a Hyper-V switch's (vEthernet) doesn't
	ifConnectorPresent = 0x04
	// wlanCurrentConnection is wlan_intf_opcode_current_connection; wlanConnected wlan_interface_state_connected
	wlanCurrentConnection = 7
	wlanConnected         = 1
	// The offsets in WLAN_CONNECTION_ATTRIBUTES: the state, then the mode and the profile's name (256 UTF-16 units),
	// then the association's attributes, which start with DOT11_SSID (its length, then up to 32 bytes)
	wlanSSIDLength = 4 + 4 + 512
	wlanSSID       = wlanSSIDLength + 4
)

// ReadAdapters reads the computer's connected physical adapters, a cable's or Wi-Fi's, by their MAC address: at most
// agentproto.MaxAdapters, each as agentproto.Adapter.Valid takes it.
func ReadAdapters() (map[string]agentproto.Adapter, error) {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST |
		windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(16 << 10)
	var buf []byte
	for tries := 0; ; tries++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err == windows.ERROR_NO_DATA { // no adapter with IPv4
			return map[string]agentproto.Adapter{}, nil
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || tries == 3 { // a list grown between two calls is read again
			return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
		}
	}
	out := map[string]agentproto.Adapter{}
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil && len(out) < agentproto.MaxAdapters; a = a.Next {
		var kind string
		switch a.IfType {
		case windows.IF_TYPE_ETHERNET_CSMACD:
			kind = agentproto.AdapterCable
		case windows.IF_TYPE_IEEE80211:
			kind = agentproto.AdapterWiFi
		}
		if kind == "" || a.OperStatus != windows.IfOperStatusUp || a.PhysicalAddressLength != 6 {
			continue
		}
		row := windows.MibIfRow2{InterfaceLuid: a.Luid}
		if windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row) != nil ||
			row.InterfaceAndOperStatusFlags&ifConnectorPresent == 0 {
			continue
		}
		mac, ok := agentproto.NormalMAC(net.HardwareAddr(a.PhysicalAddress[:6]).String())
		if !ok {
			continue
		}
		ad := agentproto.Adapter{Kind: kind, IPv4: []string{}, DNSSuffix: windows.UTF16PtrToString(a.DnsSuffix)}
		var src netip.Addr
		for u := a.FirstUnicastAddress; u != nil && len(ad.IPv4) < agentproto.MaxAddresses; u = u.Next {
			ip, ok := netip.AddrFromSlice(u.Address.IP().To4())
			if !ok {
				continue
			}
			if !src.IsValid() {
				src = ip
			}
			ad.IPv4 = append(ad.IPv4, netip.PrefixFrom(ip, int(u.OnLinkPrefixLength)).String())
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			ip, ok := netip.AddrFromSlice(g.Address.IP().To4())
			if !ok || ip.IsUnspecified() {
				continue
			}
			ad.Gateway = ip.String()
			if src.IsValid() {
				ad.GatewayMAC, _ = sendARP(ip, src)
			}
			break
		}
		if kind == agentproto.AdapterWiFi {
			ad.SSID = ssidOf(windows.BytePtrToString(a.AdapterName))
		}
		if ad.Valid() {
			out[mac] = ad
		}
	}
	return out, nil
}

// sendARP is the MAC address of an address on the adapter's link, from the ARP table or asked for (a few seconds at
// most when nothing answers), as agentproto.NormalMAC gives it
func sendARP(dst, src netip.Addr) (string, error) {
	d, s := dst.As4(), src.As4()
	mac := make([]byte, 8)
	n := uint32(len(mac))
	// IPAddr is the address's 4 bytes in their order, read as the machine's uint32
	r, _, _ := procSendARP.Call(uintptr(binary.NativeEndian.Uint32(d[:])), uintptr(binary.NativeEndian.Uint32(s[:])),
		uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&n)))
	if r != 0 {
		return "", windows.Errno(r)
	}
	if m, ok := agentproto.NormalMAC(net.HardwareAddr(mac[:min(n, 6)]).String()); ok && n == 6 {
		return m, nil
	}
	return "", fmt.Errorf("SendARP: no MAC address")
}

// ssidOf is the name of the Wi-Fi network the adapter (its GUID, "{...}") is connected to; "" when WLAN doesn't tell
// it (Windows 11 may not, without the location's consent; trial 43 couldn't try it, its machine having no Wi-Fi)
func ssidOf(adapter string) string {
	guid, err := windows.GUIDFromString(adapter)
	if err != nil || procWlanOpenHandle.Find() != nil {
		return ""
	}
	var version uint32
	var h windows.Handle
	if r, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&version)), uintptr(unsafe.Pointer(&h))); r != 0 {
		return ""
	}
	defer procWlanCloseHandle.Call(uintptr(h), 0)
	var size uint32
	var data unsafe.Pointer
	r, _, _ := procWlanQueryInterface.Call(uintptr(h), uintptr(unsafe.Pointer(&guid)), wlanCurrentConnection, 0,
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&data)), 0)
	if r != 0 || data == nil {
		return ""
	}
	defer procWlanFreeMemory.Call(uintptr(data))
	if size < wlanSSID+32 {
		return ""
	}
	b := unsafe.Slice((*byte)(data), size)
	n := binary.LittleEndian.Uint32(b[wlanSSIDLength:])
	if binary.LittleEndian.Uint32(b[0:]) != wlanConnected || n > 32 {
		return ""
	}
	return strings.ToValidUTF8(string(b[wlanSSID:wlanSSID+n]), "�")
}
