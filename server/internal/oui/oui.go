// Package oui is the makers of MAC address prefixes (v1.4, part 16c): the IEEE's lists MA-L, MA-M, MA-S and IAB,
// shipped with the release (oui.txt, written by tools/oui before each release; the server never fetches them, decided
// 2026-12-17). A network's devices get their maker from it.
package oui

import (
	_ "embed"
	"strings"
	"sync"
)

//go:embed oui.txt
var list string

// prefixes are the list's, by their hex digits (6, 7 or 9, upper case), read at the first lookup.
var prefixes = sync.OnceValue(func() map[string]string {
	m := make(map[string]string, 60000)
	for line := range strings.Lines(list) {
		line = strings.TrimRight(line, "\r\n") // (LF in git: .gitattributes)
		if line == "" || line[0] == '#' {
			continue
		}
		if prefix, name, ok := strings.Cut(line, "\t"); ok {
			m[prefix] = name
		}
	}
	return m
})

// Maker is the maker of a MAC address as agentproto.NormalMAC gives it ("00:80:77:12:34:56"; colons or dashes, the
// same throughout, or none; any case), by its longest prefix the lists have: "" when none has it, for a local (a
// random one's) or group address, the null address, or what isn't a MAC address.
func Maker(mac string) string {
	var sep byte
	switch len(mac) {
	case 12:
	case 17:
		if sep = mac[2]; sep != ':' && sep != '-' {
			return ""
		}
	default:
		return ""
	}
	hex := make([]byte, 0, 12)
	for i := 0; i < len(mac); i++ {
		c := mac[i]
		switch {
		case sep != 0 && i%3 == 2:
			if c != sep {
				return ""
			}
		case c >= '0' && c <= '9' || c >= 'A' && c <= 'F':
			hex = append(hex, c)
		case c >= 'a' && c <= 'f':
			hex = append(hex, c-'a'+'A')
		default:
			return ""
		}
	}
	if strings.IndexByte("0123456789ABCDEF", hex[1])&3 != 0 || string(hex) == "000000000000" {
		return "" // local or group: no maker's; the null address (an ARP entry not complete)
	}
	m := prefixes()
	for _, n := range []int{9, 7, 6} {
		if name, ok := m[string(hex[:n])]; ok {
			return name
		}
	}
	return ""
}

// Count is how many prefixes the list has.
func Count() int { return len(prefixes()) }
