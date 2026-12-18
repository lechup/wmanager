package agentproto

import (
	"encoding/json/v2"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SNMP of a network's watched devices (v1.4, part 38b; docs/v1.4.md "SNMP only to devices an administrator knows"):
// the server names, for a watched device whose MAC address it knows, the secret its SNMP credentials are in
// (Watched.SNMP), one of those the signed state lists for the network; the computer reads the device's fixed objects
// only when the device's MAC address has its address there, and gives back what it read with the device's check
// (Check.SNMP): the time since its SNMP agent started, its interfaces' state, a printer's supplies and a disk's use.
// Only reading, of these objects: no code here or in the agent writes over SNMP, or asks what the server names.

// The SNMP reads' limits: what a computer gives back of a device.
const (
	MaxInterfaces = 64  // interfaces (ifTable)
	MaxSupplies   = 32  // a printer's supplies (Printer-MIB)
	MaxVolumes    = 32  // fixed and network disks (HOST-RESOURCES-MIB)
	MaxSNMPName   = 128 // bytes of a name: an interface's, a supply's, a disk's
	// MaxUptime is the most seconds an uptime is (sysUpTime: a 32-bit count of hundredths)
	MaxUptime = (1<<32 - 1) / 100
	// MaxSupplyValue is the most a supply's level or most is (Printer-MIB: a 32-bit integer)
	MaxSupplyValue = 1<<31 - 1
)

// Why a device's SNMP wasn't read (SNMPRead.Error).
const (
	// SNMPNotAllowed: the secret isn't one of the network's SNMP secrets in the computer's verified state
	SNMPNotAllowed = "not_allowed"
	// SNMPBadSecret: its value wasn't given, isn't the one the state names, or isn't SNMP's credentials (SNMPSecret)
	SNMPBadSecret = "secret"
	// SNMPOtherDevice: the MAC address at its address isn't the device's: nothing was sent (the only reason, with
	// SNMPNotAllowed, a check whose MAC address isn't the device's may give)
	SNMPOtherDevice = "other_device"
	// SNMPTooSoon: the computer read it a short while ago (the agent's limit)
	SNMPTooSoon = "too_soon"
	// SNMPNoAnswer: nothing answered in time (a wrong community gets no answer)
	SNMPNoAnswer = "no_answer"
	// SNMPRefused: the device answered with an error (v3: a user it doesn't know, a wrong password)
	SNMPRefused = "refused"
	// SNMPNoTime: the monitoring's time was up before it was read
	SNMPNoTime = "no_time"
)

// SNMPRead is what a computer read of a watched device over SNMP, or why nothing (Error, one of the SNMP… reasons,
// with nothing else). A table the device doesn't have, or doesn't give in time, is left empty.
type SNMPRead struct {
	Error string `json:"error,omitzero"`
	// Uptime is the time since the device's SNMP agent started (sysUpTime), in seconds
	Uptime     int64       `json:"uptime_s,omitzero"`
	Interfaces []Interface `json:"interfaces,omitzero"`
	Supplies   []Supply    `json:"supplies,omitzero"`
	Volumes    []Volume    `json:"volumes,omitzero"`
}

// Interface is a device's network interface (IF-MIB's ifTable): its description, and whether it is up (ifOperStatus).
type Interface struct {
	Name string `json:"name"`
	Up   bool   `json:"up"`
}

// Supply is a printer's supply (Printer-MIB's prtMarkerSuppliesTable): its description, its level and its most, in
// its own unit. As the MIB says, a level -1 is other, -2 unknown, -3 some left; a most -1 other, -2 unknown.
type Supply struct {
	Name  string `json:"name"`
	Level int    `json:"level"`
	Max   int    `json:"max"`
}

// Volume is a fixed or network disk (HOST-RESOURCES-MIB's hrStorageTable): its description, and its size and use in
// bytes.
type Volume struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Used int64  `json:"used"`
}

// Valid says whether an SNMP read is one a computer gives: a reason only, or what was read within the limits, each
// name as CleanSNMPName makes it.
func (r SNMPRead) Valid() bool {
	switch r.Error {
	case SNMPNotAllowed, SNMPBadSecret, SNMPOtherDevice, SNMPTooSoon, SNMPNoAnswer, SNMPRefused, SNMPNoTime:
		return r.Uptime == 0 && r.Interfaces == nil && r.Supplies == nil && r.Volumes == nil
	case "":
	default:
		return false
	}
	if r.Uptime < 0 || r.Uptime > MaxUptime || len(r.Interfaces) > MaxInterfaces || len(r.Supplies) > MaxSupplies || len(r.Volumes) > MaxVolumes {
		return false
	}
	for _, i := range r.Interfaces {
		if !SNMPName(i.Name) {
			return false
		}
	}
	for _, s := range r.Supplies {
		if !SNMPName(s.Name) || s.Level < -3 || s.Max < -2 || s.Level > MaxSupplyValue || s.Max > MaxSupplyValue {
			return false
		}
	}
	for _, v := range r.Volumes {
		if !SNMPName(v.Name) || v.Size < 0 || v.Used < 0 {
			return false
		}
	}
	return true
}

// SNMPName says whether a name is one an SNMP read gives: as CleanSNMPName makes a device's text.
func SNMPName(s string) bool {
	return len(s) <= MaxSNMPName && utf8.ValidString(s) && CleanSNMPName([]byte(s)) == s
}

// CleanSNMPName is a device's text as an SNMP read gives it, as a discovery's FoundText keeps a device's names: bytes
// that aren't UTF-8, control and formatting characters (bidirectional marks, zero-width ones) and any space as one
// space, spaces collapsed and trimmed, cut to MaxSNMPName bytes at a character's start.
func CleanSNMPName(b []byte) string {
	out := make([]rune, 0, len(b))
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r == utf8.RuneError && n <= 1 || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			r = ' '
		}
		out = append(out, r)
		b = b[n:]
	}
	s := strings.Join(strings.Fields(string(out)), " ")
	for len(s) > MaxSNMPName {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return strings.TrimSpace(s)
}

// SNMPSecret is SNMP's credentials as a secret of the state holds them, a line of JSON: v2c's community, or v3's
// user with its authentication (SHA-1, SHA-256 or SHA-512) and, when the device encrypts, its privacy (AES-128, or
// AES-256 in Blumenthal's key extension, "aes256", or in Reeder's, "aes256c").
type SNMPSecret struct {
	Version   string `json:"version"`
	Community string `json:"community,omitzero"`
	User      string `json:"user,omitzero"`
	Auth      string `json:"auth,omitzero"`
	AuthPass  string `json:"auth_pass,omitzero"`
	Priv      string `json:"priv,omitzero"`
	PrivPass  string `json:"priv_pass,omitzero"`
}

// ErrSNMPSecret is a secret that isn't SNMP's credentials.
var ErrSNMPSecret = errors.New("not SNMP's credentials: a line of JSON, {\"version\": \"2c\", \"community\": …} or {\"version\": \"3\", " +
	"\"user\": …, \"auth\": \"sha1\"|\"sha256\"|\"sha512\", \"auth_pass\": …, and \"priv\": \"aes128\"|\"aes256\"|\"aes256c\" with \"priv_pass\" or neither}")

// ParseSNMPSecret reads a secret's value as SNMP's credentials: no member but the version's own, a community of 1 to
// 255 printable characters, a user of 1 to 32 (USM's most), passwords of 8 (USM's least) to 255.
func ParseSNMPSecret(value []byte) (SNMPSecret, error) {
	var s SNMPSecret
	if err := json.Unmarshal(value, &s, json.RejectUnknownMembers(true)); err != nil {
		return SNMPSecret{}, ErrSNMPSecret
	}
	ok := false
	switch s.Version {
	case "2c":
		ok = printable(s.Community, 1, 255) && s.User == "" && s.Auth == "" && s.AuthPass == "" && s.Priv == "" && s.PrivPass == ""
	case "3":
		ok = s.Community == "" && printable(s.User, 1, 32) && (s.Auth == "sha1" || s.Auth == "sha256" || s.Auth == "sha512") &&
			printable(s.AuthPass, 8, 255)
		switch s.Priv {
		case "aes128", "aes256", "aes256c":
			ok = ok && printable(s.PrivPass, 8, 255)
		case "":
			ok = ok && s.PrivPass == ""
		default:
			ok = false
		}
	}
	if !ok {
		return SNMPSecret{}, ErrSNMPSecret
	}
	return s, nil
}

// printable says whether a text has from least to most characters, each printable ASCII.
func printable(s string, least, most int) bool {
	if len(s) < least || len(s) > most {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
