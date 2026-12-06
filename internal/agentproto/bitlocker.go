package agentproto

import (
	"regexp"
	"strconv"
	"strings"
)

// BitLocker's recovery keys (v1.2, requirement 27; decided 2026-12-05, docs/v1.2.md): the agent gives the server the
// recovery password of each fixed drive (the system drive's too), all of them each time, and the server keeps those
// in place of the ones it had of the computer. Removable drives (BitLocker To Go) are left out: they may be an
// employee's own.

// MaxBitLockerKeys is how many recovery passwords a computer gives at most.
const MaxBitLockerKeys = 32

// BitLockerKey is a drive's recovery password as a computer gives it: the drive's letter, the protector's id (as
// BitLocker's recovery screen shows it) and the 48 digits.
type BitLockerKey struct {
	Drive     string `json:"drive"`
	Protector string `json:"protector"`
	Password  string `json:"password"`
}

var (
	driveRe     = regexp.MustCompile(`^[A-Z]:$`)
	protectorRe = regexp.MustCompile(`^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$`)
)

// ValidDrive says whether a text is a drive's letter as the agent gives it ("C:").
func ValidDrive(d string) bool { return driveRe.MatchString(d) }

// ValidProtector says whether a text is a key protector's id as the agent gives it: a GUID in braces, upper case.
func ValidProtector(id string) bool { return protectorRe.MatchString(id) }

// NormalProtector is a protector's id as the agent gives it: upper case (WMI gives either).
func NormalProtector(id string) string { return strings.ToUpper(strings.TrimSpace(id)) }

// ValidRecoveryPassword says whether a text is a BitLocker recovery password: 8 groups of 6 digits joined by "-",
// each a multiple of 11 below 720896 (BitLocker's own check of what is typed).
func ValidRecoveryPassword(p string) bool {
	groups := strings.Split(p, "-")
	if len(groups) != 8 {
		return false
	}
	for _, g := range groups {
		if len(g) != 6 {
			return false
		}
		n, err := strconv.Atoi(g)
		if err != nil || n < 0 || n%11 != 0 || n >= 720896 || strings.ContainsAny(g, "+-") {
			return false
		}
	}
	return true
}
