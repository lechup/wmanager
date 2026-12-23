package agentproto

import (
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// The BIOS update's state (v1.4, part 33d-3c-2; decided 2026-12-23: its state in the panel's language, its outcome in
// English as the agent's log has it, given at each change by a message of its own, not with the day's inventory): the
// agent gives the server where the signed job bios-update's mark stands and its last outcome, and the panel shows them
// on the computer's page, why there was no BIOS update.

// BIOSUpdateState is the BIOS update's state as the agent gives it (POST bios-update).
type BIOSUpdateState struct {
	State   string `json:"state"`            // one of BIOSUpdateStates
	Version string `json:"version,omitzero"` // the BIOS fetched for the mark, or the one installed
	// Outcome is the agent's last outcome (marked, fetched, not installed for now and why, installed, dropped and
	// why), in English as its log has it, at most MaxBIOSUpdateOutcome bytes; OutcomeAt when, by its clock (RFC 3339)
	Outcome   string `json:"outcome,omitzero"`
	OutcomeAt string `json:"outcome_at,omitzero"`
}

// BIOSUpdateStates are where the mark stands: none, no mark and no outcome kept; marked, waiting for its window (or
// at once) to fetch it; fetched, fetched and checked, installed at the end of the restart's notice; later, not
// installed for now (off mains power, the BIOS password not removed, the payload's lock busy), in the next window;
// restart-first, a restart first (firmware Windows staged, a Lenovo's setting changed), the update in the next window;
// restarting, its install ran, the computer restarting to finish it; installed, installed and restarted after; dropped,
// the mark dropped without it (none newer, refused, failed, cleared, 30 days).
var BIOSUpdateStates = []string{"none", "marked", "fetched", "later", "restart-first", "restarting", "installed", "dropped"}

// MaxBIOSUpdateOutcome is the longest outcome a BIOSUpdateState gives, in bytes (the agent cuts a longer one, at a
// character's boundary).
const MaxBIOSUpdateOutcome = 2048

// Valid says whether a BIOSUpdateState is one the agent gives: a known state, its version at most MaxFirmwareText
// bytes, its outcome at most MaxBIOSUpdateOutcome, both UTF-8 without a NUL (PostgreSQL's jsonb takes none: the agent
// leaves it out), an outcome with its time (RFC 3339) and a time only with one.
func (s BIOSUpdateState) Valid() bool {
	if !slices.Contains(BIOSUpdateStates, s.State) || !firmwareText(s.Version, true) ||
		len(s.Outcome) > MaxBIOSUpdateOutcome || !utf8.ValidString(s.Outcome) || (s.Outcome == "") != (s.OutcomeAt == "") ||
		strings.ContainsRune(s.Version+s.Outcome, 0) {
		return false
	}
	if s.OutcomeAt != "" {
		if _, err := time.Parse(time.RFC3339, s.OutcomeAt); err != nil {
			return false
		}
	}
	return true
}
