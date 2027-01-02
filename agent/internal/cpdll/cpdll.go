// Package cpdll holds wmanager-cp.dll, wmanager's Credential Provider (v1.5, part 45b; its source and build.sh in
// src/), embedded in wmanager-agent.exe (decided 2027-01-02): one signed program, the DLL written out and checked
// against this copy by the agent. A release builds the DLL first, then the agent with the tag cpdll
// (tools/build-release.sh); a build without the tag has no DLL (Embedded false), and the agent turns no second factor
// on with it.
package cpdll

import (
	"crypto/sha256"
	"encoding/hex"
)

// CLSIDs are the provider's and its filter's (wmanager-cp.cpp), as Windows' registry names them.
const (
	ProviderCLSID = "{d1b0691b-b7a7-47c3-94db-9d17e1b5c8ae}"
	FilterCLSID   = "{9afe7b63-efdf-4817-a5bb-6d6cda5bb57f}"
	FileName      = "wmanager-cp.dll"
)

// DLL is the provider's bytes, nil in a build without it.
func DLL() []byte { return dll }

// Embedded says whether this build holds the provider.
func Embedded() bool { return len(dll) > 0 }

// SHA256 is the provider's SHA-256 in hex, "" without it.
func SHA256() string {
	if !Embedded() {
		return ""
	}
	sum := sha256.Sum256(dll)
	return hex.EncodeToString(sum[:])
}
