package winagent

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The secrets' values kept in the agent's folder are sealed with DPAPI for the account that seals them: the
// service's, SYSTEM. That stops plain reading of the file (a copy of it, a backup), not a local administrator, who
// can become SYSTEM (docs/architecture.md); the folder is SYSTEM's and the administrators' only besides.

// Protect seals b for the account running (SYSTEM, in the service).
func Protect(b []byte) ([]byte, error) {
	return dpapi(b, true)
}

// Unprotect unseals what Protect sealed, for the same account (SYSTEM: the payload's runs, as the service).
func Unprotect(b []byte) ([]byte, error) {
	return dpapi(b, false)
}

func dpapi(b []byte, seal bool) ([]byte, error) {
	in := windows.DataBlob{Size: uint32(len(b))}
	if len(b) > 0 {
		in.Data = &b[0]
	}
	var out windows.DataBlob
	var err error
	if seal {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, fmt.Errorf("DPAPI: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

// RunningAsSystem says whether the process runs as SYSTEM: what Protect seals, only SYSTEM unseals, and a file
// sealed for another account the service couldn't read (the BIOS password's command, v1.4).
func RunningAsSystem() (bool, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	return user.User.Sid.Equals(systemSID), nil
}
