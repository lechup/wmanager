package winagent

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/lechup/wmanager/agent/internal/agent"
)

// The sign-in's legal notice, where the statistics' notice is shown (v1.5, part 44e-3; agent.LegalNotice): the values
// Windows' security policy sets too ("Interactive logon: Message title/text for users attempting to log on"), so a
// company's own is found there, and a policy setting its own again later takes the place of the agent's.
const (
	legalNoticeKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	winlogonKey    = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
)

// LegalNotice is Windows' legal notice at the sign-in, and its automatic sign-in.
type LegalNotice struct{}

var _ agent.LegalNotice = LegalNotice{}

// otherNotice stands for a value of the legal notice the agent can't read as text (a company's of another type): one
// the agent never wrote (no notice of the state holds a control character), so left as it is.
const otherNotice = "\x00"

// Read reads the legal notice's title and text ("" where none is set; otherNotice for a value that isn't text).
func (LegalNotice) Read() (caption, text string, err error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, legalNoticeKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	defer k.Close()
	value := func(name string) (string, error) {
		v, _, err := k.GetStringValue(name)
		switch {
		case errors.Is(err, registry.ErrNotExist):
			return "", nil
		case errors.Is(err, registry.ErrUnexpectedType):
			return otherNotice, nil
		}
		return v, err
	}
	if caption, err = value("LegalNoticeCaption"); err != nil {
		return "", "", err
	}
	text, err = value("LegalNoticeText")
	return caption, text, err
}

// Write sets the legal notice's title and text; both empty, none (as Windows has them then).
func (LegalNotice) Write(caption, text string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, legalNoticeKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return errors.Join(k.SetStringValue("LegalNoticeCaption", caption), k.SetStringValue("LegalNoticeText", text))
}

// Held says whether the sign-in can't show the agent's notice though its place is free: Windows signs in by itself
// (Winlogon's AutoAdminLogon), which the notice would hold until someone presses OK (trial 53); or a legal notice in
// Winlogon's older place (a company's), which Windows shows while the policy's place is empty and hides once anything
// is there (trial 71).
func (LegalNotice) Held() (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, winlogonKey, registry.QUERY_VALUE)
	if err != nil {
		return false, err
	}
	defer k.Close()
	for _, name := range []string{"LegalNoticeCaption", "LegalNoticeText"} {
		v, _, err := k.GetStringValue(name)
		switch {
		case errors.Is(err, registry.ErrUnexpectedType):
			return true, nil // one of another type: not the agent's, as the policy's place's (Read)
		case err == nil && v != "":
			return true, nil
		case err != nil && !errors.Is(err, registry.ErrNotExist):
			return false, err
		}
	}
	v, _, err := k.GetStringValue("AutoAdminLogon")
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	return v == "1", err
}

// EmployeeSignIns are the sign-in times of the employees' sessions signed in now (agent.Agent's SignIns).
func EmployeeSignIns() ([]time.Time, error) {
	list, err := readSessions()
	if err != nil {
		return nil, err
	}
	var ins []time.Time
	for _, s := range list {
		if s.Logon > 0 {
			ft := windows.Filetime{LowDateTime: uint32(s.Logon), HighDateTime: uint32(s.Logon >> 32)}
			ins = append(ins, time.Unix(0, ft.Nanoseconds()))
		}
	}
	return ins, nil
}

// ClearLegalNotice takes the statistics' notice off the sign-in, as the agent's folder dir keeps it (the agent's
// uninstall): the legal notice left as it is when it isn't the agent's.
func ClearLegalNotice(dir string) error { return agent.ClearNotice(dir, LegalNotice{}) }
