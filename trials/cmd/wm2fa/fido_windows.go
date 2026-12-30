//go:build windows

package main

// Trial F3's Windows side: the FIDO key found among the HID devices (usage page 0xF1D0, CTAPHID's), read and written
// with overlapped I/O so that a wait for it ends; `wm2fa fido-enroll <SID>` and the service's check (ctap.go).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	hidDLL           = windows.NewLazySystemDLL("hid.dll")
	hidGetPreparsed  = hidDLL.NewProc("HidD_GetPreparsedData")
	hidFreePreparsed = hidDLL.NewProc("HidD_FreePreparsedData")
	hidPGetCaps      = hidDLL.NewProc("HidP_GetCaps")
	hidClass         = windows.GUID{Data1: 0x4d1e55b2, Data2: 0xf16f, Data3: 0x11cf,
		Data4: [8]byte{0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30}}
)

// hidpCaps is HIDP_CAPS.
type hidpCaps struct {
	Usage, UsagePage                                                          uint16
	InputReportByteLength, OutputReportByteLength, FeatureReportByteLength    uint16
	Reserved                                                                  [17]uint16
	NumberLinkCollectionNodes                                                 uint16
	NumberInputButtonCaps, NumberInputValueCaps, NumberInputDataIndices       uint16
	NumberOutputButtonCaps, NumberOutputValueCaps, NumberOutputDataIndices    uint16
	NumberFeatureButtonCaps, NumberFeatureValueCaps, NumberFeatureDataIndices uint16
}

// winHID is an open HID device; its buffers and OVERLAPPED stay put while an I/O is pending.
type winHID struct {
	h, ev windows.Handle
	o     windows.Overlapped
	in    []byte
	out   []byte
}

func hidCapsOf(h windows.Handle) (hidpCaps, error) {
	var pp uintptr
	var c hidpCaps
	if r, _, _ := hidGetPreparsed.Call(uintptr(h), uintptr(unsafe.Pointer(&pp))); r == 0 {
		return c, errors.New("no HID data")
	}
	defer hidFreePreparsed.Call(pp)
	if r, _, _ := hidPGetCaps.Call(pp, uintptr(unsafe.Pointer(&c))); r != 0x110000 {
		return c, fmt.Errorf("HidP_GetCaps 0x%x", r)
	}
	return c, nil
}

func openHID(path string, access uint32, flags uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		flags, 0)
}

// openFIDO opens the first FIDO key present and asks it for a channel.
func openFIDO() (*ctapDev, *winHID, error) {
	paths, err := windows.CM_Get_Device_Interface_List("", &hidClass, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range paths {
		q, err := openHID(p, 0, 0) // no access: its capabilities only, which any HID device gives
		if err != nil {
			continue
		}
		c, err := hidCapsOf(q)
		windows.CloseHandle(q)
		if err != nil || c.UsagePage != 0xf1d0 || c.Usage != 1 {
			continue
		}
		if c.InputReportByteLength != ctapReport+1 || c.OutputReportByteLength != ctapReport+1 {
			continue // not CTAPHID's 64-byte reports: another device
		}
		h, err := openHID(p, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_FLAG_OVERLAPPED)
		if err != nil {
			return nil, nil, fmt.Errorf("open the FIDO key: %w", err)
		}
		ev, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			windows.CloseHandle(h)
			return nil, nil, err
		}
		w := &winHID{h: h, ev: ev, in: make([]byte, ctapReport+1), out: make([]byte, ctapReport+1)}
		d, err := ctapOpen(w)
		if err != nil {
			w.close()
			return nil, nil, err
		}
		return d, w, nil
	}
	return nil, nil, errors.New("no FIDO key")
}

func (w *winHID) close() {
	windows.CloseHandle(w.h)
	windows.CloseHandle(w.ev)
}

func (w *winHID) io(write bool, b []byte, wait time.Duration) (int, error) {
	if wait <= 0 {
		return 0, errTimeout
	}
	w.o = windows.Overlapped{HEvent: w.ev}
	windows.ResetEvent(w.ev)
	var err error
	if write {
		err = windows.WriteFile(w.h, b, nil, &w.o)
	} else {
		err = windows.ReadFile(w.h, b, nil, &w.o)
	}
	if err != nil && err != windows.ERROR_IO_PENDING {
		return 0, err
	}
	var n uint32
	if err == windows.ERROR_IO_PENDING {
		if ev, _ := windows.WaitForSingleObject(w.ev, uint32(wait/time.Millisecond)+1); ev != windows.WAIT_OBJECT_0 {
			windows.CancelIoEx(w.h, &w.o)
			windows.GetOverlappedResult(w.h, &w.o, &n, true)
			return 0, errTimeout
		}
	}
	err = windows.GetOverlappedResult(w.h, &w.o, &n, false)
	return int(n), err
}

func (w *winHID) writeReport(r []byte) error {
	clear(w.out)
	copy(w.out[1:], r) // report id 0
	n, err := w.io(true, w.out, 2*time.Second)
	if err == nil && n != len(w.out) {
		err = errors.New("a short write to the key")
	}
	return err
}

func (w *winHID) readReport(wait time.Duration) ([]byte, error) {
	n, err := w.io(false, w.in, wait)
	if err != nil {
		return nil, err
	}
	if n < 2 {
		return nil, errors.New("a short read from the key")
	}
	return append([]byte(nil), w.in[1:n]...), nil
}

func fidoDir() string { return filepath.Join(dir, "fido") }

// fidoEnroll makes a credential on the key for the account, the key touched within a minute, and keeps its id, its
// public key (uncompressed P-256) and its counter.
func fidoEnroll(sid string) {
	if _, err := windows.StringToSid(sid); err != nil {
		fail("not a SID")
	}
	makeDir()
	d, w, err := openFIDO()
	check(err)
	defer w.close()
	fmt.Println("touch the key (a minute)")
	t0 := time.Now()
	c, err := d.makeCredential(fidoRP, []byte(sid), sid, time.Minute)
	check(err)
	took := time.Since(t0)
	pub, err := c.pub.Bytes()
	check(err)
	base := filepath.Join(fidoDir(), sid)
	check(os.WriteFile(base+".cred", c.id, 0o600))
	check(os.WriteFile(base+".pub", pub, 0o600))
	check(os.WriteFile(base+".count", []byte(strconv.FormatUint(uint64(c.count), 10)), 0o600))
	os.Remove(base + ".u2f")
	if c.format == "fido-u2f" { // made through U2F (a key with a PIN set): asked through U2F too, a touch, no PIN
		check(os.WriteFile(base+".u2f", nil, 0o600))
	}
	fmt.Printf("how: %s\n", d.info)
	fmt.Printf("a credential made for %s in %d ms: its id %d bytes, nothing kept on the key; AAGUID %x, "+
		"attestation %q, counter %d\n", sid, took.Milliseconds(), len(c.id), c.aaguid, c.format, c.count)
}

// fidoCheck asks the key for an assertion with the account's credential, the key touched within 30 seconds: through
// U2F when the credential was made so (the owner's key, its PIN set, wanted it in CTAP2's assertions too, trial 65).
// The trial's check has no PIN's way: a credential made with the PIN or a token ends refused for the PIN (0x36, "no
// key"); and the owner's key answered another credential after 10 s with 0x2f, told as "no touch".
func fidoCheck(sid string) (string, error) {
	base := filepath.Join(fidoDir(), sid)
	id, err := os.ReadFile(base + ".cred")
	if err != nil {
		return "no unknown-account", nil
	}
	pt, err := os.ReadFile(base + ".pub")
	if err != nil {
		return "no unknown-account", nil
	}
	pub, err := ecdsaFromPoint(pt)
	if err != nil {
		return "no bad-key", err
	}
	b, err := os.ReadFile(base + ".count")
	if err != nil {
		return "no state", err // the counter is kept from the enrolment on: none, no check
	}
	last, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	if err != nil {
		return "no state", err
	}
	d, w, err := openFIDO()
	if err != nil {
		return "no key", err
	}
	defer w.close()
	var count uint32
	if _, e := os.Stat(base + ".u2f"); e == nil {
		count, _, err = d.u2fAuthenticate(fidoRP, id, pub, 30*time.Second)
	} else {
		count, err = d.getAssertion(fidoRP, id, pub, 30*time.Second)
	}
	var st ctapStatus
	switch {
	case errors.Is(err, errTimeout), errors.As(err, &st) && (st == 0x2f || st == 0x27):
		return "no touch", err
	case errors.Is(err, errU2FWrongKey), errors.As(err, &st) && st == 0x2e:
		return "no wrong-key", err
	case err != nil:
		return "no key", err
	}
	if (count != 0 || last != 0) && uint64(count) <= last {
		return "no counter", fmt.Errorf("the counter %d after %d (a cloned key?)", count, last)
	}
	if err := os.WriteFile(base+".count", []byte(strconv.FormatUint(uint64(count), 10)), 0o600); err != nil {
		return "no state", err
	}
	return "ok", nil
}
