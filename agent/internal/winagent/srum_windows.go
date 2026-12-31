package winagent

// SRUM's network (part 44b-4; docs/v1.5.md, "What a computer gathers"; trial 56): Windows' System Resource Usage
// Monitor keeps, per hour, program and account, the bytes sent and received in C:\Windows\System32\sru\SRUDB.dat, an
// ESE database Windows holds open. The service copies it through a shadow copy (esentutl /y … /vss), repairs the copy
// (esentutl /p: it is left as Windows was writing it) and reads it read-only through Windows' own engine, esent.dll.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/activity"
)

var (
	esent                    = windows.NewLazySystemDLL("esent.dll")
	procJetSetSystemParam    = esent.NewProc("JetSetSystemParameterW")
	procJetCreateInstance    = esent.NewProc("JetCreateInstanceW")
	procJetInit              = esent.NewProc("JetInit")
	procJetTerm              = esent.NewProc("JetTerm")
	procJetBeginSession      = esent.NewProc("JetBeginSessionW")
	procJetAttachDatabase2   = esent.NewProc("JetAttachDatabase2W")
	procJetOpenDatabase      = esent.NewProc("JetOpenDatabaseW")
	procJetCloseDatabase     = esent.NewProc("JetCloseDatabase")
	procJetOpenTable         = esent.NewProc("JetOpenTableW")
	procJetGetTableColumnInf = esent.NewProc("JetGetTableColumnInfoW")
	procJetMove              = esent.NewProc("JetMove")
	procJetRetrieveColumn    = esent.NewProc("JetRetrieveColumn")
	procJetCloseTable        = esent.NewProc("JetCloseTable")
	procJetEndSession        = esent.NewProc("JetEndSession")
	procJetDetachDatabase    = esent.NewProc("JetDetachDatabaseW")
)

const (
	jetParamSystemPath         = 0
	jetParamTempPath           = 1
	jetParamLogFilePath        = 2
	jetParamBaseName           = 3
	jetParamRecovery           = 34
	jetParamDatabasePageSize   = 64
	jetParamNoInformationEvent = 129
	jetBitDbReadOnly           = 0x1
	jetBitTableReadOnly        = 0x4
	jetMoveFirst               = 0x80000000
	jetMoveNext                = 1
	jetErrNoCurrentRecord      = -1603
	jetErrObjectNotFound       = -1305
	jetWrnColumnNull           = 1004
)

// SrumFile is SRUM's database.
const SrumFile = `C:\Windows\System32\sru\SRUDB.dat`

// maxSrumRows is the most of the network table's rows after the floor a read keeps (a day's are thousands: past it,
// the rows from the oldest not kept are the next read's);
// maxSrumFile the largest SRUM database copied (they are tens of MB; a bloated one isn't copied each day).
const (
	maxSrumRows = 2_000_000
	maxSrumFile = 1 << 30
)

// jetErr is an error of the engine's.
type jetErr struct {
	fn   string
	code int32
}

func (e jetErr) Error() string { return fmt.Sprintf("%s: %d", e.fn, e.code) }

// jetCall calls a function of the engine's: the pointers its arguments were converted from, in the call, are kept
// alive (and where they are) through it, as by LazyProc.Call.
//
//go:uintptrescapes
func jetCall(p *windows.LazyProc, a ...uintptr) error {
	r, _, _ := p.Call(a...)
	if e := int32(r); e < 0 {
		return jetErr{p.Name, e}
	}
	return nil
}

// jetStr is a string for the engine, converted to uintptr in the call's arguments (jetCall keeping it alive).
func jetStr(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

// srumRead is a read of SRUM's database: its ids, its network rows after a floor, the newest row's time.
type srumRead struct {
	at      time.Time // the copy's
	ids     map[int32]srumID
	rows    []srumRow
	newest  time.Time         // the network table's newest row's (zero: none), none after the copy's time counted
	noTable bool              // no network table (Windows Server's: CI's)
	overAt  time.Time         // past maxSrumRows: the oldest row's time not kept (zero: all kept)
	devices map[string]string // the volumes' device paths to their drives
	took    time.Duration
	err     error
}

// srumID is an id of SRUM's map: a program's path or a service's or package's name, or an account's SID.
type srumID struct {
	sid  string // an account's, S-1-…
	name string
}

// srumRow is a row of the network table as stored.
type srumRow struct {
	at          time.Time
	app, user   int32
	sent, recvd int64
}

// esePageSize is an ESE database's page size from its header (offset 236; the header's signature at 4).
func esePageSize(file string) (int, error) {
	f, err := os.Open(file)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	h := make([]byte, 240)
	if _, err := io.ReadFull(f, h); err != nil {
		return 0, err
	}
	if binary.LittleEndian.Uint32(h[4:]) != 0x89ABCDEF {
		return 0, errors.New("not an ESE database")
	}
	switch n := int(binary.LittleEndian.Uint32(h[236:])); n {
	case 2048, 4096, 8192, 16384, 32768:
		return n, nil
	default:
		return 0, fmt.Errorf("an ESE database's page size %d", n)
	}
}

// readSrum reads a copy of SRUM's database (repaired), its temp files in temp, into r: its ids, its network rows
// after after and the newest row's time; a row after the copy's time but an hour (a clock once set ahead) is left.
func readSrum(file, temp string, after time.Time, r *srumRead) error {
	page, err := esePageSize(file)
	if err != nil {
		return err
	}
	runtime.LockOSThread() // the engine's sessions are its threads'
	defer runtime.UnlockOSThread()
	var inst uintptr
	set := func(id, n uintptr, s *uint16) error {
		return jetCall(procJetSetSystemParam, uintptr(unsafe.Pointer(&inst)), 0, id, n, uintptr(unsafe.Pointer(s)))
	}
	if err := set(jetParamDatabasePageSize, uintptr(page), nil); err != nil {
		return err
	}
	if err := jetCall(procJetCreateInstance, uintptr(unsafe.Pointer(&inst)), uintptr(unsafe.Pointer(jetStr("wmanager-srum")))); err != nil {
		return err
	}
	for _, p := range []struct {
		id uintptr
		s  string
	}{{jetParamRecovery, "Off"}, {jetParamSystemPath, temp + `\`}, {jetParamTempPath, temp + `\tmp.edb`},
		{jetParamLogFilePath, temp + `\`}, {jetParamBaseName, "wms"}} {
		if err := set(p.id, 0, jetStr(p.s)); err != nil {
			jetCall(procJetTerm, inst)
			return err
		}
	}
	set(jetParamNoInformationEvent, 1, nil)
	if err := jetCall(procJetInit, uintptr(unsafe.Pointer(&inst))); err != nil {
		jetCall(procJetTerm, inst)
		return err
	}
	defer jetCall(procJetTerm, inst)
	var ses uintptr
	if err := jetCall(procJetBeginSession, inst, uintptr(unsafe.Pointer(&ses)), 0, 0); err != nil {
		return err
	}
	defer jetCall(procJetEndSession, ses, 0)
	name := jetStr(file) // held till the detach
	if err := jetCall(procJetAttachDatabase2, ses, uintptr(unsafe.Pointer(name)), 0, jetBitDbReadOnly); err != nil {
		return fmt.Errorf("%w (-550: not repaired)", err)
	}
	defer func() { jetCall(procJetDetachDatabase, ses, uintptr(unsafe.Pointer(name))) }()
	var db uint32
	if err := jetCall(procJetOpenDatabase, ses, uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&db)),
		jetBitDbReadOnly); err != nil {
		return err
	}
	defer jetCall(procJetCloseDatabase, ses, uintptr(db), 0)

	ids := map[int32]srumID{}
	if _, err := jetTable(ses, db, activity.SrumIDs, []string{"IdType", "IdIndex", "IdBlob"}, 0, func(v [][]byte) {
		if len(v[0]) < 1 || len(v[1]) < 4 {
			return
		}
		idx, blob := int32(binary.LittleEndian.Uint32(v[1])), v[2]
		if v[0][0] == activity.SrumIDSid {
			if len(blob) >= 8 {
				if sid := (*windows.SID)(unsafe.Pointer(&blob[0])); windows.GetLengthSid(sid) <= uint32(len(blob)) && sid.IsValid() {
					ids[idx] = srumID{sid: sid.String()}
				}
			}
			return
		}
		ids[idx] = srumID{name: utf16LE(blob)}
	}); err != nil {
		return err
	}
	r.ids = ids
	_, err = jetTable(ses, db, activity.SrumNetwork, []string{"TimeStamp", "AppId", "UserId", "BytesSent", "BytesRecvd"},
		0, func(v [][]byte) {
			if len(v[0]) < 8 || len(v[1]) < 4 || len(v[2]) < 4 || len(v[3]) < 8 || len(v[4]) < 8 {
				return
			}
			at := activity.OLEDate(math.Float64frombits(binary.LittleEndian.Uint64(v[0])))
			if at.IsZero() || at.After(r.at.Add(time.Hour)) {
				return
			}
			if at.After(r.newest) {
				r.newest = at
			}
			if !at.After(after) {
				return
			}
			if len(r.rows) >= maxSrumRows {
				if r.overAt.IsZero() || at.Before(r.overAt) {
					r.overAt = at
				}
				return
			}
			r.rows = append(r.rows, srumRow{at: at, app: int32(binary.LittleEndian.Uint32(v[1])),
				user: int32(binary.LittleEndian.Uint32(v[2])), sent: int64(binary.LittleEndian.Uint64(v[3])),
				recvd: int64(binary.LittleEndian.Uint64(v[4]))})
		})
	if je := (jetErr{}); errors.As(err, &je) && je.code == jetErrObjectNotFound && je.fn == procJetOpenTable.Name {
		r.noTable = true
		return nil
	}
	return err
}

// jetTable reads a table's columns of each row (a column without a value: nil), at most max rows (0: all): how many.
func jetTable(ses uintptr, db uint32, name string, cols []string, max int, row func([][]byte)) (int, error) {
	var tbl uintptr
	if err := jetCall(procJetOpenTable, ses, uintptr(db), uintptr(unsafe.Pointer(jetStr(name))), 0, 0, jetBitTableReadOnly,
		uintptr(unsafe.Pointer(&tbl))); err != nil {
		return 0, fmt.Errorf("the table %s: %w", name, err)
	}
	defer jetCall(procJetCloseTable, ses, tbl)
	ids := make([]uint32, len(cols))
	for i, c := range cols {
		var def [9]uint32 // JET_COLUMNDEF: cbStruct, columnid, coltyp, wCountry and langid, cp and wCollate, cbMax, grbit
		def[0] = uint32(unsafe.Sizeof(def))
		if err := jetCall(procJetGetTableColumnInf, ses, tbl, uintptr(unsafe.Pointer(jetStr(c))), uintptr(unsafe.Pointer(&def)),
			uintptr(def[0]), 0); err != nil {
			return 0, fmt.Errorf("the column %s of %s: %w", c, name, err)
		}
		ids[i] = def[1]
	}
	buf := make([]byte, 64<<10)
	n := 0
	r, _, _ := procJetMove.Call(ses, tbl, jetMoveFirst, 0)
	for ; int32(r) >= 0; r, _, _ = procJetMove.Call(ses, tbl, jetMoveNext, 0) {
		if max > 0 && n >= max {
			return n, nil
		}
		v := make([][]byte, len(cols))
		for i := range cols {
			var got uint32
			e, _, _ := procJetRetrieveColumn.Call(ses, tbl, uintptr(ids[i]), uintptr(unsafe.Pointer(&buf[0])),
				uintptr(len(buf)), uintptr(unsafe.Pointer(&got)), 0, 0)
			if int32(e) < 0 || int32(e) == jetWrnColumnNull {
				continue
			}
			v[i] = append([]byte(nil), buf[:min(int(got), len(buf))]...)
		}
		row(v)
		n++
	}
	if int32(r) != jetErrNoCurrentRecord {
		return n, fmt.Errorf("the table %s's rows: %d", name, int32(r))
	}
	return n, nil
}

func utf16LE(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return strings.TrimRight(windows.UTF16ToString(u), "\x00")
}

// volumeDevices is each drive's volume's device path, lower case, to its drive ("C:").
func volumeDevices() map[string]string {
	out := map[string]string{}
	buf := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		name, _ := windows.UTF16PtrFromString(drive)
		if n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf))); err == nil && n > 0 {
			out[strings.ToLower(windows.UTF16ToString(buf[:n]))] = drive
		}
	}
	return out
}

// fetchSrum reads SRUM's database, its network rows after after: copied through a shadow copy into dir, repaired,
// read, dir removed after (and at the service's start: one it ended in the middle of).
func fetchSrum(ctx context.Context, dir string, after time.Time) (r srumRead) {
	started := time.Now()
	defer func() { r.took = time.Since(started) }()
	os.RemoveAll(dir)
	if r.err = os.MkdirAll(dir, 0o700); r.err != nil {
		return r
	}
	defer os.RemoveAll(dir)
	fi, err := os.Stat(SrumFile)
	if err != nil {
		r.err = err
		return r
	}
	if fi.Size() > maxSrumFile {
		r.err = fmt.Errorf("SRUM's database is %d MB, not copied", fi.Size()>>20)
		return r
	}
	r.at = time.Now()
	file, err := copySrum(ctx, dir)
	if err != nil {
		r.err = err
		return r
	}
	if r.err = readSrum(file, dir, after, &r); r.err == nil {
		r.devices = volumeDevices()
	}
	return r
}

// copySrum copies SRUM's database through a shadow copy into dir and repairs the copy: its path.
func copySrum(ctx context.Context, dir string) (string, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	file := filepath.Join(dir, "SRUDB.dat")
	for _, args := range [][]string{{"/y", SrumFile, "/vss", "/d", file}, {"/p", file, "/o"}} {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		cmd := exec.CommandContext(ctx, filepath.Join(sys, "esentutl.exe"), args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			return "", fmt.Errorf("esentutl %s: %w: %s", args[0], err, lastLines(string(out), 3))
		}
	}
	return file, nil
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(strings.Join(l[max(0, len(l)-n):], " "))
}
