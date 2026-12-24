//go:build windows

package main

// Trial S4: a copy of SRUM's database read through Windows' own ESE engine (esent.dll), read-only, its network usage
// table summed per program and account, the ids resolved through SruDbIdMapTable.
//
//	wmactivity srum <copy of SRUDB.dat> <page size> <temp folder>

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	esent                       = windows.NewLazySystemDLL("esent.dll")
	jetSetSystemParameter       = esent.NewProc("JetSetSystemParameterW")
	jetCreateInstance           = esent.NewProc("JetCreateInstanceW")
	jetInit                     = esent.NewProc("JetInit")
	jetTerm                     = esent.NewProc("JetTerm")
	jetBeginSession             = esent.NewProc("JetBeginSessionW")
	jetAttachDatabase2          = esent.NewProc("JetAttachDatabase2W")
	jetOpenDatabase             = esent.NewProc("JetOpenDatabaseW")
	jetOpenTable                = esent.NewProc("JetOpenTableW")
	jetGetTableColumnInfo       = esent.NewProc("JetGetTableColumnInfoW")
	jetMove                     = esent.NewProc("JetMove")
	jetRetrieveColumn           = esent.NewProc("JetRetrieveColumn")
	jetCloseTable               = esent.NewProc("JetCloseTable")
	jetEndSession               = esent.NewProc("JetEndSession")
	jetDetachDatabase           = esent.NewProc("JetDetachDatabaseW")
	errNoCurrentRecord    int32 = -1603
)

func jet(p *windows.LazyProc, a ...uintptr) int32 {
	r, _, _ := p.Call(a...)
	return int32(r)
}

func wstr(s string) uintptr {
	p, _ := windows.UTF16PtrFromString(s)
	return uintptr(unsafe.Pointer(p))
}

func srum(path string, pageSize int, temp string) {
	var inst uintptr
	set := func(inst *uintptr, id uintptr, n uintptr, s string) {
		var sp uintptr
		if s != "" {
			sp = wstr(s)
		}
		if r := jet(jetSetSystemParameter, uintptr(unsafe.Pointer(inst)), 0, id, n, sp); r < 0 {
			fail(fmt.Sprintf("JetSetSystemParameter %d: %d", id, r))
		}
	}
	set(&inst, 64, uintptr(pageSize), "") // JET_paramDatabasePageSize
	check(jetErr("JetCreateInstance", jet(jetCreateInstance, uintptr(unsafe.Pointer(&inst)), wstr("wmtrial-srum"))))
	set(&inst, 34, 0, "Off")          // JET_paramRecovery
	set(&inst, 0, 0, temp+`\`)        // JET_paramSystemPath
	set(&inst, 1, 0, temp+`\tmp.edb`) // JET_paramTempPath
	set(&inst, 2, 0, temp+`\`)        // JET_paramLogFilePath
	set(&inst, 3, 0, "wmt")           // JET_paramBaseName
	set(&inst, 129, 1, "")            // JET_paramNoInformationEvent
	check(jetErr("JetInit", jet(jetInit, uintptr(unsafe.Pointer(&inst)))))
	defer jet(jetTerm, inst)
	var ses uintptr
	check(jetErr("JetBeginSession", jet(jetBeginSession, inst, uintptr(unsafe.Pointer(&ses)), 0, 0)))
	defer jet(jetEndSession, ses, 0)
	const readOnly = 1
	if r := jet(jetAttachDatabase2, ses, wstr(path), 0, readOnly); r < 0 {
		fail(fmt.Sprintf("JetAttachDatabase2: %d (-550 is a dirty shutdown)", r))
	}
	defer jet(jetDetachDatabase, ses, wstr(path))
	var db uint32
	check(jetErr("JetOpenDatabase", jet(jetOpenDatabase, ses, wstr(path), 0, uintptr(unsafe.Pointer(&db)), readOnly)))

	// the id map: IdIndex -> a program's path or name (IdType 0-2), an account's SID (IdType 3)
	ids := map[int32]string{}
	readTable(ses, db, "SruDbIdMapTable", []string{"IdType", "IdIndex", "IdBlob"}, func(v map[string][]byte) {
		if len(v["IdIndex"]) < 4 || len(v["IdType"]) < 1 {
			return
		}
		idx := int32(binary.LittleEndian.Uint32(v["IdIndex"]))
		blob := v["IdBlob"]
		if v["IdType"][0] == 3 && len(blob) >= 8 {
			if sid := (*windows.SID)(unsafe.Pointer(&blob[0])); sid.IsValid() {
				ids[idx] = "sid:" + sid.String()
				return
			}
		}
		ids[idx] = utf16le(blob)
	})
	fmt.Println("ids:", len(ids))
	type key struct{ app, user string }
	sent, recv := map[key]int64{}, map[key]int64{}
	var n int
	var first, last time.Time
	readTable(ses, db, "{973F5D5C-1D90-4944-BE8E-24B94231A174}",
		[]string{"TimeStamp", "AppId", "UserId", "BytesSent", "BytesRecvd"}, func(v map[string][]byte) {
			n++
			t := oleDate(v["TimeStamp"])
			if first.IsZero() || t.Before(first) {
				first = t
			}
			if t.After(last) {
				last = t
			}
			k := key{ids[i32(v["AppId"])], ids[i32(v["UserId"])]}
			sent[k] += i64(v["BytesSent"])
			recv[k] += i64(v["BytesRecvd"])
		})
	fmt.Printf("network rows: %d, from %s to %s\n", n, first.Format(time.RFC3339), last.Format(time.RFC3339))
	keys := make([]key, 0, len(sent))
	for k := range sent {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return recv[keys[i]] > recv[keys[j]] })
	for i, k := range keys {
		if i == 15 {
			break
		}
		fmt.Printf("%12d recv %10d sent  %s  %s\n", recv[k], sent[k], k.app, k.user)
	}
}

func readTable(ses uintptr, db uint32, name string, cols []string, row func(map[string][]byte)) {
	var tbl uintptr
	if r := jet(jetOpenTable, ses, uintptr(db), wstr(name), 0, 0, 4, uintptr(unsafe.Pointer(&tbl))); r < 0 {
		fail(fmt.Sprintf("JetOpenTable %s: %d", name, r))
	}
	defer jet(jetCloseTable, ses, tbl)
	ids := map[string]uint32{}
	for _, c := range cols {
		var def [9]uint32 // JET_COLUMNDEF: cbStruct, columnid, coltyp, wCountry+langid, cp+wCollate, cbMax, grbit
		def[0] = uint32(unsafe.Sizeof(def))
		if r := jet(jetGetTableColumnInfo, ses, tbl, wstr(c), uintptr(unsafe.Pointer(&def)), uintptr(def[0]),
			0); r < 0 {
			fail(fmt.Sprintf("column %s of %s: %d", c, name, r))
		}
		ids[c] = def[1]
	}
	buf := make([]byte, 64*1024)
	r := jet(jetMove, ses, tbl, 0x80000000, 0) // JET_MoveFirst
	for ; r >= 0; r = jet(jetMove, ses, tbl, 1, 0) {
		v := map[string][]byte{}
		for _, c := range cols {
			var got uint32
			if e := jet(jetRetrieveColumn, ses, tbl, uintptr(ids[c]), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
				uintptr(unsafe.Pointer(&got)), 0, 0); e < 0 {
				continue
			}
			v[c] = append([]byte(nil), buf[:min(int(got), len(buf))]...)
		}
		row(v)
	}
	if r != errNoCurrentRecord {
		fail(fmt.Sprintf("JetMove in %s: %d", name, r))
	}
}

func jetErr(what string, r int32) error {
	if r < 0 {
		return fmt.Errorf("%s: %d", what, r)
	}
	return nil
}

func i32(b []byte) int32 {
	if len(b) < 4 {
		return 0
	}
	return int32(binary.LittleEndian.Uint32(b))
}

func i64(b []byte) int64 {
	if len(b) < 8 {
		return 0
	}
	return int64(binary.LittleEndian.Uint64(b))
}

// oleDate turns an OLE automation date (days since 1899-12-30, a double) into a time.
func oleDate(b []byte) time.Time {
	if len(b) < 8 {
		return time.Time{}
	}
	d := math.Float64frombits(binary.LittleEndian.Uint64(b))
	return time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC).Add(time.Duration(d * 24 * float64(time.Hour)))
}

func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return strings.TrimRight(windows.UTF16ToString(u), "\x00")
}

func init() {
	if len(os.Args) == 5 && os.Args[1] == "srum" {
		var ps int
		fmt.Sscan(os.Args[3], &ps)
		srum(os.Args[2], ps, os.Args[4])
		os.Exit(0)
	}
}
