// Package snmp reads a watched device's fixed objects over SNMP (v1.4, part 38b; docs/v1.4.md "SNMP only to devices
// an administrator knows"): the time since its SNMP agent started, its interfaces' state, a printer's supplies and a
// disk's use. Only reading (GET and GETBULK), of these objects only: nothing here writes over SNMP, or asks for what
// the server names. The agent calls it only for a device whose MAC address has its address in the network, with
// credentials the computer's verified state names for that network.
package snmp

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/lechup/wmanager/internal/agentproto"
)

// The reads' pace.
const (
	// Timeout is how long a request waits for its answer, Retries how many times it is sent again
	Timeout = 2 * time.Second
	Retries = 1
	// ReadFor is how long a device's read takes at most
	ReadFor = 20 * time.Second
	// Port is SNMP's
	Port = 161
	// getChunk is how many objects a GET asks for at most (a printer may answer only 484 bytes: one that answers
	// tooBig is asked half as many at a time)
	getChunk = 16
)

// v3's passwords aren't kept: gosnmp keeps each password with its key for the life of the process unless told not to,
// and the agent holds a secret's value only for the work that gave it.
func init() { gosnmp.PasswordCaching(false) }

// The objects read: each a column of its table, or sysUpTime.
const (
	oidUptime       = ".1.3.6.1.2.1.1.3.0"       // SNMPv2-MIB sysUpTime (hundredths of a second)
	oidIfDescr      = ".1.3.6.1.2.1.2.2.1.2"     // IF-MIB ifDescr
	oidIfOper       = ".1.3.6.1.2.1.2.2.1.8"     // IF-MIB ifOperStatus (1 up)
	oidSupplyDescr  = ".1.3.6.1.2.1.43.11.1.1.6" // Printer-MIB prtMarkerSuppliesDescription
	oidSupplyMax    = ".1.3.6.1.2.1.43.11.1.1.8" // prtMarkerSuppliesMaxCapacity
	oidSupplyLevel  = ".1.3.6.1.2.1.43.11.1.1.9" // prtMarkerSuppliesLevel
	oidStorageType  = ".1.3.6.1.2.1.25.2.3.1.2"  // HOST-RESOURCES-MIB hrStorageType
	oidStorageDescr = ".1.3.6.1.2.1.25.2.3.1.3"  // hrStorageDescr
	oidStorageUnits = ".1.3.6.1.2.1.25.2.3.1.4"  // hrStorageAllocationUnits (bytes)
	oidStorageSize  = ".1.3.6.1.2.1.25.2.3.1.5"  // hrStorageSize (units)
	oidStorageUsed  = ".1.3.6.1.2.1.25.2.3.1.6"  // hrStorageUsed (units)
	typeFixedDisk   = ".1.3.6.1.2.1.25.2.1.4"    // hrStorageFixedDisk
	typeNetworkDisk = ".1.3.6.1.2.1.25.2.1.10"   // hrStorageNetworkDisk
	maxStorageRows  = 4 * agentproto.MaxVolumes  // hrStorageTable's rows looked at (memory, swap and the like among them)
)

// Target is where a device is read: its address and port, and the computer's own address in the network to send
// from (unspecified: any).
type Target struct {
	Local, Address netip.Addr
	Port           uint16
}

// Read reads a device with its credentials: what it gives, or why nothing (agentproto.SNMPNoAnswer, SNMPRefused, or
// SNMPNoTime when ctx ended first). A table the device doesn't have, or doesn't give within ReadFor, is left empty.
func Read(ctx context.Context, t Target, s agentproto.SNMPSecret) agentproto.SNMPRead {
	rctx, cancel := context.WithTimeout(ctx, ReadFor)
	defer cancel()
	g, err := client(rctx, t, s)
	if err != nil {
		return agentproto.SNMPRead{Error: agentproto.SNMPRefused}
	}
	if err := g.Connect(); err != nil {
		return agentproto.SNMPRead{Error: reason(ctx, err)}
	}
	defer g.Conn.Close()
	p, err := g.Get([]string{oidUptime})
	switch {
	case err != nil:
		return agentproto.SNMPRead{Error: reason(ctx, err)}
	case p.PDUType == gosnmp.Report || p.Error != gosnmp.NoError || len(p.Variables) != 1:
		return agentproto.SNMPRead{Error: agentproto.SNMPRefused}
	}
	var r agentproto.SNMPRead
	if v := p.Variables[0]; v.Type == gosnmp.TimeTicks {
		r.Uptime = gosnmp.ToBigInt(v.Value).Int64() / 100
	}
	r.Interfaces = interfaces(g)
	r.Supplies = supplies(g)
	r.Volumes = volumes(g)
	return r
}

// client is the SNMP client for a target and credentials, its requests ending with ctx.
func client(ctx context.Context, t Target, s agentproto.SNMPSecret) (*gosnmp.GoSNMP, error) {
	g := &gosnmp.GoSNMP{Target: t.Address.String(), Port: t.Port, Transport: "udp", Context: ctx, Timeout: Timeout,
		Retries: Retries, MaxOids: getChunk, MaxRepetitions: 20, Logger: gosnmp.NewLogger(nil)}
	if t.Port == 0 {
		g.Port = Port
	}
	if t.Local.IsValid() && !t.Local.IsUnspecified() {
		g.LocalAddr = t.Local.String() + ":0"
	}
	switch s.Version {
	case "2c":
		g.Version, g.Community = gosnmp.Version2c, s.Community
		return g, nil
	case "3":
	default:
		return nil, agentproto.ErrSNMPSecret
	}
	usm := &gosnmp.UsmSecurityParameters{UserName: s.User, AuthenticationPassphrase: s.AuthPass, PrivacyPassphrase: s.PrivPass}
	switch s.Auth {
	case "sha1":
		usm.AuthenticationProtocol = gosnmp.SHA
	case "sha256":
		usm.AuthenticationProtocol = gosnmp.SHA256
	case "sha512":
		usm.AuthenticationProtocol = gosnmp.SHA512
	default:
		return nil, agentproto.ErrSNMPSecret
	}
	g.MsgFlags = gosnmp.AuthPriv
	switch s.Priv {
	case "aes128":
		usm.PrivacyProtocol = gosnmp.AES
	case "aes256":
		usm.PrivacyProtocol = gosnmp.AES256
	case "aes256c":
		usm.PrivacyProtocol = gosnmp.AES256C
	case "":
		g.MsgFlags, usm.PrivacyProtocol = gosnmp.AuthNoPriv, gosnmp.NoPriv
	default:
		return nil, agentproto.ErrSNMPSecret
	}
	g.Version, g.SecurityModel, g.SecurityParameters = gosnmp.Version3, gosnmp.UserSecurityModel, usm
	return g, nil
}

// reason is why nothing was read: the monitoring's time up (ctx ended, or its deadline passed: gosnmp waits for an
// answer until it, and may stop before ctx's own timer says so), no answer in time, or an error answered.
func reason(ctx context.Context, err error) string {
	deadline, ok := ctx.Deadline()
	switch {
	case ctx.Err() != nil, ok && !time.Now().Before(deadline):
		return agentproto.SNMPNoTime
	case errors.Is(err, gosnmp.ErrMaxRetriesExceeded), errors.Is(err, context.DeadlineExceeded), strings.Contains(err.Error(), "timeout"):
		return agentproto.SNMPNoAnswer
	}
	return agentproto.SNMPRefused
}

// errEnough ends a walk at its limit.
var errEnough = errors.New("snmp: enough rows")

// column walks a table's column, its first n rows: their indexes (the OID past the column's) in the walk's order, and
// their values.
func column(g *gosnmp.GoSNMP, oid string, n int) ([]string, map[string]gosnmp.SnmpPDU) {
	var order []string
	rows := map[string]gosnmp.SnmpPDU{}
	err := g.BulkWalk(oid, func(v gosnmp.SnmpPDU) error {
		index, ok := strings.CutPrefix(v.Name, oid+".")
		if !ok || index == "" {
			return nil
		}
		if _, seen := rows[index]; !seen {
			order = append(order, index)
		}
		rows[index] = v
		if len(order) >= n {
			return errEnough
		}
		return nil
	})
	if err != nil && !errors.Is(err, errEnough) && len(order) == 0 {
		return nil, nil
	}
	return order, rows
}

// values gets a row's other columns, for the indexes given: each column's value by index (none: not given), getChunk
// objects at a time, until the device stops answering.
func values(g *gosnmp.GoSNMP, indexes []string, columns ...string) map[string]map[string]gosnmp.SnmpPDU {
	out := map[string]map[string]gosnmp.SnmpPDU{}
	var oids []string
	for _, c := range columns {
		out[c] = map[string]gosnmp.SnmpPDU{}
		for _, i := range indexes {
			oids = append(oids, c+"."+i)
		}
	}
	for len(oids) > 0 {
		chunk := oids[:min(len(oids), getChunk)]
		oids = oids[len(chunk):]
		if !get(g, chunk, columns, out) {
			break
		}
	}
	return out
}

// get gets objects into out by column and index, half as many at a time when the answer would be too big; false when
// nothing was answered (no answer in time, the read's time up).
func get(g *gosnmp.GoSNMP, oids, columns []string, out map[string]map[string]gosnmp.SnmpPDU) bool {
	p, err := g.Get(oids)
	switch {
	case err != nil:
		return false
	case p.Error == gosnmp.TooBig && len(oids) > 1:
		half := len(oids) / 2
		return get(g, oids[:half], columns, out) && get(g, oids[half:], columns, out)
	case p.Error != gosnmp.NoError: // none of these given: the next asked
		return true
	}
	for _, v := range p.Variables {
		if v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance || v.Type == gosnmp.EndOfMibView || v.Type == gosnmp.Null {
			continue
		}
		for _, c := range columns {
			if i, ok := strings.CutPrefix(v.Name, c+"."); ok {
				out[c][i] = v
			}
		}
	}
	return true
}

// text is an object's value as a name an SNMP read gives (agentproto.CleanSNMPName), "" when it isn't text.
func text(v gosnmp.SnmpPDU) string {
	b, ok := v.Value.([]byte)
	if !ok || v.Type != gosnmp.OctetString {
		return ""
	}
	return agentproto.CleanSNMPName(b)
}

// number is an object's value as an integer (ok false: not a number).
func number(v gosnmp.SnmpPDU) (int64, bool) {
	switch v.Type {
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Counter64, gosnmp.Uinteger32:
		return gosnmp.ToBigInt(v.Value).Int64(), true
	}
	return 0, false
}

// interfaces are the device's interfaces, MaxInterfaces at most, each with whether it is up: one whose state wasn't
// given is left out (not told down).
func interfaces(g *gosnmp.GoSNMP) []agentproto.Interface {
	order, names := column(g, oidIfDescr, agentproto.MaxInterfaces)
	if len(order) == 0 {
		return nil
	}
	oper := values(g, order, oidIfOper)[oidIfOper]
	var out []agentproto.Interface
	for _, i := range order {
		if status, ok := number(oper[i]); ok {
			out = append(out, agentproto.Interface{Name: text(names[i]), Up: status == 1})
		}
	}
	return out
}

// supplies are a printer's supplies, MaxSupplies at most, each with its level and most (the MIB's negative values
// kept, others out of its range as unknown).
func supplies(g *gosnmp.GoSNMP) []agentproto.Supply {
	order, names := column(g, oidSupplyDescr, agentproto.MaxSupplies)
	if len(order) == 0 {
		return nil
	}
	v := values(g, order, oidSupplyMax, oidSupplyLevel)
	out := []agentproto.Supply{}
	for _, i := range order {
		most, ok := number(v[oidSupplyMax][i])
		if !ok || most < -2 || most > 1<<31-1 {
			most = -2
		}
		level, ok := number(v[oidSupplyLevel][i])
		if !ok || level < -3 || level > 1<<31-1 {
			level = -2
		}
		out = append(out, agentproto.Supply{Name: text(names[i]), Level: int(level), Max: int(most)})
	}
	return out
}

// volumes are the device's fixed and network disks, MaxVolumes at most, each with its size and use in bytes.
func volumes(g *gosnmp.GoSNMP) []agentproto.Volume {
	order, types := column(g, oidStorageType, maxStorageRows)
	var disks []string
	for _, i := range order {
		if t, ok := types[i].Value.(string); ok && (t == typeFixedDisk || t == typeNetworkDisk) && len(disks) < agentproto.MaxVolumes {
			disks = append(disks, i)
		}
	}
	if len(disks) == 0 {
		return nil
	}
	v := values(g, disks, oidStorageDescr, oidStorageUnits, oidStorageSize, oidStorageUsed)
	out := []agentproto.Volume{}
	for _, i := range disks {
		units, ok1 := number(v[oidStorageUnits][i])
		size, ok2 := number(v[oidStorageSize][i])
		used, ok3 := number(v[oidStorageUsed][i])
		if !ok1 || !ok2 || !ok3 || units <= 0 || size < 0 || used < 0 || units > 1<<31-1 || size > 1<<31-1 || used > 1<<31-1 {
			continue
		}
		out = append(out, agentproto.Volume{Name: text(v[oidStorageDescr][i]), Size: units * size, Used: units * used})
	}
	return out
}
