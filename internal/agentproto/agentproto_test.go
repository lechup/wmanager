package agentproto

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestAuthorization(t *testing.T) {
	id := strings.Repeat("ab", 32)
	at := time.Date(2026, 11, 28, 10, 0, 0, 5, time.UTC).Format(TimeFormat)
	if _, err := time.Parse(time.RFC3339Nano, at); err != nil || at != "2026-11-28T10:00:00.000000005Z" {
		t.Fatalf("the time as written: %q %v", at, err)
	}
	h := Authorization(id, at, []byte{1, 2, 3})
	gotID, gotAt, sig, ok := ParseAuthorization(h)
	if !ok || gotID != id || gotAt != at || string(sig) != "\x01\x02\x03" {
		t.Fatalf("read back: %v %q %q %v", ok, gotID, gotAt, sig)
	}
	for _, bad := range []string{
		"",
		"Bearer x",
		"WM-Agent id=" + id + ", time=" + at, // no signature
		"WM-Agent id=" + id[:62] + ", time=" + at + ", sig=AQID",                                 // a short id
		"WM-Agent id=" + id + ", time=" + at + ", sig=AQID, more=1",                              // a field more
		"WM-Agent id=" + id + ", time=" + at + ", sig=AQID, sig=AQID",                            // twice
		"WM-Agent id=" + id + ", time=" + at + ", sig=not base64!",                               // not base64
		"WM-Agent id=" + id + ", time=" + at + ", sig=" + strings.Repeat("A", 120),               // too long
		"WM-Agent id=" + id + ", id=" + strings.Repeat("cd", 32) + ", time=" + at + ", sig=AQID", // two ids
	} {
		if _, _, _, ok := ParseAuthorization(bad); ok {
			t.Errorf("taken: %q", bad)
		}
	}
}

func TestToken(t *testing.T) {
	if TokenHash(" abcde-fghjk ") != TokenHash("ABCDEFGHJK") {
		t.Error("case, dashes and spaces count")
	}
	if TokenHash("ABCDE") == TokenHash("ABCDF") {
		t.Error("different tokens, one hash")
	}
}

// What the keys sign is fixed: a change would make every computer's signature fail on a server of another version.
func TestDigests(t *testing.T) {
	d := RequestDigest("https://wm.example.com", "GET", "/api/agent/v1/poll?lists=1&serial=2", "2026-11-28T10:00:00.000000005Z", nil)
	e := EnrollDigest("https://wm.example.com", strings.Repeat("0", 64), strings.Repeat("ab", 32), "OFFICE-03", "2026-11-28T10:00:00Z")
	if d == e || d == RequestDigest("https://wm.example.org", "GET", "/api/agent/v1/poll?lists=1&serial=2", "2026-11-28T10:00:00.000000005Z", nil) {
		t.Fatal("digests of different things are the same")
	}
	// As computed apart from this code (docs/agent.md's texts, in Python's hashlib)
	if hex.EncodeToString(d[:]) != "0723c4cd9a1d4a6dba213f71e24382883dfb3199664c3ae803f85cb88da7b508" ||
		hex.EncodeToString(e[:]) != "6fa01fbcf5f211b8016bdc27abfafaed19767b43db91ca4a933463e7e9fdb3e6" {
		t.Fatalf("request %x, enroll %x", d, e)
	}
}

// A WireGuard key's signature is of the computer, the tunnel, the key and the time, under a prefix of its own: never
// a request's, nor an enrollment's.
func TestWireGuardDigest(t *testing.T) {
	id, key, at := strings.Repeat("ab", 32), "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "2026-12-03T10:00:00Z"
	d := WireGuardDigest(id, "office", key, at)
	// As computed apart from this code (Python's hashlib)
	if hex.EncodeToString(d[:]) != "c68b92f19382eb1d2669b53cc5f5667eb264435d4386d91d421c58ab935d0567" {
		t.Fatalf("the digest: %x", d)
	}
	for _, other := range [][32]byte{
		WireGuardDigest(strings.Repeat("cd", 32), "office", key, at),
		WireGuardDigest(id, "home", key, at),
		WireGuardDigest(id, "office", "yTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", at),
		WireGuardDigest(id, "office", key, "2026-12-03T10:00:01Z"),
		WireGuardDigest(id, "office\x00"+key, "", at), // the parts can't be moved across their ends
		RequestDigest(id, "office", key, at, nil),
	} {
		if other == d {
			t.Fatal("another key, tunnel, computer or time: the same digest")
		}
	}
	if WireGuardPrefix == RequestPrefix || WireGuardPrefix == EnrollPrefix {
		t.Fatal("the prefixes are the same")
	}
}

// A signature's time reads only as the agent writes it: the text signed is the one given back.
func TestWireGuardTime(t *testing.T) {
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	if got, ok := ParseWireGuardTime(at.Format(WireGuardTimeFormat)); !ok || !got.Equal(at) || at.Format(WireGuardTimeFormat) != "2026-12-03T10:00:00Z" {
		t.Fatalf("read back: %v %v", got, ok)
	}
	for _, bad := range []string{"", "2026-12-03T10:00:00.5Z", "2026-12-03T11:00:00+01:00", "2026-12-03 10:00:00Z",
		"2026-12-3T10:00:00Z", "2026-12-03T10:00:00z", " 2026-12-03T10:00:00Z"} {
		if _, ok := ParseWireGuardTime(bad); ok {
			t.Errorf("taken: %q", bad)
		}
	}
}

func TestWireGuardForms(t *testing.T) {
	for name, want := range map[string]bool{"office": true, "a": true, "Office_2=+.-": true, strings.Repeat("x", 32): true,
		"": false, strings.Repeat("x", 33): false, "office vpn": false, "office/x": false, "biuro-ł": false, "..\\x": false} {
		if ValidTunnel(name) != want {
			t.Errorf("tunnel %q: %v", name, !want)
		}
	}
	for key, want := range map[string]bool{"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=": true,
		"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg": false, "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg==": false,
		"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8D-=": false, " xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=": false,
		"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n": false, "": false,
		"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dh=": false, // not canonical: wg refuses it
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=": true, "//////////////////////////////////////////8=": true} {
		if ValidWireGuardKey(key) != want {
			t.Errorf("key %q: %v", key, !want)
		}
	}
}

func TestTag(t *testing.T) {
	good := `{"format":1,"type":"wmanager-installer","server":"https://wm.example.com","token":"AAAAA-BBBBB",` +
		`"company":"11111111-1111-4111-8111-111111111111","name":"Acme","lists":[{"statement":"e30="}]}`
	tag, err := ParseTag([]byte(good))
	if err != nil || tag.Server != "https://wm.example.com" || tag.Token != "AAAAA-BBBBB" || len(tag.Lists) != 1 {
		t.Fatalf("a good tag: %+v %v", tag, err)
	}
	for name, bad := range map[string]string{
		"a member more":        strings.Replace(good, `"format":1`, `"format":1,"run":"x"`, 1),
		"another format":       strings.Replace(good, `"format":1`, `"format":2`, 1),
		"another type":         strings.Replace(good, `"wmanager-installer"`, `"other"`, 1),
		"a server not https":   strings.Replace(good, `https://wm.example.com`, `http://wm.example.com`, 1),
		"a server in capitals": strings.Replace(good, `https://wm.example.com`, `https://WM.example.com`, 1),
		"no token":             strings.Replace(good, `"AAAAA-BBBBB"`, `""`, 1),
		"a long token":         strings.Replace(good, `"AAAAA-BBBBB"`, `"`+strings.Repeat("A", 65)+`"`, 1),
		"no company":           strings.Replace(good, `"11111111-1111-4111-8111-111111111111"`, `""`, 1),
		"no list":              strings.Replace(good, `[{"statement":"e30="}]`, `[]`, 1),
		"not JSON":             "MZ",
	} {
		if _, err := ParseTag([]byte(bad)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
