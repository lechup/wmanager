package winagent

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// A link's calls (v1.4, part 38c): a probe with a TTL reaching an address within it (the loopback), none from an
// address no hop answers for; a fresh DNS lookup, failing for a name that can't be, stopped by its context; a link
// measured from an adapter's address, none from an address no adapter has. The hop past a router answering a TTL of 2
// is checked where there is one, with WMANAGER_TEST_LINK=1 (a computer behind a router to the internet: CI's runners
// don't pass ICMP out).
func TestLinkCalls(t *testing.T) {
	loop := netip.MustParseAddr("127.0.0.1")
	from, rtt, reached, ok := ProbeFrom(loop, loop, 2, time.Second)
	if !ok || !reached || from != loop || rtt < 0 || rtt >= time.Second {
		t.Errorf("127.0.0.1: %v %v %v %v", from, rtt, reached, ok)
	}
	if _, _, _, ok := ProbeFrom(netip.IPv4Unspecified(), netip.MustParseAddr("192.0.2.1"), 2, 300*time.Millisecond); ok {
		t.Error("an answer for 192.0.2.1")
	}
	if addrs, err := LookupFresh(t.Context(), "wmanager-test.invalid"); err == nil {
		t.Errorf("wmanager-test.invalid: %v", addrs)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := LookupFresh(ctx, "example.com"); err == nil {
		t.Error("a lookup stopped answered")
	}
	if os.Getenv("CI") != "" { // CI's runners reach the internet's DNS
		addrs, err := LookupFresh(t.Context(), "github.com")
		if err != nil || len(addrs) == 0 || !addrs[0].Is4() {
			t.Errorf("github.com: %v %v", addrs, err)
		}
	}
	if _, err := Link(t.Context(), netip.MustParseAddr("192.0.2.1"), netip.MustParsePrefix("192.0.2.0/24"), "example.com",
		func(context.Context) error { return nil }); err == nil {
		t.Error("measured from an address no adapter has")
	}
	adapters, err := ReadAdapters()
	if err != nil {
		t.Fatal(err)
	}
	for _, ad := range adapters {
		if ad.Gateway == "" || len(ad.IPv4) == 0 {
			continue
		}
		p, err := netip.ParsePrefix(ad.IPv4[0])
		if err != nil {
			continue
		}
		l, err := Link(t.Context(), p.Addr(), p.Masked(), "127.0.0.1", func(context.Context) error { return nil })
		t.Logf("the link from %s: %+v", p.Addr(), l)
		if err != nil || !l.Valid() || l.Target != agentproto.LinkTargetPublic || l.DNS != agentproto.LinkNone || l.Request != agentproto.LinkOK {
			t.Errorf("the link from %s: %+v %v", p.Addr(), l, err)
		}
		if os.Getenv("WMANAGER_TEST_LINK") == "1" && (l.Hop == "" || l.Answered == 0) {
			t.Errorf("no hop past the router answered: %+v", l)
		}
		break
	}
}
