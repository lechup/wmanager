package agentproto

import (
	"encoding/json/v2"
	"testing"
	"time"
)

// A link's measurement: LinkProbes sent, a hop only when answered, the round trips then only, the median not above
// the longest; the DNS lookup and the request each with a time only when done.
func TestLinkValid(t *testing.T) {
	good := func() Link {
		return Link{Target: LinkTargetServer, Hop: "83.1.2.3", Sent: LinkProbes, Answered: 9, RTT: 4, RTTMax: 12, DNS: LinkOK,
			DNSTime: 18, Request: LinkOK, RequestMs: 41}
	}
	for name, l := range map[string]Link{
		"good":            good(),
		"none answered":   {Target: LinkTargetPublic, Sent: LinkProbes, DNS: LinkFailed, Request: LinkFailed},
		"a private hop":   func() Link { l := good(); l.Hop = "10.0.0.1"; return l }(),
		"no name":         func() Link { l := good(); l.DNS, l.DNSTime = LinkNone, 0; return l }(),
		"no time at all":  func() Link { l := good(); l.RTT, l.RTTMax, l.DNSTime, l.RequestMs = 0, 0, 0, 0; return l }(),
		"all answered":    func() Link { l := good(); l.Answered = LinkProbes; return l }(),
		"the longest one": func() Link { l := good(); l.RTT, l.RTTMax = MaxRTT, MaxRTT; return l }(),
	} {
		if !l.Valid() {
			t.Errorf("%s: refused", name)
		}
	}
	for name, change := range map[string]func(l *Link){
		"no target":                func(l *Link) { l.Target = "" },
		"another target":           func(l *Link) { l.Target = "8.8.8.8" },
		"fewer sent":               func(l *Link) { l.Sent = 9 },
		"more answered":            func(l *Link) { l.Answered = LinkProbes + 1 },
		"below 0 answered":         func(l *Link) { l.Answered = -1 },
		"no hop":                   func(l *Link) { l.Hop = "" },
		"a hop not an address":     func(l *Link) { l.Hop = "router" },
		"an IPv6 hop":              func(l *Link) { l.Hop = "2001:db8::1" },
		"a hop with zeros":         func(l *Link) { l.Hop = "083.001.002.003" },
		"a loopback hop":           func(l *Link) { l.Hop = "127.0.0.1" },
		"a broadcast hop":          func(l *Link) { l.Hop = "255.255.255.255" },
		"a multicast hop":          func(l *Link) { l.Hop = "224.0.0.1" },
		"a hop of this network":    func(l *Link) { l.Hop = "0.1.2.3" },
		"a reserved hop":           func(l *Link) { l.Hop = "240.0.0.1" },
		"a link-local hop":         func(l *Link) { l.Hop = "169.254.1.1" },
		"the median above longest": func(l *Link) { l.RTT = 13 },
		"too long":                 func(l *Link) { l.RTTMax = MaxRTT + 1 },
		"below 0":                  func(l *Link) { l.RTT = -1 },
		"a hop, none answered":     func(l *Link) { l.Answered = 0 },
		"no DNS":                   func(l *Link) { l.DNS = "" },
		"DNS failed with a time":   func(l *Link) { l.DNS = LinkFailed },
		"DNS none with a time":     func(l *Link) { l.DNS = LinkNone },
		"DNS too long":             func(l *Link) { l.DNSTime = MaxRTT + 1 },
		"no request":               func(l *Link) { l.Request = "" },
		"a request none":           func(l *Link) { l.Request, l.RequestMs = LinkNone, 0 },
		"request failed with time": func(l *Link) { l.Request = LinkFailed },
		"request too long":         func(l *Link) { l.RequestMs = MaxLinkRequest + 1 },
		"request time below 0":     func(l *Link) { l.RequestMs = -1 },
		"times with none answered": func(l *Link) { l.Hop, l.Answered = "", 0 },
	} {
		l := good()
		change(&l)
		if l.Valid() {
			t.Errorf("%s: taken", name)
		}
	}
	// On the wire: the times left out when 0
	b, err := json.Marshal(Link{Target: LinkTargetPublic, Sent: LinkProbes, DNS: LinkNone, Request: LinkFailed})
	if err != nil || string(b) != `{"target":"public","sent":10,"answered":0,"dns":"none","request":"failed"}` {
		t.Fatalf("%s %v", b, err)
	}
}

// A computer's outages: each a minute long at least, two failures or more, in networks by their ids, in order.
func TestValidOutages(t *testing.T) {
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	net1, net2 := "3fba6824-e7fc-4543-a054-3f16f66d0167", "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01"
	good := func() []Outage {
		return []Outage{{From: at, To: at.Add(12 * time.Minute), Fails: 6, Networks: []string{net1}},
			{From: at.Add(time.Hour), To: at.Add(time.Hour + OutageLeast), Fails: 2, Networks: []string{net1, net2}}}
	}
	if !ValidOutages(good()) {
		t.Fatal("good outages refused")
	}
	for name, change := range map[string]func(os []Outage) []Outage{
		"none":                func([]Outage) []Outage { return nil },
		"too many":            func(os []Outage) []Outage { return append(os, make([]Outage, MaxOutages)...) },
		"too short":           func(os []Outage) []Outage { os[1].To = os[1].To.Add(-time.Second); return os },
		"too long":            func(os []Outage) []Outage { os[0].To = os[0].From.Add(MaxOutage + time.Second); return os },
		"ending before":       func(os []Outage) []Outage { os[0].To = os[0].From.Add(-time.Hour); return os },
		"no start":            func(os []Outage) []Outage { os[0].From = time.Time{}; return os },
		"one failure":         func(os []Outage) []Outage { os[0].Fails = 1; return os },
		"out of order":        func(os []Outage) []Outage { return []Outage{os[1], os[0]} },
		"overlapping":         func(os []Outage) []Outage { os[1].From = os[0].To; os[1].To = os[0].To.Add(time.Hour); return os },
		"in no network":       func(os []Outage) []Outage { os[0].Networks = nil; return os },
		"a network twice":     func(os []Outage) []Outage { os[1].Networks[1] = net1; return os },
		"a network not an id": func(os []Outage) []Outage { os[0].Networks[0] = "office"; return os },
		"an id in upper case": func(os []Outage) []Outage { os[0].Networks[0] = "3FBA6824-E7FC-4543-A054-3F16F66D0167"; return os },
	} {
		if ValidOutages(change(good())) {
			t.Errorf("%s: taken", name)
		}
	}
}
