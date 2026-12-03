package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/servertest"
)

// WireGuard keys (32 bytes in base64), as wg.exe pubkey writes them.
var wgKeys = []string{"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=",
	"gN65BkIKy1eCE9pP1wdc8ROUtkHLF2PfAqYdyYBz6EA=", "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="}

// counting counts the requests to a path's end, and fails them while fail is set, or refuses them (400) while
// refuse is.
type counting struct {
	next         http.RoundTripper
	end          string
	mu           sync.Mutex
	n            int
	fail, refuse bool
}

func (c *counting) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, c.end) {
		c.mu.Lock()
		c.n++
		fail, refuse := c.fail, c.refuse
		c.mu.Unlock()
		if fail {
			return nil, errors.New("connection reset (the test's)")
		}
		if refuse {
			b := `{"error":"refused (the test's)"}`
			return &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(b)), ContentLength: int64(len(b)), Request: r}, nil
		}
	}
	return c.next.RoundTrip(r)
}

func (c *counting) count() int { c.mu.Lock(); defer c.mu.Unlock(); return c.n }

// wgOf is a computer's keys as the server keeps them, by tunnel, each checked with the computer's key the server
// gives with it.
func wgOf(t *testing.T, srv *servertest.Server, co *company, id string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, k := range srv.WireGuardKeys(co.admin, co.id) {
		if k.Computer != id {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(k.ComputerKey)
		d := agentproto.WireGuardDigest(k.Computer, k.Tunnel, k.Key)
		if err != nil || agentproto.ID(k.ComputerKey) != id || !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d[:], k.Signature) {
			t.Fatalf("a key that doesn't check: %+v %v", k, err)
		}
		out[k.Tunnel] = k.Key
	}
	return out
}

// The agent gives the WireGuard keys of the inventory it gave, each signed with the computer's key: again only when
// they change, and the first time after it starts; a section the payload couldn't read isn't their going.
func TestWireGuardKeysGiven(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	posts := &counting{next: srv.Client.Transport, end: "/wireguard"}
	a.Client.HTTP.Transport = posts
	a.Inventory = filepath.Join(t.TempDir(), "inventory.json")
	day := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	n := 0
	write := func(inv, errs string) {
		n++
		body := `{"version":1,"at":"2026-12-03T12:00:00Z","inventory":{` + inv + `},"now":{},"errors":{` + errs + `}}`
		if err := os.WriteFile(a.Inventory, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		at := day.Add(time.Duration(n) * time.Hour)
		os.Chtimes(a.Inventory, at, at)
	}
	id := a.Identity.Computer
	same := func(got map[string]string, want ...string) bool {
		var w []string
		for i := 0; i < len(want); i += 2 {
			if got[want[i]] != want[i+1] {
				return false
			}
			w = append(w, want[i])
		}
		return len(got) == len(w)
	}

	// The valid ones signed and given; a name or a key that isn't one left out
	write(`"wireguard":{"office":"`+wgKeys[0]+`","home":"`+wgKeys[1]+`","bad name":"`+wgKeys[2]+`","short":"abc","num":5}`, "")
	a.shipInventory(ctx)
	if got := wgOf(t, srv, acme, id); !same(got, "office", wgKeys[0], "home", wgKeys[1]) || posts.count() != 1 {
		t.Fatalf("the first keys: %v, %d posts", got, posts.count())
	}

	// The same keys in the next report, or no report: not given again
	write(`"wireguard":{"home":"`+wgKeys[1]+`","office":"`+wgKeys[0]+`"}`, "")
	a.shipInventory(ctx)
	a.shipInventory(ctx)
	if posts.count() != 1 {
		t.Fatalf("the same keys given again: %d posts", posts.count())
	}

	// A key changed, a tunnel gone: the set replaced
	write(`"wireguard":{"office":"`+wgKeys[2]+`"}`, "")
	a.shipInventory(ctx)
	if got := wgOf(t, srv, acme, id); !same(got, "office", wgKeys[2]) || posts.count() != 2 {
		t.Fatalf("a key changed: %v, %d posts", got, posts.count())
	}

	// The section not read: the keys stay as given
	write(`"system":{"build":"26100"}`, `"wireguard":"Access denied"`)
	a.shipInventory(ctx)
	if got := wgOf(t, srv, acme, id); !same(got, "office", wgKeys[2]) || posts.count() != 2 {
		t.Fatalf("a section not read: %v, %d posts", got, posts.count())
	}

	// The server not reached: tried again at the next round, with no new report
	write(`"wireguard":{"office":"`+wgKeys[2]+`","lab":"`+wgKeys[3]+`"}`, "")
	posts.fail = true
	a.shipInventory(ctx)
	posts.fail = false
	if got := wgOf(t, srv, acme, id); !same(got, "office", wgKeys[2]) || posts.count() != 3 {
		t.Fatalf("not reached: %v, %d posts", got, posts.count())
	}
	a.shipInventory(ctx)
	if got := wgOf(t, srv, acme, id); !same(got, "office", wgKeys[2], "lab", wgKeys[3]) || posts.count() != 4 {
		t.Fatalf("tried again: %v, %d posts", got, posts.count())
	}

	// A set the server won't take: not given again until it changes
	write(`"wireguard":{"office":"`+wgKeys[1]+`"}`, "")
	posts.refuse = true
	a.shipInventory(ctx)
	a.shipInventory(ctx)
	posts.refuse = false
	if got := wgOf(t, srv, acme, id); len(got) != 2 || posts.count() != 5 {
		t.Fatalf("refused: %v, %d posts", got, posts.count())
	}

	// No tunnel any more: none kept
	write(`"system":{"build":"26100"}`, "")
	a.shipInventory(ctx)
	if got := wgOf(t, srv, acme, id); len(got) != 0 || posts.count() != 6 {
		t.Fatalf("no tunnel: %v, %d posts", got, posts.count())
	}

	// An agent started anew gives what it reads, an empty set too (a tunnel removed while it was stopped goes)
	if err := srv.GiveWireGuardKeys(id, a.Client.Key.(*memKey).k, map[string]string{"old": wgKeys[0]}); err != nil {
		t.Fatal(err)
	}
	b, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	b.Client.HTTP.Transport, b.Inventory = posts, a.Inventory
	b.shipInventory(ctx)
	if got := wgOf(t, srv, acme, id); len(got) != 0 || posts.count() != 7 {
		t.Fatalf("started anew: %v, %d posts", got, posts.count())
	}
}

// The server keeps a computer's keys only signed by it, of the tunnel and the key named, as WireGuard writes them:
// one that isn't refuses the set (400), of which nothing is kept; a set replaces the one before, an empty one too.
func TestWireGuardKeysChecked(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	c, id := a.Client, a.Identity.Computer
	c.Now = srv.Now // the server's clock moves on
	sign := func(tunnel, key string) agentproto.WireGuardKey {
		k, err := c.SignWireGuardKey(tunnel, key)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	// The keys kept, by tunnel: each its key and when it was given
	rows := func() []string {
		var out []string
		for _, k := range srv.WireGuardKeys(acme.admin, acme.id) {
			out = append(out, k.Tunnel+" "+k.Key+" "+k.GivenAt.UTC().Format(time.RFC3339Nano))
		}
		return out
	}
	if err := c.SendWireGuardKeys(ctx, []agentproto.WireGuardKey{sign("office", wgKeys[0]), sign("home", wgKeys[1])}); err != nil {
		t.Fatal(err)
	}
	first := rows() // home, office
	if got := wgOf(t, srv, acme, id); len(got) != 2 || got["office"] != wgKeys[0] || got["home"] != wgKeys[1] {
		t.Fatalf("a good set: %v", got)
	}

	other := newKey(t)
	otherClient := newClient(t, srv, other)
	byOther, err := otherClient.SignWireGuardKey("office", wgKeys[2])
	if err != nil {
		t.Fatal(err)
	}
	d := agentproto.WireGuardDigest(id, "office", wgKeys[2])
	forged, err := ecdsa.SignASN1(rand.Reader, other.k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	tampered := sign("office", wgKeys[2])
	tampered.Signature[len(tampered.Signature)-1] ^= 1
	moved := sign("home", wgKeys[2])
	moved.Tunnel = "office"
	swapped := sign("office", wgKeys[2])
	swapped.Key = wgKeys[3]
	var many []agentproto.WireGuardKey
	for i := range agentproto.MaxWireGuardKeys + 1 {
		many = append(many, sign(fmt.Sprintf("t%d", i), wgKeys[0]))
	}
	for name, bad := range map[string]agentproto.WireGuardKey{
		"a signature changed":                     tampered,
		"another computer's signature":            byOther,
		"another computer's key, of this one's":   {Tunnel: "office", Key: wgKeys[2], Signature: forged},
		"signed for another tunnel":               moved,
		"signed for another key":                  swapped,
		"no signature":                            {Tunnel: "office", Key: wgKeys[2]},
		"a tunnel's name that isn't one":          sign("office vpn", wgKeys[2]),
		"a tunnel's name too long":                sign(strings.Repeat("x", 33), wgKeys[2]),
		"a key that isn't WireGuard's":            sign("office", wgKeys[2][:43]),
		"a key with a line end":                   sign("office", wgKeys[2]+"\n"),
		"the same tunnel twice, another spelling": sign("OFFICE", wgKeys[3]),
	} {
		keys := []agentproto.WireGuardKey{sign("lab", wgKeys[3]), bad}
		if name == "the same tunnel twice, another spelling" {
			keys = []agentproto.WireGuardKey{sign("office", wgKeys[2]), bad}
		}
		if err := c.SendWireGuardKeys(ctx, keys); client.Status(err) != http.StatusBadRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := c.SendWireGuardKeys(ctx, many); client.Status(err) != http.StatusBadRequest {
		t.Errorf("more than %d keys: %v", agentproto.MaxWireGuardKeys, err)
	}
	if got := rows(); !slices.Equal(got, first) {
		t.Fatalf("a refused set changed the keys: %v, not %v", got, first)
	}

	// A set replaces the one before: a key the same keeps when it was given
	srv.Advance(time.Hour)
	if err := c.SendWireGuardKeys(ctx, []agentproto.WireGuardKey{sign("office", wgKeys[0]), sign("lab", wgKeys[3])}); err != nil {
		t.Fatal(err)
	}
	givenAt := func(row string) string { return row[strings.LastIndex(row, " ")+1:] }
	if got := rows(); len(got) != 2 || !strings.HasPrefix(got[0], "lab "+wgKeys[3]+" ") || givenAt(got[0]) == givenAt(first[1]) ||
		got[1] != first[1] {
		t.Fatalf("the set replaced: %v (before %v)", got, first)
	}
	// An empty one leaves none, as removing the computer does
	if err := c.SendWireGuardKeys(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got := rows(); len(got) != 0 {
		t.Fatalf("an empty set: %v", got)
	}
	if err := c.SendWireGuardKeys(ctx, []agentproto.WireGuardKey{sign("office", wgKeys[0])}); err != nil {
		t.Fatal(err)
	}
	srv.RemoveComputer(acme.admin, acme.id, id)
	if got := rows(); len(got) != 0 {
		t.Fatalf("a computer removed: %v", got)
	}
}
