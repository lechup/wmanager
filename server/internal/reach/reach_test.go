package reach_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/reach"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// fixture: Acme's office and its Wi-Fi (a site's two networks: one link), and its shop (no site); Globex's network.
// Computers: pcA, pcB, pcC Acme's, pcG Globex's.
type fixture struct {
	s                         *store.Store
	acme, globex              string
	office, wifi, shop, other string
	pcA, pcB, pcC, pcG        string
}

func setup(t *testing.T) fixture {
	t.Helper()
	ctx := context.Background()
	f := fixture{s: storetest.New(t), pcA: strings.Repeat("a", 64), pcB: strings.Repeat("b", 64), pcC: strings.Repeat("c", 64),
		pcG: strings.Repeat("d", 64)}
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			name string
			to   *string
		}{{"Acme", &f.acme}, {"Globex", &f.globex}} {
			if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ($1) RETURNING id`, q.name).Scan(q.to); err != nil {
				return err
			}
		}
		var site string
		if err := tx.QueryRow(ctx, `INSERT INTO sites (company_id, name) VALUES ($1, 'HQ') RETURNING id`, f.acme).Scan(&site); err != nil {
			return err
		}
		for _, q := range []struct {
			company, subnet string
			site            *string
			to              *string
		}{{f.acme, "192.168.10.0/24", &site, &f.office}, {f.acme, "192.168.11.0/24", &site, &f.wifi}, {f.acme, "192.168.20.0/24", nil, &f.shop},
			{f.globex, "10.1.0.0/16", nil, &f.other}} {
			if err := tx.QueryRow(ctx, `INSERT INTO networks (company_id, subnet, gateway_mac, first_seen, last_seen, site_id)
			                            VALUES ($1, $2, '00:16:3e:77:00:01', now(), now(), $3) RETURNING id`, q.company, q.subnet, q.site).Scan(q.to); err != nil {
				return err
			}
		}
		for _, pc := range [][2]string{{f.pcA, f.acme}, {f.pcB, f.acme}, {f.pcC, f.acme}, {f.pcG, f.globex}} {
			if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', $1)`, pc[0], pc[1]); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if err := f.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), sql, args...); return err }); err != nil {
		t.Fatal(err)
	}
}

type span struct{ began, ended time.Time }

func (f fixture) spans(t *testing.T, sql string, args ...any) []span {
	t.Helper()
	var out []span
	if err := f.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), sql, args...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (span, error) {
			var s span
			return s, r.Scan(&s.began, &s.ended)
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func in(ids ...string) []agentproto.InNetwork {
	var out []agentproto.InNetwork
	for _, id := range ids {
		out = append(out, agentproto.InNetwork{ID: id, Cable: true})
	}
	return out
}

var t0 = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

// The networks' minutes: a span goes on while polls come within 3 minutes of its end, else a new one begins; alone
// from the polls that told one network, public from those from a public address; a network not the company's is
// left out; a flush that fails keeps its minutes for the next. The server's own minutes alike, from its connection
// going through, a change logged.
func TestReached(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	var nobody *reach.Recorder
	nobody.Note(f.acme, in(f.office), true, t0) // (none kept)
	r := &reach.Recorder{}
	for _, at := range []time.Duration{30 * time.Second, 70 * time.Second, 3*time.Minute + 5*time.Second, 8 * time.Minute} {
		r.Note(f.acme, in(f.office), false, t0.Add(at))
	}
	r.Note(f.acme, in(f.office, f.shop), true, t0.Add(time.Minute)) // a computer in two networks, over the internet
	r.Note(f.acme, in(f.other), true, t0)                           // Globex's network told by an Acme computer
	r.Note(f.acme, nil, true, t0)                                   // none
	r.Note(f.globex, in(f.other), true, t0)                         // Globex's own
	if err := r.Flush(ctx, f.s); err != nil {
		t.Fatal(err)
	}
	r.Note(f.acme, in(f.office), false, t0.Add(9*time.Minute+59*time.Second))
	failed, cancel := context.WithCancel(ctx)
	cancel()
	if err := r.Flush(failed, f.s); err == nil { // kept for the next
		t.Fatal("flushed with a canceled context")
	}
	if err := r.Flush(ctx, f.s); err != nil {
		t.Fatal(err)
	}
	if err := r.Flush(ctx, f.s); err != nil { // nothing new
		t.Fatal(err)
	}
	got := f.spans(t, `SELECT began, ended FROM network_reached WHERE network_id = $1 AND kind = 'alone' ORDER BY began`, f.office)
	if len(got) != 2 || !got[0].began.Equal(t0) || !got[0].ended.Equal(t0.Add(3*time.Minute)) || !got[1].began.Equal(t0.Add(8*time.Minute)) ||
		!got[1].ended.Equal(t0.Add(9*time.Minute)) {
		t.Fatalf("the office's alone: %v", got)
	}
	for _, n := range []string{f.office, f.shop} {
		if got := f.spans(t, `SELECT began, ended FROM network_reached WHERE network_id = $1 AND kind = 'public'`, n); len(got) != 1 ||
			!got[0].began.Equal(t0.Add(time.Minute)) {
			t.Fatalf("%s's public: %v", n, got)
		}
	}
	if got := f.spans(t, `SELECT began, ended FROM network_reached WHERE network_id = $1 AND kind = 'alone'`, f.shop); len(got) != 0 {
		t.Fatalf("the shop's alone: %v", got)
	}
	if got := f.spans(t, `SELECT began, ended FROM network_reached WHERE network_id = $1`, f.other); len(got) != 2 {
		t.Fatalf("Globex's: %v", got)
	}
	// A company's networks PerCompany at most until a flush (a computer telling ids not its company's fills its own
	// company's only)
	full := &reach.Recorder{}
	for i := range reach.PerCompany {
		full.Note(f.acme, in(fmt.Sprintf("00000000-0000-4000-8000-%012d", i)), false, t0)
	}
	full.Note(f.acme, in(f.shop), false, t0.Add(time.Hour))
	full.Note(f.globex, in(f.other), false, t0.Add(time.Hour))
	if err := full.Flush(ctx, f.s); err != nil {
		t.Fatal(err)
	}
	if got := f.spans(t, `SELECT began, ended FROM network_reached WHERE kind = 'alone' AND began = $1`, t0.Add(time.Hour)); len(got) != 1 {
		t.Fatalf("past a company's most: %v", got)
	}

	// The server's own: its connection through (twice, a minute apart: a span), then not (none, logged once), through
	// again; none tried when off
	dials := 0
	ok := true
	var logged bytes.Buffer
	l := &reach.Loop{Store: f.s, Recorder: r, Address: "192.0.2.1:443", Log: slog.New(slog.NewTextHandler(&logged, nil)),
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			dials++
			if !ok || network != "tcp" || address != "192.0.2.1:443" {
				return nil, errors.New("refused")
			}
			c, s := net.Pipe()
			s.Close()
			return c, nil
		}}
	l.Once(ctx, t0)
	l.Once(ctx, t0.Add(time.Minute))
	ok = false
	l.Once(ctx, t0.Add(2*time.Minute))
	l.Once(ctx, t0.Add(3*time.Minute))
	ok = true
	l.Once(ctx, t0.Add(10*time.Minute))
	l.Address = "" // off: no connection
	l.Once(ctx, t0.Add(11*time.Minute))
	if got := f.spans(t, `SELECT began, ended FROM server_reached ORDER BY began`); dials != 5 || len(got) != 2 || !got[0].began.Equal(t0) ||
		!got[0].ended.Equal(t0.Add(time.Minute)) || !got[1].began.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("the server's: %d dials, %v", dials, got)
	}
	if s := logged.String(); strings.Count(s, "connection fails") != 1 || strings.Count(s, "goes through again") != 1 {
		t.Fatalf("logged: %s", s)
	}
}

// The outages told: a row a network of the company, once (told again, a little off: the same); on the server's clock;
// their end estimated by the computer's next contact; those off the clock left out; PerDay at most.
func TestTold(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	now := t0.Add(time.Hour)
	ahead := 2 * time.Minute // the computer's clock, ahead of the server's
	outages := []agentproto.Outage{
		{From: now.Add(-40 * 24 * time.Hour), To: now.Add(-40*24*time.Hour + time.Hour), Fails: 9, Networks: []string{f.office}},
		{From: t0.Add(ahead), To: t0.Add(20*time.Minute + ahead), Fails: 12, Networks: []string{f.office, f.other, f.shop}},
		{From: t0.Add(24*time.Minute + ahead), To: now.Add(-7*time.Minute + ahead), Fails: 1 << 40, Networks: []string{f.shop}},
		{From: now.Add(-6*time.Minute + ahead), To: now.Add(-time.Minute + ahead), Fails: 3, Networks: []string{f.office}},
		{From: now.Add(time.Minute + ahead), To: now.Add(10*time.Minute + ahead), Fails: 3, Networks: []string{f.office}},
	}
	// (failures further apart than OutageGap: not one outage)
	outages = append(outages[:1], append([]agentproto.Outage{{From: t0.Add(-time.Hour + ahead), To: t0.Add(-30*time.Minute + ahead), Fails: 2,
		Networks: []string{f.wifi}}}, outages[1:]...)...)
	for _, off := range []time.Duration{-ahead, -ahead + time.Second} {
		if err := reach.Told(ctx, f.s, f.acme, f.pcA, outages, off, now); err != nil {
			t.Fatal(err)
		}
	}
	type row struct {
		network           string
		began, ended, end time.Time
		fails             int
	}
	var rows []row
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		q, err := tx.Query(ctx, `SELECT network_id::text, began, ended, back, fails FROM network_outages WHERE verdict IS NULL ORDER BY began, network_id`)
		if err != nil {
			return err
		}
		rows, err = pgx.CollectRows(q, func(r pgx.CollectableRow) (row, error) {
			var o row
			return o, r.Scan(&o.network, &o.began, &o.ended, &o.end, &o.fails)
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("kept: %+v", rows)
	}
	for i, w := range []struct {
		began, end time.Time
		fails      int
	}{
		{t0, t0.Add(20*time.Minute + reach.BackMost), 12}, // BackMost after its last failure
		{t0, t0.Add(20*time.Minute + reach.BackMost), 12},
		{t0.Add(24 * time.Minute), now.Add(-6 * time.Minute), reach.MaxFails}, // the next one's beginning
		{now.Add(-6 * time.Minute), now, 3},                                   // the newest: now
	} {
		if !rows[i].began.Equal(w.began) || !rows[i].end.Equal(w.end) || rows[i].fails != w.fails {
			t.Fatalf("%d: %+v, not %+v", i, rows[i], w)
		}
	}

	// PerDay rows a computer's at most, told in a day (however long ago they began): more left out
	var many []agentproto.Outage
	for i := range reach.PerDay + 5 {
		at := now.Add(-10*24*time.Hour + time.Duration(i)*5*time.Minute)
		many = append(many, agentproto.Outage{From: at, To: at.Add(2 * time.Minute), Fails: 2, Networks: []string{f.wifi}})
	}
	if err := reach.Told(ctx, f.s, f.acme, f.pcB, many, 0, now); err != nil {
		t.Fatal(err)
	}
	// (an outage of two networks counts as two)
	for i := range many {
		many[i].Networks = []string{f.office, f.shop}
	}
	if err := reach.Told(ctx, f.s, f.acme, f.pcC, many, 0, now); err != nil {
		t.Fatal(err)
	}
	var pcC int
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM network_outages WHERE computer_id = $1`, f.pcC).Scan(&pcC)
	}); err != nil || pcC != reach.PerDay {
		t.Fatalf("two networks each: %d, %v", pcC, err)
	}
	var n int
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM network_outages WHERE network_id = $1`, f.wifi).Scan(&n)
	}); err != nil || n != reach.PerDay {
		t.Fatalf("the Wi-Fi's: %d, %v", n, err)
	}
}

// An outage's slices: Slice each, a last one shorter than half of it joining the one before.
func TestSlices(t *testing.T) {
	for _, c := range []struct {
		length time.Duration
		want   []time.Duration // the slices' ends
	}{
		{time.Minute, []time.Duration{time.Minute}},
		{10 * time.Minute, []time.Duration{5 * time.Minute, 10 * time.Minute}},
		{12 * time.Minute, []time.Duration{5 * time.Minute, 12 * time.Minute}},
		{13 * time.Minute, []time.Duration{5 * time.Minute, 10 * time.Minute, 13 * time.Minute}},
	} {
		from, to := reach.Slices(t0, t0.Add(c.length))
		if len(from) != len(c.want) || len(to) != len(c.want) {
			t.Fatalf("%s: %v %v", c.length, from, to)
		}
		for i, w := range c.want {
			if !from[i].Equal(t0.Add(time.Duration(i)*reach.Slice)) || !to[i].Equal(t0.Add(w)) {
				t.Fatalf("%s: %v %v", c.length, from, to)
			}
		}
	}
}

// The verdicts: each case a day apart (the other networks' minutes and outages, and the server's, of that day only).
func TestJudge(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	type reachedSpan struct {
		network, kind string
		from, until   time.Duration // from the outage's start
	}
	type other struct {
		network, computer string
		from              time.Duration // 20 minutes long
	}
	none := [][2]time.Duration{} // no server's minutes (nil: all along)
	for i, c := range []struct {
		name     string
		length   time.Duration // to its last failure
		contact  time.Duration // its computer's next contact (its length by default)
		reached  []reachedSpan // networks' minutes
		server   [][2]time.Duration
		others   []other
		networks func() []string // the outage's networks (the office's alone by default)
		off      bool            // the server doesn't check its own internet
		want     string
		wantBack time.Duration // its end as judged, when given
	}{
		{name: "short", length: 9 * time.Minute, reached: []reachedSpan{{f.other, reach.Public, -time.Hour, time.Hour}}, want: reach.Short},
		{name: "short to its last failure, not to its next contact", length: 8 * time.Minute, contact: 12 * time.Minute,
			reached: []reachedSpan{{f.other, reach.Public, -time.Hour, time.Hour}}, want: reach.Down},
		{name: "its next contact past BackMost", length: 7 * time.Minute, contact: 12 * time.Minute,
			reached: []reachedSpan{{f.other, reach.Public, -time.Hour, time.Hour}}, want: reach.Short},
		{name: "another of its computers back sooner", length: 8 * time.Minute, contact: 12 * time.Minute,
			reached: []reachedSpan{{f.office, reach.Alone, 8 * time.Minute, 30 * time.Minute}, {f.other, reach.Public, -time.Hour, time.Hour}},
			want:    reach.Short, wantBack: 9 * time.Minute},
		{name: "another of its computers", length: 20 * time.Minute, reached: []reachedSpan{{f.office, reach.Alone, 8 * time.Minute, 9 * time.Minute},
			{f.other, reach.Public, -time.Hour, time.Hour}}, want: reach.Reached},
		{name: "a computer in it and another network, through the other", length: 20 * time.Minute,
			reached: []reachedSpan{{f.office, reach.Public, -time.Hour, time.Hour}, {f.shop, reach.Public, -time.Hour, time.Hour}}, want: reach.Down},
		{name: "its own network's public polls alone", length: 20 * time.Minute, reached: []reachedSpan{{f.office, reach.Public, -time.Hour, time.Hour}},
			others: []other{{f.other, f.pcG, 0}}, want: reach.Server},
		{name: "another network's public polls, others cut off too", length: 20 * time.Minute,
			reached: []reachedSpan{{f.shop, reach.Public, -time.Hour, time.Hour}}, others: []other{{f.other, f.pcG, 0}}, want: reach.Down},
		{name: "its polls just before and after", length: 20 * time.Minute, reached: []reachedSpan{{f.office, reach.Alone, -10 * time.Minute, 0},
			{f.office, reach.Alone, 20 * time.Minute, 30 * time.Minute}, {f.other, reach.Public, -time.Hour, time.Hour}}, want: reach.Down},
		{name: "another network all along", length: 20 * time.Minute, reached: []reachedSpan{{f.other, reach.Public, -time.Hour, time.Hour}},
			want: reach.Down},
		{name: "another network all along, the server without internet (in a site, its link down)", length: 20 * time.Minute,
			reached: []reachedSpan{{f.other, reach.Public, -time.Hour, time.Hour}}, server: none, want: reach.Server},
		{name: "the site's other network all along", length: 20 * time.Minute, reached: []reachedSpan{{f.wifi, reach.Public, -time.Hour, time.Hour}},
			want: reach.Down},
		{name: "another network part of it, the server silent", length: 20 * time.Minute,
			reached: []reachedSpan{{f.other, reach.Public, -time.Hour, 8 * time.Minute}}, server: none, want: reach.Server},
		{name: "another network over a LAN only", length: 20 * time.Minute,
			reached: []reachedSpan{{f.other, reach.Alone, -time.Hour, time.Hour}}, server: none, want: reach.Server},
		{name: "nobody else, the server with internet", length: 20 * time.Minute, want: reach.Down},
		{name: "nobody else, the server restarting", length: 20 * time.Minute,
			server: [][2]time.Duration{{-time.Hour, 2 * time.Minute}, {15 * time.Minute, time.Hour}}, want: reach.Server},
		{name: "nobody else, no server's minutes", length: 20 * time.Minute, server: none, want: reach.Server},
		{name: "another network all along, the server not checking its own", length: 20 * time.Minute,
			reached: []reachedSpan{{f.other, reach.Public, -time.Hour, time.Hour}}, server: none, off: true, want: reach.Down},
		{name: "nobody else, the server not checking its own", length: 20 * time.Minute, server: none, off: true, want: reach.Server},
		{name: "other networks cut off too", length: 20 * time.Minute, others: []other{{f.other, f.pcG, 2 * time.Minute}}, want: reach.Server},
		{name: "the site's other network cut off too", length: 20 * time.Minute, others: []other{{f.wifi, f.pcB, 0}}, want: reach.Down},
		{name: "another computer of it cut off in another network too", length: 20 * time.Minute,
			others: []other{{f.office, f.pcC, 0}, {f.shop, f.pcC, 0}}, want: reach.Down},
		{name: "the same computer in two networks", length: 20 * time.Minute, networks: func() []string { return []string{f.office, f.shop} },
			want: reach.Down},
	} {
		start := t0.Add(time.Duration(i) * 24 * time.Hour)
		for _, r := range c.reached {
			f.exec(t, `INSERT INTO network_reached (network_id, company_id, kind, began, ended) SELECT id, company_id, $2, $3, $4 FROM networks WHERE id = $1`,
				r.network, r.kind, start.Add(r.from), start.Add(r.until))
		}
		server := c.server
		if server == nil {
			server = [][2]time.Duration{{-time.Hour, time.Hour}}
		}
		for _, v := range server {
			f.exec(t, `INSERT INTO server_reached (began, ended) VALUES ($1, $2)`, start.Add(v[0]), start.Add(v[1]))
		}
		for _, o := range c.others {
			f.exec(t, `INSERT INTO network_outages (network_id, company_id, computer_id, began, ended, back, fails, received_at, verdict, judged_at)
			           SELECT id, company_id, $2, $3, $4, $4, 5, $4, 'server', $4 FROM networks WHERE id = $1`,
				o.network, o.computer, start.Add(o.from), start.Add(o.from+20*time.Minute))
		}
		networks := []string{f.office}
		if c.networks != nil {
			networks = c.networks()
		}
		contact := cmpOr(c.contact, c.length)
		back := min(contact, c.length+reach.BackMost) // its end as told
		if err := reach.Told(ctx, f.s, f.acme, f.pcA, []agentproto.Outage{{From: start, To: start.Add(c.length), Fails: 9, Networks: networks}}, 0,
			start.Add(contact)); err != nil {
			t.Fatal(c.name, err)
		}
		// Not before JudgeWait after its end; then each of its networks
		if n, err := reach.Judge(ctx, f.s, start.Add(back+reach.JudgeWait-time.Second), 100, !c.off); err != nil || n != 0 {
			t.Fatalf("%s: judged early: %d %v", c.name, n, err)
		}
		n, err := reach.Judge(ctx, f.s, start.Add(back+reach.JudgeWait), 100, !c.off)
		if err != nil || n != len(networks) {
			t.Fatalf("%s: judged %d %v", c.name, n, err)
		}
		var verdicts []string
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT verdict FROM network_outages WHERE computer_id = $1 AND began = $2 AND judged_at IS NOT NULL`,
				f.pcA, start)
			if err != nil {
				return err
			}
			verdicts, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(verdicts) != len(networks) {
			t.Fatalf("%s: %v", c.name, verdicts)
		}
		for _, v := range verdicts {
			if v != c.want {
				t.Fatalf("%s: %s, not %s", c.name, v, c.want)
			}
		}
		if c.wantBack != 0 {
			var got time.Time
			if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT back FROM network_outages WHERE computer_id = $1 AND began = $2`, f.pcA, start).Scan(&got)
			}); err != nil || !got.Equal(start.Add(c.wantBack)) {
				t.Fatalf("%s: its end %v, %v", c.name, got.Sub(start), err)
			}
		}
	}
}

func cmpOr(a, b time.Duration) time.Duration {
	if a != 0 {
		return a
	}
	return b
}

// Pruned: a company's minutes and outages before the cut, not another's; the loop's hourly prune, the minutes reached
// past ServerKeep of every company and the server's.
func TestPrune(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	for _, n := range []string{f.office, f.other} {
		f.exec(t, `INSERT INTO network_reached (network_id, company_id, kind, began, ended) SELECT id, company_id, 'alone', $2, $2 FROM networks WHERE id = $1`,
			n, t0)
		f.exec(t, `INSERT INTO network_outages (network_id, company_id, began, ended, back, fails, received_at)
		           SELECT id, company_id, $2, $3, $3, 2, $3 FROM networks WHERE id = $1`, n, t0, t0.Add(time.Minute))
	}
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		r, o, err := reach.Prune(ctx, tx, f.acme, t0.Add(time.Hour))
		if err == nil && (r != 1 || o != 1) {
			t.Errorf("pruned %d, %d", r, o)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.spans(t, `SELECT began, ended FROM network_outages`); len(got) != 1 {
		t.Fatalf("left: %v", got)
	}

	// The loop's: Globex's minutes and the server's past ServerKeep, not newer ones
	f.exec(t, `INSERT INTO server_reached (began, ended) VALUES ($1, $1), ($2, $2)`, t0, t0.Add(reach.ServerKeep))
	f.exec(t, `INSERT INTO network_reached (network_id, company_id, kind, began, ended) SELECT id, company_id, 'public', $2, $2 FROM networks WHERE id = $1`,
		f.other, t0.Add(reach.ServerKeep))
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	l := &reach.Loop{Store: f.s, Recorder: &reach.Recorder{}, Log: slog.New(slog.DiscardHandler)}
	go func() {
		defer close(done)
		l.Run(run, time.Hour, func() time.Time { return t0.Add(reach.ServerKeep + time.Minute) })
	}()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if len(f.spans(t, `SELECT began, ended FROM network_reached`)) == 1 && len(f.spans(t, `SELECT began, ended FROM server_reached`)) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not pruned")
		}
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	<-done
}
