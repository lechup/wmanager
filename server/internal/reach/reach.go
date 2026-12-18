// Package reach is what reached the server, minute by minute (v1.4, part 38c-2b; docs/v1.4.md "38 Network devices
// and the internet link"): the networks whose computers' polls came, and the server itself with internet of its own
// (decided 2026-12-18: its connection to a public address each minute); the outages the computers tell once they
// reach it again; and the judging, from all of these, of whether a network's link was down then.
//
// An outage of a network is its link down when it lasted DownLeast or more (to the earlier of its computer's next
// contact, BackMost after its last failure at most, and another computer of the network reaching the server after
// it), none of the network's computers reached the server meanwhile, and the server was serving all along: in each
// Slice of it, it had internet of its own (when it checks it), and another network's computers (any company's, the
// site's other networks too) reached it from a public address, or none of them tried (none reached it so, nor told
// an outage then: the site's other networks, which share its link, and the computers that told one in this network
// too, aside). It is judged JudgeWait after its end, when the other networks' computers that couldn't reach the server
// either have told theirs. Decided 2026-12-18: the site's networks one link, only a public address's polls proving
// the server reached over the internet, the server's own internet needed when it checks it, the length to the next
// contact (the agent asking again within a minute and a half in signed networks).
package reach

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/store"
)

// The judging's times and limits.
const (
	// DownLeast is the shortest outage that is a network's link down (a shorter one is a moment's blip, or a
	// router's restart)
	DownLeast = 10 * time.Minute
	// Slice is how long a stretch of an outage must have had the server shown serving, each (a last one shorter than
	// half of it joins the one before)
	Slice = 5 * time.Minute
	// JudgeWait is how long after its end an outage is judged: the computers of other networks that were cut off
	// too have told theirs by then (they tell them at their first poll answered, again 5 minutes later when it fails)
	JudgeWait = 15 * time.Minute
	// BackMost is how long after its last failure an outage may have lasted: in signed networks the agent asks again
	// within a minute and a half (agent.WaitInNetworks and its jitter), its request on its way
	BackMost = 2 * time.Minute
	// Join is how close to a span's end a minute reached goes on with it (a poll waits up to 50 seconds; one lost)
	Join = 3 * time.Minute
	// ServerKeep is how long the minutes reached are kept at most: as long as an outage told may be, and its judging
	ServerKeep = agentproto.MaxOutage + 24*time.Hour
	// SelfCheckWait is how long the server's own connection may take
	SelfCheckWait = 5 * time.Second
	// JudgeFor is how long a turn of the loop starts judging outages (the rest the next minute); a verdict is a few
	// queries, whatever the outage's length
	JudgeFor = 30 * time.Second
	// Slack is how far past the server's clock an outage told may end, its computer's offset taken off (a request's
	// time on its way)
	Slack = time.Minute
	// PerDay is how many outages' rows (one each network an outage names) of a computer the server keeps a day at
	// most: more told that day are left out
	PerDay = 100
	// PerCompany is how many networks' kinds of a company the recorder keeps until a flush at most (more: left out,
	// that company's only): each of its networks, of both kinds
	PerCompany = 2 * networks.MaxNetworks
	// MaxNoted is how many networks' kinds the recorder keeps until a flush at most (more: left out)
	MaxNoted = 1 << 17
	// MaxFails is the most failures an outage is kept with (more: as many)
	MaxFails = 1 << 20
)

// SelfCheckAddress is where the server connects each minute to tell it has internet of its own (TCP, no data sent),
// unless set otherwise (WMANAGER_SELF_CHECK).
const SelfCheckAddress = "1.1.1.1:443"

// The verdicts of an outage.
const (
	Down    = "down"    // the network's link was down
	Reached = "reached" // the network's other computers reached the server meanwhile: the computer's own
	Server  = "server"  // the server wasn't shown serving then (others cut off too, or no internet of its own)
	Short   = "short"   // shorter than DownLeast
)

// The kinds of a network's minutes reached.
const (
	Alone  = "alone"  // polls that told the network alone (from any address)
	Public = "public" // polls from a public address
)

type mark struct{ company, network, kind string }

// Recorder notes the networks whose computers' polls came, by the minute, until Flush writes them.
type Recorder struct {
	mu      sync.Mutex
	seen    map[mark]map[time.Time]bool
	company map[string]int // the marks of each company in seen
}

// Note notes that a computer of the company polled from the networks it told, at now: the one it told alone, and
// each of them when it came from a public address (public).
func (r *Recorder) Note(companyID string, in []agentproto.InNetwork, public bool, now time.Time) {
	if r == nil || len(in) == 0 {
		return
	}
	m := now.UTC().Truncate(time.Minute)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(in) == 1 {
		r.add(mark{companyID, in[0].ID, Alone}, m)
	}
	if public {
		for _, n := range in {
			r.add(mark{companyID, n.ID, Public}, m)
		}
	}
}

// add notes minutes of a mark, unless the company's or the recorder's marks are full (r.mu held).
func (r *Recorder) add(k mark, minutes ...time.Time) {
	if r.seen == nil {
		r.seen, r.company = map[mark]map[time.Time]bool{}, map[string]int{}
	}
	if r.seen[k] == nil {
		if len(r.seen) >= MaxNoted || r.company[k.company] >= PerCompany {
			return
		}
		r.seen[k] = map[time.Time]bool{}
		r.company[k.company]++
	}
	for _, m := range minutes {
		r.seen[k][m] = true
	}
}

// Flush writes the minutes noted of the company's networks (others left out), each network's in the span it goes on,
// or a new one; what fails to be written is noted again for the next flush.
func (r *Recorder) Flush(ctx context.Context, s *store.Store) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	seen := r.seen
	r.seen, r.company = nil, nil
	r.mu.Unlock()
	if len(seen) == 0 {
		return nil
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// The networks each company told that are its own, in one read a company
		told := map[string][]string{}
		for k := range seen {
			told[k.company] = append(told[k.company], k.network)
		}
		own := map[[2]string]bool{}
		for company, ids := range told {
			rows, err := tx.Query(ctx, `SELECT id::text FROM networks WHERE company_id = $1 AND id = ANY($2::uuid[])`, company, ids)
			if err != nil {
				return err
			}
			var id string
			if _, err := pgx.ForEachRow(rows, []any{&id}, func() error { own[[2]string{company, id}] = true; return nil }); err != nil {
				return err
			}
		}
		// (by the network: two servers' flushes lock their spans in the same order)
		for _, k := range slices.SortedFunc(maps.Keys(seen), func(a, b mark) int {
			return cmp.Or(strings.Compare(a.network, b.network), strings.Compare(a.kind, b.kind), strings.Compare(a.company, b.company))
		}) {
			if !own[[2]string{k.company, k.network}] {
				continue
			}
			for _, m := range slices.SortedFunc(maps.Keys(seen[k]), time.Time.Compare) {
				if err := networkReached(ctx, tx, k, m); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		r.mu.Lock()
		for k, ms := range seen {
			r.add(k, slices.Collect(maps.Keys(ms))...)
		}
		r.mu.Unlock()
	}
	return err
}

// networkReached notes a minute a network's computers reached the server: its newest span of the kind goes on to it
// when it ended within Join before, else a span of its own begins.
func networkReached(ctx context.Context, tx pgx.Tx, k mark, m time.Time) error {
	tag, err := tx.Exec(ctx, `
		UPDATE network_reached SET ended = greatest(ended, $4)
		WHERE network_id = $1 AND kind = $3 AND company_id = $2 AND began <= $4 AND ended >= $5
		  AND began = (SELECT max(began) FROM network_reached WHERE network_id = $1 AND kind = $3)`,
		k.network, k.company, k.kind, m, m.Add(-Join))
	if err != nil || tag.RowsAffected() > 0 {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO network_reached (network_id, company_id, kind, began, ended) VALUES ($1, $2, $3, $4, $4)
	                       ON CONFLICT DO NOTHING`, k.network, k.company, k.kind, m)
	return err
}

// ServerReached notes a minute the server ran with internet of its own: its newest span goes on to it when it ended
// within Join before, else a span of its own begins.
func ServerReached(ctx context.Context, s *store.Store, now time.Time) error {
	m := now.UTC().Truncate(time.Minute)
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE server_reached SET ended = greatest(ended, $1)
			WHERE began <= $1 AND ended >= $2 AND began = (SELECT max(began) FROM server_reached)`, m, m.Add(-Join))
		if err != nil || tag.RowsAffected() > 0 {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO server_reached (began, ended) VALUES ($1, $1) ON CONFLICT DO NOTHING`, m)
		return err
	})
}

// Told keeps the outages a computer of the company told (checked first: agentproto.ValidOutages), on the server's
// clock (offset: the server's time less the computer's, as its request was signed), a row a network each names that
// is the company's (others left out). Left out too: one that ends past now and Slack, or began more than
// agentproto.MaxOutage and a day before; one with failures further apart than agentproto.OutageGap (not one outage);
// one overlapping another the computer told in that network (told again: the same); past PerDay rows of the computer
// kept in the last day. Each one's end is estimated by the computer's next contact: BackMost after its last failure at
// most, before the next one began (a poll answered between them), the newest's before now.
func Told(ctx context.Context, s *store.Store, companyID, computerID string, outages []agentproto.Outage, offset time.Duration,
	now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for i, o := range outages {
			from, to, fails := o.From.Add(offset), o.To.Add(offset), min(o.Fails, MaxFails)
			if to.After(now.Add(Slack)) || from.Before(now.Add(-agentproto.MaxOutage-24*time.Hour)) ||
				to.Sub(from) > time.Duration(fails-1)*agentproto.OutageGap {
				continue
			}
			next := now
			if i+1 < len(outages) {
				next = earlier(next, outages[i+1].From.Add(offset))
			}
			back := later(to, earlier(next, to.Add(BackMost)))
			if _, err := tx.Exec(ctx, `
				INSERT INTO network_outages (network_id, company_id, computer_id, began, ended, back, fails, received_at)
				SELECT n.id, n.company_id, $3, $4, $5, $6, $7, $8 FROM networks n
				WHERE n.company_id = $1 AND n.id = ANY($2::uuid[])
				  AND NOT EXISTS (SELECT 1 FROM network_outages x WHERE x.network_id = n.id AND x.computer_id = $3
				                  AND x.began <= $5 AND x.ended >= $4)
				  AND (SELECT count(*) FROM network_outages x WHERE x.computer_id = $3
				       AND x.received_at > $8::timestamptz - interval '1 day') + cardinality($2::uuid[]) <= $9
				ON CONFLICT DO NOTHING`, companyID, o.Networks, computerID, from, to, back, fails, now, PerDay); err != nil {
				return err
			}
		}
		return nil
	})
}

// Judge judges the outages whose estimated end was JudgeWait before now or earlier, up to n of them (oldest first),
// each in a transaction of its own: how many. own says whether the server checks its own internet (its minutes then
// needed in each slice).
func Judge(ctx context.Context, s *store.Store, now time.Time, n int, own bool) (int, error) {
	judged := 0
	for judged < n {
		done := false
		err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			var o outage
			err := tx.QueryRow(ctx, `
				SELECT o.id, o.network_id::text, coalesce(o.computer_id, ''), coalesce(n.site_id::text, ''), o.began, o.ended, o.back
				FROM network_outages o JOIN networks n ON n.id = o.network_id
				WHERE o.verdict IS NULL AND o.back <= $1 ORDER BY o.back, o.id LIMIT 1 FOR UPDATE OF o SKIP LOCKED`, now.Add(-JudgeWait)).
				Scan(&o.id, &o.network, &o.computer, &o.site, &o.began, &o.ended, &o.back)
			if errors.Is(err, pgx.ErrNoRows) {
				done = true
				return nil
			}
			if err != nil {
				return err
			}
			// Its end: another computer of the network reaching the server after it, when sooner (its first minute
			// marked after the outage began: one sooner than its last failure has it reached)
			var first *time.Time
			if err := tx.QueryRow(ctx, `SELECT min(began) FROM network_reached WHERE network_id = $1 AND kind = 'alone' AND began > $2`,
				o.network, o.began).Scan(&first); err != nil {
				return err
			}
			if first != nil {
				o.back = earlier(o.back, later(o.ended, first.Add(time.Minute)))
			}
			v, err := verdict(ctx, tx, o, own)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE network_outages SET verdict = $2, judged_at = $3, back = $4 WHERE id = $1`, o.id, v, now, o.back)
			return err
		})
		if err != nil || done {
			return judged, err
		}
		judged++
	}
	return judged, nil
}

type outage struct {
	id                      int64
	network, computer, site string
	began, ended, back      time.Time
}

// Slices are an outage's stretches from its first failure to its last, each Slice long, a last one shorter than half
// of it joining the one before.
func Slices(began, ended time.Time) (from, to []time.Time) {
	for a := began; a.Before(ended); a = a.Add(Slice) {
		b := earlier(a.Add(Slice), ended)
		if len(from) > 0 && b.Sub(a) < Slice/2 {
			to[len(to)-1] = b
			break
		}
		from, to = append(from, a), append(to, b)
	}
	return from, to
}

// verdict judges a network's outage a computer told (see the package's doc): a few queries, whatever its length (the
// evidence of each kind read once, as ranges, against which each slice is tried).
func verdict(ctx context.Context, tx pgx.Tx, o outage, own bool) (string, error) {
	if o.back.Sub(o.began) < DownLeast {
		return Short, nil
	}
	// A poll that told the network alone between: its minute marked from a minute before it (the computer's own poll
	// just before the outage, or just after it, isn't one)
	var reached bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM network_reached WHERE network_id = $1 AND kind = 'alone'
	                                           AND ended >= $2 AND began <= $3)`,
		o.network, o.began.Add(time.Minute), o.ended.Add(-time.Minute)).Scan(&reached); err != nil {
		return "", err
	}
	if reached {
		return Reached, nil
	}
	// Each slice served: the server's own internet in it (when it checks it: a minute marked covers the minute after
	// it), and another network reached the server from a public address in it, or none tried (none reached it so, nor
	// told an outage then: the site's other networks, and the computers that told one in this network too, aside)
	from, to := Slices(o.began, o.ended)
	var unserved bool
	if err := tx.QueryRow(ctx, `
		WITH pub AS (
		  SELECT range_agg(tstzrange(r.began, r.ended + interval '1 minute')) AS m FROM network_reached r
		  WHERE r.kind = 'public' AND r.network_id <> $1
		    AND tstzrange(r.began, r.ended, '[]') && tstzrange($4::timestamptz - interval '1 minute', $5::timestamptz, '()')),
		busy AS (
		  SELECT range_agg(tstzrange(x.began, x.ended, '[]')) AS m FROM network_outages x JOIN networks n ON n.id = x.network_id
		  WHERE tstzrange(x.began, x.ended, '[]') && tstzrange($4::timestamptz, $5::timestamptz, '()') AND x.network_id <> $1
		    AND (n.site_id IS NULL OR n.site_id IS DISTINCT FROM $6::uuid) AND x.computer_id IS DISTINCT FROM $7
		    AND NOT EXISTS (SELECT 1 FROM network_outages y WHERE y.network_id = $1 AND y.computer_id = x.computer_id
		                    AND y.began < x.ended AND y.ended > x.began)),
		srv AS (
		  SELECT range_agg(tstzrange(v.began, v.ended + interval '1 minute')) AS m FROM server_reached v
		  WHERE tstzrange(v.began, v.ended, '[]') && tstzrange($4::timestamptz - interval '1 minute', $5::timestamptz, '()'))
		SELECT EXISTS (
		  SELECT 1 FROM unnest($2::timestamptz[], $3::timestamptz[]) s(a, b), pub, busy, srv
		  WHERE NOT (coalesce(pub.m && tstzrange(s.a, s.b, '()'), false)
		             OR NOT coalesce(busy.m && tstzrange(s.a, s.b, '()'), false) AND coalesce(srv.m && tstzrange(s.a, s.b, '()'), false))
		     OR $8 AND NOT coalesce(srv.m && tstzrange(s.a, s.b, '()'), false))`,
		o.network, from, to, o.began, o.ended, nullable(o.site), nullable(o.computer), own).Scan(&unserved); err != nil {
		return "", err
	}
	if unserved {
		return Server, nil
	}
	return Down, nil
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Prune deletes a company's minutes reached and outages told before the cut (retention.Keeper, by the company's period
// of checks): how many of each.
func Prune(ctx context.Context, tx pgx.Tx, companyID string, cut time.Time) (reached, outages int64, _ error) {
	tag, err := tx.Exec(ctx, `DELETE FROM network_reached WHERE company_id = $1 AND ended < $2`, companyID, cut)
	if err != nil {
		return 0, 0, err
	}
	o, err := tx.Exec(ctx, `DELETE FROM network_outages WHERE company_id = $1 AND ended < $2`, companyID, cut)
	return tag.RowsAffected(), o.RowsAffected(), err
}

// Loop is the server's minute: the networks' minutes noted written, its own connection tried (none when Address is
// ""), the outages due judged (started for JudgeFor at most); once an hour, the minutes reached past ServerKeep
// deleted (a company's period of checks may be longer). The minutes noted after its last turn are written by the
// server as it stops, once Run has returned (Recorder.Flush).
type Loop struct {
	Store    *store.Store
	Recorder *Recorder
	// Address is where the server connects to tell it has internet of its own ("" none: SelfCheckAddress by default)
	Address string
	// Dial connects (a net.Dialer's when nil)
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	Log  *slog.Logger

	failing *bool // the last connection's: nil before the first
}

// Run runs the loop every interval until ctx ends.
func (l *Loop) Run(ctx context.Context, every time.Duration, now func() time.Time) {
	t := time.NewTicker(every)
	defer t.Stop()
	var pruned time.Time
	for {
		l.Once(ctx, now())
		if n := now(); n.Sub(pruned) >= time.Hour {
			if err := l.prune(ctx, n); err != nil && ctx.Err() == nil {
				l.Log.Warn("reach: deleting the old minutes", "err", err)
			} else {
				pruned = n
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Once is a turn of the loop at now.
func (l *Loop) Once(ctx context.Context, now time.Time) {
	if err := l.Recorder.Flush(ctx, l.Store); err != nil && ctx.Err() == nil {
		l.Log.Warn("reach: the networks' minutes", "err", err)
	}
	if l.Address != "" && l.selfCheck(ctx) {
		if err := ServerReached(ctx, l.Store, now); err != nil && ctx.Err() == nil {
			l.Log.Warn("reach: the server's own minute", "err", err)
		}
	}
	// Judged one after another while JudgeFor lasts; a verdict still going at twice that is stopped, and logged
	start := time.Now()
	jctx, cancel := context.WithTimeout(ctx, 2*JudgeFor)
	defer cancel()
	for time.Since(start) < JudgeFor {
		n, err := Judge(jctx, l.Store, now, 1, l.Address != "")
		if err != nil {
			if ctx.Err() == nil {
				l.Log.Warn("reach: judging the outages", "err", err)
			}
			return
		}
		if n == 0 {
			return
		}
	}
}

// selfCheck says whether the server's connection to Address went through, within SelfCheckWait; a change from the
// last one is logged (its failing leaves the outages meanwhile not judged the link's).
func (l *Loop) selfCheck(ctx context.Context) bool {
	dial := l.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	dctx, cancel := context.WithTimeout(ctx, SelfCheckWait)
	defer cancel()
	c, err := dial(dctx, "tcp", l.Address)
	if err == nil {
		c.Close()
	}
	if ctx.Err() != nil {
		return false
	}
	failing := err != nil
	if l.failing == nil || *l.failing != failing {
		switch {
		case failing:
			l.Log.Warn("reach: the server's own connection fails: the networks' outages meanwhile aren't judged their links'",
				"address", l.Address, "err", err)
		case l.failing != nil:
			l.Log.Info("reach: the server's own connection goes through again", "address", l.Address)
		}
		l.failing = &failing
	}
	return !failing
}

func (l *Loop) prune(ctx context.Context, now time.Time) error {
	return l.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM server_reached WHERE ended < $1`, now.Add(-ServerKeep)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM network_reached WHERE ended < $1`, now.Add(-ServerKeep))
		return err
	})
}
