// Package work is a signed network's work (v1.4, docs/v1.4.md "Which computer does the work"): a discovery of its
// devices, asked by the day or by an administrator, and a monitoring of its watched devices and its internet link every
// few minutes (parts 38a-2, 38c-2a); the server picks one computer of the state in the network now, hands it the work
// in its poll, and takes back what it found or why it didn't (the next computer then picked).
//
// The picking is done at the polls of the network's computers, each in its own transaction holding the network's
// lock: no loop of the server's own, and a computer that comes into the network finds the day's work waiting. The
// computers' own checks (the network in their verified state with discovery on, in it at that moment, not isolated,
// not more often than their limit) are theirs: the server's here only spare them work they would refuse.
package work

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
)

// The work's times.
const (
	// DayEvery is how often a network with discovery is looked into by the day
	DayEvery = 24 * time.Hour
	// AskEvery is how often an administrator may ask for a discovery of a network: one at a time, and not again
	// within this of the last one asked
	AskEvery = 10 * time.Minute
	// Wait is how long work waits for a computer in its network to do it
	Wait = 24 * time.Hour
	// TakeWait is how long a computer picked has to take the work in a poll: one polling takes it at once
	TakeWait = 2 * time.Minute
	// DoWait is how long a computer that took the work has to give back what it found (its own limit is 5 minutes)
	DoWait = 15 * time.Minute
	// GivenEvery is how often at most a computer is handed a discovery: the agent's own limit (agent.DiscoveryEvery)
	GivenEvery = 10 * time.Minute
	// MaxHanded is how much work one poll hands a computer at most
	MaxHanded = 10
	// MonitorEvery is how often a network with monitoring on has its watched devices (or none) checked and its link
	// measured; a monitoring nobody did in that time expires (the next one asked)
	MonitorEvery = 5 * time.Minute
	// MonitorDoWait is how long a computer that took a monitoring has to give back its checks (its own limit is 2
	// minutes, and a few tries when the server is taking many)
	MonitorDoWait = 3 * time.Minute
)

// NoAnswer is a computer's refusal the server notes for it: it didn't take the work, or didn't give back the result,
// in time.
const NoAnswer = "no_answer"

// Errors of the work.
var (
	ErrNotMember = networks.ErrNotMember
	ErrNotAdmin  = networks.ErrNotAdmin
	ErrNotFound  = networks.ErrNotFound
	ErrNotSigned = errors.New("work: the newest state doesn't list the network with discovery on")
	ErrAsked     = errors.New("work: a discovery of the network is waiting, or was asked less than 10 minutes ago")
	ErrNotGiven  = errors.New("work: no such work given to this computer")
	ErrResult    = errors.New("work: the result isn't one for this work")
)

// stateInfo is what the work needs of a company's newest signed state: its computers, and its networks with discovery
// on, and with monitoring on.
type stateInfo struct {
	computers  []string
	discovery  map[string]bool
	monitoring map[string]bool
	snmp       map[string][]string // the secrets SNMP may take in each network
}

// The newest states' infos, by company and the state's hash: read whole and parsed only when another is the newest.
var infos = struct {
	sync.Mutex
	m map[string]struct {
		hash []byte
		info stateInfo
	}
}{m: map[string]struct {
	hash []byte
	info stateInfo
}{}}

// newestInfo is the company's newest signed state's info (nil: none).
func newestInfo(ctx context.Context, tx pgx.Tx, companyID string) (*stateInfo, error) {
	var hash []byte
	err := tx.QueryRow(ctx, `SELECT hash FROM statements WHERE company_id = $1 AND type = 'state'
	                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	infos.Lock()
	c, ok := infos.m[companyID]
	infos.Unlock()
	if ok && slices.Equal(c.hash, hash) {
		return &c.info, nil
	}
	st, err := statements.NewestStateTx(ctx, tx, companyID)
	if err != nil || st == nil {
		return nil, err
	}
	info := stateInfo{discovery: map[string]bool{}, monitoring: map[string]bool{}, snmp: map[string][]string{}}
	for _, pc := range st.Computers {
		info.computers = append(info.computers, pc.ID)
	}
	for _, n := range st.Networks {
		if n.Discovery {
			info.discovery[n.ID] = true
		}
		if n.Monitoring {
			info.monitoring[n.ID] = true
		}
		info.snmp[n.ID] = n.SNMP
	}
	infos.Lock()
	infos.m[companyID] = struct {
		hash []byte
		info stateInfo
	}{hash, info}
	infos.Unlock()
	return &info, nil
}

// lockNetwork takes a network's lock for the transaction (networks.Lock): its work is picked, handed and taken back
// one at a time; a transaction taking more than one takes them in the order of their ids.
func lockNetwork(ctx context.Context, tx pgx.Tx, id string) error { return networks.Lock(ctx, tx, id) }

// expire marks a network's work past its expiry expired.
func expire(ctx context.Context, tx pgx.Tx, networkID string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE network_work SET status = 'expired' WHERE network_id = $1 AND status IN ('waiting', 'given')
	                        AND expires <= $2`, networkID, now)
	return err
}

// Ask asks for a discovery of a signed network with discovery on now, for one of the company's administrators; in
// the company's audit log as network.discover. It returns the work's id.
func Ask(ctx context.Context, s *store.Store, accountID, companyID, networkID string, now time.Time) (string, error) {
	networkID = strings.ToLower(networkID)
	if !isUUID(networkID) {
		return "", ErrNotFound
	}
	var id string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		switch r, err := chains.Role(ctx, tx, accountID, companyID); {
		case err != nil:
			return err
		case r == "":
			return ErrNotMember
		case r != "admin":
			return ErrNotAdmin
		}
		var found bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM networks WHERE company_id = $1 AND id = $2)`, companyID, networkID).
			Scan(&found); err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		if err := lockNetwork(ctx, tx, networkID); err != nil {
			return err
		}
		info, err := newestInfo(ctx, tx, companyID)
		if err != nil {
			return err
		}
		if info == nil || !info.discovery[networkID] {
			return ErrNotSigned
		}
		if err := expire(ctx, tx, networkID, now); err != nil {
			return err
		}
		var asked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM network_work WHERE network_id = $1 AND kind = $2
		                              AND (status IN ('waiting', 'given') OR NOT by_day AND asked_at > $3))`,
			networkID, agentproto.WorkDiscovery, now.Add(-AskEvery)).Scan(&asked); err != nil {
			return err
		}
		if asked {
			return ErrAsked
		}
		if err := tx.QueryRow(ctx, `INSERT INTO network_work (company_id, network_id, kind, asked_by, by_day, asked_at, expires)
		                            VALUES ($1, $2, $3, $4, false, $5, $6) RETURNING id`,
			companyID, networkID, agentproto.WorkDiscovery, accountID, now, now.Add(Wait)).Scan(&id); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "network.discover",
			map[string]any{"network": networkID, "work": id})
		return err
	})
	return id, err
}

// SetTakesWork writes whether the computer's agent takes networks' work (its poll says work=): only called when that
// changed.
func SetTakesWork(ctx context.Context, s *store.Store, computerID string, takes bool) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET takes_work = $2 WHERE id = $1`, computerID, takes)
		return err
	})
}

// Handed is the work handed to a computer at its poll, after the one it was handed last (its seq). Before it, in each
// signed network with discovery or monitoring the computer is in now (its last poll's), if the state lists it and
// anything is due: the day's discovery asked when none was in the last DayEvery, a monitoring of its watched devices
// (or none: its link) when none was in the last MonitorEvery, work past its expiry expired, and work whose computer didn't take it or give
// it back in time, or that has none, given the best computer there (picked says whether one was picked: their polls
// are to be woken).
func Handed(ctx context.Context, s *store.Store, companyID, computerID string, after int64, now time.Time) (
	out []agentproto.Work, picked bool, err error) {
	out = []agentproto.Work{}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT networks_now FROM computers WHERE company_id = $1 AND id = $2`, companyID, computerID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var in []agentproto.InNetwork
		if err := json.Unmarshal(raw, &in); err != nil {
			return err
		}
		if len(in) > 0 {
			if picked, err = pickIn(ctx, tx, companyID, computerID, in, now); err != nil {
				return err
			}
		}
		// Each row locked, and checked again: one being picked for another meanwhile isn't handed
		rows, err := tx.Query(ctx, `
			UPDATE network_work SET status = 'given', given_at = $5
			WHERE id IN (SELECT id FROM network_work WHERE company_id = $1 AND computer_id = $2 AND status = 'waiting' AND seq > $3
			             ORDER BY seq LIMIT $4 FOR UPDATE SKIP LOCKED)
			  AND computer_id = $2 AND status = 'waiting'
			RETURNING seq, id, kind, network_id, asked`, companyID, computerID, after, MaxHanded, now)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (agentproto.Work, error) {
			var w agentproto.Work
			var asked []byte
			if err := r.Scan(&w.Seq, &w.ID, &w.Kind, &w.Network, &asked); err != nil || asked == nil {
				return w, err
			}
			return w, json.Unmarshal(asked, &w.Devices)
		}); err != nil {
			return err
		}
		slices.SortFunc(out, func(a, b agentproto.Work) int { return int(a.Seq - b.Seq) })
		// A discovery handed: no other picked for this computer within GivenEvery (a monitoring has the agent's own limit)
		if slices.ContainsFunc(out, func(w agentproto.Work) bool { return w.Kind == agentproto.WorkDiscovery }) {
			_, err = tx.Exec(ctx, `UPDATE computers SET work_given_at = $2 WHERE id = $1`, computerID, now)
		}
		return err
	})
	return out, picked, err
}

// pickIn does the picking in the signed networks with discovery or monitoring a computer of the state is in now,
// where anything is due.
func pickIn(ctx context.Context, tx pgx.Tx, companyID, computerID string, in []agentproto.InNetwork, now time.Time) (bool, error) {
	info, err := newestInfo(ctx, tx, companyID)
	if err != nil || info == nil || !slices.Contains(info.computers, computerID) {
		return false, err
	}
	ids, discovery, monitoring := []string{}, []string{}, []string{}
	for _, n := range in {
		if info.discovery[n.ID] {
			discovery = append(discovery, n.ID)
		}
		if info.monitoring[n.ID] {
			monitoring = append(monitoring, n.ID)
		}
		if info.discovery[n.ID] || info.monitoring[n.ID] {
			ids = append(ids, n.ID)
		}
	}
	if len(ids) == 0 {
		return false, nil
	}
	// Anything due, read without a lock: most polls find nothing, and lock nothing
	due := []string{}
	rows, err := tx.Query(ctx, `
		SELECT n.id FROM networks n WHERE n.company_id = $1 AND n.id = ANY($2::uuid[]) AND (
		  n.id = ANY($3::uuid[]) AND NOT EXISTS (SELECT 1 FROM network_work w WHERE w.network_id = n.id AND w.kind = $4 AND w.asked_at > $5)
		  OR n.id = ANY($6::uuid[]) AND NOT EXISTS (SELECT 1 FROM network_work w WHERE w.network_id = n.id AND w.kind = $7 AND w.asked_at > $8)
		  OR EXISTS (SELECT 1 FROM network_work w WHERE w.network_id = n.id AND w.status IN ('waiting', 'given')
		             AND (w.expires <= $9 OR w.computer_id IS NULL OR w.status = 'waiting' AND w.picked_at <= $10
		                  OR w.status = 'given' AND w.given_at <= CASE w.kind WHEN $7 THEN $11::timestamptz ELSE $12::timestamptz END)))
		ORDER BY n.id`, companyID, ids, discovery, agentproto.WorkDiscovery, now.Add(-DayEvery), monitoring, agentproto.WorkMonitor,
		now.Add(-MonitorEvery), now, now.Add(-TakeWait), now.Add(-MonitorDoWait), now.Add(-DoWait))
	if err != nil {
		return false, err
	}
	if due, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return false, err
	}
	picked := false
	for _, id := range due { // in the order of their ids: two computers' polls in the same networks don't wait for each other
		if err := lockNetwork(ctx, tx, id); err != nil {
			return false, err
		}
		if err := expire(ctx, tx, id, now); err != nil {
			return false, err
		}
		if info.discovery[id] {
			if _, err := tx.Exec(ctx, `INSERT INTO network_work (company_id, network_id, kind, by_day, asked_at, expires)
			                           SELECT $1, $2, $3, true, $4, $5
			                           WHERE NOT EXISTS (SELECT 1 FROM network_work WHERE network_id = $2 AND kind = $3 AND asked_at > $6)`,
				companyID, id, agentproto.WorkDiscovery, now, now.Add(Wait), now.Add(-DayEvery)); err != nil {
				return false, err
			}
		}
		if info.monitoring[id] {
			if err := askMonitor(ctx, tx, companyID, id, info.snmp[id], now); err != nil {
				return false, err
			}
		}
		// A computer that didn't take it or give it back in time is tried; work given to a computer since removed waits
		if _, err := tx.Exec(ctx, `UPDATE network_work SET status = 'waiting', tried = tried || computer_id,
		                             refusals = refusals || jsonb_build_array(jsonb_build_object('computer', computer_id,
		                               'refused', $3::text, 'at', $2::timestamptz)),
		                             computer_id = NULL, picked_at = NULL, given_at = NULL, seq = NULL
		                           WHERE network_id = $1 AND computer_id IS NOT NULL
		                             AND (status = 'waiting' AND picked_at <= $4
		                                  OR status = 'given' AND given_at <= CASE kind WHEN $6 THEN $7::timestamptz ELSE $5::timestamptz END)`,
			id, now, NoAnswer, now.Add(-TakeWait), now.Add(-DoWait), agentproto.WorkMonitor, now.Add(-MonitorDoWait)); err != nil {
			return false, err
		}
		if _, err := tx.Exec(ctx, `UPDATE network_work SET status = 'waiting', picked_at = NULL, given_at = NULL, seq = NULL
		                           WHERE network_id = $1 AND status = 'given' AND computer_id IS NULL`, id); err != nil {
			return false, err
		}
		rows, err := tx.Query(ctx, `SELECT id, kind, tried FROM network_work WHERE network_id = $1 AND status = 'waiting' AND computer_id IS NULL
		                            ORDER BY asked_at`, id)
		if err != nil {
			return false, err
		}
		type waiting struct {
			id, kind string
			tried    []string
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (waiting, error) {
			var w waiting
			return w, r.Scan(&w.id, &w.kind, &w.tried)
		})
		if err != nil {
			return false, err
		}
		for _, w := range list {
			// The best computer of the state in the network now, whose agent takes work, that has none picked or given
			// (live: not past its expiry, nor past the time to take or do it, which a poll in its network would see
			// unanswered; a computer gone elsewhere isn't kept out of the work there), and, for a discovery, wasn't
			// handed one within its limit: on a cable, on mains power, seen there longest
			var best string
			err := tx.QueryRow(ctx, `
				SELECT c.id FROM computers c CROSS JOIN LATERAL jsonb_array_elements(c.networks_now) x
				LEFT JOIN network_computers nc ON nc.network_id = $2 AND nc.computer_id = c.id
				WHERE c.company_id = $1 AND x->>'id' = $2::text AND c.last_contact >= $3 AND c.lost IS NULL AND c.takes_work
				  AND (NOT $7 OR c.work_given_at IS NULL OR c.work_given_at <= $6)
				  AND c.id = ANY($4::text[]) AND NOT c.id = ANY($5::text[])
				  AND NOT EXISTS (SELECT 1 FROM network_work o WHERE o.computer_id = c.id AND o.status IN ('waiting', 'given')
				                  AND o.expires > $8 AND CASE o.status WHEN 'waiting' THEN o.picked_at > $9
				                      ELSE o.given_at > CASE o.kind WHEN $10 THEN $11::timestamptz ELSE $12::timestamptz END END)
				ORDER BY coalesce((x->>'cable')::boolean, false) DESC, coalesce(c.on_mains, false) DESC,
				         nc.first_seen ASC NULLS LAST, c.id
				LIMIT 1`, companyID, id, now.Add(-networks.InWithin), info.computers, w.tried, now.Add(-GivenEvery),
				w.kind == agentproto.WorkDiscovery, now, now.Add(-TakeWait), agentproto.WorkMonitor, now.Add(-MonitorDoWait),
				now.Add(-DoWait)).Scan(&best)
			if errors.Is(err, pgx.ErrNoRows) {
				continue // nobody now: it waits
			}
			if err != nil {
				return false, err
			}
			if _, err := tx.Exec(ctx, `UPDATE network_work SET computer_id = $2, picked_at = $3, seq = nextval('network_work_seq')
			                           WHERE id = $1`, w.id, best, now); err != nil {
				return false, err
			}
			picked = picked || best != computerID
		}
	}
	return picked, nil
}

// askMonitor asks a monitoring of a network's watched devices and its link (part 38c: devices or none), when none was
// asked in the last MonitorEvery (the network's lock held): the devices it hands kept with it, in their order, for its
// result, each due one's SNMP secret named when the newest signed state lists it there (snmp; networks.Asked).
func askMonitor(ctx context.Context, tx pgx.Tx, companyID, networkID string, snmp []string, now time.Time) error {
	var asked bool
	var subnet string
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM network_work WHERE network_id = $1 AND kind = $2 AND asked_at > $3),
	                              (SELECT subnet::text FROM networks WHERE id = $1)`,
		networkID, agentproto.WorkMonitor, now.Add(-MonitorEvery)).Scan(&asked, &subnet); err != nil || asked {
		return err
	}
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		return err
	}
	devices, err := networks.Asked(ctx, tx, networkID, p, snmp, now)
	if err != nil {
		return err
	}
	if devices == nil {
		devices = []agentproto.Watched{}
	}
	raw, err := json.Marshal(devices)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO network_work (company_id, network_id, kind, by_day, asked_at, expires, asked)
	                       VALUES ($1, $2, $3, true, $4, $5, $6::jsonb)`,
		companyID, networkID, agentproto.WorkMonitor, now, now.Add(MonitorEvery), string(raw))
	return err
}

// Took takes back what a computer gave back of work handed to it, from the address the server saw it from: a refusal
// (the next computer to be picked: again says so, their polls to be woken; the computer tried, unless it was busy or
// did one too recently with a discovery, when it is only not picked within GivenEvery) or what it found (a discovery's
// kept until a newer result of the network, a monitoring's checks with the devices, its link's measurement and that
// address with the network: part 38c-2).
func Took(ctx context.Context, s *store.Store, companyID, computerID, id string, res agentproto.WorkResult, addr string,
	now time.Time) (again bool, err error) {
	id = strings.ToLower(id)
	if !isUUID(id) {
		return false, ErrNotGiven
	}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var networkID string
		err := tx.QueryRow(ctx, `SELECT network_id FROM network_work WHERE company_id = $1 AND id = $2`, companyID, id).Scan(&networkID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotGiven
		}
		if err != nil {
			return err
		}
		if err := lockNetwork(ctx, tx, networkID); err != nil {
			return err
		}
		var kind, subnet string
		var raw []byte
		err = tx.QueryRow(ctx, `SELECT w.kind, n.subnet::text, w.asked FROM network_work w JOIN networks n ON n.id = w.network_id
		                        WHERE w.id = $1 AND w.computer_id = $2 AND w.status = 'given' FOR UPDATE OF w`, id, computerID).
			Scan(&kind, &subnet, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotGiven
		}
		if err != nil {
			return err
		}
		var asked []agentproto.Watched
		if raw != nil {
			if err := json.Unmarshal(raw, &asked); err != nil {
				return err
			}
		}
		p, err := netip.ParsePrefix(subnet)
		if err != nil || !res.Valid(kind, p, asked) {
			return ErrResult
		}
		if res.Refused != "" {
			refusal := map[string]any{"computer": computerID, "refused": res.Refused, "at": now}
			if res.Error != "" {
				refusal["error"] = res.Error
			}
			raw, err := json.Marshal([]any{refusal})
			if err != nil {
				return err
			}
			again = true
			// A discovery's busy or too soon: for a while, so not tried (its work_given_at keeps it from being picked
			// again at once); a monitoring's tried (it lives 5 minutes, and nothing else keeps it from the computer)
			tried := `tried || computer_id`
			if kind == agentproto.WorkDiscovery && (res.Refused == agentproto.RefusedBusy || res.Refused == agentproto.RefusedTooSoon) {
				tried = `tried`
			}
			_, err = tx.Exec(ctx, `UPDATE network_work SET status = 'waiting', tried = `+tried+`, refusals = refusals || $2::jsonb,
			                         computer_id = NULL, picked_at = NULL, given_at = NULL, seq = NULL
			                       WHERE id = $1`, id, string(raw))
			return err
		}
		if kind == agentproto.WorkMonitor { // the checks kept with the devices, not with the work
			if _, err := tx.Exec(ctx, `UPDATE network_work SET status = 'done', done_at = $2, done_by = computer_id, devices = $3
			                           WHERE id = $1`, id, now, len(res.Checks)); err != nil {
				return err
			}
			if err := networks.Checked(ctx, tx, companyID, networkID, computerID, asked, res.Checks, now); err != nil {
				return err
			}
			if res.Link == nil {
				return nil
			}
			if err := networks.Linked(ctx, tx, companyID, networkID, computerID, *res.Link, now); err != nil {
				return err
			}
			if res.Link.Request != agentproto.LinkOK {
				return nil // the request didn't get through from the network: the result came another way
			}
			return networks.SeenAt(ctx, tx, companyID, networkID, computerID, addr, now)
		}
		raw, err = json.Marshal(res.Discovery)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE network_work SET status = 'done', done_at = $2, done_by = computer_id, result = $3::jsonb,
		                             devices = $4, random = $5
		                           WHERE id = $1`, id, now, string(raw), len(res.Discovery.Devices), res.Discovery.Random); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE network_work SET result = NULL WHERE network_id = $1 AND id <> $2 AND kind = $3 AND result IS NOT NULL`,
			networkID, id, agentproto.WorkDiscovery); err != nil {
			return err
		}
		// The network's devices, and the day's random addresses (part 16c-2)
		return networks.Found(ctx, tx, companyID, networkID, *res.Discovery, now)
	})
	return again, err
}

// Discovery is a network's discovery as the panel shows it.
type Discovery struct {
	ID       string
	ByDay    bool   // asked by the day, else by AskedBy
	AskedBy  string // the administrator's name ("" one gone)
	AskedAt  time.Time
	Status   string // waiting (Computer "" nobody in the network yet), given, done, expired
	Computer string // the computer picked, or that did it: its name ("" none, or one the person may not see)
	PickedAt time.Time
	GivenAt  time.Time
	DoneAt   time.Time
	Devices  int // what it found, done
	Random   int
	Refusals []Refusal
}

// Refusal is a computer's refusal of a network's work, or the server's note that it didn't answer in time (NoAnswer).
type Refusal struct {
	Computer string // its name ("" gone, or one the person may not see)
	Refused  string // agentproto.Refused* or NoAnswer
	Error    string
	At       time.Time
}

// Discoveries is a network's discovery being done (nil: none), its last one done (nil: none) and one nobody did
// since (nil: none), as a person of the company may see them (may: the computers their rights reach, nil all of
// them), and when its administrators may ask for another (none waiting, none asked within AskEvery: from that time).
func Discoveries(ctx context.Context, s *store.Store, accountID, companyID, networkID string, may func(string) bool,
	now time.Time) (current, last, missed *Discovery, askAt time.Time, err error) {
	networkID = strings.ToLower(networkID)
	if !isUUID(networkID) {
		return nil, nil, nil, askAt, ErrNotFound
	}
	err = s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if r, err := chains.Role(ctx, tx, accountID, companyID); err != nil {
			return err
		} else if r == "" {
			return ErrNotMember
		}
		names := map[string]string{}
		read := func(where string, more ...any) (*Discovery, error) {
			var d Discovery
			var computer *string
			var picked, given, done *time.Time
			var devices, random *int
			var raw []byte
			err := tx.QueryRow(ctx, `
				SELECT w.id, w.by_day, coalesce(a.name, ''), w.asked_at, w.status, coalesce(w.done_by, w.computer_id),
				       w.picked_at, w.given_at, w.done_at, w.devices, w.random, w.refusals
				FROM network_work w LEFT JOIN accounts a ON a.id = w.asked_by
				WHERE w.company_id = $1 AND w.network_id = $2 AND w.kind = $3 AND `+where+`
				ORDER BY w.asked_at DESC LIMIT 1`, append([]any{companyID, networkID, agentproto.WorkDiscovery, now}, more...)...).
				Scan(&d.ID, &d.ByDay, &d.AskedBy, &d.AskedAt, &d.Status, &computer, &picked, &given, &done, &devices, &random, &raw)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			name := func(id string) (string, error) {
				if may != nil && !may(id) {
					return "", nil
				}
				if n, ok := names[id]; ok {
					return n, nil
				}
				var n string
				err := tx.QueryRow(ctx, `SELECT coalesce(name, '') FROM computers WHERE company_id = $1 AND id = $2`, companyID, id).Scan(&n)
				if errors.Is(err, pgx.ErrNoRows) {
					err = nil
				}
				names[id] = n
				return n, err
			}
			if computer != nil {
				if d.Computer, err = name(*computer); err != nil {
					return nil, err
				}
			}
			for t, v := range map[*time.Time]*time.Time{&d.PickedAt: picked, &d.GivenAt: given, &d.DoneAt: done} {
				if v != nil {
					*t = *v
				}
			}
			if devices != nil {
				d.Devices = *devices
			}
			if random != nil {
				d.Random = *random
			}
			var refusals []struct {
				Computer string    `json:"computer"`
				Refused  string    `json:"refused"`
				Error    string    `json:"error"`
				At       time.Time `json:"at"`
			}
			if err := json.Unmarshal(raw, &refusals); err != nil {
				return nil, err
			}
			for _, r := range refusals {
				n, err := name(r.Computer)
				if err != nil {
					return nil, err
				}
				d.Refusals = append(d.Refusals, Refusal{Computer: n, Refused: r.Refused, Error: r.Error, At: r.At})
			}
			return &d, nil
		}
		var err error
		if current, err = read(`w.status IN ('waiting', 'given') AND w.expires > $4`); err != nil {
			return err
		}
		if last, err = read(`w.status = 'done' AND $4::timestamptz IS NOT NULL`); err != nil {
			return err
		}
		// (work past its expiry not marked yet: expired)
		after := time.Time{}
		if last != nil {
			after = last.AskedAt
		}
		if missed, err = read(`(w.status = 'expired' OR w.status IN ('waiting', 'given') AND w.expires <= $4) AND w.asked_at > $5`,
			after); err != nil {
			return err
		}
		if missed != nil {
			missed.Status = "expired"
		}
		var lastAsked *time.Time
		if err := tx.QueryRow(ctx, `SELECT max(asked_at) FROM network_work WHERE network_id = $1 AND kind = $2 AND NOT by_day`,
			networkID, agentproto.WorkDiscovery).Scan(&lastAsked); err != nil {
			return err
		}
		if lastAsked != nil {
			askAt = lastAsked.Add(AskEvery)
		}
		return nil
	})
	return current, last, missed, askAt, err
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case c >= '0' && c <= '9' || c >= 'a' && c <= 'f':
		default:
			return false
		}
	}
	return true
}
