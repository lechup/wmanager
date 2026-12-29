// Package alerts is what the server finds wrong with a company's computers (v1.1, requirement 13, docs/v1.1.md;
// decided 2026-12-02: the server evaluates them), from what it keeps: their last contact, their newest inventory and
// the runs of jobs and actions. An alert opens when what it is about goes wrong and ends when it is right again; a
// run that failed is an alert that starts and ends at once. Each start and end is an event, for the alerts' sending.
// The company's administrators choose which alerts and their thresholds; the panel shows each person the alerts of
// the computers they may see the data of.
package alerts

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/mail"
	"github.com/lechup/wmanager/server/internal/store"
)

// The kinds of alerts, in the order the panel shows them: a computer not seen, low disk space, a restart pending
// too long, Defender's old signatures, hardware health (inventory.HealthOf), a single job or an action that failed or
// was refused; and of the security events (v1.2, requirement 29): a change of the local Administrators, failed
// sign-ins over SignInsOver within SignInsWithin on one computer, a log cleared, a new service, a USB drive plugged
// in, a new program (the inventory's programs added); and the hardware's warranty ending within WarrantyDays (v1.3,
// requirement 35: the computer's record's); an employee's account without a password of their own PasswordAfter after
// the inventory first told it (v1.3, requirement 31); and of a site's networks (v1.4, part 38d), about a network or a
// device of it, not a computer: a watched device not answering for DeviceDown, a printer's supply below SupplyBelow %.
const (
	Off        = "off"
	Disk       = "disk"
	Restart    = "restart"
	Defender   = "defender"
	Health     = "health"
	Job        = "job"
	Action     = "action"
	Admins     = "admins"
	SignIns    = "signins"
	LogCleared = "log_cleared"
	Threat     = "threat"  // Defender's detection (v1.3, requirement 21)
	Refused    = "refused" // a signed statement the agent refused that has no run of its own (v1.3, requirement 21)
	Service    = "service"
	USB        = "usb"
	Program    = "program"
	Warranty   = "warranty"
	Password   = "password"   // an employee's account still without a password of their own (v1.3, requirement 31)
	Device     = "device"     // a watched device not answering (v1.4, part 38d)
	Supply     = "supply"     // a printer's supply running out (v1.4, part 38d)
	Link       = "link"       // a network's internet link down, or losing pings (v1.4, part 38d)
	NewDevice  = "new_device" // an unknown device found in a network (v1.4, part 38d)
)

// Kinds are the kinds of alerts in their order.
var Kinds = []string{Off, Disk, Restart, Defender, Health, Warranty, Password, Job, Action, Admins, SignIns, LogCleared, Threat, Refused,
	Service, USB, Program, Device, Supply, Link, NewDevice}

// NetworkKinds are the kinds about a network or a device of it, not a computer (v1.4, part 38d).
var NetworkKinds = []string{Device, Supply, Link, NewDevice}

// OffByDefault are the kinds a company's alerts don't have until it turns them on (docs/v1.2.md "29 Security
// events": frequent, and often no one's concern; the warranty's, decided 2026-12-09, docs/v1.3.md; the networks', decided
// 2026-12-17, docs/v1.4.md).
var OffByDefault = []string{Service, USB, Program, Warranty, Device, Supply, Link, NewDevice}

// A network's alerts' thresholds (docs/v1.4.md "38 Network devices and the internet link"): a watched device whose
// checks found it down for DeviceDown (from the first after it was last up to the newest), a printer's supply whose
// level is below SupplyBelow % of its most.
// A supply's alert opens only from a read at most SupplyFresh old (a device is read every 15 minutes: an SNMP read
// failing keeps its newest, maybe weeks old, which keeps one open but opens none).
const (
	DeviceDown  = 15 * time.Minute
	SupplyBelow = 10
	SupplyFresh = 30 * time.Minute
)

// A network's link (docs/v1.4.md, part 38): down, an outage judged so (reach.Judge: 10 minutes or more), an alert
// when the link is back, the outages of its computers that overlap one, MaxLinkDowns of a network a day at most (a
// hacked computer tells outages of any network of its company); losing pings, its newest LossChecks checks within
// LossWindow losing over LossOver % of their pings past the router together, LossLost at least, while that hop
// answered any within LossHop (one that never answers pings isn't a link losing them); ended when they lose LossUnder
// % or less together (decided 2026-12-18: judged together, with a gap between opening and ending, as a hop's pings
// lose a few anyway), or the network's checks answered none within LossHop (none at all too). An unknown device found
// (not at the network's first discovery, all of whose devices are new; not one marked known, nor a computer of the
// company): an alert each, the first MaxNewDevices of a network at a time, then one saying how many more.
const (
	MaxLinkDowns  = 10
	LossWindow    = 20 * time.Minute
	LossChecks    = 3
	LossOver      = 5
	LossLost      = 3
	LossUnder     = 2
	LossHop       = 24 * time.Hour
	MaxNewDevices = 20
)

// WarrantyDays is how long before the warranty's end its alert starts; it ends the day after.
const WarrantyDays = 30

// PasswordAfter is how long an employee's account may be without a password of their own before its alert (v1.3,
// requirement 31, docs/v1.3.md: made for them at the handover, anyone at the console can take it until their first
// sign-in): since the inventory first told it, which the payload's hourly run reads again after an employee's account
// changed.
const PasswordAfter = 24 * time.Hour

// Failed sign-ins alert when more than SignInsOver are within SignInsWithin on one computer, by the events' own times
// (a laptop's tried while it was off the network count when they come): once an hour of theirs.
const (
	SignInsOver   = 10
	SignInsWithin = 10 * time.Minute
)

// Errors.
var (
	// ErrNotAdmin is an account that isn't one of the company's administrators.
	ErrNotAdmin = chains.ErrNotAdmin
	// ErrNotMember is an account that isn't one of the company's members.
	ErrNotMember = chains.ErrNotMember
	// ErrBadSettings is settings out of their ranges, or a kind there isn't.
	ErrBadSettings = errors.New("alerts: days 1 to 90, % 1 to 50, GB 1 to 1000, and known kinds")
	// ErrBadEmails is e-mail addresses that aren't (mail.CheckAddresses), or a language that isn't one.
	ErrBadEmails = errors.New("alerts: e-mail addresses, at most 20, and a language")
)

// Settings are a company's: the kinds of alerts on, their thresholds, and the e-mail addresses they go to, in a
// language.
type Settings struct {
	Kinds        []string
	OffDays      int       // a computer not seen for this many days
	DiskPct      int       // a drive with less than this % free...
	DiskGB       int       // ...and less than this many GB
	RestartDays  int       // a restart pending for this many days
	DefenderDays int       // Defender's signatures older than this many days
	Emails       []string  // where the alerts' e-mail goes (none: no e-mail)
	Lang         string    // the e-mail's and the webhooks' texts' language (the panel's, e.g. en, pl)
	SetAt        time.Time // zero: the defaults
	// EmailError is why the last e-mail couldn't be sent, and when ("" since one went through); read only
	EmailError   string
	EmailErrorAt *time.Time
}

// Defaults are the settings of a company that set none: every alert on but OffByDefault, the thresholds of
// docs/v1.1.md, no e-mail.
func Defaults() Settings {
	kinds := slices.DeleteFunc(slices.Clone(Kinds), func(k string) bool { return slices.Contains(OffByDefault, k) })
	return Settings{Kinds: kinds, OffDays: 3, DiskPct: 10, DiskGB: 15, RestartDays: 7, DefenderDays: 3, Emails: []string{}, Lang: "en"}
}

// On says whether the kind of alert is on.
func (s Settings) On(kind string) bool { return slices.Contains(s.Kinds, kind) }

// Check checks the settings' ranges and kinds, and puts the kinds in their order, each once.
func (s *Settings) Check() error {
	in := func(v, lo, hi int) bool { return v >= lo && v <= hi }
	if !in(s.OffDays, 1, 90) || !in(s.DiskPct, 1, 50) || !in(s.DiskGB, 1, 1000) || !in(s.RestartDays, 1, 90) ||
		!in(s.DefenderDays, 1, 90) {
		return ErrBadSettings
	}
	kinds := []string{} // none on: kept as none, not as NULL
	for _, k := range Kinds {
		if slices.Contains(s.Kinds, k) {
			kinds = append(kinds, k)
		}
	}
	for _, k := range s.Kinds {
		if !slices.Contains(Kinds, k) {
			return ErrBadSettings
		}
	}
	s.Kinds = kinds
	if s.Lang == "" {
		s.Lang = "en"
	}
	if len(s.Lang) > 8 || strings.Trim(s.Lang, "abcdefghijklmnopqrstuvwxyz-") != "" {
		return ErrBadEmails
	}
	emails, err := mail.CheckAddresses(strings.Join(s.Emails, "\n"))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBadEmails, err)
	}
	s.Emails = emails
	if s.Emails == nil {
		s.Emails = []string{}
	}
	return nil
}

func settingsOf(ctx context.Context, tx pgx.Tx, companyID string) (Settings, error) {
	s := Defaults()
	err := tx.QueryRow(ctx, `SELECT kinds, off_days, disk_pct, disk_gb, restart_days, defender_days, emails, lang, set_at,
	                                email_error, email_error_at
	                         FROM alert_settings WHERE company_id = $1`, companyID).
		Scan(&s.Kinds, &s.OffDays, &s.DiskPct, &s.DiskGB, &s.RestartDays, &s.DefenderDays, &s.Emails, &s.Lang, &s.SetAt,
			&s.EmailError, &s.EmailErrorAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Defaults(), nil
	}
	if s.Kinds == nil {
		s.Kinds = []string{}
	}
	return s, err
}

func role(ctx context.Context, tx pgx.Tx, accountID, companyID string, admin bool) error {
	r, err := chains.Role(ctx, tx, accountID, companyID)
	switch {
	case err != nil:
		return err
	case r == "":
		return ErrNotMember
	case admin && r != "admin":
		return ErrNotAdmin
	}
	return nil
}

// SettingsOf is the company's settings, for one of its members.
func SettingsOf(ctx context.Context, s *store.Store, accountID, companyID string) (Settings, error) {
	var out Settings
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		var err error
		out, err = settingsOf(ctx, tx, companyID)
		return err
	})
	return out, err
}

// SameEmails says whether two lists of e-mail addresses are the same addresses, their order and case aside.
func SameEmails(a, b []string) bool {
	of := func(list []string) []string {
		out := make([]string, len(list))
		for i, e := range list {
			out[i] = strings.ToLower(e)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(of(a), of(b))
}

// SetSettings keeps the company's settings, as one of its administrators asks; in the company's audit log, e-mailed
// to all its administrators when the e-mail addresses change (one added or taken away; decided 2026-12-29). They
// count from the next evaluation on; e-mail addresses given where there were none get the events from now on.
func SetSettings(ctx context.Context, s *store.Store, accountID, companyID string, set Settings, now time.Time) error {
	if err := set.Check(); err != nil {
		return err
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		was := Defaults().Emails // (locked: another save waits, then compares with these)
		if err := tx.QueryRow(ctx, `SELECT emails FROM alert_settings WHERE company_id = $1 FOR UPDATE`, companyID).
			Scan(&was); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		notice := ""
		if !SameEmails(was, set.Emails) {
			notice = "alerts.emails"
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO alert_settings (company_id, kinds, off_days, disk_pct, disk_gb, restart_days, defender_days, emails, lang,
			                            email_seq, set_at, set_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, (SELECT coalesce(max(seq), 0) FROM alert_events WHERE company_id = $1), $10, $11)
			ON CONFLICT (company_id) DO UPDATE SET kinds = excluded.kinds, off_days = excluded.off_days,
			  disk_pct = excluded.disk_pct, disk_gb = excluded.disk_gb, restart_days = excluded.restart_days,
			  defender_days = excluded.defender_days, emails = excluded.emails, lang = excluded.lang,
			  email_seq = CASE WHEN alert_settings.emails = '{}' THEN excluded.email_seq ELSE alert_settings.email_seq END,
			  email_error = CASE WHEN alert_settings.emails = excluded.emails THEN alert_settings.email_error ELSE '' END,
			  set_at = excluded.set_at, set_by = excluded.set_by`,
			companyID, set.Kinds, set.OffDays, set.DiskPct, set.DiskGB, set.RestartDays, set.DefenderDays, set.Emails, set.Lang,
			now, accountID); err != nil {
			return err
		}
		_, err := audit.AppendNoticed(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "alerts.set",
			map[string]any{"kinds": set.Kinds, "off_days": set.OffDays, "disk_pct": set.DiskPct, "disk_gb": set.DiskGB,
				"restart_days": set.RestartDays, "defender_days": set.DefenderDays, "emails": set.Emails, "lang": set.Lang}, notice)
		return err
	})
}

// Alert is one alert: of which computer ("" once it was removed) and its name, its kind, what of the computer it is about (a drive, a health issue's kind
// and what of, a job, an action's run; "" for the computer), its value when it started, and when it started and
// ended (nil while open). One of a network (NetworkKinds) has its network instead ("" once it was removed), its name
// and its device's name when it started, its subject the device's (a watched device's id, and a supply's place).
type Alert struct {
	ID           int64
	Computer     string
	ComputerName string
	Network      string
	NetworkName  string
	DeviceName   string
	Kind         string
	Subject      string
	Detail       string
	StartedAt    time.Time
	EndedAt      *time.Time
}

// Of is what the alert is of, by name: its computer, or its network.
func (a Alert) Of() string {
	if a.Network != "" || a.NetworkName != "" {
		return a.NetworkName
	}
	return a.ComputerName
}

// HealthKind and HealthOf are a health alert's issue (inventory.Issue's Kind and Of), from its subject.
func (a Alert) HealthKind() string { k, _, _ := strings.Cut(a.Subject, ":"); return k }

// HealthOf is what a health alert's issue is of (see HealthKind).
func (a Alert) HealthOf() string { _, of, _ := strings.Cut(a.Subject, ":"); return of }

// List is the company's open alerts, and those that ended since the time (at most max of them, the newest), of the
// computers may chooses (those a person may see the data of; "" a computer removed since) and the networks network
// chooses (those a person sees; a removed one's as a removed computer's), for one of its members; by computer or
// network and kind, the ended ones newest first.
func List(ctx context.Context, s *store.Store, accountID, companyID string, may func(computer string) bool, network func(string) bool,
	endedSince time.Time, max int) (open, ended []Alert, err error) {
	err = s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		scan := func(sql string, args ...any) ([]Alert, error) {
			rows, err := tx.Query(ctx, sql, args...)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			var out []Alert
			for rows.Next() {
				var a Alert
				if err := rows.Scan(&a.ID, &a.Computer, &a.ComputerName, &a.Network, &a.NetworkName, &a.DeviceName, &a.Kind, &a.Subject,
					&a.Detail, &a.StartedAt, &a.EndedAt); err != nil {
					return nil, err
				}
				if a.Network != "" && network(a.Network) || a.Network == "" && may(a.Computer) {
					out = append(out, a)
				}
			}
			return out, rows.Err()
		}
		const cols = `a.id, coalesce(a.computer_id, ''), a.computer_name, coalesce(a.network_id::text, ''), a.network_name, a.device_name,
		              a.kind, a.subject, a.detail, a.started_at, a.ended_at
		              FROM alerts a`
		if open, err = scan(`SELECT `+cols+` WHERE a.company_id = $1 AND a.ended_at IS NULL`, companyID); err != nil {
			return err
		}
		slices.SortStableFunc(open, func(x, y Alert) int {
			if c := strings.Compare(strings.ToLower(x.Of()), strings.ToLower(y.Of())); c != 0 {
				return c
			}
			if c := slices.Index(Kinds, x.Kind) - slices.Index(Kinds, y.Kind); c != 0 {
				return c
			}
			return strings.Compare(x.Subject, y.Subject)
		})
		// The newest of them, past those the person may not see: a bound on what is read
		ended, err = scan(`SELECT `+cols+` WHERE a.company_id = $1 AND a.ended_at >= $2 ORDER BY a.ended_at DESC, a.id DESC LIMIT 10000`,
			companyID, endedSince)
		if len(ended) > max {
			ended = ended[:max]
		}
		return err
	})
	return open, ended, err
}
