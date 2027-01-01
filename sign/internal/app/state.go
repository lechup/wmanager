package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/sign/internal/api"
	"github.com/lechup/wmanager/sign/internal/diff"
	"github.com/lechup/wmanager/sign/internal/home"
	"github.com/lechup/wmanager/verify"
)

// stateDraft is a state as the panel prepares it (verify.StateDraft).
type stateDraft = verify.StateDraft

func parseState(s *verify.Signed) *verify.State {
	if s == nil {
		return nil
	}
	st, err := verify.ParseState(s.Statement)
	if err != nil {
		return nil
	}
	return st
}

// base is what the next state is built on and shown against: the newer of the state verified here and the one
// signed here (which the server may not show, or may have refused). Other states some computers may have are shown
// against too: one signed here with the serial of the server's (its answer lost, or a refusal), and one signed by an
// administrator removed since, which the computers that took it before the newer admin list have.
type base struct {
	signed *verify.Signed
	st     *verify.State
	// foreign is a state held signed by a key no longer in the newest admin list, and not here: the next state is
	// shown whole, since what it changes from such a state says nothing of what an administrator signed.
	foreign   bool
	foreignBy string // its signer's name in the admin list that had their key
	others    []otherState
	// known is the highest serial known under the newest admin list (0: none yet): serials count within a list, so
	// a state under an earlier list, whatever its serial (a removed key's, perhaps stolen), doesn't take them up.
	known    int64
	reported int64 // the highest serial the computers report under the newest list, through the server (none yet)
}

type otherState struct {
	st  *verify.State
	why string // what it is, for the screen
}

func (a *App) baseOf(h *home.Company, ch *verify.Chain, reported int64) *base {
	signed := home.Newer(h.State, h.Mine)
	b := &base{signed: signed, st: parseState(signed), reported: reported, foreign: foreignState(h, ch, signed)}
	if b.foreign {
		b.foreignBy = formerSigner(ch, *signed)
	}
	for _, s := range []*verify.Signed{h.State, h.Mine} {
		if p := home.Position(s); p.Admins == ch.Current().Sequence {
			b.known = max(b.known, p.Serial)
		}
	}
	if h.Mine != nil && signed != h.Mine && home.Position(h.Mine) == home.Position(signed) && !bytes.Equal(h.Mine.Statement, signed.Statement) {
		if st := parseState(h.Mine); st != nil {
			b.others = append(b.others, otherState{st, a.t("state.othermine", st.Serial)})
		}
	}
	if h.Former != nil && !home.Position(h.Former).Before(home.Position(signed)) && (signed == nil || !bytes.Equal(h.Former.Statement, signed.Statement)) {
		if st := parseState(h.Former); st != nil {
			b.others = append(b.others, otherState{st, a.t("state.otherformer", st.Serial, show.Visible(formerSigner(ch, *h.Former)))})
		}
	}
	return b
}

// foreignState says whether a state was signed by a key no longer in the newest admin list, and not here (one this
// machine signed with a key since removed, its own after a rotation, is its administrator's).
func foreignState(h *home.Company, ch *verify.Chain, s *verify.Signed) bool {
	if s == nil {
		return false
	}
	if _, ok := ch.AdminKeys()[s.Key]; ok {
		return false
	}
	return h.Mine == nil || !bytes.Equal(h.Mine.Statement, s.Statement)
}

// formerSigner is the name an earlier admin list of the chain gives the key that signed a statement, when its
// signature checks with that key; "" otherwise.
func formerSigner(ch *verify.Chain, s verify.Signed) string {
	for i := len(ch.Lists) - 1; i >= 0; i-- {
		for _, ad := range ch.Lists[i].Administrators {
			for _, k := range ad.Keys {
				if k.ID != s.Key {
					continue
				}
				pk, err := k.PublicKey()
				if err == nil && verify.CheckAssertion(s.Hash(), verify.Assertion{AuthenticatorData: s.AuthenticatorData,
					ClientDataJSON: s.ClientDataJSON, Signature: s.Signature}, pk) == nil {
					return ad.Name
				}
			}
		}
	}
	return ""
}

// loadState brings what is known of the company's state up to the server's newest: a newer one signed by a key of
// the newest admin list is shown in short and kept. One signed by a key removed since is kept as such (the next
// state is shown against it too); one that doesn't check is only said. The server showing another state than the
// one it handed out before with that serial is an alarm. A server that is behind gets the newest state known here,
// when the account may give it.
func (a *App) loadState(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain) (*base, error) {
	b, err := a.loadStateOnly(ctx, s, c, h, ch)
	// A state under an earlier admin list: the computers keep it, and take no other until one is signed under the
	// newest
	if err == nil && b.st != nil && b.st.Admins < ch.Current().Sequence {
		a.say("state.underold", b.st.Serial, b.st.Admins, ch.Current().Sequence, show.Visible(h.Name))
	}
	return b, err
}

func (a *App) loadStateOnly(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain) (*base, error) {
	srv, reported, err := s.client.State(ctx, c.ID)
	if err != nil {
		return nil, a.apiErr(s, err)
	}
	cur := a.baseOf(h, ch, reported)
	name := show.Visible(h.Name)
	if srv == nil {
		if cur.st != nil {
			a.say("state.behind", name, 0, 0, cur.st.Serial, cur.st.Admins)
			a.pushState(ctx, s, c, cur)
		}
		return cur, nil
	}
	// Checked under the admin list it names, its signature before the rest of it is read; one whose signer is no
	// longer an administrator is kept aside
	got, cerr := ch.CheckState(*srv)
	switch {
	case errors.Is(cerr, verify.ErrOtherCompany):
		a.say("state.bad", name, a.t("state.notours"))
		return cur, nil
	case cerr != nil:
		a.say("state.bad", name, cerr.Error())
		return cur, nil
	}
	if _, current := ch.AdminKeys()[srv.Key]; !current {
		signer := formerSigner(ch, *srv)
		if signer == "" {
			a.say("state.bad", name, "signed by a key not of its admin list")
			return cur, nil
		}
		// Signed under an earlier list (its signer's key was in it): it takes no serial up under the newest. A
		// server behind the state held here gets it, as below.
		if cur.st != nil && got.Position().Before(cur.st.Position()) {
			a.say("state.behind", name, got.Serial, got.Admins, cur.st.Serial, cur.st.Admins)
			a.pushState(ctx, s, c, cur)
			return cur, nil
		}
		if !got.Position().Before(home.Position(cur.signed)) {
			a.say("state.oldkey", name, got.Serial, show.Visible(signer))
			h.Former = srv
			if err := a.Home.SetCompany(h, ch); err != nil {
				return nil, err
			}
		}
		return a.baseOf(h, ch, reported), nil
	}
	if h.State != nil && home.Position(h.State) == got.Position() && !bytes.Equal(h.State.Statement, srv.Statement) {
		return nil, a.failAs(verify.ErrForkedChain, "state.forked", name, got.Serial)
	}
	switch {
	case cur.st != nil && got.Position().Before(cur.st.Position()):
		a.say("state.behind", name, got.Serial, got.Admins, cur.st.Serial, cur.st.Admins)
		a.pushState(ctx, s, c, cur)
		return cur, nil
	case cur.st != nil && got.Position() == cur.st.Position() && bytes.Equal(srv.Statement, cur.signed.Statement):
		if h.State != nil && bytes.Equal(h.State.Statement, srv.Statement) {
			return cur, nil
		}
		// The server has the state signed here.
	case cur.st != nil && got.Position() == cur.st.Position():
		// The state signed here never reached the server, or it refused it, and another administrator signed one
		// with its serial: both may be on computers, and the next state is shown against both.
		a.say("state.minevsother", name, got.Serial, show.Visible(ch.AdminKeys()[srv.Key].Name))
	default:
		a.say("state.new", got.Serial, show.Visible(ch.AdminKeys()[srv.Key].Name), got.SignedAt.Local().Format("2006-01-02 15:04"))
		lines, _ := a.describeState(ctx, s, c, h, cur.st, got, false, keysOf(cur.st))
		for _, l := range lines {
			a.say("line", l)
		}
	}
	h.State = srv
	if err := a.Home.SetCompany(h, ch); err != nil {
		return nil, err
	}
	return a.baseOf(h, ch, reported), nil
}

// restate signs the state held again under the newest admin list, the same in all else: computers that hold the
// newest list take no other state until one is signed under it.
func (a *App) restate(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain, ask bool) error {
	_, err := a.restateFrom(ctx, s, c, h, ch, ask)
	return err
}

// restateFrom is restate, with the state as it loaded it (for the lost marks offered after it: remark).
func (a *App) restateFrom(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain, ask bool) (*base, error) {
	b, err := a.loadStateOnly(ctx, s, c, h, ch)
	if err != nil {
		return nil, err
	}
	return b, a.restateBase(ctx, s, c, h, ch, b, ask)
}

func (a *App) restateBase(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain, b *base, ask bool) error {
	cur := ch.Current().Sequence
	if b.st == nil || b.st.Admins == cur {
		if !ask {
			a.say("restate.none", show.Visible(h.Name), cur)
		}
		return nil
	}
	// Only a state an administrator of the newest list signed, or this machine: another's (its key removed since,
	// perhaps stolen) would be signed again unseen, and reach the computers that never took it
	if b.foreign {
		a.say("restate.foreign", show.Visible(h.Name), b.st.Serial, show.Visible(b.foreignBy))
		if ask {
			return nil
		}
		return a.fail("err.restateforeign")
	}
	if ask {
		if ok, err := a.confirm("admins.restate", b.st.Serial, cur); err != nil || !ok {
			if err == nil {
				a.say("admins.restatelater", show.Visible(h.Name))
			}
			return err
		}
	}
	serial, err := a.nextSerial(b)
	if err != nil {
		return err
	}
	if err := a.checkClock(ctx, s); err != nil {
		return err
	}
	next := *b.st
	next.SignedAt, next.Admins, next.Serial, next.Server = a.signedAt(), cur, serial, s.client.Server
	next.Files, next.Secrets = maps.Clone(b.st.Files), maps.Clone(b.st.Secrets)
	raw, err := verify.Marshal(next)
	if err != nil {
		return err
	}
	if _, err := verify.ParseState(raw); err != nil {
		return a.fail("err.badstate", err.Error())
	}
	a.say("state.next", serial, ch.Current().Sequence, show.Visible(h.Name), verify.Fingerprint(ch.Company))
	if !a.showNext(ctx, s, c, h, b, &next) {
		return a.fail("err.unshown")
	}
	if err := a.checkVersions(ctx, b.st, &next); err != nil {
		return err
	}
	if !ask { // asked already when offered after a new list
		if ok, err := a.confirm("sign.confirm"); err != nil || !ok {
			if err == nil {
				a.say("sign.cancelled")
			}
			return err
		}
	}
	signed, err := a.signAsAdmin(s, ch, raw)
	if err != nil {
		return err
	}
	return a.submitState(ctx, s, c, h, ch, b, signed, "", nil)
}

// restateCmd is "wmanager-sign restate <company>".
func (a *App) restateCmd(ctx context.Context, which string) error {
	s, err := a.connected()
	if err != nil {
		return err
	}
	c, h, ch, err := a.held(ctx, s, which)
	if err != nil {
		return err
	}
	if c.Role != "admin" {
		return a.fail("err.notadmin", show.Visible(h.Name))
	}
	b, err := a.restateFrom(ctx, s, c, h, ch, false)
	if err != nil {
		return err
	}
	return a.remark(ctx, s, c, h, ch, b)
}

// pushState gives a server that is behind the newest state known here; a server that refuses it (it may lack a
// secret's value) is only said.
func (a *App) pushState(ctx context.Context, s *session, c api.Company, b *base) {
	if c.Role != "admin" || b.signed == nil {
		return
	}
	if _, err := s.client.SubmitState(ctx, c.ID, *b.signed, "", nil); err != nil {
		a.say("state.pushfailed", err.Error())
		return
	}
	a.say("state.pushed", home.Serial(b.signed))
}

// nextSerial is one more than the highest serial known under the newest admin list (1 for the first state under
// it). A computer reporting a newer state than any known here is a state the server doesn't show: the next one
// can't be shown against what the computers have, so it isn't signed. No serial left under the list (a key of it
// signed the last one there is) asks for the next list.
func (a *App) nextSerial(b *base) (int64, error) {
	if b.reported > b.known {
		return 0, a.fail("err.reportednewer", b.reported, b.known)
	}
	if b.known >= verify.MaxSerial {
		return 0, a.fail("err.serialsfull", b.known)
	}
	return b.known + 1, nil
}

func isText(b []byte) bool { return utf8.Valid(b) && !bytes.ContainsRune(b, 0) }

// describeState is what changes from the state held to the next, every name and line shown visibly. With full,
// every new or changed file is shown: a text file whole when new and as its changed lines otherwise, its content
// fetched from the server and checked against its hash; without, only which files change. It is false when a
// file couldn't be shown: such a state isn't signed.
func (a *App) describeState(ctx context.Context, s *session, c api.Company, h *home.Company, old, next *verify.State, full bool,
	known map[string]map[string]bool) ([]string, bool) {
	var out []string
	shown := true
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	whole := old == nil
	if old == nil {
		old = &verify.State{Computers: []verify.Computer{}, Files: map[string]string{}, Secrets: map[string]string{}}
		add("%s", a.t("state.first"))
	}
	names := func(gs []string) string {
		if len(gs) == 0 {
			return a.t("state.none")
		}
		return show.Visible(strings.Join(gs, ", "))
	}
	if old.Server != next.Server {
		add("%s", a.t("state.server", show.Visible(next.Server)))
	}
	if old.Release != next.Release {
		add("%s", a.t("state.release", next.Release))
	}
	if old.Version.Name != next.Version.Name || !maps.Equal(old.Version.Files, next.Version.Files) {
		if old.Version.Name == "" {
			add("%s", a.t("state.versionfirst", show.Visible(next.Version.Name)))
		} else {
			add("%s", a.t("state.version", show.Visible(old.Version.Name), show.Visible(next.Version.Name)))
		}
		for _, l := range pathChanges(old.Version.Files, next.Version.Files, full) {
			add("    %s", l)
		}
	}
	if lines := groupVersionChanges(old.Version.Groups, next.Version.Groups, full); len(lines) > 0 {
		add("%s", a.t("state.groupversions"))
		for _, l := range lines {
			add("  %s", l)
		}
	}

	// Computers, by id.
	was := map[string]verify.Computer{}
	for _, co := range old.Computers {
		was[co.ID] = co
	}
	var comp []string
	now := map[string]bool{}
	for _, co := range next.Computers {
		now[co.ID] = true
		groups := a.t("state.groups", show.Visible(strings.Join(co.Groups, ", ")))
		p, ok := was[co.ID]
		switch { // the cable adapter's, which a magic packet goes to (v1.4)
		case co.MAC != "":
			groups += ", " + a.t("state.mac", show.Visible(co.MAC))
		case ok && p.MAC != "":
			groups += ", " + a.t("state.mac", a.t("state.none"))
		}
		switch {
		case !ok:
			comp = append(comp, fmt.Sprintf("+ %s (%s), %s", show.Visible(co.Name), co.ID[:8], groups))
		case p.Name != co.Name || !slices.Equal(p.Groups, co.Groups) || p.MAC != co.MAC:
			comp = append(comp, fmt.Sprintf("~ %s -> %s (%s), %s", show.Visible(p.Name), show.Visible(co.Name), co.ID[:8], groups))
		}
	}
	for _, co := range old.Computers {
		if !now[co.ID] {
			comp = append(comp, fmt.Sprintf("- %s (%s)", show.Visible(co.Name), co.ID[:8]))
		}
	}
	if len(comp) > 0 {
		add("%s", a.t("state.computers"))
		for _, l := range comp {
			add("  %s", l)
		}
	}
	if !slices.Equal(old.Default, next.Default) {
		add("%s", a.t("state.default", names(next.Default)))
	}
	if !slices.Equal(old.DefaultNew, next.DefaultNew) {
		add("%s", a.t("state.defaultnew", names(next.DefaultNew)))
		if len(next.DefaultNew) > 0 {
			add("%s", a.t("state.defaultnewwarn"))
		}
	}
	lines, ok := settingChanges(old.Settings, next.Settings, whole)
	shown = shown && ok
	if len(lines) > 0 {
		add("%s", a.t("state.settings"))
		for _, l := range lines {
			add("  %s", l)
		}
	}
	if lines := maintenanceChanges(old.Maintenance, next.Maintenance, whole); len(lines) > 0 {
		add("%s", a.t("state.maintenance"))
		for _, l := range lines {
			add("  %s", l)
		}
	}
	// The audit log's period (v1.3, 26b): what the server may cut off its start, which this program judges a cut by
	switch {
	case old.AuditKeep != next.AuditKeep && !whole:
		add("%s", a.t("state.auditkeep", fmt.Sprintf("%d -> %d", old.AuditKeep, next.AuditKeep)))
	case whole && next.AuditKeep != 0:
		add("%s", a.t("state.auditkeep", strconv.Itoa(next.AuditKeep)))
	}

	// Networks, by id (v1.4): where the computers do network work, and which
	var netLines []string
	hadNet := map[string]verify.Network{}
	for _, n := range old.Networks {
		hadNet[n.ID] = n
	}
	for _, n := range next.Networks {
		b, ok := hadNet[n.ID]
		was, _ := verify.Marshal(b)
		now, _ := verify.Marshal(n)
		switch {
		case !ok:
			netLines = append(netLines, "+ "+a.network(n))
		case !bytes.Equal(was, now):
			netLines = append(netLines, "~ "+a.network(n), "    "+a.t("state.network.was", a.network(b)))
		}
		delete(hadNet, n.ID)
	}
	for _, n := range old.Networks {
		if _, gone := hadNet[n.ID]; gone {
			netLines = append(netLines, "- "+a.network(n))
		}
	}
	if len(netLines) > 0 {
		add("%s", a.t("state.networks"))
		for _, l := range netLines {
			add("  %s", l)
		}
	}
	// The statistics of the computers' use (v1.5): what the employees are told, and which computers gather from when
	if lines := a.activityLines(old, next); len(lines) > 0 {
		add("%s", a.t("state.activity"))
		for _, l := range lines {
			add("  %s", l)
		}
	}

	// Files, by path.
	paths := slices.Sorted(maps.Keys(next.Files))
	var files []string
	for _, p := range paths {
		hash, before := next.Files[p], old.Files[p]
		if hash == before {
			continue
		}
		mark := "~"
		if before == "" {
			mark = "+"
		}
		if !full {
			files = append(files, mark+" "+show.Visible(p))
			continue
		}
		lines, ok := a.fileLines(ctx, s, c, h, mark, p, before, hash)
		files, shown = append(files, lines...), shown && ok
	}
	for _, p := range slices.Sorted(maps.Keys(old.Files)) {
		if _, ok := next.Files[p]; !ok {
			files = append(files, "- "+show.Visible(p))
		}
	}
	if len(files) > 0 {
		add("%s", a.t("state.files"))
		for _, l := range files {
			add("  %s", l)
		}
	}

	// Secrets, by name.
	var secs []string
	for _, n := range slices.Sorted(maps.Keys(next.Secrets)) {
		switch old.Secrets[n] {
		case next.Secrets[n]:
		case "":
			secs = append(secs, "+ "+show.Visible(n))
		default:
			secs = append(secs, "~ "+show.Visible(n)+" "+a.t("state.newvalue"))
		}
	}
	for _, n := range slices.Sorted(maps.Keys(old.Secrets)) {
		if _, ok := next.Secrets[n]; !ok {
			secs = append(secs, "- "+show.Visible(n))
		}
	}
	if len(secs) > 0 {
		add("%s", a.t("state.secrets"))
		for _, l := range secs {
			add("  %s", l)
		}
	}

	// People, by name.
	var ppl []string
	before := map[string]verify.Person{}
	for _, p := range old.People {
		before[p.Name] = p
	}
	for _, p := range next.People {
		// compared whole, not as shown: a key or a computer swapped is a change even where its line reads the same
		b, ok := before[p.Name]
		was, _ := verify.Marshal(b)
		now, _ := verify.Marshal(p)
		switch {
		case !ok:
			ppl = append(ppl, "+ "+show.Visible(p.Name)+": "+a.person(p, next.Computers, known[p.Name]))
		case !bytes.Equal(was, now):
			ppl = append(ppl, "~ "+show.Visible(p.Name)+": "+a.person(p, next.Computers, known[p.Name]))
		}
		delete(before, p.Name)
	}
	for _, n := range slices.Sorted(maps.Keys(before)) {
		ppl = append(ppl, "- "+show.Visible(n))
	}
	if len(ppl) > 0 {
		add("%s", a.t("state.people"))
		for _, l := range ppl {
			add("  %s", l)
		}
	}

	// Actions approved in advance, by name: what the panel may start without a key
	var acts []string
	had := map[string]verify.Action{}
	for _, x := range old.Actions {
		had[x.Name] = x
	}
	for _, x := range next.Actions {
		b, ok := had[x.Name]
		was, _ := verify.Marshal(b)
		now, _ := verify.Marshal(x)
		switch {
		case !ok:
			acts = append(acts, "+ "+a.action(x))
		case !bytes.Equal(was, now):
			acts = append(acts, "~ "+a.action(x))
		}
		delete(had, x.Name)
	}
	for _, n := range slices.Sorted(maps.Keys(had)) {
		acts = append(acts, "- "+show.Visible(n))
	}
	if len(acts) > 0 {
		add("%s", a.t("state.actions"))
		for _, l := range acts {
			add("  %s", l)
		}
	}
	if len(out) == 0 {
		add("%s", a.t("state.nochange"))
	}
	return out, shown
}

// activityJSON is an activity member as it is signed ("" none), to tell a change.
func activityJSON(x *verify.Activity) string {
	if x == nil {
		return ""
	}
	b, _ := verify.Marshal(x)
	return string(b)
}

// activityLines is what changes of the statistics of the computers' use (v1.5) from old to next, nil when nothing:
// the member's on or off with its days, the groups left out, each with what it was before; each language's notice
// whole when new or changed, as the employees will read it, its title when unchanged or taken out; and the
// computers that start or stop gathering by it (a group left out or not, a computer's groups, the default ones).
func (a *App) activityLines(old, next *verify.State) []string {
	var out []string
	was, now := old.Activity, next.Activity
	if activityJSON(was) != activityJSON(now) {
		status := func(x *verify.Activity) string {
			switch {
			case x == nil:
				return a.t("state.activity.none")
			case x.On:
				return a.t("state.activity.on", x.Announced, x.Start)
			default:
				return a.t("state.activity.off")
			}
		}
		left := func(x *verify.Activity) string {
			if x == nil || len(x.LeftOut) == 0 {
				return a.t("state.none")
			}
			return show.Visible(strings.Join(x.LeftOut, ", "))
		}
		out = append(out, status(now))
		if was != nil && status(was) != status(now) {
			out = append(out, "    "+a.t("state.network.was", status(was)))
		}
		if verify.Reannounced(old, next) {
			out = append(out, a.t("state.activity.anew", verify.ActivityNoticeDays))
		}
		if now != nil {
			out = append(out, a.t("state.activity.leftout", left(now)))
			if was != nil && left(was) != left(now) {
				out = append(out, "    "+a.t("state.network.was", left(was)))
			}
		}
		had := map[string]verify.ActivityNotice{}
		if was != nil {
			for _, n := range was.Notice {
				had[n.Lang] = n
			}
		}
		var notices []verify.ActivityNotice
		if now != nil {
			notices = now.Notice
		}
		for _, n := range notices {
			b, ok := had[n.Lang]
			delete(had, n.Lang)
			switch {
			case ok && b == n:
				out = append(out, fmt.Sprintf("= [%s] %s (%s)", n.Lang, noticeVisible(n.Title), a.t("state.activity.same")))
				continue
			case ok:
				out = append(out, fmt.Sprintf("~ [%s] %s", n.Lang, noticeVisible(n.Title)))
			default:
				out = append(out, fmt.Sprintf("+ [%s] %s", n.Lang, noticeVisible(n.Title)))
			}
			for _, l := range strings.Split(n.Text, "\n") {
				out = append(out, "    "+noticeVisible(l))
			}
		}
		for _, l := range verify.ActivityLanguages {
			if b, ok := had[l]; ok {
				out = append(out, fmt.Sprintf("- [%s] %s", l, noticeVisible(b.Title)))
			}
		}
	}
	// Who gathers, by the state: each computer of either (one not listed, or taken off the list, gathers by
	// default_new's groups, as ViewOf gives it), its groups read once
	if old.ActivityOn() || next.ActivityOn() {
		gatherers := func(st *verify.State) (map[string]bool, bool) {
			m := map[string]bool{}
			for _, co := range st.Computers {
				m[co.ID] = st.Gathers(verify.View{Groups: append(slices.Clone(st.Default), co.Groups...)})
			}
			return m, st.Gathers(verify.View{Groups: st.DefaultNew})
		}
		oldG, oldNew := gatherers(old)
		nextG, nextNew := gatherers(next)
		of := func(m map[string]bool, unlisted bool, id string) bool {
			if g, listed := m[id]; listed {
				return g
			}
			return unlisted
		}
		var starts, stops []string
		seen := map[string]bool{}
		for _, co := range slices.Concat(next.Computers, old.Computers) {
			if seen[co.ID] {
				continue
			}
			seen[co.ID] = true
			switch before, after := of(oldG, oldNew, co.ID), of(nextG, nextNew, co.ID); {
			case after && !before:
				starts = append(starts, co.Name)
			case before && !after:
				stops = append(stops, co.Name)
			}
		}
		if len(starts) > 0 {
			out = append(out, a.t("state.activity.starts", show.Visible(strings.Join(starts, ", "))))
		}
		if len(stops) > 0 {
			out = append(out, a.t("state.activity.stops", show.Visible(strings.Join(stops, ", "))))
		}
		if oldNew != nextNew {
			key := "state.activity.newno"
			if nextNew {
				key = "state.activity.newyes"
			}
			out = append(out, a.t(key))
		}
	}
	return out
}

// noticeVisible is a notice's line as Visible shows it, but for the letters of wmanager's ten languages (Latin-1's
// and Latin Extended-A's, and Romanian's ș and ț) and their quotes and dashes, shown as they are so the notice can
// be read; "<" is shown as <U+003C>, so an escape typed into the text looks like none.
func noticeVisible(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '<':
			b.WriteString("<U+003C>")
		case r >= 0xC0 && r <= 0x17F && r != 0xD7 && r != 0xF7, r >= 0x218 && r <= 0x21B, strings.ContainsRune("„“”‚‘’«»–—…", r):
			b.WriteRune(r)
		default:
			b.WriteString(show.Visible(string(r)))
		}
	}
	return b.String()
}

// network is a network of the state as one line: its name ("" none) and site, quoted, its subnet and router, the work
// done there and the secrets SNMP may take there.
func (a *App) network(n verify.Network) string {
	var work []string
	for _, w := range []struct {
		on  bool
		key string
	}{{n.Discovery, "state.network.discovery"}, {n.Monitoring, "state.network.monitoring"}, {n.Wake, "state.network.wake"}} {
		if w.on {
			work = append(work, a.t(w.key))
		}
	}
	does, snmp := strings.Join(work, ", "), show.Visible(strings.Join(n.SNMP, ", "))
	if does == "" {
		does = a.t("state.none")
	}
	if snmp == "" {
		snmp = a.t("state.none")
	}
	// The name and site quoted: a name can't read as the line's own words
	return a.t("state.network", strconv.Quote(show.Visible(n.Name)), strconv.Quote(show.Visible(n.Site)), show.Visible(n.Subnet),
		show.Visible(n.GatewayMAC), does, snmp)
}

// action is an action approved in advance as one line: its name, who it runs as, its groups, its parameters' bounds,
// its runs an hour and its time limit, and its script (shown among the files); the wake action (v1.4) by the groups
// that send it and those it may wake, the agent's own code.
func (a *App) action(x verify.Action) string {
	if x.Name == verify.WakeAction {
		return a.t("state.action.wake", show.Visible(x.Name), show.Visible(strings.Join(x.Groups, ", ")),
			show.Visible(strings.Join(x.Targets, ", ")), x.PerHour, (time.Duration(x.Limit) * time.Second).String())
	}
	var params []string
	for _, p := range x.Params {
		if p.Min != nil && p.Max != nil {
			params = append(params, fmt.Sprintf("%s %d..%d", p.Name, *p.Min, *p.Max))
		} else {
			params = append(params, p.Name+" "+strings.Join(p.Choices, "|"))
		}
	}
	runAs := a.t("state.action.system")
	if x.RunAs == "user" {
		runAs = a.t("state.action.user")
	}
	// What the state says shown with its letters visible; the sentence around it as translated
	return a.t("state.action", show.Visible(x.Name), runAs, show.Visible(strings.Join(x.Groups, ", ")),
		show.Visible(strings.Join(params, "; ")), x.PerHour, (time.Duration(x.Limit) * time.Second).String(), show.Visible(x.Script))
}

// keysOf is each person's keys in a state (none for no state), by the person's name: those shown by their
// fingerprints, and taken without one typed.
func keysOf(st *verify.State) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	if st == nil {
		return out
	}
	for _, p := range st.People {
		out[p.Name] = map[string]bool{}
		for _, k := range p.Keys {
			out[p.Name][k.ID] = true
		}
	}
	return out
}

// person is a person's rights, units, secrets and keys, as one line: each computer by its name and the start of
// its id, each key known (the person's in the state held) by its whole fingerprint, another only said: its
// fingerprint is typed to sign it, read from the person's own wmanager-sign, not copied from this screen.
func (a *App) person(p verify.Person, computers []verify.Computer, known map[string]bool) string {
	list := func(xs []string) string {
		if len(xs) == 0 {
			return a.t("state.none")
		}
		return show.Visible(strings.Join(xs, ", "))
	}
	names := map[string]string{}
	for _, c := range computers {
		names[c.ID] = c.Name
	}
	var cs []string
	for _, id := range p.Computers {
		cs = append(cs, names[id]+" ("+id[:min(8, len(id))]+")")
	}
	keys := make([]string, 0, len(p.Keys))
	for _, k := range p.Keys {
		if known[k.ID] {
			keys = append(keys, idFingerprint(k.ID))
		} else {
			keys = append(keys, a.t("state.newkey"))
		}
	}
	return a.t("state.person", list(p.Rights), list(p.Groups), list(cs), list(p.Secrets), list(keys))
}

// settingChanges is each setting that changes, as the state writes it: a list by the items added (+) and removed
// (-), an object by each member that changes, anything else from its old value to its new one; with whole, every
// setting with its value. It is false when the settings can't be read, and so weren't shown.
func settingChanges(old, next verify.Settings, whole bool) ([]string, bool) {
	var was, now map[string]jsontext.Value
	o, err1 := verify.Marshal(old)
	n, err2 := verify.Marshal(next)
	if err1 != nil || err2 != nil || json.Unmarshal(o, &was) != nil || json.Unmarshal(n, &now) != nil {
		return nil, false
	}
	vis := func(v jsontext.Value) string {
		if v == nil {
			return "-"
		}
		return show.Visible(string(v))
	}
	// Each setting the new one writes, and (not whole) one the old one wrote that the new one leaves out: a member
	// written only when set (chocolatey_install_sha256) taken out is a change too
	keys := maps.Clone(now)
	if !whole {
		maps.Copy(keys, was)
	}
	var out []string
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		w, v := was[k], now[k]
		switch {
		case whole:
			out = append(out, k+": "+vis(v))
			continue
		case bytes.Equal(w, v):
			continue
		}
		var wl, nl []string
		var wm, nm map[string]jsontext.Value
		switch {
		case json.Unmarshal(w, &wl) == nil && json.Unmarshal(v, &nl) == nil:
			var ch []string
			for _, x := range nl {
				if !slices.Contains(wl, x) {
					ch = append(ch, "+"+show.Visible(x))
				}
			}
			for _, x := range wl {
				if !slices.Contains(nl, x) {
					ch = append(ch, "-"+show.Visible(x))
				}
			}
			if len(ch) == 0 { // the same items in another order
				ch = []string{vis(v)}
			}
			out = append(out, k+": "+strings.Join(ch, " "))
		case json.Unmarshal(w, &wm) == nil && json.Unmarshal(v, &nm) == nil:
			members := map[string]bool{}
			for m := range wm {
				members[m] = true
			}
			for m := range nm {
				members[m] = true
			}
			for _, m := range slices.Sorted(maps.Keys(members)) {
				if !bytes.Equal(wm[m], nm[m]) {
					out = append(out, k+"."+show.Visible(m)+": "+vis(wm[m])+" -> "+vis(nm[m]))
				}
			}
		default:
			out = append(out, k+": "+vis(w)+" -> "+vis(v))
		}
	}
	return out, true
}

// maintenanceChanges is what changes of the maintenance (v1.1: the restart in the window, its notice and deadline,
// the groups' windows): each member from its old value to its new one, a window added (+), changed (~) or removed
// (-); with whole, all of it. A state without it is v1.0's (no restart by itself): "none".
func maintenanceChanges(old, next *verify.Maintenance, whole bool) []string {
	if old == nil && next == nil {
		return nil
	}
	val := func(m *verify.Maintenance, f func(*verify.Maintenance) string) string {
		if m == nil {
			return "none"
		}
		return f(m)
	}
	win := func(w verify.Window) string {
		return show.Visible(strings.Join(w.Days, ",") + " " + w.Start + "-" + w.End)
	}
	var out []string
	for _, f := range []struct {
		name string
		of   func(*verify.Maintenance) string
	}{{"restart", func(m *verify.Maintenance) string { return strconv.FormatBool(m.Restart) }},
		{"notice_minutes", func(m *verify.Maintenance) string { return strconv.Itoa(m.NoticeMinutes) }},
		{"deadline_days", func(m *verify.Maintenance) string { return strconv.Itoa(m.DeadlineDays) }},
		{"install_updates", func(m *verify.Maintenance) string { return strconv.FormatBool(m.InstallUpdates) }},
		{"update_drivers", func(m *verify.Maintenance) string { return strconv.FormatBool(m.UpdateDrivers) }}} {
		w, n := val(old, f.of), val(next, f.of)
		switch {
		case whole:
			out = append(out, f.name+": "+n)
		case w != n:
			out = append(out, f.name+": "+w+" -> "+n)
		}
	}
	var ow, nw map[string]verify.Window
	if old != nil {
		ow = old.Windows
	}
	if next != nil {
		nw = next.Windows
	}
	for _, g := range slices.Sorted(maps.Keys(nw)) {
		w, had := ow[g]
		switch {
		case whole || !had:
			out = append(out, "+ "+show.Visible(g)+": "+win(nw[g]))
		case !slices.Equal(w.Days, nw[g].Days) || w.Start != nw[g].Start || w.End != nw[g].End:
			out = append(out, "~ "+show.Visible(g)+": "+win(w)+" -> "+win(nw[g]))
		}
	}
	for _, g := range slices.Sorted(maps.Keys(ow)) {
		if _, ok := nw[g]; !ok && !whole {
			out = append(out, "- "+show.Visible(g))
		}
	}
	return out
}

// groupVersionChanges is what changes among the groups' own versions; with hashes, their files' changes too.
func groupVersionChanges(old, next map[string]verify.GroupVersion, hashes bool) []string {
	var out []string
	for _, g := range slices.Sorted(maps.Keys(next)) {
		v, was := next[g], old[g]
		switch _, ok := old[g]; {
		case !ok:
			out = append(out, "+ "+show.Visible(g)+": "+show.Visible(v.Name))
		case was.Name != v.Name || !maps.Equal(was.Files, v.Files):
			out = append(out, "~ "+show.Visible(g)+": "+show.Visible(was.Name)+" -> "+show.Visible(v.Name))
		default:
			continue
		}
		for _, l := range pathChanges(was.Files, v.Files, hashes) {
			out = append(out, "    "+l)
		}
	}
	for _, g := range slices.Sorted(maps.Keys(old)) {
		if _, ok := next[g]; !ok {
			out = append(out, "- "+show.Visible(g))
		}
	}
	return out
}

// pathChanges is what changes among files known by their hashes; with hashes, each new hash is shown too.
func pathChanges(old, next map[string]string, hashes bool) []string {
	var out []string
	with := func(p, h string) string {
		if hashes {
			return show.Visible(p) + " " + h
		}
		return show.Visible(p)
	}
	for _, p := range slices.Sorted(maps.Keys(next)) {
		switch old[p] {
		case next[p]:
		case "":
			out = append(out, "+ "+with(p, next[p]))
		default:
			out = append(out, "~ "+with(p, next[p]))
		}
	}
	for _, p := range slices.Sorted(maps.Keys(old)) {
		if _, ok := next[p]; !ok {
			out = append(out, "- "+show.Visible(p))
		}
	}
	return out
}

// fileLines shows a new or changed file: a text file whole when new, its changed lines with two around each
// otherwise; anything else by its size. It is false when the file couldn't be fetched, and so wasn't shown.
func (a *App) fileLines(ctx context.Context, s *session, c api.Company, h *home.Company, mark, path, before, after string) ([]string, bool) {
	head := mark + " " + show.Visible(path)
	if f, ok := h.Added[after]; ok {
		// Added here with add-file, from the administrator's own disk: its hash is of the file read here.
		return []string{head + " " + a.t("state.addedhere", show.Visible(f.From), f.At.Local().Format("2006-01-02 15:04"), f.Size, after[:16])}, true
	}
	content, err := a.fetch(ctx, s, c, after)
	if err != nil {
		return []string{head, "    " + a.t("state.nofile", err.Error())}, false
	}
	if !isText(content) {
		// A file that isn't text can't be shown: one comes only with add-file, from the administrator's own disk.
		return []string{head + " " + a.t("state.binary", len(content))}, false
	}
	t := textOf(content)
	noted := func(out []string) []string { // the encoding's note, below the head
		if note := a.encodingNote(path, content); note != "" {
			return append([]string{out[0], "    " + note}, out[1:]...)
		}
		return out
	}
	if before == "" {
		// A copy of an item of the library: shown as its changes from the item of this wmanager-sign's own release
		// (its settings, mostly), the server's word not taken for what the item is; only in a folder that runs it
		// as the item's kind (a sign-in script among the startup scripts would run as SYSTEM)
		if name, rev, _, ok := library.Header(content); ok {
			if it, found := library.Find(name); found && it.Revision == rev && library.KindOf(path) == it.Kind {
				return noted(a.diffLines(head+" "+a.t("state.library", show.Visible(it.Name), rev), it.Text, content)), true
			} else if found && it.Revision != rev {
				head += " " + a.t("state.libraryother", show.Visible(it.Name), rev, it.Revision)
			} else if found {
				where := it.Folder
				if it.Kind == "job" {
					where = "jobs/hourly, jobs/daily, jobs/weekly"
				}
				head += " " + a.t("state.libraryfolder", show.Visible(it.Name), rev, where)
			}
		}
		return noted(t.whole(head + " " + a.t("state.lines", len(t.lines)))), true
	}
	old, err := a.fetch(ctx, s, c, before)
	if err != nil || !isText(old) {
		// The old content is gone from the server, or wasn't text: the new one is shown whole.
		return noted(t.whole(head + " " + a.t("state.lines", len(t.lines)) + " " + a.t("state.noold"))), true
	}
	return noted(a.diffLines(head, old, content)), true
}

// encodingNote says a script without a BOM that isn't plain ASCII: Windows PowerShell 5.1 reads it in the
// computer's ANSI code page, not as the UTF-8 shown here.
func (a *App) encodingNote(path string, content []byte) string {
	if !strings.HasSuffix(strings.ToLower(path), ".ps1") || bytes.HasPrefix(content, []byte("\xef\xbb\xbf")) {
		return ""
	}
	for _, b := range content {
		if b >= 0x80 {
			return a.t("state.nobom")
		}
	}
	return ""
}

// text is a file's lines as wmanager-sign compares and shows them: split at LF with each line's CR kept, so a change
// of a line's end is a change of that line. A line is shown without the CR of its line end in a file whose every
// line ends in CRLF (a script's, as Windows PowerShell 5.1 has it); any other CR is shown (<U+000D>).
type text struct {
	lines []string
	ends  string // "CRLF", "LF", "CRLF+LF", or "" with no line end
	open  bool   // the last line has no line end
}

func textOf(b []byte) text {
	t := text{lines: strings.Split(strings.TrimSuffix(string(b), "\n"), "\n"), open: !bytes.HasSuffix(b, []byte("\n"))}
	switch n, cr := bytes.Count(b, []byte("\n")), bytes.Count(b, []byte("\r\n")); {
	case n == 0:
	case cr == n:
		t.ends = "CRLF"
	case cr == 0:
		t.ends = "LF"
	default:
		t.ends = "CRLF+LF"
	}
	return t
}

// shown is the line of a number (from 1), as it's shown.
func (t text) shown(num int) string {
	l := t.lines[num-1]
	if t.ends == "CRLF" && !(t.open && num == len(t.lines)) {
		l = strings.TrimSuffix(l, "\r")
	}
	return show.Visible(l)
}

// whole is the file whole, after its head.
func (t text) whole(head string) []string {
	out := []string{head}
	for i := range t.lines {
		out = append(out, fmt.Sprintf("    %4d + %s", i+1, t.shown(i+1)))
	}
	return out
}

// diffLines is a file's changes from another: their count, then the changed lines with two around each; a change of
// the last line's end, or of how the lines end (CRLF, LF), is said.
func (a *App) diffLines(head string, old, content []byte) []string {
	o, n := textOf(old), textOf(content)
	edits := diff.Lines(o.lines, n.lines)
	added, removed := diff.Count(edits)
	out := []string{fmt.Sprintf("%s (+%d -%d)", head, added, removed)}
	if o.open != n.open {
		out = append(out, "    "+a.t("state.newline"))
	}
	if o.ends != "" && n.ends != "" && o.ends != n.ends {
		out = append(out, "    "+a.t("state.lineends", o.ends, n.ends))
	}
	for i, hunk := range diff.Hunks(edits, 2) {
		if i > 0 {
			out = append(out, "    ...")
		}
		for _, e := range hunk {
			var l string
			if e.Op == diff.Add {
				l = n.shown(e.Num)
			} else {
				l = o.shown(e.Num) // a removed line, or one the same in both, by its number in the old text
			}
			out = append(out, fmt.Sprintf("    %4d %c %s", e.Num, e.Op, l))
		}
	}
	return out
}

func (a *App) fetch(ctx context.Context, s *session, c api.Company, hexHash string) ([]byte, error) {
	var h [32]byte
	if b, err := hex.DecodeString(hexHash); err != nil || len(b) != 32 {
		return nil, errors.New("not a hash")
	} else {
		copy(h[:], b)
	}
	return s.client.File(ctx, c.ID, h)
}

// sign signs one of the company's drafts, after showing it.
func (a *App) signDraft(ctx context.Context, which string) error {
	s, err := a.connected()
	if err != nil {
		return err
	}
	c, h, ch, err := a.held(ctx, s, which)
	if err != nil {
		return err
	}
	if c.Role != "admin" {
		return a.fail("err.notadmin", show.Visible(h.Name))
	}
	b, err := a.loadState(ctx, s, c, h, ch)
	if err != nil {
		return err
	}
	ds, err := s.client.Drafts(ctx, c.ID)
	if err != nil {
		return a.apiErr(s, err)
	}
	if len(ds) == 0 {
		a.say("sign.nodrafts", show.Visible(h.Name))
		return nil
	}
	// The drafts made together by one action of the panel (v1.3, 31b) are one choice, in their order
	var choices [][]api.Draft
	for _, d := range ds {
		if last := len(choices) - 1; d.Batch != "" && last >= 0 && choices[last][0].Batch == d.Batch {
			choices[last] = append(choices[last], d)
			continue
		}
		choices = append(choices, []api.Draft{d})
	}
	for i, x := range choices {
		at := x[0].CreatedAt.Local().Format("2006-01-02 15:04")
		if len(x) == 1 {
			a.say("sign.draft", i+1, show.Visible(x[0].Type), show.Visible(x[0].CreatedBy), at)
			continue
		}
		types := make([]string, len(x))
		for j, d := range x {
			types[j] = d.Type
		}
		a.say("sign.together", i+1, len(x), show.Visible(strings.Join(types, ", ")), show.Visible(x[0].CreatedBy), at)
	}
	n, err := a.choose(len(choices), "sign.which")
	if err != nil {
		return err
	}
	chosen := choices[n]
	if len(chosen) == 1 {
		return a.signChosen(ctx, s, c, h, ch, b, chosen[0])
	}
	// Together: each shown and signed as alone, one after the other, the security key opened at the first signature
	// and kept (its PIN asked once, a touch for each). One cancelled or refused waits, and the administrator says
	// whether to go on with the next: a draft that can't be signed doesn't hold back the others
	a.kept = &keptKey{}
	defer func() {
		if a.kept.d != nil {
			a.kept.d.Close()
		}
		a.kept = nil
	}()
	waiting := 0
	var last error
	for i, d := range chosen {
		if i > 0 { // a state signed before it is the base now
			if b, err = a.loadState(ctx, s, c, h, ch); err != nil {
				a.say("sign.left", waiting+len(chosen)-i, len(chosen))
				return err
			}
		}
		a.say("sign.part", i+1, len(chosen), show.Visible(d.Type), show.Visible(d.CreatedBy))
		before := a.signatures
		err := a.signChosen(ctx, s, c, h, ch, b, d)
		if err == nil && a.signatures > before {
			continue
		}
		waiting++
		if err != nil {
			last = err
			fmt.Fprintln(a.errOut(), err)
		}
		if i == len(chosen)-1 {
			break
		}
		if ok, cerr := a.confirm("sign.goon", len(chosen)-i-1); cerr != nil || !ok {
			a.say("sign.left", waiting+len(chosen)-i-1, len(chosen))
			if cerr != nil {
				return cerr
			}
			return last
		}
	}
	if waiting > 0 {
		a.say("sign.left", waiting, len(chosen))
	}
	return last
}

// signChosen signs a waiting draft, fetched whole.
func (a *App) signChosen(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain, b *base,
	chosen api.Draft) error {
	d, err := s.client.Draft(ctx, c.ID, chosen.ID)
	if err != nil {
		return a.apiErr(s, err)
	}
	if d.ID != chosen.ID || d.Type != chosen.Type {
		return a.fail("err.baddraft", "not the draft chosen")
	}
	switch d.Type {
	case verify.TypeState:
		return a.signState(ctx, s, c, h, ch, b, d)
	case verify.TypeJob:
		return a.signJob(ctx, s, c, h, ch, b, d)
	case verify.TypeStop:
		return a.signStop(ctx, s, c, h, ch, b, d)
	case verify.TypeLost, verify.TypeFound:
		return a.signMark(ctx, s, c, h, ch, b, d)
	}
	return a.fail("err.drafttype", show.Visible(d.Type))
}

// signState builds the next state from a draft, shows what it changes from the state held, asks for what only the
// administrator can give (the start of each new computer's id, the values of new secrets), and signs it.
func (a *App) signState(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain,
	b *base, d api.Draft) error {
	var dr stateDraft
	if err := json.Unmarshal(d.Body, &dr, json.RejectUnknownMembers(true)); err != nil {
		return a.fail("err.baddraft", show.Clip(err.Error(), 200))
	}
	held := b.st
	if b.foreign {
		// Nothing of a removed key's state is taken as known: every computer's id is typed, every secret's value
		held = nil
	}
	serial, err := a.nextSerial(b)
	if err != nil {
		return err
	}
	if err := a.checkClock(ctx, s); err != nil {
		return err
	}
	next := verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: a.signedAt(), Company: ch.CompanyID(),
		Admins: ch.Current().Sequence, Serial: serial, Server: s.client.Server, Release: dr.Release, Computers: dr.Computers,
		Default: dr.Default, DefaultNew: dr.DefaultNew, Files: dr.Files, Version: dr.Version, Settings: dr.Settings,
		Secrets: map[string]string{}, People: []verify.Person{}, Actions: dr.Filled().Actions,
		Maintenance: dr.Filled().Maintenance, AuditKeep: dr.AuditKeep, Networks: dr.Filled().Networks,
		Activity: dr.Filled().Activity}
	if x := next.Activity; x != nil {
		// The announced day is this program's, by its own clock (its local date): the state held's while gathering
		// stays on, today when it turns on anew; the server's draft has no say (docs/v1.5.md)
		x.Announced = verify.AnnouncedOn(held, x.On, a.Now().Local())
	}
	for _, p := range dr.People {
		for _, xs := range []*[]string{&p.Groups, &p.Computers, &p.Rights, &p.Secrets} {
			if *xs == nil {
				*xs = []string{}
			}
		}
		if p.Keys == nil {
			p.Keys = []verify.Key{}
		}
		next.People = append(next.People, p)
	}
	if next.Computers == nil {
		next.Computers = []verify.Computer{}
	}
	if next.Files == nil {
		next.Files = map[string]string{}
	}
	if next.Version.Files == nil {
		next.Version.Files = map[string]string{}
	}
	if next.Version.Groups == nil {
		next.Version.Groups = map[string]verify.GroupVersion{}
	}
	if next.Default == nil {
		next.Default = []string{}
	}
	if next.DefaultNew == nil {
		next.DefaultNew = []string{}
	}
	var typed []string
	seen := map[string]bool{}
	for _, n := range dr.Secrets {
		if seen[n] {
			return a.fail("err.badstate", "a secret named twice")
		}
		seen[n] = true
		if held != nil && held.Secrets[n] != "" {
			next.Secrets[n] = held.Secrets[n]
		} else {
			next.Secrets[n] = strings.Repeat("0", 64) // typed below, once the state is known to be valid
			typed = append(typed, n)
		}
	}
	again, err := a.lackingValues(ctx, s, c, next.Secrets, typed)
	if err != nil {
		return err
	}
	typed = append(typed, again...)
	raw, err := verify.Marshal(next)
	if err != nil {
		return err
	}
	parsed, err := verify.ParseState(raw)
	if err != nil {
		return a.fail("err.badstate", err.Error())
	}
	if err := ch.PeopleApart(parsed); err != nil {
		return a.fail("err.badstate", err.Error())
	}
	if err := verify.CheckActivityAfter(held, parsed); err != nil {
		return a.fail("err.badstate", err.Error())
	}
	if len(raw) > verify.MaxSize[verify.TypeState] {
		return a.fail("err.badstate", "too large")
	}

	a.say("state.next", serial, ch.Current().Sequence, show.Visible(h.Name), verify.Fingerprint(ch.Company))
	if !a.showNext(ctx, s, c, h, b, &next) {
		return a.fail("err.unshown")
	}
	if err := a.checkVersions(ctx, held, &next); err != nil {
		return err
	}

	// A new computer is added only with its fingerprint typed (the first 128 bits of its id, the hash of its key), as
	// its installer showed it: the server can't swap two waiting computers, nor name a key of its own whose id
	// merely starts alike (8 characters are 32 bits, which a server can match by trying keys).
	known := map[string]bool{}
	if held != nil {
		for _, co := range held.Computers {
			known[co.ID] = true
		}
	}
	for _, co := range next.Computers {
		if known[co.ID] {
			continue
		}
		got, err := a.ask("state.typeid", show.Visible(co.Name))
		if err != nil {
			return err
		}
		id, _ := hex.DecodeString(co.ID) // checked: the SHA-256 of the computer's key, in hex (verify.ParseState)
		if len(id) != 32 || !verify.MatchesFingerprint([32]byte(id), got) {
			return a.fail("err.idmismatch", show.Visible(co.Name))
		}
	}
	// A person's new key is taken only with its fingerprint typed, as the person's own wmanager-sign shows it: the
	// server can't give a person a key of its own (whose jobs would run as SYSTEM on that person's computers).
	had := keysOf(held)
	for _, p := range next.People {
		for _, k := range p.Keys {
			if had[p.Name][k.ID] {
				continue
			}
			got, err := a.ask("state.typekey", show.Visible(p.Name))
			if err != nil {
				return err
			}
			id, _ := hex.DecodeString(k.ID) // checked: the SHA-256 of the key's COSE form (verify.ParseState)
			if len(id) != 32 || !verify.MatchesFingerprint([32]byte(id), got) {
				return a.fail("err.keymismatch", show.Visible(p.Name))
			}
		}
	}
	// New secrets' values, typed twice, each with a salt of its own.
	var secrets []api.Secret
	for _, n := range typed {
		v, err := a.ReadSecret(a.t("state.secretvalue", show.Visible(n)))
		if err != nil {
			return err
		}
		again, err := a.ReadSecret(a.t("state.secretagain"))
		if err != nil {
			return err
		}
		if v == "" || v != again {
			return a.fail("err.secretmismatch", show.Visible(n))
		}
		salt := make([]byte, verify.SecretSaltSize)
		rand.Read(salt)
		next.Secrets[n] = verify.SecretHash(ch.CompanyID(), n, salt, []byte(v))
		secrets = append(secrets, api.Secret{Name: n, Salt: salt, Value: []byte(v)})
	}
	if raw, err = verify.Marshal(next); err != nil {
		return err
	}
	if ok, err := a.confirm("sign.confirm"); err != nil || !ok {
		if err == nil {
			a.say("sign.cancelled")
		}
		return err
	}
	signed, err := a.signAsAdmin(s, ch, raw)
	if err != nil {
		return err
	}
	return a.submitState(ctx, s, c, h, ch, b, signed, d.ID, secrets)
}

// submitState keeps a state signed here as the base of the next one, before the server has it (the server may
// keep it and answer otherwise), then gives it to the server.
func (a *App) submitState(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain, b *base,
	signed verify.Signed, draft string, secrets []api.Secret) error {
	st, err := ch.VerifyState(signed, verify.Position{Admins: ch.Current().Sequence, Serial: b.known})
	if err != nil {
		return err
	}
	h.Mine = &signed
	if err := a.Home.SetCompany(h, ch); err != nil {
		return err
	}
	if _, err := s.client.SubmitState(ctx, c.ID, signed, draft, secrets); err != nil {
		if st := api.Status(err); st >= 400 && st < 500 && st != http.StatusUnauthorized {
			return a.fail("err.nottaken", err.Error())
		}
		return a.apiErr(s, err)
	}
	h.State = &signed
	if err := a.Home.SetCompany(h, ch); err != nil {
		return err
	}
	a.say("state.signed", st.Serial, st.Admins, show.Visible(h.Name))
	return nil
}

// showNext shows what the next state changes from the base, and from each other state some computers may have; it
// is false when something couldn't be shown.
func (a *App) showNext(ctx context.Context, s *session, c api.Company, h *home.Company, b *base, next *verify.State) bool {
	from := b.st
	if b.foreign {
		// What it changes from a removed key's state says nothing of what an administrator signed: all of it
		a.say("state.foreignbase", b.st.Serial, show.Visible(b.foreignBy))
		from = nil
	}
	// A person's key is shown by its fingerprint only when the state held gives it to them: one it doesn't is typed
	// to be signed, read from the person, not copied from a screen, whichever state the next is shown against
	known := keysOf(from)
	lines, shown := a.describeState(ctx, s, c, h, from, next, true, known)
	for _, l := range lines {
		a.say("line", l)
	}
	for _, o := range b.others {
		a.say("state.alsofrom", o.why)
		lines, ok := a.describeState(ctx, s, c, h, o.st, next, true, known)
		for _, l := range lines {
			a.say("line", l)
		}
		shown = shown && ok
	}
	return shown
}

// lackingValues is the secrets of the next state, besides those typed already, whose values the server lacks (a
// state signed here may never have reached it): each is typed again, so the state isn't refused for it. The hash
// is marked to be typed, which shows it as a new value.
func (a *App) lackingValues(ctx context.Context, s *session, c api.Company, secrets map[string]string, typed []string) ([]string, error) {
	if len(secrets) == len(typed) {
		return nil, nil
	}
	has, err := s.client.SecretHashes(ctx, c.ID)
	if err != nil {
		return nil, a.apiErr(s, err)
	}
	there := map[string]bool{}
	for _, sh := range has {
		there[sh.Name+"\x00"+sh.Hash] = true
	}
	var again []string
	for _, n := range slices.Sorted(maps.Keys(secrets)) {
		if slices.Contains(typed, n) || there[n+"\x00"+secrets[n]] {
			continue
		}
		a.say("state.lacking", show.Visible(n))
		secrets[n] = strings.Repeat("0", 64)
		again = append(again, n)
	}
	return again, nil
}
