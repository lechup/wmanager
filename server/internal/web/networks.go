package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	nets "github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/work"
	"github.com/lechup/wmanager/verify"
)

// The company's networks in the panel (v1.4, docs/v1.4.md "The common base: the company's networks"): those its
// computers report, each subnet behind a router's MAC address; an administrator names one and gives it a site, the only
// way it becomes the company's. Seen by the administrators, and by a person with "data" over a computer of its site
// (one without a site: a computer seen in it), who sees the computers of theirs only.

// NetworksPage is the company's networks a person may see.
type NetworksPage struct {
	Company  accounts.Company
	Networks []nets.Network
	IsAdmin  bool
	// Signed and Next are, for an administrator, the networks of the newest signed state and of the next one, by id;
	// Unreadable, that the server can't read the states now
	Signed, Next map[string]bool
	Unreadable   bool
}

// NetworkPage is one network.
type NetworkPage struct {
	Company accounts.Company
	Network nets.Network
	Sites   []records.Site // for an administrator's form
	IsAdmin bool
	Saved   bool
	Flash   *Flash
	// Name and Site are the form's: the network's, or what an administrator gave that was refused
	Name, Site string
	// For an administrator (v1.4, part 2d): the network in the newest signed state and in the next one (nil: not
	// there), the work the form offers (the next state's, or what was just refused), the next state (its secrets, its
	// computers that don't take networks yet), whether its draft names it as the server does now, and whether the server
	// can't read the states now
	Signed, Drafted, Form *verify.Network
	Next                  statements.Next
	Stale, Unreadable     bool
	// In are the computers polling now whose last poll told they were in it that the person may see (v1.4, part 2e),
	// InHidden how many more there are
	In       []nets.In
	InHidden int
	// The network's discovery being done, its last one done, and one nobody did since (nil: none; v1.4, part 16b); for
	// an administrator, whether they may ask for one now (the newest signed state has the network with discovery on,
	// none waiting, none asked within work.AskEvery: else from AskAt), and whether one was just asked
	Current, Last, Missed *work.Discovery
	MayAsk, Asked         bool
	AskAt                 time.Time
	// The network's devices the person may see (v1.4, part 16c-2), by the filter picked ("" all), the filters' links,
	// the random addresses' days as bars; an administrator's mark of a device just saved, or refused (the device's MAC
	// address and what they gave, shown in its form again)
	Devices                      nets.Devices
	Filter                       string
	Filters                      []DeviceFilter
	Bars                         []RandomBar
	Marked                       bool
	MarkMAC, MarkName, MarkNotes string
	// The network's watched devices (v1.4, part 38a-2), the found ones' ids by MAC address, the company's period of
	// checks in days; an administrator's watch just saved, or refused (what they gave: a device's MAC address, or an
	// address, and its name)
	Watched                        []nets.Watched
	WatchedMACs                    map[string]string
	CheckDays                      int
	Watching                       bool
	WatchMAC, WatchAddr, WatchName string
	// The network's internet link (v1.4, part 38c-2): its last measurements, its last day's hours as bars, the
	// addresses it was seen from
	Link     nets.LinkDetail
	LinkBars []CheckBar
}

// LinkChartWidth is the link's chart's width, its hours' bars side by side.
func (p NetworkPage) LinkChartWidth() int { return len(p.LinkBars) * LinkBarStep }

// LinkBarStep is how far apart the link's hours' bars are drawn (8 wide).
const LinkBarStep = 10

// linkBars draws the link's hours as bars of CheckChartHeight, LinkBarStep apart: the pings answered from the bottom,
// those lost above (an hour without measurements: none).
func linkBars(hours []nets.LinkHour) []CheckBar {
	var out []CheckBar
	for i, h := range hours {
		b := CheckBar{X: i * LinkBarStep, Title: h.At.Format("2006-01-02 15:04") + " UTC: " + strconv.Itoa(h.Answered) + "/" +
			strconv.Itoa(h.Sent)}
		if h.RTT >= 0 {
			b.Title += ", " + strconv.Itoa(h.RTT) + " ms"
		}
		if h.Sent > 0 {
			b.UpH = h.Answered * CheckChartHeight / h.Sent
			b.UpY = CheckChartHeight - b.UpH
			b.DownH = CheckChartHeight - b.UpH
		}
		out = append(out, b)
	}
	return out
}

// DeviceFilter is a link of the devices' filters: its value ("" all), its text's key, and how many devices it shows.
type DeviceFilter struct {
	Key, Label string
	N          int
}

// ChartWidth is the random addresses' chart's width, its days' bars side by side.
func (p NetworkPage) ChartWidth() int { return len(p.Bars) * RandomBarStep }

// RandomBar is a day's bar of the random addresses' counts: where it is drawn, and its tooltip.
type RandomBar struct {
	X, Y, H int
	Title   string
}

// randomBars draws the days' counts as bars of RandomChartHeight at most, RandomBarStep apart.
func randomBars(days []nets.Day, most int) []RandomBar {
	var out []RandomBar
	for i, d := range days {
		h := 0
		if most > 0 && d.Random > 0 {
			h = max(1, d.Random*RandomChartHeight/most)
		}
		out = append(out, RandomBar{X: i * RandomBarStep, Y: RandomChartHeight - h, H: h,
			Title: d.Day.Format(time.DateOnly) + ": " + strconv.Itoa(d.Random)})
	}
	return out
}

// The random addresses' chart.
const (
	RandomChartHeight = 60
	RandomBarStep     = 5
)

func (s *Server) memberCompany(w http.ResponseWriter, r *http.Request, ses auth.Session) (accounts.Company, bool) {
	c, ok, err := s.companyOf(r, ses)
	switch {
	case err != nil:
		s.internal(w, r, err)
	case !ok:
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	default:
		return c, true
	}
	return c, false
}

func (s *Server) networksPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.memberCompany(w, r, ses)
	if !ok {
		return
	}
	may, err := s.recordsMay(r, ses, c) // nil for an administrator
	if err != nil {
		s.internal(w, r, err)
		return
	}
	list, err := nets.List(r.Context(), s.Store, ses.AccountID, c.ID, may)
	if err != nil {
		s.networkRefusal(w, r, err)
		return
	}
	p := NetworksPage{Company: c, Networks: list, IsAdmin: c.Role == "admin"}
	if p.IsAdmin {
		signed, next, unreadable, err := s.stateNetworks(r, ses, c)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		p.Signed, p.Next, p.Unreadable = map[string]bool{}, map[string]bool{}, unreadable
		for _, n := range signed {
			p.Signed[n.ID] = true
		}
		for _, n := range next.Draft.Networks {
			p.Next[n.ID] = true
		}
	}
	s.render(w, r, http.StatusOK, "networks", &ses, Page{Data: p})
}

// stateNetworks is the networks of the company's newest signed state (none: no state yet), and its next state, for
// one of its administrators; unreadable: the server can't read them now (a newer format), the state's page says why.
func (s *Server) stateNetworks(r *http.Request, ses auth.Session, c accounts.Company) (_ []verify.Network, _ statements.Next,
	unreadable bool, _ error) {
	n, err := statements.NextState(r.Context(), s.Store, ses.AccountID, c.ID, s.draftDefaults())
	if errors.Is(err, statements.ErrUnreadable) {
		return nil, statements.Next{}, true, nil
	}
	if err != nil {
		return nil, n, false, err
	}
	signed, err := statements.NewestState(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil || signed == nil {
		return nil, n, false, err
	}
	st, err := verify.ParseState(signed.Statement)
	if err != nil {
		return nil, statements.Next{}, true, nil
	}
	return st.Networks, n, false, nil
}

// networkWork is a network as the server names it now, with the work an administrator's form turns on.
func networkWork(n nets.Network, form url.Values) verify.Network {
	in := verify.Network{ID: n.ID, Name: n.Name, Site: n.SiteName, Subnet: n.Subnet, GatewayMAC: n.GatewayMAC,
		Discovery: form.Get("discovery") == "1", Monitoring: form.Get("monitoring") == "1", Wake: form.Get("wake") == "1",
		SNMP: slices.Compact(slices.Sorted(slices.Values(form["snmp"])))}
	if in.SNMP == nil {
		in.SNMP = []string{}
	}
	return in
}

func (s *Server) networkPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showNetwork(w, r, ses, nil)
}

func (s *Server) showNetwork(w http.ResponseWriter, r *http.Request, ses auth.Session, f *Flash) {
	c, ok := s.memberCompany(w, r, ses)
	if !ok {
		return
	}
	may, err := s.recordsMay(r, ses, c) // nil for an administrator
	if err != nil {
		s.internal(w, r, err)
		return
	}
	n, err := nets.Of(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("network"), may)
	if err != nil {
		s.networkRefusal(w, r, err)
		return
	}
	p := NetworkPage{Company: c, Network: n, IsAdmin: c.Role == "admin", Flash: f,
		Saved: r.URL.Query().Get("saved") == "1" && f == nil, Name: n.Name, Site: n.SiteID}
	p.In, p.InHidden = n.InNow(s.Auth.Now())
	if n.SiteID != "" {
		if p.Current, p.Last, p.Missed, p.AskAt, err = work.Discoveries(r.Context(), s.Store, ses.AccountID, c.ID, n.ID, may, s.Auth.Now()); err != nil {
			s.internal(w, r, err)
			return
		}
		p.Asked = r.URL.Query().Get("asked") == "1" && f == nil
		p.Filter = r.URL.Query().Get("devices")
		if f != nil && r.PostForm.Has("mac") {
			p.Filter = r.PostForm.Get("devices")
			p.MarkMAC, p.MarkName, p.MarkNotes = r.PostForm.Get("mac"), r.PostForm.Get("device_name"), r.PostForm.Get("device_notes")
		}
		if !slices.Contains([]string{"", nets.FilterComputers, nets.FilterKnown, nets.FilterUnknown}, p.Filter) {
			p.Filter = ""
		}
		// The random addresses' days the company's period of devices keeps, RandomDays at most
		var days int
		if err := s.Store.Tx(r.Context(), store.Who{Account: ses.AccountID}, func(tx pgx.Tx) (err error) {
			days, err = retention.Days(r.Context(), tx, c.ID, retention.Devices)
			return err
		}); err != nil {
			s.internal(w, r, err)
			return
		}
		if p.Devices, err = nets.ListDevices(r.Context(), s.Store, ses.AccountID, c.ID, n.ID, p.Filter, may, days, s.Auth.Now()); err != nil {
			s.networkRefusal(w, r, err)
			return
		}
		p.Filters = []DeviceFilter{{"", "networks.fall", p.Devices.All}, {nets.FilterComputers, "networks.fcomputers", p.Devices.Computers},
			{nets.FilterKnown, "networks.fknown", p.Devices.Known}, {nets.FilterUnknown, "networks.funknown", p.Devices.Unknown}}
		p.Bars = randomBars(p.Devices.Random, p.Devices.MaxRandom)
		p.Marked = r.URL.Query().Get("marked") == "1" && f == nil
		// The watched devices (part 38a-2)
		if p.Watched, err = nets.ListWatched(r.Context(), s.Store, ses.AccountID, c.ID, n.ID, may); err != nil {
			s.networkRefusal(w, r, err)
			return
		}
		p.WatchedMACs = map[string]string{}
		for _, x := range p.Watched {
			if x.MAC != "" {
				p.WatchedMACs[x.MAC] = x.ID
			}
		}
		if err := s.Store.Tx(r.Context(), store.Who{Account: ses.AccountID}, func(tx pgx.Tx) (err error) {
			p.CheckDays, err = retention.Days(r.Context(), tx, c.ID, retention.Checks)
			return err
		}); err != nil {
			s.internal(w, r, err)
			return
		}
		p.Watching = r.URL.Query().Get("watching") == "1" && f == nil
		// Its internet link (part 38c-2)
		if p.Link, err = nets.LinkOf(r.Context(), s.Store, ses.AccountID, c.ID, n.ID, may, s.Auth.Now()); err != nil {
			s.networkRefusal(w, r, err)
			return
		}
		p.LinkBars = linkBars(p.Link.Hours)
		if f != nil && r.PostForm.Has("watch_name") {
			p.WatchMAC, p.WatchAddr, p.WatchName = r.PostForm.Get("watch_mac"), r.PostForm.Get("watch_address"), r.PostForm.Get("watch_name")
		}
	}
	if f != nil && r.PostForm.Has("name") {
		p.Name, p.Site = r.PostForm.Get("name"), r.PostForm.Get("site")
	}
	if p.IsAdmin {
		if p.Sites, err = records.Sites(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
			s.internal(w, r, err)
			return
		}
		signed, next, unreadable, err := s.stateNetworks(r, ses, c)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		p.Next, p.Unreadable = next, unreadable
		if i := slices.IndexFunc(signed, func(x verify.Network) bool { return x.ID == n.ID }); i >= 0 {
			p.Signed = &signed[i]
		}
		if i := slices.IndexFunc(next.Draft.Networks, func(x verify.Network) bool { return x.ID == n.ID }); i >= 0 {
			p.Drafted = &next.Draft.Networks[i]
			p.Stale = p.Drafted.Name != n.Name || p.Drafted.Site != n.SiteName || p.Drafted.Subnet != n.Subnet ||
				p.Drafted.GatewayMAC != n.GatewayMAC
		}
		p.Form = p.Drafted
		p.MayAsk = p.Signed != nil && p.Signed.Discovery && n.SiteID != "" && p.Current == nil && !s.Auth.Now().Before(p.AskAt)
		if f != nil && r.PostForm.Has("seen") && r.PostForm.Get("remove") != "1" { // the work refused, as it was chosen
			in := networkWork(n, r.PostForm)
			p.Form = &in
		}
	}
	s.render(w, r, f.status(), "network", &ses, Page{Data: p})
}

func (s *Server) saveNetwork(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	id := strings.ToLower(r.PathValue("network"))
	if strings.TrimSpace(r.PostForm.Get("site")) == "" { // the next state's network keeps a site: the poll finds it by it
		next, err := statements.NextState(r.Context(), s.Store, ses.AccountID, c.ID, s.draftDefaults())
		if err != nil && !errors.Is(err, statements.ErrUnreadable) {
			s.internal(w, r, err)
			return
		}
		if slices.ContainsFunc(next.Draft.Networks, func(x verify.Network) bool { return x.ID == id }) {
			s.showNetwork(w, r, ses, &Flash{Key: "networks.siteinstate", Status: http.StatusConflict})
			return
		}
	}
	err := nets.Set(r.Context(), s.Store, ses.AccountID, c.ID, id, r.PostForm.Get("name"), r.PostForm.Get("site"), s.Auth.Now())
	switch {
	case errors.Is(err, nets.ErrBadName):
		s.showNetwork(w, r, ses, &Flash{Key: "networks.badname", Status: http.StatusBadRequest})
	case errors.Is(err, nets.ErrNoSite):
		s.showNetwork(w, r, ses, &Flash{Key: "networks.badsite", Status: http.StatusBadRequest})
	case err != nil:
		s.networkRefusal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/network/"+id+"?saved=1", http.StatusSeeOther)
	}
}

// stateNetwork puts the network into the next state, with the work turned on there and SNMP's secrets (v1.4, part
// 2d), as the server names it now (its name, site, subnet and router), or takes it out (remove=1; from=state: from the
// state's page, the network gone from the server or not). Only a network with a site and names the state takes, and
// once every computer of the company takes networks (verify.NetworksLevel): an older agent refuses the state.
func (s *Server) stateNetwork(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	id := strings.ToLower(r.PathValue("network"))
	show := func(f *Flash) { s.showNetwork(w, r, ses, f) }
	if r.PostForm.Get("remove") == "1" {
		back := "/network/" + id + "?saved=1"
		if r.PostForm.Get("from") == "state" {
			back, show = "/state", func(f *Flash) { s.showState(w, r, ses, StatePage{Error: f.Key, ErrorText: f.Text}) }
		}
		s.editNext(w, r, ses, back, show, func(d *verify.StateDraft) error { return statements.RemoveNetwork(d, id) })
		return
	}
	n, err := nets.Of(r.Context(), s.Store, ses.AccountID, c.ID, id, nil)
	if err != nil {
		s.networkRefusal(w, r, err)
		return
	}
	if n.SiteID == "" {
		show(&Flash{Key: "networks.signsite", Status: http.StatusConflict})
		return
	}
	if !nets.ValidName(n.Name) || verify.CheckName("site", n.SiteName) != nil { // named before v1.4
		show(&Flash{Key: "networks.renamefirst", Status: http.StatusBadRequest})
		return
	}
	in := networkWork(n, r.PostForm)
	next, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	if next.OldNetworks > 0 {
		show(&Flash{Key: "networks.old", Args: []any{next.OldNetworks, next.Computers}, Status: http.StatusConflict})
		return
	}
	s.editNext(w, r, ses, "/network/"+n.ID+"?saved=1", show, func(d *verify.StateDraft) error {
		return statements.SetNetwork(d, in)
	})
}

// discoverNetwork asks for a discovery of a signed network now, for an administrator (v1.4, part 16b): the computers'
// polls woken, one of the network's picked.
func (s *Server) discoverNetwork(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	id := strings.ToLower(r.PathValue("network"))
	_, err := work.Ask(r.Context(), s.Store, ses.AccountID, c.ID, id, s.Auth.Now())
	switch {
	case errors.Is(err, work.ErrNotSigned):
		s.showNetwork(w, r, ses, &Flash{Key: "networks.discovernotsigned", Status: http.StatusConflict})
	case errors.Is(err, work.ErrAsked):
		s.showNetwork(w, r, ses, &Flash{Key: "networks.discoverasked", Status: http.StatusConflict})
	case err != nil:
		s.networkRefusal(w, r, err)
	default:
		s.Hub.Notify(c.ID) // the computers' polls: at once
		http.Redirect(w, r, "/c/"+c.ID+"/network/"+id+"?asked=1", http.StatusSeeOther)
	}
}

// markDevice marks a network's device known, with the name and notes an administrator gives it, or takes the mark off
// (forget), v1.4 part 16c-2.
func (s *Server) markDevice(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	id := strings.ToLower(r.PathValue("network"))
	name := strings.TrimSpace(r.PostFormValue("device_name"))
	if r.PostFormValue("forget") == "1" {
		name = ""
	} else if name == "" {
		s.showNetwork(w, r, ses, &Flash{Key: "networks.devicename", Status: http.StatusBadRequest})
		return
	}
	err := nets.MarkDevice(r.Context(), s.Store, ses.AccountID, c.ID, id, r.PostFormValue("mac"), name, r.PostFormValue("device_notes"),
		s.Auth.Now())
	switch {
	case errors.Is(err, nets.ErrDeviceName):
		s.showNetwork(w, r, ses, &Flash{Key: "networks.devicename", Status: http.StatusBadRequest})
	case errors.Is(err, nets.ErrNotes):
		s.showNetwork(w, r, ses, &Flash{Key: "networks.devicenotes", Status: http.StatusBadRequest})
	case errors.Is(err, nets.ErrNoDevice):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		s.networkRefusal(w, r, err)
	default:
		q := "?marked=1"
		if f := r.PostFormValue("devices"); slices.Contains([]string{nets.FilterComputers, nets.FilterKnown, nets.FilterUnknown}, f) {
			q += "&devices=" + f
		}
		http.Redirect(w, r, "/c/"+c.ID+"/network/"+id+q+"#devices", http.StatusSeeOther)
	}
}

// watchDevice watches a device of the network, for an administrator (v1.4, part 38a-2): a found one by its MAC address
// (watch_mac), or one by its address (watch_address), with the name given.
func (s *Server) watchDevice(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	id := strings.ToLower(r.PathValue("network"))
	mac, address := r.PostForm.Get("watch_mac"), r.PostForm.Get("watch_address")
	if mac == "" && strings.TrimSpace(address) == "" {
		s.showNetwork(w, r, ses, &Flash{Key: "networks.watchaddress", Status: http.StatusBadRequest})
		return
	}
	_, err := nets.Watch(r.Context(), s.Store, ses.AccountID, c.ID, id, mac, address, r.PostForm.Get("watch_name"), s.Auth.Now())
	switch {
	case errors.Is(err, nets.ErrDeviceName):
		s.showNetwork(w, r, ses, &Flash{Key: "networks.devicename", Status: http.StatusBadRequest})
	case errors.Is(err, nets.ErrWatchAddress):
		s.showNetwork(w, r, ses, &Flash{Key: "networks.watchaddress", Status: http.StatusBadRequest})
	case errors.Is(err, nets.ErrWatchTaken):
		s.showNetwork(w, r, ses, &Flash{Key: "networks.watchtaken", Status: http.StatusConflict})
	case errors.Is(err, nets.ErrWatchFull):
		s.showNetwork(w, r, ses, &Flash{Key: "networks.watchfull", Text: strconv.Itoa(nets.MaxWatched), Status: http.StatusConflict})
	case errors.Is(err, nets.ErrNoDevice):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		s.networkRefusal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/network/"+id+"?watching=1#watched", http.StatusSeeOther)
	}
}

// WatchedPage is a watched device's page.
type WatchedPage struct {
	Company accounts.Company
	Network nets.Network
	Device  nets.WatchedDetail
	IsAdmin bool
	Flash   *Flash
	// Bars are its checks by the hour, ChartWidth the chart's width
	Bars []CheckBar
	// SNMP is its last read as shown (nil: none); for an administrator, SNMPOptions the network's SNMP secrets the
	// signed state or the next one lists, SNMPSigned those the signed one does (v1.4, part 38b-2)
	SNMP        *SNMPView
	SNMPOptions []string
	SNMPSigned  []string
}

// SNMPView is a watched device's last SNMP read as its page shows it.
type SNMPView struct {
	// Uptime is the time its SNMP agent has run: days, hours, minutes (HasUptime false: not given)
	Uptime     [3]int64
	HasUptime  bool
	Interfaces []agentproto.Interface
	Supplies   []SupplyView
	Volumes    []VolumeView
}

// SupplyView is a printer's supply: its level as a share of its most (Percent, -1: not one), or its level alone
// (Level, when its most isn't told), or SupplySome or SupplyUnknown; Low below the supply alert's 10 %.
type SupplyView struct {
	Name           string
	Percent, Level int
	Some, Unknown  bool
	Low            bool
}

// VolumeView is a disk: its use and size as text, and its share used.
type VolumeView struct {
	Name, Used, Size string
	Percent          int
}

// snmpView is a read as its page shows it.
func snmpView(r *agentproto.SNMPRead) *SNMPView {
	if r == nil {
		return nil
	}
	v := &SNMPView{Interfaces: r.Interfaces, HasUptime: r.Uptime > 0}
	v.Uptime = [3]int64{r.Uptime / 86400, r.Uptime % 86400 / 3600, r.Uptime % 3600 / 60}
	for _, s := range r.Supplies {
		x := SupplyView{Name: s.Name, Percent: -1, Level: -1}
		switch {
		case s.Level >= 0 && s.Max > 0:
			x.Percent = min(s.Level*100/s.Max, 100)
			x.Low = x.Percent < 10
		case s.Level >= 0:
			x.Level = s.Level
		case s.Level == -3:
			x.Some = true
		default:
			x.Unknown = true
		}
		v.Supplies = append(v.Supplies, x)
	}
	for _, d := range r.Volumes {
		x := VolumeView{Name: d.Name, Used: byteText(d.Used), Size: byteText(d.Size)}
		if d.Size > 0 {
			x.Percent = int(min(max(float64(d.Used)*100/float64(d.Size), 0), 100))
		}
		v.Volumes = append(v.Volumes, x)
	}
	return v
}

// byteText is a size in bytes as text: in TB, GB, MB or kB by 1000s, one decimal.
func byteText(n int64) string {
	for _, u := range []struct {
		size float64
		name string
	}{{1e12, "TB"}, {1e9, "GB"}, {1e6, "MB"}, {1e3, "kB"}} {
		if float64(n) >= u.size {
			return strconv.FormatFloat(float64(n)/u.size, 'f', 1, 64) + " " + u.name
		}
	}
	return strconv.FormatInt(n, 10) + " B"
}

// CheckBar is an hour's bar of a watched device's checks: the share up drawn from the bottom, the share not up above
// it, and its tooltip.
type CheckBar struct {
	X, UpY, UpH, DownH int
	Title              string
}

// ChartWidth is the checks' chart's width, its hours' bars side by side.
func (p WatchedPage) ChartWidth() int { return len(p.Bars) * CheckBarStep }

// The checks' chart.
const (
	CheckChartHeight = 60
	CheckBarStep     = 3
)

// checkBars draws the hours' checks as bars of CheckChartHeight, CheckBarStep apart (an hour without checks: none).
func checkBars(hours []nets.Hour) []CheckBar {
	var out []CheckBar
	for i, h := range hours {
		b := CheckBar{X: i * CheckBarStep, Title: h.At.Format("2006-01-02 15:04") + " UTC: " + strconv.Itoa(h.Up) + "/" + strconv.Itoa(h.Checks)}
		if h.Checks > 0 {
			b.UpH = h.Up * CheckChartHeight / h.Checks
			b.UpY = CheckChartHeight - b.UpH
			b.DownH = CheckChartHeight - b.UpH
		}
		out = append(out, b)
	}
	return out
}

func (s *Server) watchedPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showWatched(w, r, ses, nil)
}

// snmpOptions are the network's SNMP secrets for an administrator to pick from: those the signed state or the next
// one lists for it, and those the signed one does.
func (s *Server) snmpOptions(r *http.Request, ses auth.Session, c accounts.Company, networkID string) (options, signed []string,
	_ error) {
	list, next, _, err := s.stateNetworks(r, ses, c)
	if err != nil {
		return nil, nil, err
	}
	if i := slices.IndexFunc(list, func(x verify.Network) bool { return x.ID == networkID }); i >= 0 {
		signed = list[i].SNMP
	}
	options = slices.Clone(signed)
	if i := slices.IndexFunc(next.Draft.Networks, func(x verify.Network) bool { return x.ID == networkID }); i >= 0 {
		options = append(options, next.Draft.Networks[i].SNMP...)
	}
	return slices.Compact(slices.Sorted(slices.Values(options))), signed, nil
}

func (s *Server) showWatched(w http.ResponseWriter, r *http.Request, ses auth.Session, f *Flash) {
	c, ok := s.memberCompany(w, r, ses)
	if !ok {
		return
	}
	may, err := s.recordsMay(r, ses, c) // nil for an administrator
	if err != nil {
		s.internal(w, r, err)
		return
	}
	n, err := nets.Of(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("network"), may)
	if err != nil {
		s.networkRefusal(w, r, err)
		return
	}
	var days int
	if err := s.Store.Tx(r.Context(), store.Who{Account: ses.AccountID}, func(tx pgx.Tx) (err error) {
		days, err = retention.Days(r.Context(), tx, c.ID, retention.Checks)
		return err
	}); err != nil {
		s.internal(w, r, err)
		return
	}
	d, err := nets.WatchedOf(r.Context(), s.Store, ses.AccountID, c.ID, n.ID, r.PathValue("device"), may, days, s.Auth.Now())
	switch {
	case errors.Is(err, nets.ErrNoWatched):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	case err != nil:
		s.networkRefusal(w, r, err)
		return
	}
	p := WatchedPage{Company: c, Network: n, Device: d, IsAdmin: c.Role == "admin", Flash: f, Bars: checkBars(d.Hours),
		SNMP: snmpView(d.SNMPRead)}
	if p.IsAdmin {
		if p.SNMPOptions, p.SNMPSigned, err = s.snmpOptions(r, ses, c, n.ID); err != nil {
			s.internal(w, r, err)
			return
		}
		if d.SNMP != "" && !slices.Contains(p.SNMPOptions, d.SNMP) { // listed no more: still shown, to keep or take away
			p.SNMPOptions = slices.Sorted(slices.Values(append(p.SNMPOptions, d.SNMP)))
		}
	}
	s.render(w, r, f.status(), "watched", &ses, Page{Data: p})
}

// setSNMP picks a watched device's SNMP secret, for an administrator: one of those the network's signed state or next
// one lists, the one it has, or none.
func (s *Server) setSNMP(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil { // the CSRF check reads the form only when its token isn't in the header
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	id, device := strings.ToLower(r.PathValue("network")), strings.ToLower(r.PathValue("device"))
	secret := r.PostForm.Get("snmp")
	if secret != "" {
		options, _, err := s.snmpOptions(r, ses, c, id)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if !slices.Contains(options, secret) {
			list, err := nets.ListWatched(r.Context(), s.Store, ses.AccountID, c.ID, id, nil)
			if err != nil && !errors.Is(err, nets.ErrNotFound) {
				s.networkRefusal(w, r, err)
				return
			}
			if slices.ContainsFunc(list, func(x nets.Watched) bool { return x.ID == device && x.SNMP == secret }) {
				options = append(options, secret)
			}
		}
		if !slices.Contains(options, secret) {
			s.showWatched(w, r, ses, &Flash{Key: "watched.snmpbad", Status: http.StatusBadRequest})
			return
		}
	}
	err := nets.SetSNMP(r.Context(), s.Store, ses.AccountID, c.ID, id, device, secret)
	switch {
	case errors.Is(err, nets.ErrNoWatched):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case errors.Is(err, nets.ErrSNMPSecret):
		s.showWatched(w, r, ses, &Flash{Key: "watched.snmpbad", Status: http.StatusBadRequest})
	case err != nil:
		s.networkRefusal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/network/"+id+"/watched/"+device+"#snmp", http.StatusSeeOther)
	}
}

// unwatchDevice stops watching a device, for an administrator: its checks deleted with it.
func (s *Server) unwatchDevice(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	id := strings.ToLower(r.PathValue("network"))
	err := nets.Unwatch(r.Context(), s.Store, ses.AccountID, c.ID, id, r.PathValue("device"))
	switch {
	case errors.Is(err, nets.ErrNoWatched):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		s.networkRefusal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/network/"+id+"?watching=1#watched", http.StatusSeeOther)
	}
}

func (s *Server) networkRefusal(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, nets.ErrNotAdmin), errors.Is(err, nets.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, nets.ErrNotFound):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	default:
		s.internal(w, r, err)
	}
}

// Hidden is how many computers seen in the network the person doesn't see.
func (p NetworkPage) Hidden() int { return p.Network.Computers - len(p.Network.Seen) }
