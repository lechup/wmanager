package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json/v2"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	nets "github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/zipaes"
)

var (
	archiveRe  = regexp.MustCompile(`href="data:application/zip;base64,([A-Za-z0-9+/=&#;]+)" download="(wmanager-recovery-keys-[0-9-]+\.zip)"`)
	passwordRe = regexp.MustCompile(`<p class="recovery-key"><code>([A-Z2-7]{26})</code></p>`)
)

// A company's export while its removal is announced (v1.3, requirement 26c): refused before and after, and to a
// person; its data as one ZIP (the audit log, the inventories, the records), written to the audit log; its recovery
// keys in an AES-256 ZIP whose password the page shows once, each key counted as shown.
func TestExportPanel(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme := owner.idOf("Acme")
	admin := e.person(owner, "admin@example.com", acme, "admin")
	person := e.person(owner, "person@example.com", acme, "person")
	owner.get("/admin")
	adminID := owner.idOf("admin@example.com")
	// Pages of 2 computers, of 1 change and of 1 audit entry: three computers, two changes and the audit log read in pages
	exportComputers, exportChanges, exportAudit = 2, 1, 1
	t.Cleanup(func() { exportComputers, exportChanges, exportAudit = 100, 5000, 1000 })
	owner.post("/admin/company", url.Values{"name": {"Globex"}})
	globex := owner.idOf("Globex")
	pc, pc2, pc3, other := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	const key, otherKey = "{52809F70-08C8-47BA-8FAC-8F2AA578A221}", "{EFE69284-D802-4BEB-8E6D-ECB8D08485BE}"
	const pw = "000000-111111-222222-333333-444444-555555-666666-000011"
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $5, '\x00', 'OFFICE-01'),
		                           ($2, $5, '\x00', 'OFFICE-02'), ($3, $5, '\x00', 'OFFICE-03'), ($4, $6, '\x00', 'GLOBEX-01')`,
			pc, pc2, pc3, other, acme, globex); err != nil {
			return err
		}
		// As the payload reports it: the programs, accounts and the like by name, lists of objects
		if _, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		                           VALUES ($1, $2, now(), now(), $3, '{}', '{}'), ($4, $2, now(), now(), '{"system": {"edition": "Home"}}', '{}', '{}')`,
			pc, acme, `{"system": {"edition": "Professional", "build": 26100}, "admins": ["Admin", "IT"],
			  "programs": {"7-Zip 24.08 (x64)": {"version": "24.08", "publisher": "Igor Pavlov"}},
			  "user_programs": {"C:\\Users\\anna": {"Zoom": {"version": "6.2"}}}, "local_accounts": {"anowak": {"enabled": true}},
			  "defender": {"realtime": true, "antivirus": {"Windows Defender": {"on": true}}}, "physical_disks": {"Samsung SSD 980 PRO 1TB (0)": {"health": "Healthy"}},
			  "updates": {"reboot_pending": false}, "hotfixes": [{"kb": "KB5046617"}],
			  "bitlocker": {"C:": {"protection": "on", "protectors": {"`+key+`": "recovery password"}}}}`, pc3); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO inventory_changes (computer_id, company_id, at, path, kind, old, new)
		                        VALUES ($1, $2, now(), '{system,build}', 'changed', '22631', '26100'),
		                               ($1, $2, now(), '{programs,7-Zip 24.08 (x64)}', 'added', NULL, '{"version": "24.08"}')`, pc, acme); err != nil {
			return err
		}
		// A network both companies' computers were seen in (each its own)
		for _, n := range []struct{ company, pc string }{{acme, pc}, {globex, other}} {
			if err := nets.Note(ctx, tx, n.company, n.pc, map[string]any{"adapters": map[string]any{"00:16:3e:77:01:01": map[string]any{
				"kind": "wifi", "ipv4": []any{"192.168.10.20/24"}, "gateway": "192.168.10.1", "gateway_mac": "00:16:3e:77:00:01", "ssid": "Biuro"}}},
				nil, e.clock.now()); err != nil {
				return err
			}
		}
		// Acme's network's devices (v1.4, part 16c-2): one a discovery found, the other known
		var network string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM networks WHERE company_id = $1`, acme).Scan(&network); err != nil {
			return err
		}
		if err := nets.Found(ctx, tx, acme, network, agentproto.Discovery{Random: 2, Devices: []agentproto.Found{
			{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.7"}, Ports: []int{9100}, Maker: "Brother",
				Names: []agentproto.FoundName{{Source: agentproto.NameNetBIOS, Name: "PRN"}}},
			{MAC: "00:50:c2:f7:10:00", IPv4: []string{"192.168.10.9"}, Ports: []int{}, Names: []agentproto.FoundName{}}}}, e.clock.now()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE network_devices SET known_name = 'Reception printer', known_notes = 'Toner: cupboard'
		                           WHERE mac = '00:80:77:12:34:56'`); err != nil {
			return err
		}
		// Its watched printer (part 38a-2), checked twice: up, then another device with a random MAC address there; read
		// over SNMP (part 38b-2), its newest try failed
		var printer string
		if err := tx.QueryRow(ctx, `INSERT INTO watched_devices (network_id, company_id, name, address, mac, added_at, snmp, snmp_at,
		                                                         snmp_error, snmp_read, snmp_read_at)
		                            VALUES ($1, $2, 'Printer', '192.168.10.7', '00:80:77:12:34:56', $3, 'SnmpPrinters', $3, 'no_answer',
		                                    '{"uptime_s": 60, "supplies": [{"name": "Black Toner", "level": 7, "max": 100}]}', $3)
		                            RETURNING id`,
			network, acme, e.clock.now()).Scan(&printer); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_checks (device_id, company_id, at, computer_id, answered, rtt, mac, random, up)
		                           VALUES ($1, $2, $3, $4, true, 2, '00:80:77:12:34:56', false, true),
		                                  ($1, $2, $3::timestamptz + interval '5 minutes', NULL, false, NULL, NULL, true, false)`,
			printer, acme, e.clock.now(), pc); err != nil {
			return err
		}
		// Its link measured twice (part 38c-2): the hop answering, then nothing but the request; seen from an address
		if err := nets.Linked(ctx, tx, acme, network, pc, agentproto.Link{Target: agentproto.LinkTargetServer, Hop: "62.179.1.1",
			Sent: 10, Answered: 10, RTT: 9, RTTMax: 14, DNS: agentproto.LinkOK, DNSTime: 3, Request: agentproto.LinkOK, RequestMs: 70},
			e.clock.now()); err != nil {
			return err
		}
		if err := nets.Linked(ctx, tx, acme, network, pc, agentproto.Link{Target: agentproto.LinkTargetPublic, Sent: 10,
			DNS: agentproto.LinkNone, Request: agentproto.LinkFailed}, e.clock.now().Add(5*time.Minute)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE computers SET networks_now = jsonb_build_array(jsonb_build_object('id', $2::text, 'cable', true))
		                           WHERE id = $1`, pc, network); err != nil {
			return err
		}
		if err := nets.SeenAt(ctx, tx, acme, network, pc, "203.0.113.9", e.clock.now()); err != nil {
			return err
		}
		// An outage its computer told, judged (part 38c-2b)
		_, err := tx.Exec(ctx, `INSERT INTO network_outages (network_id, company_id, computer_id, began, ended, back, fails, received_at, verdict,
		                        judged_at) VALUES ($1, $2, $3, $4, $5, $5, 7, $5, 'down', $5)`, network, acme, pc, e.clock.now().Add(-time.Hour),
			e.clock.now().Add(-40*time.Minute))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []struct{ pc, company, protector string }{{pc, acme, key}, {other, globex, otherKey}} {
		if _, err := inventory.TakeBitLockerKeys(ctx, e.panel.Store, computers.Computer{ID: k.pc, Company: k.company},
			[]agentproto.BitLockerKey{{Drive: "C:", Protector: k.protector, Password: pw}}, nil, e.clock.now(), e.clock.now()); err != nil {
			t.Fatal(err)
		}
	}
	site, err := records.SaveSite(ctx, e.panel.Store, adminID, acme, records.Site{Name: "HQ", Notes: "first floor"})
	if err != nil {
		t.Fatal(err)
	}
	anna, err := records.SaveEmployee(ctx, e.panel.Store, adminID, acme, records.Employee{Name: "Anna Nowak", Email: "anna@example.com",
		Account: "anowak", SiteID: site}, nil, e.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := records.Save(ctx, e.panel.Store, adminID, acme, records.Record{ComputerID: pc, EmployeeID: anna, SiteID: site,
		AssetTag: "=HYPERLINK(1)"}, e.clock.now()); err != nil {
		t.Fatal(err)
	}
	// Its own BIOS password: the current one and a pending one (v1.4, part 33c-3)
	bios1, _ := agentproto.NewBIOSPassword()
	bios2, _ := agentproto.NewBIOSPassword()
	bios1.Taken = e.clock.now().UTC().Truncate(time.Second)
	for _, in := range []agentproto.BIOSPasswordSend{{Pending: &bios1}, {Current: &bios1}, {Pending: &bios2}} {
		if _, err := records.TakeBIOSPassword(ctx, e.panel.Store, acme, pc, in, e.clock.now()); err != nil {
			t.Fatal(err)
		}
	}

	// Not announced: no export
	page := "/c/" + acme + "/export"
	if code, _ := admin.get(page); code != http.StatusConflict {
		t.Fatalf("the page before the announcement: %d", code)
	}
	for _, path := range []string{page + ".zip", page + "/keys"} {
		admin.get("/c/" + acme)
		if code, _ := admin.post(path, nil); code != http.StatusConflict {
			t.Fatalf("%s before the announcement: %d", path, code)
		}
	}
	owner.get("/admin")
	owner.post("/admin/company/removal", url.Values{"company": {acme}, "close_on": {e.clock.now().UTC().AddDate(0, 0, 10).Format("2006-01-02")}})
	if code, _ := person.get(page); code != http.StatusForbidden {
		t.Fatalf("a person's export: %d", code)
	}
	for _, path := range []string{page + ".zip", page + "/keys"} {
		person.get("/c/" + acme)
		if code, _ := person.post(path, nil); code != http.StatusForbidden {
			t.Fatalf("a person's %s: %d", path, code)
		}
	}

	// The data
	admin.get("/c/" + acme)
	if !strings.Contains(admin.last, `href="/c/`+acme+`/export"`) {
		t.Fatalf("no export link: %.4000s", admin.last)
	}
	if code, _ := admin.get(page); code != http.StatusOK || !strings.Contains(admin.last, "The server holds the recovery keys of the company&#39;s computers: 1.") ||
		!strings.Contains(admin.last, "the BIOS passwords of the company&#39;s equipment (records: 1)") {
		t.Fatalf("the export's page: %d %.4000s", code, admin.last)
	}
	code, body := admin.post(page+".zip", nil)
	if code != http.StatusOK {
		t.Fatalf("the ZIP: %d %.2000s", code, body)
	}
	z, err := zip.NewReader(strings.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	var names []string
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		files[f.Name] = string(b)
		names = append(names, f.Name)
	}
	if strings.Join(names, " ") != "audit.jsonl records.csv employees.csv sites.csv records.json employees.json sites.json networks.json inventory.json inventory.csv inventory-changes.jsonl device-checks.jsonl link-checks.jsonl link-outages.jsonl" {
		t.Fatalf("the files: %v", names)
	}
	// The audit log as its own export has it, the export's entry in it; written as it is read, the same bytes as
	// the chain read whole and exported
	if !strings.Contains(files["audit.jsonl"], `"action":"company.removal_announced"`) ||
		!strings.Contains(files["audit.jsonl"], `"actor":"account:`+adminID+`","action":"company.exported"`) {
		t.Fatalf("audit.jsonl: %.2000s", files["audit.jsonl"])
	}
	chained, anchor, err := audit.ReadUnchecked(ctx, e.panel.Store, store.Who{Account: adminID}, audit.CompanyChain(acme))
	var whole bytes.Buffer
	if err == nil {
		err = audit.ExportJSON(&whole, anchor, chained)
	}
	if err != nil || len(chained) < 2 || chained[len(chained)-1].Entry.Action != "company.exported" || files["audit.jsonl"] != whole.String() {
		t.Fatalf("audit.jsonl (%v):\n%.2000s\nwant\n%.2000s", err, files["audit.jsonl"], whole.String())
	}
	// The inventory: all of it in JSON, its three computers (one without a report) over two pages, not Globex's; a
	// line each in CSV by its paths (the sections by name and a list of objects left out); the changes over two pages
	var inv []struct {
		Computer  string         `json:"computer"`
		Name      string         `json:"name"`
		Inventory map[string]any `json:"inventory"`
	}
	if err := json.Unmarshal([]byte(files["inventory.json"]), &inv); err != nil || len(inv) != 3 || inv[0].Name != "OFFICE-01" ||
		inv[0].Inventory["programs"] == nil || inv[1].Inventory != nil || inv[2].Name != "OFFICE-03" {
		t.Fatalf("inventory.json: %v %s", err, files["inventory.json"])
	}
	table, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(files["inventory.csv"], "\ufeff"))).ReadAll()
	if err != nil || len(table) != 4 {
		t.Fatalf("inventory.csv: %v %s", err, files["inventory.csv"])
	}
	row := map[string]string{}
	for i, h := range table[0] {
		row[h] = table[1][i]
	}
	if row["computer"] != pc || row["name"] != "OFFICE-01" || row["system.edition"] != "Professional" || row["system.build"] != "26100" ||
		row["admins"] != "Admin; IT" || row["bitlocker.C:.protection"] != "on" || row["defender.realtime"] != "true" ||
		row["updates.reboot_pending"] != "false" {
		t.Fatalf("inventory.csv: %v", row)
	}
	for _, h := range table[0] {
		for _, left := range []string{"programs", "user_programs", "local_accounts", "defender.antivirus", "physical_disks",
			"bitlocker.C:.protectors", "hotfixes"} {
			if strings.HasPrefix(h, left) {
				t.Fatalf("%s in the CSV: %v", h, table[0])
			}
		}
	}
	changes := strings.Split(strings.TrimSpace(files["inventory-changes.jsonl"]), "\n")
	if len(changes) != 2 || !strings.Contains(changes[0], `"computer":"`+pc+`"`) || !strings.Contains(changes[1], `"kind":"added"`) {
		t.Fatalf("inventory-changes.jsonl: %s", files["inventory-changes.jsonl"])
	}
	// The records: the CSV the panel imports (a formula quoted), the JSON with the holders
	if !strings.Contains(files["records.csv"], "Asset tag") || !strings.Contains(files["records.csv"], "Anna Nowak") ||
		!strings.Contains(files["records.csv"], "'=HYPERLINK(1)") {
		t.Fatalf("records.csv: %s", files["records.csv"])
	}
	var recs []struct {
		Computer string `json:"computer"`
		Holders  []struct {
			Name string `json:"name"`
		} `json:"holders"`
	}
	if err := json.Unmarshal([]byte(files["records.json"]), &recs); err != nil || len(recs) != 1 || recs[0].Computer != pc ||
		len(recs[0].Holders) != 1 || recs[0].Holders[0].Name != "Anna Nowak" {
		t.Fatalf("records.json: %v %s", err, files["records.json"])
	}
	if !strings.Contains(files["employees.json"], `"account":"anowak"`) || !strings.Contains(files["sites.csv"], "first floor") {
		t.Fatalf("employees, sites: %s %s", files["employees.json"], files["sites.csv"])
	}
	var networks []exportNetwork
	if err := json.Unmarshal([]byte(files["networks.json"]), &networks); err != nil || len(networks) != 1 || networks[0].Subnet != "192.168.10.0/24" ||
		len(networks[0].Computers) != 1 || networks[0].Computers[0].Computer != pc || networks[0].Computers[0].SSID != "Biuro" ||
		len(networks[0].Devices) != 2 || networks[0].Devices[1].Known == nil || networks[0].Devices[1].Known.Name != "Reception printer" ||
		networks[0].Devices[0].Known != nil || networks[0].Devices[1].Names[0].Name != "PRN" || networks[0].Devices[1].Maker != "Brother" ||
		len(networks[0].Random) != 1 || networks[0].Random[0].Random != 2 || len(networks[0].Watched) != 1 ||
		networks[0].Watched[0].Name != "Printer" || networks[0].Watched[0].MAC != "00:80:77:12:34:56" ||
		networks[0].Watched[0].SNMP != "SnmpPrinters" || networks[0].Watched[0].SNMPError != "no_answer" || networks[0].Watched[0].SNMPRead == nil ||
		networks[0].Watched[0].SNMPRead.Uptime != 60 || len(networks[0].Watched[0].SNMPRead.Supplies) != 1 || networks[0].Watched[0].SNMPReadAt.IsZero() ||
		!strings.Contains(files["networks.json"], `"snmp_read":{"uptime_s":60,"supplies":[{"name":"Black Toner","level":7,"max":100}]}`) ||
		len(networks[0].Addresses) != 1 || networks[0].Addresses[0].Address != "203.0.113.9" || networks[0].Addresses[0].LastSeen.IsZero() {
		t.Fatalf("networks.json: %v %s", err, files["networks.json"])
	}
	checks := strings.Split(strings.TrimSpace(files["device-checks.jsonl"]), "\n")
	if len(checks) != 2 || !strings.Contains(checks[0], `"rtt_ms":2`) || !strings.Contains(checks[0], `"computer":"`+pc+`"`) ||
		!strings.Contains(checks[0], `"device":"`+networks[0].Watched[0].ID+`"`) || !strings.Contains(checks[0], `"up":true`) ||
		strings.Contains(checks[1], "rtt_ms") || strings.Contains(checks[1], `"mac"`) || !strings.Contains(checks[1], `"random_mac":true`) {
		t.Fatalf("device-checks.jsonl: %s", files["device-checks.jsonl"])
	}
	links := strings.Split(strings.TrimSpace(files["link-checks.jsonl"]), "\n")
	if len(links) != 2 || !strings.Contains(links[0], `"hop":"62.179.1.1"`) || !strings.Contains(links[0], `"rtt_ms":9,"rtt_max_ms":14`) ||
		!strings.Contains(links[0], `"computer":"`+pc+`"`) || !strings.Contains(links[0], `"network":"`+networks[0].ID+`"`) ||
		!strings.Contains(links[0], `"request_ms":70`) || !strings.Contains(links[1], `"answered":0`) || strings.Contains(links[1], "hop") ||
		strings.Contains(links[1], "_ms") || !strings.Contains(links[1], `"request":"failed"`) || !strings.Contains(links[1], `"target":"public"`) {
		t.Fatalf("link-checks.jsonl: %s", files["link-checks.jsonl"])
	}
	if o := strings.TrimSpace(files["link-outages.jsonl"]); strings.Count(o, "\n") != 0 || !strings.Contains(o, `"verdict":"down"`) ||
		!strings.Contains(o, `"fails":7`) || !strings.Contains(o, `"back":"`) || !strings.Contains(o, `"computer":"`+pc+`"`) || !strings.Contains(o, `"network":"`+networks[0].ID+`"`) {
		t.Fatalf("link-outages.jsonl: %s", files["link-outages.jsonl"])
	}

	// The keys: the archive and its password on the page, the key in it, shown
	admin.get(page)
	if code, _ := admin.post(page+"/keys", nil); code != http.StatusOK {
		t.Fatalf("the keys: %d %.4000s", code, admin.last)
	}
	m, pm := archiveRe.FindStringSubmatch(admin.last), passwordRe.FindStringSubmatch(admin.last)
	if m == nil || pm == nil {
		t.Fatalf("the keys' page: %.6000s", admin.last)
	}
	raw, err := base64.StdEncoding.DecodeString(html.UnescapeString(m[1])) // (an attribute's + as &#43;)
	if err != nil {
		t.Fatal(err)
	}
	kz, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(kz.File) != 2 || kz.File[0].Name != strings.TrimSuffix(m[2], ".zip")+".csv" ||
		kz.File[1].Name != "wmanager-bios-passwords-"+e.clock.now().UTC().Format(time.DateOnly)+".csv" {
		t.Fatalf("the keys' archive: %v", err)
	}
	if !strings.Contains(admin.last, "BIOS passwords in the archive: 2") {
		t.Fatalf("the BIOS passwords' count: %.6000s", admin.last)
	}
	sealedBIOS, err := kz.File[1].OpenRaw()
	if err != nil {
		t.Fatal(err)
	}
	bb, _ := io.ReadAll(sealedBIOS)
	if plain, err := zipaes.Open(bb, pm[1]); err != nil || !strings.Contains(string(plain), ",OFFICE-01,"+pc+",Current,"+bios1.ID+","+bios1.Password+",") ||
		!strings.Contains(string(plain), ",OFFICE-01,"+pc+",Pending,"+bios2.ID+","+bios2.Password+",") ||
		!strings.Contains(string(plain), "Serial number") || strings.Count(string(plain), "\n") != 3 {
		t.Fatalf("the BIOS passwords' CSV: %v %s", err, plain)
	}
	sealed, err := kz.File[0].OpenRaw()
	if err != nil {
		t.Fatal(err)
	}
	sb, _ := io.ReadAll(sealed)
	plain, err := zipaes.Open(sb, pm[1])
	if err != nil || !strings.Contains(string(plain), "OFFICE-01,"+pc+",C:,"+key+","+pw) || !strings.Contains(string(plain), "Recovery password") ||
		strings.Contains(string(plain), "GLOBEX") || strings.Count(string(plain), "\n") != 2 {
		t.Fatalf("the keys' CSV: %v %s", err, plain)
	}
	shown, err := inventory.BitLockerKeysOf(ctx, e.panel.Store, adminID, acme, "")
	if err != nil || len(shown) != 1 || shown[0].ShownAt.IsZero() {
		t.Fatalf("the key shown: %+v %v", shown, err)
	}
	entries, _, err := audit.Read(ctx, e.panel.Store, store.System, audit.CompanyChain(acme))
	if err != nil {
		t.Fatal(err)
	}
	var exported, keyShown, biosShown bool
	for _, r := range entries {
		switch r.Entry.Action {
		case "company.exported":
			exported = r.Entry.Actor == "account:"+adminID
		case "bitlocker.key_shown":
			keyShown = r.Entry.Details["export"] == true && r.Entry.Details["protector"] == key
		case "bios_password.shown":
			biosShown = r.Entry.Details["export"] == true && r.Entry.Actor == "account:"+adminID
		}
	}
	if !exported || !keyShown || !biosShown {
		t.Fatalf("the audit log: exported %v, key shown %v, BIOS password shown %v", exported, keyShown, biosShown)
	}
	if b, err := records.BIOSPasswordOf(ctx, e.panel.Store, adminID, acme, "", pc); err != nil || b.CurrentShown.IsZero() || b.PendingShown.IsZero() {
		t.Fatalf("the BIOS passwords shown: %+v %v", b, err)
	}

	// Withdrawn: no export again
	owner.get("/admin")
	owner.post("/admin/company/removal/withdraw", url.Values{"company": {acme}})
	if code, _ := admin.get(page); code != http.StatusConflict {
		t.Fatalf("withdrawn: %d", code)
	}
}

// inventory.csv's columns, when there are too many: those most computers have, in their names' order.
func TestInventoryTable(t *testing.T) {
	rows := []exportRow{
		{head: []string{"1"}, values: map[string]string{"z.often": "a", "rare": "b", "a.often": "c"}},
		{head: []string{"2"}, values: map[string]string{"z.often": "d", "a.often": "e", "middle": "f"}},
		{head: []string{"3"}, values: map[string]string{"z.often": "g", "middle": "h"}},
	}
	// (z.often on three, a.often and middle on two: a.often first by name; rare on one)
	got := inventoryTable(rows, 2)
	if strings.Join(got[0], ",") != "computer,name,enrolled_at,last_contact,reported_at,a.often,z.often" {
		t.Fatalf("the columns: %v", got[0])
	}
	if strings.Join(got[1], ",") != "1,c,a" || strings.Join(got[2], ",") != "2,e,d" || strings.Join(got[3], ",") != "3,,g" {
		t.Fatalf("the rows: %v", got[1:])
	}
}
