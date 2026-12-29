package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// TestFullOnWindowsVM is stage 8's full test (decided 2026-12-01): the self-hosting kit as the server, in Docker on
// this computer (Caddy with certificates of its own, which the machine trusts), two test releases of this
// repository built and signed as the maintainer builds and signs one (tools/build-release.sh, then
// tools/sign-release.sh with a throwaway release certificate) and given to the server as a folder, and this test
// signing what an administrator signs, with a key in memory. A clean Windows 11 (the machine's saved state "clean")
// goes through the company's installer and provisioning with the first release, a change of state (a group's
// script and job), a single job, the update to the second release (the agent and the payload) and going back to the
// first. Its lines reach the company's tenant in Loki. Then v1.1's (docs/v1.1.md): the inventory's new sections
// (the Chocolatey packages the panel's versions per group read, what the health reads, Windows' updates waiting), a
// library item through the state (vpn-windows) and its cleanup when it goes, and the maintenance window: Windows'
// updates left for it outside it and installed in it (those of more than 300 MB hidden first: a cumulative update
// of gigabytes would take the test's hours), then a restart the payload flagged, made by the agent in the window
// after its notice to the person signed in at the screen (the machine's automatic sign-in). Then v1.2's
// (docs/v1.2.md): BitLocker on through the state and its recovery key on the server, security events with their
// alerts, the compliance report, and a lost computer locked, its key typed, locked again, found and unlocked. Then
// v1.3's (docs/v1.3.md): an employee's account made by a signed job of the library, another account adopted, the
// network drive with {user} mapped at the employee's sign-in from a Samba share of the test's, the employee's leave
// (the profile copied to that share with a login of its own) and their account removed; the company closed (the
// agent refused, waiting) and opened again (the agent back); the library's uninstall, nothing of wmanager left, and
// the machine enrolled again; the company's events at a syslog receiver of the test's, and the kit's Loki asked to
// delete the company's lines past its shorter period; last, with WMANAGER_E2E_RESET=1, the library's reset: Windows
// back new (1 to 3 hours). v1.4's (docs/v1.4.md), before the company is closed: the machine's second adapter on a
// network of the test's (a router in a container: tests/trials/v14-lan), which the server learns of from its
// inventory and an administrator gives a site; signed with discovery, monitoring and waking on, the router found with
// its names and ports, watched as a printer and read by SNMP v3 (its toner's alert), an address nothing answers at
// watched (its alert), the link measured; the wake action's magic packet caught on the network; and the BIOS update
// of the machine, told as a Dell Latitude 5490 with an older BIOS (WM_VM_SMBIOS): Dell's catalog in the inventory, the
// job bios-update fetching and checking Dell's file, Dell's program run (on QEMU it waits for Dell's BIOS interface:
// ended by the test), the restart after it, BitLocker as before, the update's states at the server.
//
//	WMANAGER_VM_FULL=pro WMANAGER_E2E_RESET=1 go test -run TestFullOnWindowsVM -timeout 14h -v ./agent/internal/e2e/
//
// Needs docker (with compose), git, go, openssl, osslsigncode, zip and nc (OpenBSD's, with -N: QEMU runs one for each
// connection to the share); WMANAGER_E2E_RELEASES=<folder> keeps the two releases built there for another run (built
// again only when missing), WMANAGER_E2E_KEEP=<folder> the screens shot (the recovery screen, one a step didn't come
// on, the reset's). It reverts the machine to "clean", starts it (4096 MB) and stops it at the end. Its containers of
// its own (sambaName, syslogName, lanName) are removed at its end, the kit taken down: also on Ctrl-C or a SIGTERM,
// and 25 minutes before -timeout ends it (lastResort), when the test ends at once with FAIL.
func TestFullOnWindowsVM(t *testing.T) {
	vm := os.Getenv("WMANAGER_VM_FULL")
	if vm == "" {
		t.Skip("WMANAGER_VM_FULL=pro (a test machine with a saved state \"clean\": tests/vm/vm.sh)")
	}
	for _, c := range []string{"docker", "git", "go", "openssl", "osslsigncode", "zip", "curl", "nc"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Fatalf("%s not found", c)
		}
	}
	if usage, _ := exec.Command("nc", "-h").CombinedOutput(); !strings.Contains(string(usage), "-N") {
		t.Fatal("nc takes no -N (shut the connection down at the end of its input): OpenBSD's netcat is needed (netcat-openbsd)")
	}
	_, file, _, _ := runtime.Caller(0)
	root, _ := filepath.Abs(filepath.Join(filepath.Dir(file), "..", "..", ".."))
	work := t.TempDir()
	// The machine, the kit and the test's containers stopped and removed even when go test's -timeout or an
	// interrupt would end the test with none of its cleanups run
	outside := watchLastResort(t)
	run := func(dir string, env []string, name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
		}
		return string(out)
	}

	// --- Two releases, built and signed as the maintainer does -------------------------------------------------
	tags := [2]string{"v0.0.1-e2e", "v0.0.2-e2e"}
	rels := os.Getenv("WMANAGER_E2E_RELEASES")
	if rels == "" {
		rels = filepath.Join(work, "releases")
	}
	rels, _ = filepath.Abs(rels)
	have := func(tag string) bool {
		_, err := os.Stat(filepath.Join(rels, tag, "SHA256SUMS.sig"))
		return err == nil
	}
	if !have(tags[0]) || !have(tags[1]) {
		repo := filepath.Join(work, "repo")
		run(root, nil, "git", "clone", "-q", "--no-local", root, repo)
		git := func(args ...string) {
			run(repo, nil, "git", append([]string{"-c", "user.name=e2e", "-c", "user.email=e2e@example.test"}, args...)...)
		}
		git("tag", tags[0])
		// The second release's agent is another program: a line more at the top of its code moves its lines
		main := filepath.Join(repo, "agent", "cmd", "wmanager-agent", "main_windows.go")
		b, err := os.ReadFile(main)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(main, append([]byte("// The second release of stage 8's test.\n"), b...), 0o644)
		git("commit", "-q", "-am", "The second test release")
		git("tag", tags[1])
		for _, tag := range tags {
			os.RemoveAll(filepath.Join(rels, tag))
			unsigned := filepath.Join(work, "unsigned-"+tag)
			run(repo, nil, filepath.Join(repo, "tools", "build-release.sh"), tag, unsigned)
			run(repo, []string{"WMANAGER_RELEASE_TEST=1"}, filepath.Join(repo, "tools", "sign-release.sh"), tag, unsigned,
				filepath.Join(rels, tag))
		}
	}
	certHash := map[string]string{}
	agentOf := map[string][]byte{}
	for _, tag := range tags {
		der, err := os.ReadFile(filepath.Join(rels, tag, "release-certificate.cer"))
		if err != nil {
			t.Fatal(err)
		}
		certHash[tag] = verify.CertHash(der)
		if agentOf[tag], err = os.ReadFile(filepath.Join(rels, tag, "wmanager-agent.exe")); err != nil {
			t.Fatal(err)
		}
	}
	if string(agentOf[tags[0]]) == string(agentOf[tags[1]]) {
		t.Fatal("the two releases have the same agent: the update would change nothing")
	}

	// --- The self-hosting kit, as the release's wmanager-server-<tag>.zip holds it, with the server's sources -----
	top := filepath.Join(work, "kit")
	kit := filepath.Join(top, "examples", "selfhosted")
	os.MkdirAll(filepath.Join(top, "examples"), 0o755)
	run(root, nil, "cp", "-r", "examples/selfhosted", "examples/grafana", filepath.Join(top, "examples"))
	run(root, nil, "cp", "-r", "go.mod", "go.sum", "verify", "internal", "library", "server", ".dockerignore", top)
	os.WriteFile(filepath.Join(top, "VERSION"), []byte(tags[0]+"\r\n"), 0o644)
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
	}
	https, dbPort := free(), free()
	panelName := "wm.e2e.test"
	project := fmt.Sprintf("wme2e%d", os.Getpid())
	// The test's own: the database reachable from here (a network that isn't internal), the releases as a folder, the
	// company's syslog receiver on the kit's network (a private address, taken only so)
	os.WriteFile(filepath.Join(kit, "e2e.yml"), []byte(`services:
  postgres:
    networks: [data, monitor, e2e]
    ports: ["127.0.0.1:`+dbPort+`:5432"]
  wmanager:
    environment:
      WMANAGER_RELEASES: file:///releases
      WMANAGER_PRIVATE_TARGETS: allow
    volumes:
      - `+rels+`:/releases:ro
networks:
  e2e: {}
`), 0o644)
	env := []string{"COMPOSE_PROJECT_NAME=" + project, "COMPOSE_FILE=docker-compose.yml:e2e.yml",
		"WMANAGER_IMAGE=wmanager-server:e2e-" + project, "CADDY_HTTP_PORT=" + free(), "CADDY_HTTPS_PORT=" + https,
		"CADDY_GLOBAL=local_certs", "PANEL_PORT_SUFFIX=:" + https, "GRAFANA_DOMAIN=grafana.e2e.test",
		"PANEL_DOMAIN=" + panelName, "ACME_EMAIL=e2e@example.test", "WMANAGER_RELEASES=file://" + rels,
		"WMANAGER_LOKI_KEEP=" + strconv.Itoa(lokiKeep) + "d"}
	outside.add(t, func() {
		down := cleanupCommand("docker", "compose", "down", "-v")
		down.Dir, down.Env = kit, append(os.Environ(), env...)
		down.Run()
		cleanupCommand("docker", "image", "rm", "wmanager-server:e2e-"+project).Run()
	})
	t.Log(run(kit, env, "./selfhosted.sh", "init"))
	run(kit, env, "docker", "compose", "up", "-d", "--build")
	publicURL := "https://" + panelName + ":" + https
	curl := func(path string) string {
		out, _ := exec.Command("curl", "-sk", "--resolve", panelName+":"+https+":127.0.0.1", "-o", "/dev/null",
			"-w", "%{http_code}", publicURL+path).Output()
		return string(out)
	}
	for i := 0; i < 180 && curl("/healthz") != "200"; i++ {
		time.Sleep(time.Second)
	}
	if curl("/healthz") != "200" {
		t.Fatalf("the panel doesn't answer:\n%s", run(kit, env, "docker", "compose", "logs", "--tail", "30"))
	}
	caddyRoot := filepath.Join(work, "caddy-root.crt")
	os.WriteFile(caddyRoot, []byte(run(kit, env, "docker", "compose", "exec", "-T", "caddy", "cat",
		"/data/caddy/pki/authorities/local/root.crt")), 0o644)
	secret := func(name string) string {
		b, err := os.ReadFile(filepath.Join(kit, "secrets", name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	dsn := func(user, pw string) string {
		return "postgres://" + user + ":" + url.QueryEscape(pw) + "@127.0.0.1:" + dbPort + "/wmanager?sslmode=disable"
	}
	srv := servertest.Connect(t, dsn("wmanager", secret("server-password")), dsn("postgres", secret("postgres-password")), publicURL)

	// --- The company: its administrator's first admin list, its tenant in Grafana, the releases kept -------------
	company := srv.Company("Acme")
	admin := srv.Person("admin@example.com", company, "admin")
	key, _ := softkey.New(verify.ES256)
	nonce := make([]byte, 16)
	rand.Read(nonce)
	raw, _ := verify.Marshal(verify.Admins{Format: verify.Format, Type: verify.TypeAdmins, SignedAt: srv.Now().Truncate(time.Second),
		Nonce: hex.EncodeToString(nonce), Sequence: 1, Administrators: []verify.Administrator{{Name: "Anna", Keys: []verify.Key{key.ListKey()}}}})
	first, err := key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv.AppendList(admin, company, first)
	fingerprint := verify.Fingerprint(first.Hash())
	firstHash := first.Hash()
	companyHex := hex.EncodeToString(firstHash[:])
	run(kit, env, "./selfhosted.sh", "add-company", "acme", company)
	run(kit, env, "docker", "compose", "restart", "grafana")
	relFiles := map[string]map[string]string{}
	for _, tag := range tags {
		for i := 0; i < 120 && relFiles[tag] == nil; i++ {
			if relFiles[tag] = srv.ReleaseFiles(tag, certHash[tag]); relFiles[tag] == nil {
				time.Sleep(time.Second)
			}
		}
		if len(relFiles[tag]) != 2 {
			t.Fatalf("the server didn't keep %s: %v\n%s", tag, relFiles[tag], run(kit, env, "docker", "compose", "logs", "--tail", "30", "wmanager"))
		}
	}

	// --- The test's own services (v1.3): the company's syslog receiver, a Samba share -------------------------------
	// container starts a container of the test's (one of the name a run before left removed first), labelled as this
	// project's (the shared computer's rule: its other projects' tools tell whose a container is by that label), and
	// removes it at the test's end: before the kit goes, whose network one is on
	container := func(name string, args ...string) {
		t.Helper()
		exec.Command("docker", "rm", "-f", "-v", name).Run()
		outside.add(t, func() { cleanupCommand("docker", "rm", "-f", "-v", name).Run() })
		run(root, nil, "docker", append([]string{"run", "-d", "--name", name, "--label",
			"com.docker.compose.project.working_dir=" + root}, args...)...)
	}
	// The receiver (docs/siem.md): socat over TLS, with a certificate of a CA of the test's own, which the receiver is
	// given, taking only the client certificate the server made for it; on the kit's network as siemName. Added before
	// anything else of the company's, as its events are sent from then on: the computer's enrollment among them. Each
	// event goes to a file of the container's
	siem := filepath.Join(work, "siem")
	os.MkdirAll(siem, 0o755)
	caPEM, certPEM, keyPEM := testTLS(t, siemName)
	_, clientCert := srv.AddSyslogReceiver(admin, company, "e2e", siemName+":6514", "json", string(caPEM), true)
	for name, b := range map[string][]byte{"server.pem": certPEM, "server.key": keyPEM, "client.pem": []byte(clientCert)} {
		mode := os.FileMode(0o644)
		if name == "server.key" {
			mode = 0o600 // socat reads it as root in its container
		}
		if err := os.WriteFile(filepath.Join(siem, name), b, mode); err != nil {
			t.Fatal(err)
		}
	}
	// The company's logs kept 7 days in the kit's Loki, which keeps them lokiKeep: the kit's server asks Loki to delete
	// those older at its retention run (checked in v1.3's part)
	srv.SetRetention(admin, company, "loki", 7, lokiKeep)
	container(syslogName, "--network", project+"_front", "--network-alias", siemName, "-v", siem+":/certs:ro", syslogImage, "-u",
		"OPENSSL-LISTEN:6514,reuseaddr,fork,cert=/certs/server.pem,key=/certs/server.key,cafile=/certs/client.pem,verify=1",
		"OPEN:/tmp/syslog.log,creat,append")
	for i := 0; ; i++ { // the audit log's entries of the two, sent (a first try before socat listened: again a minute on)
		rs := srv.Receivers(admin, company)
		if len(rs) == 1 && rs[0].SentAt != nil {
			break
		}
		if i == 60 {
			logs, _ := exec.Command("docker", "logs", "--tail", "30", syslogName).CombinedOutput()
			t.Fatalf("the syslog receiver got no event in 5 minutes: %+v\n%s", rs, logs)
		}
		time.Sleep(5 * time.Second)
	}
	// The share employee-leave copies a profile to, with a login of its own (wmshare), and the employee's folder of the
	// network drive, with their own login (wmemp1 and the password of the Windows account): published on this computer
	// only, the machine reaches it as \\shareHost (QEMU's guestfwd, a netcat for each connection: vm.sh's
	// WM_VM_GUESTFWD). Its folders made once its accounts are
	sharePassword, employeePassword := testPassword(), testPassword()
	sambaEnv := filepath.Join(work, "samba.env")
	os.WriteFile(sambaEnv, []byte(strings.Join([]string{"ACCOUNT_wmshare=" + sharePassword, "ACCOUNT_wmemp1=" + employeePassword,
		"SAMBA_CONF_MAP_TO_GUEST=Never", "NETBIOS_DISABLE=1", "AVAHI_DISABLE=1", "WSDD2_DISABLE=1",
		"SAMBA_VOLUME_CONFIG_leavers=[leavers]; path=/shares/leavers; valid users = wmshare; guest ok = no; read only = no; browseable = yes",
		"SAMBA_VOLUME_CONFIG_home=[home]; path=/shares/home; valid users = wmemp1; guest ok = no; read only = no; browseable = yes",
	}, "\n")+"\n"), 0o600)
	container(sambaName, "--env-file", sambaEnv, "-p", "127.0.0.1:"+sambaPort+":445", sambaImage)
	samba := func(script string) (string, error) {
		out, err := exec.Command("docker", "exec", sambaName, "sh", "-c", script).CombinedOutput()
		return string(out), err
	}
	for i := 0; ; i++ { // its accounts made, then smbd listening (445: 01BD, state 0A)
		if _, err := samba(`id wmshare >/dev/null && id wmemp1 >/dev/null &&
			cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -qE ':01BD [0-9A-F]+:[0-9A-F]{4} 0A '`); err == nil {
			break
		}
		if i == 60 {
			logs, _ := exec.Command("docker", "logs", "--tail", "30", sambaName).CombinedOutput()
			t.Fatalf("Samba didn't start in 3 minutes:\n%s", logs)
		}
		time.Sleep(3 * time.Second)
	}
	if out, err := samba(`mkdir -p /shares/leavers /shares/home/wmemp1 && chown wmshare /shares/leavers && chown wmemp1 /shares/home/wmemp1`); err != nil {
		t.Fatalf("the share's folders: %v %s", err, out)
	}

	serial := int64(0)
	var maint *verify.Maintenance       // v1.1's maintenance, none before its part
	stateSecrets := map[string]string{} // the state's secrets by name, their hashes (v1.3's: the leavers' share's login)
	var newSecrets []servertest.Secret  // their values, given with the next state, as wmanager-sign gives them
	var networks []verify.Network       // v1.4's networks, none before its part
	var actions []verify.Action         // the actions approved in advance (v1.4's wake), none before
	signState := func(tag string, computers []verify.Computer, files map[string]string) {
		t.Helper()
		serial++
		raw, err := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
			Company: companyHex, Admins: 1, Serial: serial, Server: srv.URL, Release: certHash[tag], Settings: verify.DefaultSettings(),
			Computers: computers, Files: files, Version: verify.Version{Name: tag, Files: relFiles[tag]}, Secrets: maps.Clone(stateSecrets),
			Maintenance: maint, Networks: networks, Actions: actions})
		if err != nil {
			t.Fatal(err)
		}
		st, err := key.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if newSecrets == nil {
			srv.SubmitState(admin, company, st)
			return
		}
		srv.SubmitStateSecrets(admin, company, st, newSecrets)
		newSecrets = nil
	}
	signState(tags[0], []verify.Computer{}, map[string]string{})
	installer := filepath.Join(work, "wmanager-agent-Acme.exe")
	os.WriteFile(installer, srv.Installer(admin, company, agentOf[tags[0]], 1), 0o644)

	// --- A clean Windows 11 ----------------------------------------------------------------------------------
	vmsh := filepath.Join(root, "tests", "vm", "vm.sh")
	if st, _ := exec.Command(vmsh, "status", vm).CombinedOutput(); strings.Contains(string(st), vm+": running") {
		run(root, nil, vmsh, "stop", vm)
	}
	run(root, nil, vmsh, "revert", vm, "clean")
	// The Samba share on the machine's network, at shareHost: a netcat to it for each connection
	guestfwd := "WM_VM_GUESTFWD=tcp:" + shareHost + ":445-cmd:nc -N 127.0.0.1 " + sambaPort
	// The test's network (v1.4) on the machine's second adapter: its router a container of the test's
	// (tests/trials/v14-lan: DHCP, DNS, NAT, a printer's SNMP, names and ports), its end of the cable on Docker's
	// bridge at lanPort, started first (the machine's start needs its address); its log leaves TCP out, as the
	// machine's downloads may come its way. The machine told as a Dell (dellSMBIOS) from its first start
	run(root, nil, "docker", "build", "-q", "-t", lanImage, filepath.Join(root, "tests", "trials", "v14-lan"))
	bridge := strings.TrimSpace(run(root, nil, "docker", "network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}"))
	container(lanName, "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--sysctl", "net.ipv4.ip_forward=1", lanImage,
		bridge, lanPort, "not tcp")
	lanAt := strings.TrimSpace(run(root, nil, "docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", lanName))
	if net.ParseIP(bridge) == nil || net.ParseIP(lanAt) == nil {
		t.Fatalf("the test network's addresses: Docker's bridge %q, its router %q", bridge, lanAt)
	}
	vmEnv := []string{guestfwd, "WM_VM_LAN=" + bridge + ":" + lanPort + "=" + lanAt + ":5555", "WM_VM_SMBIOS=" + dellSMBIOS}
	// The stop registered before the start: a start that fails waiting for Windows leaves QEMU running (a stop of a
	// machine not running only removes its pid files)
	outside.add(t, func() { cleanupCommand(vmsh, "stop", vm).Run() })
	run(root, vmEnv, vmsh, "start", vm, "4096")
	ssh := func(script string) string {
		t.Helper()
		out, err := exec.Command(vmsh, "ssh", vm, script).CombinedOutput()
		if err != nil {
			t.Fatalf("on the machine: %v\n%s\n%s", err, script, out)
		}
		return string(out)
	}
	copyIn := func(local, remote string) {
		t.Helper()
		if out, err := exec.Command(vmsh, "copy", vm, local, remote).CombinedOutput(); err != nil {
			t.Fatalf("copy %s: %v %s", local, err, out)
		}
	}
	// secretIn puts a password in a file of the machine's (C:/wm-e2e/<name>.txt), for a script to read and delete:
	// never on a command line (this computer's ps, the machine's), nor in the message of an ssh that failed
	secretIn := func(name, value string) string {
		t.Helper()
		local := filepath.Join(work, name+".txt")
		if err := os.WriteFile(local, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		copyIn(local, "C:/wm-e2e/"+name+".txt")
		os.Remove(local)
		return `C:\wm-e2e\` + name + `.txt`
	}
	agentLog := func() string {
		// A booting Windows may take the connection and never start the session: not waited for long
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, vmsh, "ssh", vm, `Get-Content "$env:ProgramData\wmanager\state\agent\agent.log" -Tail 80`)
		cmd.WaitDelay = 5 * time.Second // vm.sh's ssh, its child, may keep the output open after vm.sh is killed
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	answers := filepath.Join(work, "answers.txt")
	os.WriteFile(answers, []byte(fingerprint+"\nWM-E2E\n"), 0o600)
	ssh(`New-Item -ItemType Directory -Force C:\wm-e2e | Out-Null`)
	copyIn(installer, `C:/wm-e2e/wmanager-agent-Acme.exe`)
	copyIn(caddyRoot, `C:/wm-e2e/caddy-root.crt`)
	copyIn(answers, `C:/wm-e2e/answers.txt`)
	ssh(`$ErrorActionPreference = 'Stop'
		Import-Certificate -FilePath C:\wm-e2e\caddy-root.crt -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
		Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "` + "`r`n" + `10.0.2.2 ` + panelName + ` # wmanager e2e"`)

	// The installer: enrolled, the service installed, then provisioned in the same console with the release the
	// state names (the payload's real Provision.ps1: debloat, Chocolatey, the tasks)
	started := time.Now()
	out := ssh(`Get-Content C:\wm-e2e\answers.txt | & C:\wm-e2e\wmanager-agent-Acme.exe -lang en; Remove-Item C:\wm-e2e\answers.txt; "exit $LASTEXITCODE"`)
	t.Logf("the installer, %s:\n%s", time.Since(started).Round(time.Second), out)
	for _, want := range []string{"This installer is for the company Acme on the server " + publicURL, "The fingerprint matches",
		"made in its TPM", "Enrolled as WM-E2E", "The service wmanager is installed and running",
		"Provisioning with wmanager " + tags[0], "Provisioning finished.", "exit 0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the installer: no %q\n%s", want, agentLog())
		}
	}
	computer := srv.Computer(company, "WM-E2E")
	if computer == "" {
		t.Fatal("no computer WM-E2E on the server")
	}
	versionOn := func() string {
		return strings.TrimSpace(ssh(`Get-Content "$env:ProgramData\wmanager\VERSION" -ErrorAction SilentlyContinue`))
	}
	if v := versionOn(); v != tags[0] {
		t.Fatalf("the payload installed: %q", v)
	}
	// Restarted, as provisioning says: the new name takes effect, the service starts again by itself
	run(root, nil, vmsh, "restart", vm)
	if name := strings.TrimSpace(ssh(`$env:COMPUTERNAME`)); name != "WM-E2E" {
		t.Fatalf("the computer's name after the restart: %q", name)
	}

	// --- A change of state: the computer in a group with a script and an hourly job ----------------------------
	scriptFile := srv.File(admin, company, []byte("Set-Content C:\\wm-e2e\\script.txt \"$env:WMANAGER_COMPUTER as $env:USERNAME\"\n"))
	jobFile := srv.File(admin, company, []byte("Write-Output '{\"kind\":\"e2e\",\"ok\":true}'\n"))
	common := srv.File(admin, company, []byte("# nothing to install in the test\n"))
	files := map[string]string{"choco-reqs.txt": common, "groups/e2e/scripts/10-hello.ps1": scriptFile,
		"groups/e2e/jobs/hourly/hello.ps1": jobFile}
	listed := []verify.Computer{{ID: computer, Name: "WM-E2E", Groups: []string{"e2e"}}}
	signState(tags[0], listed, files)
	waitApplied := func(serial int64) {
		t.Helper()
		view := ""
		for i := 0; i < 90; i++ {
			if view = ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' verify; "exit $LASTEXITCODE"`); strings.Contains(view,
				fmt.Sprintf(`"serial":%d`, serial)) {
				return
			}
			time.Sleep(2 * time.Second)
		}
		t.Fatalf("state %d not applied:\n%s\n%s", serial, view, agentLog())
	}
	waitApplied(serial)
	ran := ssh(`Start-ScheduledTask -TaskPath '\wmanager\' -TaskName 'wmanager-Jobs'
		$deadline = (Get-Date).AddMinutes(10)
		do { Start-Sleep 5 } while (-not (Test-Path C:\wm-e2e\script.txt) -and (Get-Date) -lt $deadline)
		do { Start-Sleep 5 } while ((Get-ScheduledTask -TaskPath '\wmanager\' -TaskName 'wmanager-Jobs').State -eq 'Running' -and (Get-Date) -lt $deadline)
		Get-Content C:\wm-e2e\script.txt -ErrorAction SilentlyContinue`)
	if !strings.Contains(ran, "WM-E2E as ") {
		t.Fatalf("the group's script didn't run: %q\n%s", ran, ssh(`Get-Content "$env:ProgramData\wmanager\logs\jobs-*.log" -Tail 30`))
	}

	// --- A single job, signed --------------------------------------------------------------------------------
	jobScript := srv.File(admin, company, []byte("Write-Output \"job on $env:COMPUTERNAME\"\nexit 3\n"))
	jobID := strings.Repeat("e2", 16)
	jobAt := srv.Now().Truncate(time.Second)
	raw, _ = verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: jobAt, Company: companyHex, ID: jobID,
		Computers: []string{computer}, Script: jobScript, RunAs: "system", Secrets: []string{}, StartAfter: jobAt,
		Expires: jobAt.Add(time.Hour), Limit: 120})
	js, _ := key.SignStatement(raw, softkey.Options{})
	srv.SubmitJob(admin, company, js)
	var jr servertest.Run
	for i := 0; i < 90; i++ {
		if jr = srv.JobRun(company, jobID, computer); jr.Status == "done" || jr.Status == "failed" || jr.Status == "refused" {
			break
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("the job: %s %v %q %s", jr.Status, jr.ExitCode, jr.Output, jr.Reason)
	if jr.Status != "done" || jr.ExitCode == nil || *jr.ExitCode != 3 || !strings.Contains(jr.Output, "job on ") {
		t.Fatalf("the signed job: %+v\n%s", jr, agentLog())
	}

	// --- The company's lines in its tenant in Loki (the agent gives them at most once a minute) -------------------
	loki := ""
	for i := 0; i < 60; i++ {
		cmd := exec.Command("docker", "compose", "exec", "-T", "grafana", "wget", "-qO-", "--header", "X-Scope-OrgID: "+company,
			`http://loki:3100/loki/api/v1/query_range?query=%7Bservice_name%3D%22wmanager%22%7D&limit=1000&since=6h`)
		cmd.Dir, cmd.Env = kit, append(os.Environ(), env...)
		b, _ := cmd.Output()
		if loki = string(b); strings.Contains(loki, `"job":"provision"`) && strings.Contains(loki, `\"kind\":\"e2e\"`) {
			break
		}
		time.Sleep(5 * time.Second)
	}
	if !strings.Contains(loki, `"job":"provision"`) || !strings.Contains(loki, `"task":"e2e/hello"`) ||
		!strings.Contains(loki, `"host":"wm-e2e"`) {
		t.Fatalf("the computer's lines in Loki: %.2000s", loki)
	}

	// --- The update: the second release named, the agent and then the payload switch to it ---------------------
	// runTask starts a task of wmanager's and waits for that run's end (one running already, its own trigger's,
	// first: a start meanwhile would be ignored)
	runTask := func(name string, limit time.Duration) {
		t.Helper()
		task := `-TaskPath '\wmanager\' -TaskName '` + name + `'`
		info := func() (state, last string) {
			out, err := exec.Command(vmsh, "ssh", vm, `(Get-ScheduledTask `+task+`).State.ToString() + '|' + (Get-ScheduledTaskInfo `+
				task+`).LastRunTime.ToString('o')`).Output()
			if err != nil {
				return "", ""
			}
			state, last, _ = strings.Cut(strings.TrimSpace(string(out)), "|")
			return state, last
		}
		deadline := time.Now().Add(limit)
		state, last := info()
		for state != "Ready" && time.Now().Before(deadline) {
			time.Sleep(10 * time.Second)
			state, last = info()
		}
		ssh(`Start-ScheduledTask ` + task)
		for time.Now().Before(deadline) {
			time.Sleep(10 * time.Second)
			if s, l := info(); s == "Ready" && l != last {
				return
			}
		}
		t.Fatalf("the task %s didn't run to its end in %s:\n%s", name, limit, agentLog())
	}
	agentHash := func() string {
		return strings.ToLower(strings.TrimSpace(ssh(`(Get-FileHash 'C:\Program Files\wmanager\wmanager-agent.exe' -Algorithm SHA256).Hash`)))
	}
	switchTo := func(tag string) {
		t.Helper()
		signState(tag, listed, files)
		want := relFiles[tag]["wmanager-agent.exe"]
		got := ""
		for i := 0; i < 120; i++ {
			// The service restarts with the new program: a moment without it
			if got, _ = func() (string, error) {
				out, err := exec.Command(vmsh, "ssh", vm, `(Get-FileHash 'C:\Program Files\wmanager\wmanager-agent.exe' -Algorithm SHA256).Hash`).Output()
				return strings.ToLower(strings.TrimSpace(string(out))), err
			}(); got == want {
				break
			}
			time.Sleep(5 * time.Second)
		}
		if got != want {
			t.Fatalf("the agent of %s not installed: %s\n%s", tag, got, agentLog())
		}
		// Done when the new program has checked itself: no rollback task left, the service running
		status := ""
		for i := 0; i < 60; i++ {
			status = ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' status -lang en
				"rollback task: " + [bool](Get-ScheduledTask -TaskPath '\wmanager\' -TaskName 'wmanager-agent-rollback' -ErrorAction SilentlyContinue)`)
			if strings.Contains(status, "rollback task: False") && strings.Contains(status, "The service wmanager: running.") {
				break
			}
			time.Sleep(5 * time.Second)
		}
		if !strings.Contains(status, "rollback task: False") {
			t.Fatalf("the agent's update to %s not done:\n%s\n%s", tag, status, agentLog())
		}
		waitApplied(serial)
		// The payload at the scheduled update, from the release the agent fetched and checked: a run of it still
		// going (the last switch's, its debloat taking minutes) let end first, as a start meanwhile is ignored
		started := time.Now()
		runTask("wmanager-Update", time.Hour)
		for i := 0; i < 30 && versionOn() != tag; i++ {
			time.Sleep(10 * time.Second)
		}
		if v := versionOn(); v != tag {
			t.Fatalf("the payload of %s not installed: %q\n%s", tag, v, ssh(`Get-ChildItem "$env:ProgramData\wmanager\logs\update-*.log" |
				Sort-Object LastWriteTime | Select-Object -Last 1 | Get-Content -Tail 40`))
		}
		t.Logf("%s: the agent %s, the payload in %s", tag, got[:12], time.Since(started).Round(time.Second))
	}
	if h := agentHash(); h != relFiles[tags[0]]["wmanager-agent.exe"] {
		t.Fatalf("the agent installed isn't the first release's: %s", h)
	}
	switchTo(tags[1])
	// --- ... and going back to the first ---------------------------------------------------------------------
	switchTo(tags[0])
	if !strings.Contains(ssh(`Get-Content C:\wm-e2e\script.txt`), "WM-E2E as ") {
		t.Fatal("the group's script's mark gone")
	}

	// --- v1.1: the inventory's new sections -------------------------------------------------------------------
	// From the report the jobs task wrote and the agent gave: the Chocolatey packages (the panel's versions per
	// group, which "promote" pins), what the health reads, Windows' updates waiting (or why not known)
	var inv, now map[string]any
	var invErrors map[string]string
	for i := 0; i < 60; i++ {
		if r, _ := srv.Inventory(admin, company, computer); r != nil {
			if inv, now, invErrors = r.Inventory, r.Now, r.Errors; inv["packages"] != nil {
				break
			}
		}
		time.Sleep(5 * time.Second)
	}
	packages, _ := inv["packages"].(map[string]any)
	choco, _ := packages["chocolatey"].(string)
	if choco == "" {
		t.Fatalf("the inventory's packages: %v (errors %v)", inv["packages"], invErrors)
	}
	for _, section := range []string{"physical_disks", "activation"} {
		if inv[section] == nil {
			t.Fatalf("the inventory's %s, which the health reads: none (errors %v)", section, invErrors)
		}
	}
	updates, _ := now["updates"].(map[string]any)
	if updates == nil || updates["waiting"] == nil && updates["waiting_error"] == nil {
		t.Fatalf("the inventory's Windows updates waiting: %v (errors %v)", now["updates"], invErrors)
	}
	if v := srv.Packages(admin, company)[computer]["chocolatey"]; v != choco {
		t.Fatalf("the panel's versions per group: Chocolatey %q, the inventory's %q", v, choco)
	}
	waiting, _ := updates["waiting"].(map[string]any)
	t.Logf("the inventory: Chocolatey %s, %d Windows updates waiting (%v)", choco, len(waiting), updates["waiting_error"])

	// --- v1.1: a library item through the state, and its cleanup when it goes ----------------------------------
	lastLog := func(kind string) string {
		return ssh(`Get-ChildItem "$env:ProgramData\wmanager\logs\` + kind + `-*.log" | Sort-Object LastWriteTime |
			Select-Object -Last 1 | Get-Content -Raw`)
	}
	item, ok := library.Find("vpn-windows")
	if !ok {
		t.Fatal("no vpn-windows in the library")
	}
	vpnText, err := library.WithSettings(item.Text, map[string]string{"Name": library.Quote("wm-e2e-vpn"),
		"Server": library.Quote("vpn.e2e.test")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	withVPN := maps.Clone(files)
	withVPN["groups/e2e/scripts/50-vpn-wm-e2e-vpn.ps1"] = srv.File(admin, company, vpnText)
	vpn := func() string {
		return strings.TrimSpace(ssh(`$c = Get-VpnConnection -AllUserConnection -Name 'wm-e2e-vpn' -ErrorAction SilentlyContinue
			# a record's value name: Kind|<the name's UTF-8 in hex>|Source (lib\Profiles.ps1)
			$hex = -join ([Text.Encoding]::UTF8.GetBytes('wm-e2e-vpn') | ForEach-Object { $_.ToString('x2') })
			$r = @(); $k = Get-Item HKLM:\SOFTWARE\wmanager\Profiles -ErrorAction SilentlyContinue
			if ($k) { $r = @($k.GetValueNames() | Where-Object { $_ -like "vpn|$hex|*" }) }
			'connection: ' + [bool]$c + ' ' + $c.ServerAddress + '; records: ' + $r.Count`))
	}
	signState(tags[0], listed, withVPN)
	waitApplied(serial)
	runTask("wmanager-Jobs", 15*time.Minute)
	if got := vpn(); got != "connection: True vpn.e2e.test; records: 1" {
		t.Fatalf("the item's VPN connection: %q\n%s", got, lastLog("jobs"))
	}
	signState(tags[0], listed, files)
	waitApplied(serial)
	runTask("wmanager-Jobs", 15*time.Minute)
	if got := vpn(); got != "connection: False ; records: 0" {
		t.Fatalf("the item gone, its VPN connection: %q\n%s", got, lastLog("jobs"))
	}
	t.Log("vpn-windows: the connection made from the state, and removed when its script went")

	// --- v1.1: the maintenance window ---------------------------------------------------------------------------
	clock := func() time.Time { // the machine's own time: a window is in its local time
		v, err := time.Parse("2006-01-02T15:04", strings.TrimSpace(ssh(`(Get-Date).ToString('yyyy-MM-ddTHH:mm', [cultureinfo]::InvariantCulture)`)))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	window := func(from, to time.Time) map[string]verify.Window {
		return map[string]verify.Window{"e2e": {Days: verify.Days, Start: from.Format("15:04"), End: to.Format("15:04")}}
	}
	// Outside the window: the scheduled update leaves Windows' updates for it
	at := clock()
	maint = &verify.Maintenance{NoticeMinutes: 1, DeadlineDays: 3, InstallUpdates: true, Windows: window(at.Add(2*time.Hour), at.Add(3*time.Hour))}
	signState(tags[0], listed, files)
	waitApplied(serial)
	runTask("wmanager-Update", 30*time.Minute)
	if l := lastLog("update"); !strings.Contains(l, "Windows' updates wait for the computer's maintenance window.") {
		t.Fatalf("the update outside the window:\n%s", l)
	}
	// The updates of more than 300 MB hidden, as SYSTEM (Windows Update's own account rules: not over SSH)
	hide := filepath.Join(work, "hide.ps1")
	os.WriteFile(hide, []byte(`$ErrorActionPreference = 'Stop'   # a search or a hiding that fails: no "searched"
$r = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0')
foreach ($u in $r.Updates) {
    $mb = [math]::Round($u.MaxDownloadSize / 1MB)
    if ($u.MaxDownloadSize -gt 300MB) { $u.IsHidden = $true; "hidden ($mb MB): $($u.Title)" } else { "left ($mb MB): $($u.Title)" }
}
'searched: ' + $r.Updates.Count
`), 0o644)
	copyIn(hide, `C:/wm-e2e/hide.ps1`)
	hidden := ssh(`$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -Command "& C:\wm-e2e\hide.ps1 *> C:\wm-e2e\hide.out"'
		Register-ScheduledTask -TaskName 'wm-e2e-hide' -Action $a -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
		Start-ScheduledTask -TaskName 'wm-e2e-hide'
		$deadline = (Get-Date).AddMinutes(20)
		do { Start-Sleep 5 } while ((Get-ScheduledTask -TaskName 'wm-e2e-hide').State -eq 'Running' -and (Get-Date) -lt $deadline)
		Get-Content C:\wm-e2e\hide.out -ErrorAction SilentlyContinue
		Unregister-ScheduledTask -TaskName 'wm-e2e-hide' -Confirm:$false`)
	if !strings.Contains(hidden, "searched: ") {
		t.Fatalf("hiding the large updates:\n%s", hidden)
	}
	t.Logf("Windows Update, before the window:\n%s", strings.TrimSpace(hidden))
	// Windows' own restart after them kept off while a person is signed in (the machine's automatic sign-in): the
	// restart below must be the agent's
	ssh(`New-Item -Force 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' | Out-Null
		New-ItemProperty -Force 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name NoAutoRebootWithLoggedOnUsers -PropertyType DWord -Value 1 | Out-Null`)
	// In the window (begun 10 minutes ago: nothing happens in its first 5): they are installed
	at = clock()
	maint.Windows = window(at.Add(-10*time.Minute), at.Add(3*time.Hour))
	signState(tags[0], listed, files)
	waitApplied(serial)
	runTask("wmanager-Update", 90*time.Minute)
	l := lastLog("update")
	if !strings.Contains(l, "Windows' updates installed (") && !strings.Contains(l, "Windows Update has no update to install.") ||
		strings.Contains(l, "Windows' updates not installed (") {
		t.Fatalf("the update in the window:\n%s", l)
	}
	for _, line := range strings.Split(l, "\n") {
		if strings.Contains(line, "Windows' updates installed (") || strings.Contains(line, "Windows Update has no update") {
			t.Logf("in the window: %s", strings.TrimSpace(line))
		}
	}
	// A restart the payload flagged: the agent makes it in the window, after its notice of a minute to the person
	// signed in (no choice made: the restart at its end)
	boot := func() (string, error) {
		// A booting Windows may take the connection and never start the session: not waited for long
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, vmsh, "ssh", vm, `(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')`)
		cmd.WaitDelay = 5 * time.Second // vm.sh's ssh, its child, may keep the output open after vm.sh is killed
		out, err := cmd.Output()
		return strings.TrimSpace(string(out)), err
	}
	before := strings.TrimSpace(ssh(`(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')`))
	ssh(`$lm = [Microsoft.Win32.Registry]::LocalMachine
		$lm.CreateSubKey('SOFTWARE\wmanager').Close()
		$k = $lm.CreateSubKey('SOFTWARE\wmanager\RebootRequired', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
			[Microsoft.Win32.RegistryOptions]::Volatile)
		$k.SetValue('Since', (Get-Date).ToString('o')); $k.SetValue('Restart', 1, [Microsoft.Win32.RegistryValueKind]::DWord); $k.Close()`)
	maint.Restart = true
	signState(tags[0], listed, files)
	restarted := time.Now()
	for deadline := time.Now().Add(20 * time.Minute); ; time.Sleep(15 * time.Second) {
		b, err := boot()
		if err == nil && b != "" && b != before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no restart in the window in 20 minutes:\n%s", agentLog())
		}
		if err != nil {
			run(root, nil, vmsh, "wait", vm) // restarting: until Windows answers again (a boot that hangs reset)
		}
	}
	// The agent's record of it (the flag itself, volatile, went with the restart; a payload's run may flag another),
	// and its log: the notice shown to the person signed in, the restart at its end (not "nobody signed in")
	after := ssh(`Get-Content "$env:ProgramData\wmanager\state\agent\restart.json" -Raw`)
	if !strings.Contains(after, `"last_restart"`) {
		t.Fatalf("after the restart:\n%s\n%s", after, agentLog())
	}
	notice := ssh(`$l = "$env:ProgramData\wmanager\state\agent\agent.log"
		'shown: ' + [bool](Select-String -LiteralPath $l -SimpleMatch "the restart's notice shown")
		'at its end: ' + [bool](Select-String -LiteralPath $l -SimpleMatch "the notice's time is up")`)
	if !strings.Contains(notice, "shown: True") || !strings.Contains(notice, "at its end: True") {
		t.Fatalf("the restart wasn't after the notice: %s\n%s", notice, agentLog())
	}
	t.Logf("the restart in the window, %s after the state: %s", time.Since(restarted).Round(time.Second), strings.TrimSpace(after))

	// --- v1.2 (decided 2026-12-07): BitLocker through the state (27), its recovery key on the server ---------------
	maint = nil
	blItem, ok := library.Find("bitlocker")
	if !ok {
		t.Fatal("no bitlocker in the library")
	}
	withBL := maps.Clone(files)
	withBL["groups/e2e/scripts/40-bitlocker.ps1"] = srv.File(admin, company, blItem.Text)
	signState(tags[0], listed, withBL)
	waitApplied(serial)
	protected := func() string {
		return strings.TrimSpace(ssh(`$v = Get-BitLockerVolume -MountPoint C:
			"$($v.ProtectionStatus) $($v.EncryptionMethod) $($v.VolumeStatus) " + (($v.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join ',')`))
	}
	started = time.Now()
	for st := protected(); !strings.HasPrefix(st, "On XtsAes256 FullyEncrypted"); st = protected() {
		if time.Since(started) > 2*time.Hour {
			t.Fatalf("BitLocker not on in 2 hours: %s\n%s", st, lastLog("jobs"))
		}
		runTask("wmanager-Jobs", 30*time.Minute) // the item again while it isn't done (a drive decrypted first)
		time.Sleep(time.Minute)
	}
	t.Logf("BitLocker on in %s: %s", time.Since(started).Round(time.Second), protected())
	recoveryIDs := strings.Fields(ssh(`(Get-BitLockerVolume -MountPoint C:).KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword' |
		ForEach-Object { $_.KeyProtectorId.ToUpperInvariant() }`))
	heldKey := func() (protector string, held bool) {
		for i := 0; i < 60; i++ {
			for _, k := range srv.BitLockerKeys(admin, company, computer) {
				if slices.Contains(recoveryIDs, k.Protector) {
					return k.Protector, true
				}
			}
			time.Sleep(5 * time.Second)
		}
		return "", false
	}
	if p, held := heldKey(); !held {
		t.Fatalf("the system drive's recovery key %v not on the server: %+v", recoveryIDs, srv.BitLockerKeys(admin, company, computer))
	} else {
		t.Logf("the recovery key %s on the server", p)
	}

	// --- v1.2: security events (29): read, given, kept; their alerts ------------------------------------------
	ssh(`$ErrorActionPreference = 'Continue'
		$pw = ConvertTo-SecureString 'Wm-E2e-pass-1234' -AsPlainText -Force
		New-LocalUser -Name wme2e -Password $pw | Out-Null
		Add-LocalGroupMember -SID S-1-5-32-544 -Member wme2e
		Remove-LocalGroupMember -SID S-1-5-32-544 -Member wme2e
		Remove-LocalUser -Name wme2e
		foreach ($i in 1..12) { cmd /c "net use \\127.0.0.1\IPC$ /user:nobody-$i wrong >nul 2>nul" }
		wevtutil cl Application`)
	kinds := map[string]int{}
	for i := 0; i < 60; i++ {
		evs, _, _ := srv.SecurityEvents(computer)
		kinds = map[string]int{}
		for _, k := range evs {
			kinds[k]++
		}
		if kinds["admins"] >= 2 && kinds["signin_failed"] >= 12 && kinds["log_cleared"] >= 1 {
			break
		}
		time.Sleep(5 * time.Second)
	}
	if kinds["admins"] < 2 || kinds["signin_failed"] < 12 || kinds["log_cleared"] < 1 {
		t.Fatalf("the security events kept: %v\n%s", kinds, agentLog())
	}
	// The kit's server evaluates them too (one at a time, a company skipped while another evaluates it): a few tries
	wantAlerts := []string{"admins added:", "admins removed:", "signins ", "log_cleared "}
	got := ""
	for i := 0; i < 6; i++ {
		got = strings.Join(srv.EvaluateAlerts(admin, company), "\n")
		if !slices.ContainsFunc(wantAlerts, func(w string) bool { return !strings.Contains(got, w) }) {
			break
		}
		time.Sleep(10 * time.Second)
	}
	for _, want := range wantAlerts {
		if !strings.Contains(got, want) {
			t.Fatalf("the alerts want %q:\n%s", want, got)
		}
	}
	t.Logf("security events: %v; their alerts there", kinds)

	// --- v1.2: the compliance report (14) ------------------------------------------------------------------------
	// freshInventory has the machine give the server a new inventory: the server takes one an hour at most
	// (inventory.Every), so the one before is let age, the payload's file removed and the jobs run again
	freshInventory := func(what string) {
		t.Helper()
		last, _ := srv.Inventory(admin, company, computer)
		if last == nil {
			t.Fatalf("no inventory on the server before %s", what)
		}
		if wait := time.Hour + 2*time.Minute - time.Since(last.ReportedAt); wait > 0 {
			t.Logf("waiting %s for the server to take a new inventory", wait.Round(time.Second))
			time.Sleep(wait)
		}
		ssh(`Remove-Item "$env:ProgramData\wmanager\state\inventory.json" -Force -ErrorAction SilentlyContinue`)
		runTask("wmanager-Jobs", 30*time.Minute)
		for i := 0; ; i++ {
			if r, _ := srv.Inventory(admin, company, computer); r != nil && r.ReportedAt.After(last.ReportedAt) {
				break
			}
			if i == 60 {
				t.Fatalf("no new inventory on the server in 5 minutes\n%s", agentLog())
			}
			time.Sleep(5 * time.Second)
		}
	}
	// Of a new inventory, with BitLocker on
	freshInventory("the compliance report")
	report := srv.Compliance(admin, company)
	results := map[string]string{}
	for _, row := range report.Rows {
		if row.Computer == computer {
			for _, r := range row.Results {
				results[r.Check] = r.Status + " " + r.Reason + " " + strings.Join(r.Args, " ")
			}
		}
	}
	for _, check := range []string{"bitlocker", "tpm", "contact", "firewall", "windows"} {
		if !strings.HasPrefix(results[check], "ok") {
			t.Fatalf("the compliance report's %s: %q (all: %v)", check, results[check], results)
		}
	}
	t.Logf("the compliance report: %v", results)

	// --- v1.2: lost, locked, its key typed, locked again, found (30; the wipe tried on its own) -----------------
	mark := func(typ, action, message string) {
		t.Helper()
		raw, err := verify.Marshal(verify.Mark{Format: verify.Format, Type: typ, SignedAt: srv.Now().Truncate(time.Second), Company: companyHex,
			Computer: computer, Admins: 1, Action: action, Message: message})
		if err != nil {
			t.Fatal(err)
		}
		m, err := key.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.SubmitMark(admin, company, m); err != nil {
			t.Fatal(err)
		}
	}
	down := func(limit time.Duration) { // until the machine doesn't answer (restarting)
		t.Helper()
		for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(5 * time.Second) {
			if _, err := boot(); err != nil {
				return
			}
		}
		t.Fatalf("the machine still answers after %s", limit)
	}
	// The screens shot, kept where WMANAGER_E2E_KEEP says (the test's folder goes at its end)
	keep := os.Getenv("WMANAGER_E2E_KEEP")
	if keep == "" {
		keep = work
	}
	os.MkdirAll(keep, 0o755)
	shot := func(name string) {
		p := filepath.Join(keep, name)
		exec.Command(vmsh, "screenshot", vm, p).Run()
		t.Logf("the screen: %s", p)
	}
	running := func() bool {
		out, _ := exec.Command(vmsh, "status").CombinedOutput()
		return strings.Contains(string(out), vm+": running")
	}
	// waitStep waits for the computer's step; without it, what the machine shows and its agent's log are said
	waitStep := func(step string, limit time.Duration) {
		t.Helper()
		for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(5 * time.Second) {
			if st := srv.MarkStep(admin, company, computer); st != nil && st.Step == step {
				return
			}
		}
		shot("nostep-" + step + ".png")
		log := "(the machine isn't running)"
		if running() {
			log = agentLog()
		}
		t.Fatalf("no step %q in %s: %+v\nthe agent's log:\n%s", step, limit, srv.MarkStep(admin, company, computer), log)
	}
	// lockKey is the lock's own recovery key: the one the server holds that the drive didn't have before the lock
	lockKey := func() string {
		t.Helper()
		for i := 0; i < 60; i++ {
			for _, k := range srv.BitLockerKeys(admin, company, computer) {
				if !slices.Contains(recoveryIDs, k.Protector) {
					return k.Protector
				}
			}
			time.Sleep(5 * time.Second)
		}
		t.Fatalf("no new recovery key on the server: %+v (before the lock %v)", srv.BitLockerKeys(admin, company, computer), recoveryIDs)
		return ""
	}
	// typeKey types the recovery key on the recovery screen, until Windows answers: a key typed before the screen
	// was up is lost (typed again); the screen powers the machine off after a minute untouched (started again)
	typeKey := func(protector string) {
		t.Helper()
		t.Logf("typing the recovery key of %s", protector)
		password := strings.ReplaceAll(srv.ShowBitLockerKey(admin, company, computer, protector), "-", "")
		for try := 0; try < 5; try++ {
			if !running() {
				start := exec.Command(vmsh, "start", vm, "4096")
				start.Env = append(append(os.Environ(), "WM_VM_WAIT=0"), vmEnv...)
				if out, err := start.CombinedOutput(); err != nil {
					t.Fatalf("starting the machine on its recovery screen: %v %s", err, out)
				}
			}
			time.Sleep(30 * time.Second) // the recovery screen up
			// Shot before the first typing only: later the field may still show digits typed (a recovery password
			// is never kept)
			if try == 0 {
				shot(fmt.Sprintf("recovery-%s.png", protector[1:9]))
			}
			if out, err := exec.Command(vmsh, "keys", vm, "ctrl", password, "ret").CombinedOutput(); err != nil {
				t.Logf("typing: %v %s", err, out) // powered off meanwhile: started again
				continue
			}
			for deadline := time.Now().Add(4 * time.Minute); time.Now().Before(deadline); time.Sleep(10 * time.Second) {
				if b, err := boot(); err == nil && b != "" {
					return
				}
			}
		}
		t.Fatalf("the machine didn't start with its recovery key typed")
	}
	mark(verify.TypeLost, verify.MarkLock, "wmanager e2e: zwróć ten komputer / returnați acest calculator")
	waitStep("locked", 10*time.Minute)
	typed := lockKey()
	down(5 * time.Minute)
	typeKey(typed)
	// Started with its key, no found: locked again at once
	waitStep("relocked", 10*time.Minute)
	down(5 * time.Minute)
	mark(verify.TypeFound, "", "")
	typeKey(typed)
	run(root, nil, vmsh, "wait", vm)
	waitStep("found", 10*time.Minute)
	// Found: the TPM back, protection on, the typed key changed; a restart needs no key
	for i := 0; i < 30 && !strings.Contains(protected(), "Tpm"); i++ {
		time.Sleep(10 * time.Second)
	}
	if st := protected(); !strings.HasPrefix(st, "On ") || !strings.Contains(st, "Tpm") {
		t.Fatalf("after found: %s\n%s", st, agentLog())
	}
	for i := 0; i < 120; i++ { // given again at the found (the agent's next read, every 5 minutes, before)
		still := false
		for _, k := range srv.BitLockerKeys(admin, company, computer) {
			still = still || k.Protector == typed
		}
		if !still {
			break
		}
		time.Sleep(5 * time.Second)
	}
	for _, k := range srv.BitLockerKeys(admin, company, computer) {
		if k.Protector == typed {
			t.Fatalf("the key typed wasn't changed: %+v", srv.BitLockerKeys(admin, company, computer))
		}
	}
	run(root, nil, vmsh, "restart", vm)
	t.Logf("lost: locked, its key typed, locked again, found and unlocked: %s", protected())

	// --- v1.3 (decided 2026-12-16): employees (31a), their network drive, their leaving to a remote share ----------
	randomHex := func(n int) string {
		b := make([]byte, n)
		rand.Read(b)
		return hex.EncodeToString(b)
	}
	// libraryJob signs a single job of a library item for a computer, as wmanager-sign signs one the panel drafted:
	// its script the item's text, its values, the state's secrets named, valid as long as the item allows; its id
	libraryJob := func(name string, values map[string]string, secrets []string, limit int64, on string) string {
		t.Helper()
		it, ok := library.Find(name)
		if !ok || it.Kind != "once" {
			t.Fatalf("no single job %s in the library", name)
		}
		rules, err := verify.ParseJobRules(it.Text)
		if err != nil {
			t.Fatal(err)
		}
		life := time.Hour
		if rules.Life > 0 {
			life = rules.Life
		}
		if secrets == nil {
			secrets = []string{}
		}
		id, at := randomHex(16), srv.Now().Truncate(time.Second)
		raw, err := verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: at, Company: companyHex, ID: id,
			Computers: []string{on}, Script: srv.File(admin, company, it.Text), RunAs: "system", Secrets: secrets, StartAfter: at,
			Expires: at.Add(life), Limit: limit, Item: name, Values: values})
		if err != nil {
			t.Fatal(err)
		}
		js, err := key.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		srv.SubmitJob(admin, company, js)
		return id
	}
	// waitRun waits for the job's run on the computer to end (done, failed, refused, expired), limit at most
	waitRun := func(id, on string, limit time.Duration) servertest.Run {
		var r servertest.Run
		for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(10 * time.Second) {
			if r = srv.JobRun(company, id, on); slices.Contains([]string{"done", "failed", "refused", "expired"}, r.Status) {
				break
			}
		}
		return r
	}
	ranWith := func(what string, r servertest.Run, want ...string) {
		t.Helper()
		if r.Status != "done" || r.ExitCode == nil || *r.ExitCode != 0 {
			t.Fatalf("%s: %s %v %s\n%s\n%s", what, r.Status, r.ExitCode, r.Reason, r.Output, agentLog())
		}
		for _, w := range want {
			if !strings.Contains(r.Output, w) {
				t.Fatalf("%s: no %q in its output:\n%s", what, w, r.Output)
			}
		}
	}
	// The leavers' share's login, two secrets of the state (their values given once); the library's network-drive in
	// the group, a drive for each person's own folder on the share ({user}), with their own login
	for _, s := range []struct{ name, value string }{{"LeaversShareUser", "wmshare"}, {"LeaversSharePassword", sharePassword}} {
		salt := make([]byte, verify.SecretSaltSize)
		rand.Read(salt)
		stateSecrets[s.name] = verify.SecretHash(companyHex, s.name, salt, []byte(s.value))
		newSecrets = append(newSecrets, servertest.Secret{Name: s.name, Salt: salt, Value: []byte(s.value)})
	}
	driveItem, ok := library.Find("network-drive")
	example := []byte(`@{ Drive = 'Z:'; Share = '\\nas\documents' }`)
	if !ok || !bytes.Contains(driveItem.Text, example) {
		t.Fatalf("no network-drive in the library with its example's line %s", example)
	}
	withDrive := maps.Clone(withBL)
	withDrive["groups/e2e/logon/50-network-drive.ps1"] = srv.File(admin, company, bytes.Replace(driveItem.Text, example,
		[]byte(`@{ Drive = 'H:'; Share = '\\`+shareHost+`\home\{user}' }`), 1))
	signState(tags[0], listed, withDrive)
	waitApplied(serial)
	// account is a local account as the test reads it: enabled, its description (an employee's mark), an
	// administrator or not, its full name (base64 of its UTF-8: SSH's output is in the console's code page)
	account := func(name string) string {
		return strings.TrimSpace(ssh(`$u = Get-LocalUser -Name '` + name + `' -ErrorAction SilentlyContinue
			if (-not $u) { 'none'; return }
			$g = (Get-LocalGroup -SID S-1-5-32-544).Name
			$admins = @(([ADSI]"WinNT://./$g,group").psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) })
			'{0} {1} admin:{2} {3}' -f $u.Enabled, $u.Description, ($admins -contains $u.Name), [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$u.FullName))`))
	}
	// Joining: the account made by the library's employee-join with the values the panel gives (its full name in
	// Polish), a standard user without a password until the first sign-in
	employee, fullName := randomHex(16), "Józef Żółć E2E"
	joinID := libraryJob("employee-join", map[string]string{"employee": employee, "account": "wmemp1", "full_name": fullName,
		"min_length": "12"}, nil, 600, computer)
	ranWith("employee-join", waitRun(joinID, computer, 15*time.Minute), "The account wmemp1 was made for the employee")
	if got, want := account("wmemp1"), "True wmanager:e:"+employee+" admin:False "+base64.StdEncoding.EncodeToString([]byte(fullName)); got != want {
		t.Fatalf("the employee's account: %q, not %q", got, want)
	}
	// An account from before (a standard user with a password) adopted by employee-adopt: its mark, its password kept
	adopted := randomHex(16)
	oldFile := secretIn("wmold", testPassword())
	ssh(`$ErrorActionPreference = 'Stop'
		$p = (Get-Content -LiteralPath '` + oldFile + `' -Raw).Trim(); Remove-Item -LiteralPath '` + oldFile + `' -Force
		New-LocalUser -Name wmold -Password (ConvertTo-SecureString $p -AsPlainText -Force) -AccountNeverExpires | Out-Null
		Add-LocalGroupMember -SID S-1-5-32-545 -Member wmold -ErrorAction SilentlyContinue`)
	adoptID := libraryJob("employee-adopt", map[string]string{"employee": adopted, "account": "wmold", "min_length": "12"}, nil, 600, computer)
	ranWith("employee-adopt", waitRun(adoptID, computer, 15*time.Minute), "The account wmold is the employee's now: a standard user, its password as it was.")
	if got := account("wmold"); !strings.HasPrefix(got, "True wmanager:e:"+adopted+" admin:False") {
		t.Fatalf("the adopted account: %q", got)
	}
	// The employee's first sign-in: their password set (as Windows asks them to at the screen), the machine signing
	// them in by itself (Winlogon's automatic sign-in, the password in the LSA secret Windows keeps it in), where the
	// network drive maps their folder with their own login
	autologon := filepath.Join(work, "autologon.ps1")
	os.WriteFile(autologon, []byte(`param([Parameter(Mandatory = $true)][string]$User, [Parameter(Mandatory = $true)][string]$PasswordFile)
$ErrorActionPreference = 'Stop'
$Password = (Get-Content -LiteralPath $PasswordFile -Raw).Trim()
Remove-Item -LiteralPath $PasswordFile -Force
$u = [ADSI]"WinNT://./$User,user"
$u.SetPassword($Password)
$u.Put('PasswordExpired', 0)
$u.SetInfo()
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WmE2eLsa {
    [StructLayout(LayoutKind.Sequential)]
    struct ObjectAttributes {
        public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes;
        public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct LsaString { public ushort Length; public ushort MaximumLength; [MarshalAs(UnmanagedType.LPWStr)] public string Buffer; }
    [DllImport("advapi32.dll")]
    static extern uint LsaOpenPolicy(IntPtr system, ref ObjectAttributes attributes, uint access, out IntPtr policy);
    [DllImport("advapi32.dll")]
    static extern uint LsaStorePrivateData(IntPtr policy, ref LsaString key, ref LsaString data);
    [DllImport("advapi32.dll")]
    static extern uint LsaClose(IntPtr policy);
    [DllImport("advapi32.dll")]
    static extern int LsaNtStatusToWinError(uint status);
    static LsaString Of(string s) {
        LsaString l = new LsaString();
        l.Buffer = s; l.Length = (ushort)(s.Length * 2); l.MaximumLength = (ushort)(s.Length * 2 + 2);
        return l;
    }
    // 0 when the LSA secret is stored, else the Windows error
    public static int Store(string name, string value) {
        ObjectAttributes a = new ObjectAttributes();
        a.Length = Marshal.SizeOf(typeof(ObjectAttributes));
        IntPtr policy;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref a, 0x20, out policy);   // POLICY_CREATE_SECRET
        if (status != 0) return LsaNtStatusToWinError(status);
        try {
            LsaString k = Of(name), d = Of(value);
            return LsaNtStatusToWinError(LsaStorePrivateData(policy, ref k, ref d));
        } finally { LsaClose(policy); }
    }
}
'@
$code = [WmE2eLsa]::Store('DefaultPassword', $Password)
if ($code -ne 0) { throw "LSA secret DefaultPassword: error $code" }
$w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty -LiteralPath $w -Name AutoAdminLogon -Value '1'
Set-ItemProperty -LiteralPath $w -Name DefaultUserName -Value $User
Set-ItemProperty -LiteralPath $w -Name DefaultDomainName -Value $env:COMPUTERNAME
foreach ($v in 'DefaultPassword', 'AutoLogonCount') { Remove-ItemProperty -LiteralPath $w -Name $v -ErrorAction SilentlyContinue }
'automatic sign-in: ' + $User
`), 0o644)
	copyIn(autologon, `C:/wm-e2e/autologon.ps1`)
	empFile := secretIn("wmemp1", employeePassword)
	if out := ssh(`powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\wm-e2e\autologon.ps1 -User wmemp1 -PasswordFile '` +
		empFile + `'; "exit $LASTEXITCODE"`); !strings.Contains(out, "automatic sign-in: wmemp1") || !strings.Contains(out, "exit 0") {
		t.Fatalf("the employee's automatic sign-in:\n%s", out)
	}
	run(root, nil, vmsh, "restart", vm)
	mapped := `H: mapped to \\` + shareHost + `\home\wmemp1`
	logon := ""
	for deadline := time.Now().Add(10 * time.Minute); time.Now().Before(deadline); time.Sleep(15 * time.Second) {
		if logon = lastLog("logon"); strings.Contains(logon, mapped) {
			break
		}
	}
	if !strings.Contains(logon, mapped) {
		shot("employee-signin.png")
		t.Fatalf("the network drive at the employee's sign-in: no %q\n%s", mapped, logon)
	}
	// A file of theirs in the profile, to find in the copy
	marker := "wm-e2e " + randomHex(8)
	profile := strings.TrimSpace(ssh(`$ErrorActionPreference = 'Stop'
		$sid = (Get-LocalUser -Name wmemp1).SID.Value
		$p = (Get-CimInstance Win32_UserProfile | Where-Object SID -eq $sid).LocalPath
		New-Item -ItemType Directory -Force (Join-Path $p Documents) | Out-Null
		Set-Content -LiteralPath (Join-Path $p 'Documents\wm-e2e.txt') -Value '` + marker + `'
		$p`))
	// Leaving (31a): disabled, signed out, its automatic sign-in off, the profile copied to the share with the
	// share's own login (the job's secrets), robocopy's NTLM logon to another computer
	leaveDate := time.Now().UTC().Format("2006-01-02")
	leavers := `\\` + shareHost + `\leavers`
	leaveID := libraryJob("employee-leave", map[string]string{"employee": employee, "account": "wmemp1", "share": leavers,
		"leave_date": leaveDate}, []string{"LeaversShareUser", "LeaversSharePassword"}, 3600, computer)
	leave := waitRun(leaveID, computer, 70*time.Minute)
	ranWith("employee-leave", leave, "The account wmemp1 is disabled.", "session(s) signed out.", "Automatic sign-in as wmemp1 is off.",
		"Its profile "+profile+" is copied to "+leavers+`\wmemp1-`+leaveDate+`\WM-E2E: `, "The copy is complete.")
	if got := strings.Fields(ssh(`'enabled:' + (Get-LocalUser -Name wmemp1).Enabled
		'processes:' + @(Get-Process -IncludeUserName | Where-Object { $_.UserName -like '*\wmemp1' }).Count
		'autologon:' + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').AutoAdminLogon`)); !slices.Equal(got,
		[]string{"enabled:False", "processes:0", "autologon:0"}) {
		t.Fatalf("the employee after the leave: %v", got)
	}
	copied := "/shares/leavers/wmemp1-" + leaveDate + "/WM-E2E"
	onShare, err := samba(`cat '` + copied + `/Documents/wm-e2e.txt' && test -f '` + copied + `/NTUSER.DAT' && find '` + copied + `' -type f | wc -l`)
	if err != nil || !strings.Contains(onShare, marker) {
		ls, _ := samba(`ls -laR /shares/leavers | head -50`)
		t.Fatalf("the profile's copy on the share: %v %s\n%s", err, onShare, ls)
	}
	count := strings.Fields(onShare) // the marker's words, then the number of files
	t.Logf("employee-leave: the profile on the share, %s files", count[len(count)-1])
	// Removed (31a): the profile, then the account
	removeID := libraryJob("employee-remove", map[string]string{"employee": employee, "account": "wmemp1"}, nil, 900, computer)
	ranWith("employee-remove", waitRun(removeID, computer, 20*time.Minute), "Its profile "+profile+" was removed.", "The account wmemp1 was removed.")
	if got := strings.Fields(ssh(`'account:' + [bool](Get-LocalUser -Name wmemp1 -ErrorAction SilentlyContinue)
		'profile:' + (Test-Path -LiteralPath '` + profile + `')`)); !slices.Equal(got, []string{"account:False", "profile:False"}) {
		t.Fatalf("the employee after the removal: %v", got)
	}
	t.Log("employees: joined, adopted, their drive mapped, left with the profile on the share, removed")

	// --- v1.4 (decided 2026-12-23): the site's network known, its devices discovered, a printer watched and read ---
	// The server knows of the test's network from the machine's inventory (a new one), which also holds what Dell's
	// catalog lists for the machine told as a Latitude 5490 with an older BIOS (33a)
	freshInventory("v1.4's networks")
	lanInv, _ := srv.Inventory(admin, company, computer)
	lan := srv.NetworkOf(company, lanSubnet, lanRouter)
	if lan == "" {
		t.Fatalf("the server knows of no network %s behind %s: the inventory's adapters %v (errors %v)", lanSubnet, lanRouter,
			lanInv.Now["adapters"], lanInv.Errors)
	}
	firmware, _ := lanInv.Now["firmware"].(map[string]any)
	latest, _ := firmware["latest"].(map[string]any)
	newBIOS, _ := latest["version"].(string)
	if firmware["maker"] != "dell" || firmware["bios"] != dellBIOS || firmware["newer"] != true || newBIOS == "" {
		t.Fatalf("the inventory's firmware of the machine told as a Dell Latitude 5490 with BIOS %s: %v (errors %v)", dellBIOS,
			lanInv.Now["firmware"], lanInv.Errors)
	}
	t.Logf("Dell's catalog: BIOS %s of %v for the machine's %s", newBIOS, latest["released"], dellBIOS)
	// Its site given (an administrator's), then signed with discovery, monitoring and waking on, an SNMP login among
	// the state's secrets (the router's, tests/trials/v14-lan/snmpd.conf: the trial's throwaway values); the machine
	// listed with its adapter's MAC address there, and a computer to wake (enrolled, never started: its MAC address
	// made up), the wake action letting the group e2e wake the group wake
	srv.NameNetwork(admin, company, lan, "E2E LAN", "E2E office")
	snmpLogin := `{"version":"3","user":"wme2ev3","auth":"sha256","auth_pass":"wm-e2e-auth-pass","priv":"aes128","priv_pass":"wm-e2e-priv-pass"}`
	snmpSalt := make([]byte, verify.SecretSaltSize)
	rand.Read(snmpSalt)
	stateSecrets["PrinterSNMP"] = verify.SecretHash(companyHex, "PrinterSNMP", snmpSalt, []byte(snmpLogin))
	newSecrets = append(newSecrets, servertest.Secret{Name: "PrinterSNMP", Salt: snmpSalt, Value: []byte(snmpLogin)})
	lanMAC := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(ssh(`(Get-NetAdapter | Where-Object MacAddress -like '00-16-3E-77-01-*').MacAddress`)), "-", ":"))
	if _, err := net.ParseMAC(lanMAC); err != nil {
		t.Fatalf("the machine's adapter on the test's network: %q", lanMAC)
	}
	_, wakeTarget := srv.EnrollComputer(admin, company, "WM-WAKE")
	const wakeMAC = "00:16:3e:77:02:01"
	networks = []verify.Network{{ID: lan, Name: "E2E LAN", Site: "E2E office", Subnet: lanSubnet, GatewayMAC: lanRouter,
		Discovery: true, Monitoring: true, Wake: true, SNMP: []string{"PrinterSNMP"}}}
	actions = []verify.Action{{Name: verify.WakeAction, Groups: []string{"e2e"}, Targets: []string{"wake"}, RunAs: "system",
		Params: []verify.ActionParam{{Name: verify.ParamComputer, Kind: verify.ParamComputer}}, PerHour: 10, Limit: 60}}
	withLAN := []verify.Computer{{ID: computer, Name: "WM-E2E", Groups: []string{"e2e"}, MAC: lanMAC},
		{ID: wakeTarget, Name: "WM-WAKE", Groups: []string{"wake"}, MAC: wakeMAC}}
	signState(tags[0], withLAN, withDrive)
	waitApplied(serial)
	// The first discovery comes with the machine's next poll naming the network (16): the router, its names, ports
	// and SSDP's description found
	router := ""
	for deadline := time.Now().Add(20 * time.Minute); router == ""; time.Sleep(15 * time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("the test's router not discovered in 20 minutes: %v %v\n%s", srv.Discoveries(lan), srv.Devices(admin, company, lan), agentLog())
		}
		for _, d := range srv.Devices(admin, company, lan) {
			if d.MAC != lanRouter {
				continue
			}
			var names []string
			for _, n := range d.Names {
				names = append(names, n.Source+":"+n.Name)
			}
			router = fmt.Sprintf("%v %v ports %v, %s %s, names %v", d.MAC, d.IPv4, d.Ports, d.Maker, d.Model, names)
			if !slices.Contains(d.IPv4, "192.168.77.1") || !slices.Contains(d.Ports, 9100) || !slices.Contains(d.Ports, 631) ||
				!strings.Contains(router, "NAS-E2E") || !strings.Contains(router, "printer-e2e") {
				t.Fatalf("the test's router as discovered: %s", router)
			}
		}
	}
	t.Logf("discovered: %s", router)
	// Watched (38a): the router as a printer, read by SNMP v3 with the state's login (38b), and an address nothing
	// answers at; the networks' alerts on (an administrator's choice: off until then)
	srv.AlertKinds(admin, company, "device", "supply", "link", "new_device")
	printer := srv.WatchDevice(admin, company, lan, lanRouter, "", "E2E printer", "PrinterSNMP")
	nobody := srv.WatchDevice(admin, company, lan, "", "192.168.77.77", "E2E gone", "")
	nobodySince := time.Now()
	toner := ""
	for deadline := time.Now().Add(20 * time.Minute); toner == ""; time.Sleep(15 * time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("the printer not read by SNMP in 20 minutes: %+v\n%s", srv.Watched(admin, company, lan), agentLog())
		}
		for _, w := range srv.Watched(admin, company, lan) {
			if w.ID != printer || w.SNMPRead == nil {
				continue
			}
			for _, s := range w.SNMPRead.Supplies {
				if s.Name == "Black Toner Cartridge" {
					toner = fmt.Sprintf("%s %d of %d (up %v, %d ms)", s.Name, s.Level, s.Max, w.Up, w.RTT)
					if s.Level != 7 || s.Max != 100 || !w.Up {
						t.Fatalf("the printer's toner as read: %s", toner)
					}
				}
			}
			if toner == "" {
				t.Fatalf("the printer read without its toner: %+v", w.SNMPRead)
			}
		}
	}
	t.Logf("the printer read by SNMP v3: %s", toner)
	// Its alert (evaluated again a while: the kit's server evaluating the company meanwhile, it is left out)
	for i := 0; ; i++ {
		alerts := srv.EvaluateAlerts(admin, company)
		if slices.ContainsFunc(alerts, func(a string) bool {
			return strings.HasPrefix(a, "supply ") && strings.Contains(a, "Black Toner Cartridge")
		}) {
			break
		}
		if i == 6 {
			t.Fatalf("no alert of the printer's toner at 7%%: %v", alerts)
		}
		time.Sleep(10 * time.Second)
	}

	// --- v1.4 (17): the wake action: the machine sends the magic packet for the computer to wake -----------------------
	// What the router's cable carries to UDP 9, caught as it comes (a capture of its own, started first)
	wakeCapture := exec.Command("docker", "exec", lanName, "timeout", "300", "tcpdump", "-n", "-c", "1", "-U", "-w", "-", "-i", "tap0", "udp dst port 9")
	var pcap bytes.Buffer
	wakeCapture.Stdout = &pcap
	captureOut, err := wakeCapture.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := wakeCapture.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wakeCapture.Process.Kill() }) // a failure before its end: not left until its timeout
	listening, captureSaid := make(chan bool, 1), make(chan string, 1)
	go func() {
		var said []string
		for lines := bufio.NewScanner(captureOut); lines.Scan(); {
			if said = append(said, lines.Text()); strings.Contains(lines.Text(), "listening on") {
				select {
				case listening <- true:
				default: // said once: never waited on again
				}
			}
		}
		captureSaid <- strings.Join(said, "\n")
	}()
	select {
	case <-listening:
	case said := <-captureSaid:
		t.Fatalf("the capture ended at its start: %s", said)
	case <-time.After(30 * time.Second):
		t.Fatal("the capture didn't start in 30 seconds")
	}
	wakeRun, err := srv.StartAction(admin, company, verify.WakeAction, []string{computer}, map[string]string{verify.ParamComputer: wakeTarget})
	if err != nil {
		t.Fatalf("the wake action: %v", err)
	}
	var woken servertest.Run
	for deadline := time.Now().Add(5 * time.Minute); time.Now().Before(deadline); time.Sleep(5 * time.Second) {
		if woken = srv.ActionRun(company, wakeRun, computer); slices.Contains([]string{"done", "failed", "refused", "expired"}, woken.Status) {
			break
		}
	}
	if woken.Status != "done" || !strings.Contains(woken.Output, "Sent the magic packet for WM-WAKE ("+wakeMAC+") in ") {
		t.Fatalf("the wake action: %s %s %s\n%s", woken.Status, woken.Reason, woken.Output, agentLog())
	}
	said := <-captureSaid // its output read to its end before it is waited for
	wakeCapture.Wait()
	wakeHW, _ := net.ParseMAC(wakeMAC)
	magic := append(bytes.Repeat([]byte{0xff}, 6), bytes.Repeat(wakeHW, 16)...)
	if !bytes.Contains(pcap.Bytes(), magic) {
		t.Fatalf("no magic packet for %s on the test's network (%d bytes caught): %s", wakeMAC, pcap.Len(), said)
	}
	t.Logf("wake: %s; its magic packet on the test's network", strings.TrimSpace(woken.Output))

	// --- v1.4 (33d): the BIOS update of the machine told as a Dell, at once: fetched, checked, Dell's program run ----
	// A maintenance in the state (its window two hours on: the job's "now" counts as in it); the job fetches Dell's
	// file and checks it against the catalog and its signature; the agent then runs Dell's program (no one signed in:
	// no notice), which on a QEMU machine waits for Dell's BIOS interface, which it lacks (33d-2b-1: until the agent
	// ends it, 45 minutes): ended by the test once it ran 2 minutes, the install failed, the computer restarted in case
	// it staged something, BitLocker as before (suspended for that restart only) and the update's mark dropped, as the
	// server is told
	at = clock()
	maint = &verify.Maintenance{NoticeMinutes: 1, DeadlineDays: 3, Windows: window(at.Add(2*time.Hour), at.Add(3*time.Hour))}
	signState(tags[0], withLAN, withDrive)
	waitApplied(serial)
	bitlocker := protected()
	booted := strings.TrimSpace(ssh(`(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')`))
	var biosStates []string
	biosState := func() string {
		u := srv.BIOSUpdate(admin, company, computer)
		if u == nil {
			return ""
		}
		if len(biosStates) == 0 || biosStates[len(biosStates)-1] != u.State {
			biosStates = append(biosStates, u.State)
		}
		return u.State + " " + u.Version + ": " + u.Outcome
	}
	biosJob := libraryJob("bios-update", map[string]string{"when": "now"}, nil, 1800, computer)
	ranWith("bios-update", waitRun(biosJob, computer, 35*time.Minute), "Marked for the BIOS update at once: fetching it.",
		"Fetched and checked: BIOS "+newBIOS+",")
	dellEnded, looked := "", ""
	for deadline := time.Now().Add(20 * time.Minute); dellEnded == ""; time.Sleep(20 * time.Second) {
		st := biosState()
		switch {
		case strings.HasPrefix(st, "dropped ") || strings.Contains(st, "the install failed"):
			dellEnded = "ended (" + looked + "): " + st // the computer restarting after it
			continue
		case time.Now().After(deadline):
			t.Fatalf("Dell's program not run and ended in 20 minutes: %s (on the machine: %s)\n%s", st, looked, agentLog())
		}
		// The processes the install started (its PowerShell's, Windows' console host left out), ended once the first
		// has run 2 minutes, then none of them left; the machine may be restarting meanwhile, a booting Windows taking
		// the connection and never starting the session: not waited for long
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		cmd := exec.CommandContext(ctx, vmsh, "ssh", vm, `$install = @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
				Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*Install-BiosUpdate.ps1*' })
			if (-not $install) { 'none'; return }
			$all = @(Get-CimInstance Win32_Process)
			$todo = [Collections.Generic.Queue[uint32]]::new()
			$install | ForEach-Object { $todo.Enqueue($_.ProcessId) }
			$started = [Collections.Generic.List[object]]::new()
			while ($todo.Count) {
				$p = $todo.Dequeue()
				foreach ($c in $all) { if ($c.ParentProcessId -eq $p) { $todo.Enqueue($c.ProcessId); if ($c.Name -ne 'conhost.exe') { $started.Add($c) } } }
			}
			if (-not $started.Count) { 'started'; return }
			$first = $started | Sort-Object CreationDate | Select-Object -First 1
			if (((Get-Date) - $first.CreationDate).TotalMinutes -lt 2) { 'running ' + $first.Name; return }
			foreach ($c in $started) { Stop-Process -Id $c.ProcessId -Force -ErrorAction SilentlyContinue }
			Start-Sleep 3
			$left = @($started | Where-Object { Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue })
			if ($left) { 'left ' + (($left | ForEach-Object Name) -join ','); return }
			'ended ' + (($started | ForEach-Object Name) -join ',')`)
		cmd.WaitDelay = 5 * time.Second // vm.sh's ssh, its child, may keep the output open after vm.sh is killed
		out, err := cmd.Output()
		cancel()
		if looked = strings.TrimSpace(string(out)); err != nil {
			looked = fmt.Sprintf("no answer: %v", err)
		} else if strings.HasPrefix(looked, "ended ") {
			dellEnded = looked
		}
	}
	t.Logf("Dell's program %s", dellEnded)
	// The restart after it (a boot that hangs reset by vm.sh's wait), then the mark dropped, as the agent tells
	biosLast := ""
	for deadline := time.Now().Add(30 * time.Minute); ; time.Sleep(15 * time.Second) {
		if biosLast = biosState(); strings.HasPrefix(biosLast, "dropped ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the BIOS update not dropped after the restart in 30 minutes: %s (states %v)", biosLast, biosStates)
		}
		if _, err := boot(); err != nil {
			run(root, nil, vmsh, "wait", vm) // restarting: until Windows answers again (a boot that hangs reset)
		}
	}
	run(root, nil, vmsh, "wait", vm)
	if b := strings.TrimSpace(ssh(`(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')`)); b == booted {
		t.Fatalf("the BIOS update dropped without the restart after its install: %s (states %v)", biosLast, biosStates)
	}
	if !slices.Contains(biosStates, "restarting") || !strings.Contains(biosLast, "the install failed (exit code 1)") {
		t.Fatalf("the BIOS update's states %v, its last: %s\n%s", biosStates, biosLast, agentLog())
	}
	if got := protected(); got != bitlocker {
		t.Fatalf("BitLocker after the BIOS update's restart: %q, before it %q", got, bitlocker)
	}
	t.Logf("the BIOS update: states %v, the last %s", biosStates, biosLast)

	// --- v1.4 (38): the address nothing answers at, down 15 minutes: its alert; the network's link measured ---------
	if wait := 17*time.Minute - time.Since(nobodySince); wait > 0 {
		time.Sleep(wait)
	}
	for deadline := time.Now().Add(15 * time.Minute); ; time.Sleep(30 * time.Second) {
		alerts := srv.EvaluateAlerts(admin, company)
		if slices.ContainsFunc(alerts, func(a string) bool { return strings.HasPrefix(a, "device ") && strings.Contains(a, nobody) }) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no alert of the watched address down: %v\n%+v", alerts, srv.Watched(admin, company, lan))
		}
	}
	lanLink := srv.Link(admin, company, lan)
	if len(lanLink.Checks) == 0 || lanLink.Day.Sent == 0 {
		t.Fatalf("the network's link not measured: %+v", lanLink)
	}
	lastCheck := lanLink.Checks[0]
	t.Logf("the link: %d measurements, the last to %s past %s, %d of %d answered, DNS %s, %d outages", len(lanLink.Checks),
		lastCheck.Target, lastCheck.Hop, lastCheck.Answered, lastCheck.Sent, lastCheck.DNS, len(lanLink.Outages))
	// v1.4's part ends: the state without the networks, the wake action, the computer to wake and the maintenance
	maint, networks, actions = nil, nil, nil
	signState(tags[0], listed, withDrive)
	waitApplied(serial)

	// --- v1.3 (26c): the company closed, its agent refused and waiting; opened again, the agent back ---------------
	srv.CloseCompany(company)
	closed := ""
	for deadline := time.Now().Add(10 * time.Minute); time.Now().Before(deadline); time.Sleep(15 * time.Second) {
		closed = ssh(`'refused:' + [bool](Select-String -LiteralPath "$env:ProgramData\wmanager\state\agent\agent.log" -SimpleMatch 'its company is closed')
			'service:' + (Get-Service wmanager).Status`)
		if strings.Contains(closed, "refused:True") {
			break
		}
	}
	if got := strings.Fields(closed); !slices.Equal(got, []string{"refused:True", "service:Running"}) {
		t.Fatalf("the agent of a closed company: %v\n%s", got, agentLog())
	}
	srv.ReopenCompany(company)
	reopened := srv.Now()
	for deadline := time.Now().Add(15 * time.Minute); !srv.LastContact(computer).After(reopened); time.Sleep(15 * time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("the agent didn't ask the server again in 15 minutes after the company opened again:\n%s", agentLog())
		}
	}
	t.Logf("closed: the agent refused and waiting; opened again: asked again %s after", srv.LastContact(computer).Sub(reopened).Round(time.Second))

	// --- v1.3 (26c): the library's uninstall, nothing of wmanager left ---------------------------------------------
	uninstallID := libraryJob("uninstall", nil, nil, 300, computer)
	ranWith("uninstall", waitRun(uninstallID, computer, 10*time.Minute), "uninstall started")
	// Its task runs the agent's uninstall two minutes on, writes its end in the Application log (the source removed
	// after: the text in the event's data) and deletes itself
	uninstalled := ""
	for deadline := time.Now().Add(40 * time.Minute); time.Now().Before(deadline); time.Sleep(20 * time.Second) {
		uninstalled = ssh(`$e = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1 } -MaxEvents 100 -ErrorAction SilentlyContinue |
				Where-Object { $_.ProviderName -eq 'wmanager' -and ([string]$_.Message + ' ' + (($_.Properties | ForEach-Object { $_.Value }) -join ' ')) -like '*wmanager was removed from this computer*' }
			'service:' + [bool](Get-Service wmanager -ErrorAction SilentlyContinue)
			'logged:' + [bool]$e
			'task:' + [bool](Get-ScheduledTask -TaskName 'wmanager-uninstall-*' -ErrorAction SilentlyContinue)`)
		if slices.Equal(strings.Fields(uninstalled), []string{"service:False", "logged:True", "task:False"}) {
			break
		}
	}
	if got := strings.Fields(uninstalled); !slices.Equal(got, []string{"service:False", "logged:True", "task:False"}) {
		t.Fatalf("the uninstall's end: %v\n%s", got, ssh(`Get-WinEvent -LogName Application -MaxEvents 10 | Format-List TimeCreated, ProviderName, Id, Message`))
	}
	lastSeen := srv.LastContact(computer)
	left := strings.Fields(ssh(`$s = New-Object -ComObject Schedule.Service; $s.Connect()
		$tasks = $true; try { $null = $s.GetFolder('\wmanager') } catch { $tasks = $false }
		$key = $false
		foreach ($p in 'Microsoft Platform Crypto Provider', 'Microsoft Software Key Storage Provider') {
			try { $key = $key -or [Security.Cryptography.CngKey]::Exists('wmanager-agent', [Security.Cryptography.CngProvider]::new($p), [Security.Cryptography.CngKeyOpenOptions]::MachineKey) } catch {}
		}
		$d = "$env:ProgramData\wmanager"
		'tasks:' + $tasks
		'registry:' + (Test-Path HKLM:\SOFTWARE\wmanager)
		'key:' + $key
		'folder:' + (Test-Path -LiteralPath $d -PathType Container)
		'in-it:' + @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue).Count`))
	if !slices.Equal(left, []string{"tasks:False", "registry:False", "key:False", "folder:True", "in-it:0"}) {
		t.Fatalf("after the uninstall: %v", left)
	}
	// The program, put aside while it ran, gone with the restart; the computer never asked the server again
	run(root, nil, vmsh, "restart", vm)
	if got := strings.TrimSpace(ssh(`'program:' + (Test-Path 'C:\Program Files\wmanager')`)); got != "program:False" {
		t.Fatalf("after the uninstall and a restart: %s", got)
	}
	if lc := srv.LastContact(computer); !lc.Equal(lastSeen) {
		t.Fatalf("the computer asked the server after its uninstall: at %s (before %s)", lc, lastSeen)
	}
	t.Log("uninstall: the service, its tasks, its key, its registry, its program gone, its folder empty; the end in the Application log")
	// Enrolled again, a new computer (the old one removed from the server, as its administrators would): a new
	// installer, the same answers; the reset below needs an agent
	srv.RemoveComputer(admin, company, computer)
	os.WriteFile(installer, srv.Installer(admin, company, agentOf[tags[0]], 1), 0o644)
	copyIn(installer, `C:/wm-e2e/wmanager-agent-Acme.exe`)
	copyIn(answers, `C:/wm-e2e/answers.txt`)
	started = time.Now()
	out = ssh(`Get-Content C:\wm-e2e\answers.txt | & C:\wm-e2e\wmanager-agent-Acme.exe -lang en; Remove-Item C:\wm-e2e\answers.txt; "exit $LASTEXITCODE"`)
	t.Logf("the installer again, %s:\n%s", time.Since(started).Round(time.Second), out)
	for _, want := range []string{"The fingerprint matches", "made in its TPM", "Enrolled as WM-E2E", "The service wmanager is installed and running",
		"Provisioning with wmanager " + tags[0], "Provisioning finished.", "exit 0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the installer again: no %q\n%s", want, agentLog())
		}
	}
	computer2 := srv.Computer(company, "WM-E2E")
	if computer2 == "" || computer2 == computer {
		t.Fatalf("the computer enrolled again: %q (before %q)", computer2, computer)
	}
	signState(tags[0], []verify.Computer{{ID: computer2, Name: "WM-E2E", Groups: []string{"e2e"}}}, files)
	waitApplied(serial)

	// --- v1.3 (21c, 26a): the company's events at its syslog receiver; Loki asked to delete its older lines ---------
	// What the receiver got: RFC 5425's frames (the length, a space, the message) as socat wrote them, each message
	// RFC 5424's header and the event's JSON
	type event struct {
		Company struct {
			ID string `json:"id"`
		} `json:"company"`
		Type string         `json:"type"`
		Kind string         `json:"kind"`
		Data map[string]any `json:"data"`
	}
	received := func() []event {
		t.Helper()
		b, err := exec.Command("docker", "exec", syslogName, "cat", "/tmp/syslog.log").Output()
		if err != nil {
			t.Fatalf("the receiver's events: %v", err)
		}
		var evs []event
		for s := string(b); s != ""; {
			n, rest, ok := strings.Cut(s, " ")
			size, err := strconv.Atoi(n)
			if !ok || err != nil || size > len(rest) {
				break // one still being written
			}
			msg := rest[:size]
			s = rest[size:]
			var e event
			if i := strings.IndexByte(msg, '{'); i < 0 || json.Unmarshal([]byte(msg[i:]), &e) != nil {
				t.Fatalf("not an event of wmanager's: %.300s", msg)
			}
			evs = append(evs, e)
		}
		return evs
	}
	of := func(typ, kind, key, value string) func(event) bool {
		return func(e event) bool {
			v, _ := e.Data[key].(string)
			return e.Type == typ && e.Kind == kind && (key == "" || v == value)
		}
	}
	ended := func(job string, code float64) func(event) bool {
		return func(e event) bool {
			return of("run", "job", "job", job)(e) && e.Data["status"] == "done" && e.Data["exit_code"] == code
		}
	}
	wanted := []struct {
		what string
		is   func(event) bool
	}{
		{"the computer enrolled", of("computer", "enrolled", "computer", computer)},
		{"a step of its lost mark", of("computer", "lost_step", "computer", computer)},
		{"the computer removed", of("computer", "removed", "computer", computer)},
		{"the computer enrolled again", of("computer", "enrolled", "computer", computer2)},
		{"the signed job's run", ended(jobID, 3)},
		{"employee-leave's run", ended(leaveID, 0)},
		{"an administrator added (a security event)", of("security", "admins", "computer", computer)},
		{"a failed sign-in (a security event)", of("security", "signin_failed", "computer", computer)},
		{"the receiver added (the audit log)", of("audit", "receiver.add", "", "")},
		{"the Loki period set (the audit log)", of("audit", "retention.set", "", "")},
		{"the company's removal announced", of("company", "announced", "", "")},
		{"the company closed", of("company", "closed", "", "")},
		{"the company opened again", of("company", "reopened", "", "")},
	}
	var evs []event
	var missing []string
	for i := 0; i < 30; i++ { // a turn every 10 seconds
		evs, missing = received(), nil
		for _, w := range wanted {
			if !slices.ContainsFunc(evs, w.is) {
				missing = append(missing, w.what)
			}
		}
		if len(missing) == 0 {
			break
		}
		time.Sleep(10 * time.Second)
	}
	counts := map[string]int{}
	for _, e := range evs {
		counts[e.Type+" "+e.Kind]++
		if e.Company.ID != company {
			t.Fatalf("an event of another company: %+v", e)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("the syslog receiver didn't get: %s\n(it got %v; the receiver: %+v)", strings.Join(missing, "; "), counts, srv.Receivers(admin, company))
	}
	t.Logf("the syslog receiver: %d events: %v", len(evs), counts)
	// The company's Loki period (7 days, set with it) is shorter than the kit's Loki's: its retention run, once a day
	// for each company (the first an hour after the kit started, long done), asks Loki to delete the company's lines
	// older than that. Loki takes the request and carries it out only after its cancel period of 24 hours, which the
	// test can't wait for (nor has it lines a week old to delete): what is checked is that Loki took it, and holds it
	ret := srv.Retention(admin, company, lokiKeep)
	for i := 0; ret.LokiAt == nil; i++ {
		if i == 70 {
			t.Fatalf("the kit's server didn't ask Loki to delete the company's lines in 70 minutes: %+v", ret)
		}
		time.Sleep(time.Minute)
		ret = srv.Retention(admin, company, lokiKeep)
	}
	if ret.LokiError != "" {
		t.Fatalf("Loki didn't take the request to delete the company's lines: %s", ret.LokiError)
	}
	lokiGet := exec.Command("docker", "compose", "exec", "-T", "grafana", "wget", "-qO-", "--header", "X-Scope-OrgID: "+company,
		"http://loki:3100/loki/api/v1/delete")
	lokiGet.Dir, lokiGet.Env = kit, append(os.Environ(), env...)
	held, err := lokiGet.Output()
	var deletes []map[string]any
	if err != nil || json.Unmarshal(held, &deletes) != nil {
		t.Fatalf("Loki's delete requests: %v %s", err, held)
	}
	end := 0.0 // the newest end of the requests of the company's lines (Loki may hold one in parts)
	for _, d := range deletes {
		if q, _ := d["query"].(string); q == `{computer=~".+"}` {
			if e, ok := d["end_time"].(float64); ok && e > end {
				end = e
			}
		}
	}
	if age := time.Since(time.Unix(int64(end), 0)); age < 6*24*time.Hour || age > 8*24*time.Hour {
		t.Fatalf("Loki's delete requests of the company's lines don't end 7 days ago: %s", held)
	}
	t.Logf("Loki: the company's lines older than %s to be deleted, asked at %s", time.Unix(int64(end), 0).UTC().Format(time.DateTime), ret.LokiAt)

	// --- v1.3 (31): the library's reset, the very last: Windows comes back new -----------------------------------
	if os.Getenv("WMANAGER_E2E_RESET") != "1" {
		t.Log("the reset left out: WMANAGER_E2E_RESET=1 runs it (1 to 3 hours more)")
		return
	}
	// The drive's recovery key, given by the agent again (BitLocker stays on through the uninstall): deleted from the
	// server at the reset's start
	keys := 0
	for i := 0; i < 60 && keys == 0; i++ {
		if keys = len(srv.BitLockerKeys(admin, company, computer2)); keys == 0 {
			time.Sleep(10 * time.Second)
		}
	}
	if keys == 0 {
		t.Fatalf("no recovery key of the computer enrolled again on the server in 10 minutes (its agent gives them at its start):\n%s", agentLog())
	}
	resetID := libraryJob("reset", nil, nil, 1800, computer2)
	var resetAt *time.Time
	for i := 0; i < 120 && resetAt == nil; i++ {
		if resetAt, _ = srv.ResetMark(computer2); resetAt == nil {
			time.Sleep(5 * time.Second)
		}
	}
	if resetAt == nil {
		t.Fatalf("no reset mark on the server in 10 minutes: %+v\n%s", srv.JobRun(company, resetID, computer2), agentLog())
	}
	if k := srv.BitLockerKeys(admin, company, computer2); len(k) > 0 {
		t.Fatalf("the recovery keys still on the server after the reset's start (%d before): %+v", keys, k)
	}
	down(15 * time.Minute)
	downAt := time.Now()
	// SSH gone with the old Windows: the screen tells the end, the same for 15 minutes (the first page of Windows'
	// setup waits for a person), at least half an hour on (trials 33 and 41: about 50 minutes on Pro, 94 on Home); a
	// machine that answers SSH again is the old Windows back, not reset. A screen kept every 15 minutes
	screen := filepath.Join(work, "reset-screen.png")
	var seen [sha256.Size]byte
	changed, kept, shotAt := time.Now(), time.Time{}, downAt
	for time.Since(changed) < 15*time.Minute || time.Since(downAt) < 30*time.Minute {
		if time.Since(downAt) > 3*time.Hour {
			shot("reset-timeout.png")
			t.Fatalf("the reset's screen still changing 3 hours on")
		}
		time.Sleep(30 * time.Second)
		if _, err := boot(); err == nil {
			shot("reset-back.png")
			t.Fatalf("the machine answers SSH again %s after the reset began: Windows came back as it was", time.Since(downAt).Round(time.Second))
		}
		out, err := exec.Command(vmsh, "screenshot", vm, screen).CombinedOutput()
		b, rerr := os.ReadFile(screen)
		if err != nil || rerr != nil {
			// A screen the same is the reset's end only if there is one: a machine that turned off, or QEMU gone, has none
			if time.Since(shotAt) > 5*time.Minute {
				t.Fatalf("no screen of the machine for 5 minutes, %s after the reset began (off?): %v %v %s",
					time.Since(downAt).Round(time.Second), err, rerr, out)
			}
			continue
		}
		shotAt = time.Now()
		if h := sha256.Sum256(b); h != seen {
			seen, changed = h, time.Now()
		}
		if time.Since(kept) >= 15*time.Minute {
			kept = time.Now()
			os.WriteFile(filepath.Join(keep, fmt.Sprintf("reset-%03dmin.png", int(time.Since(downAt).Minutes()))), b, 0o644)
		}
	}
	exec.Command(vmsh, "keys", vm, "ctrl").Run() // the screen on again, if Windows turned it off meanwhile
	time.Sleep(5 * time.Second)
	shot("reset-done.png")
	// On the server: the mark stands (no failed run, the computer never asked again), the run never ended in error
	markAt, markFailed := srv.ResetMark(computer2)
	if markAt == nil || markFailed != nil {
		t.Fatalf("the reset's mark after it: at %v, failed %v", markAt, markFailed)
	}
	if lc := srv.LastContact(computer2); lc.After(downAt.Add(time.Minute)) {
		t.Fatalf("the computer asked the server at %s, after its reset began (%s)", lc, downAt)
	}
	if r := srv.JobRun(company, resetID, computer2); r.Status != "running" && r.Status != "done" {
		t.Fatalf("the reset's run: %+v", r)
	}
	t.Logf("reset: the screen still from %s on, %s after the restart; its mark on the server since %s; the %d recovery keys deleted at its start",
		changed.Format(time.TimeOnly), changed.Sub(downAt).Round(time.Minute), markAt.Format(time.DateTime), keys)
}

// The test's own services in Docker (v1.3), their images easy to change: a Samba share published on this computer at
// sambaPort (docs/testing.md: a port none of this computer's other projects takes), which the machine reaches at
// shareHost, and a syslog receiver over TLS on the kit's network, as siemName.
const (
	sambaImage  = "ghcr.io/servercontainers/samba:smbd-only-a3.25.1-s4.23.15-r0@sha256:7cd928672b082107f7a7269c25ddb9db60b64abfef692adcea849e3b4b874411"
	sambaName   = "wmanager-e2e-samba"
	sambaPort   = "55445"
	shareHost   = "10.0.2.100"
	syslogImage = "alpine/socat:1.8.1.3@sha256:c20bdf9720e300a0bf4995b28f795e45ff76ad1ad154a659e8e5f4e8e91e9ef6"
	syslogName  = "wmanager-e2e-syslog"
	siemName    = "siem.e2e.test"
	// v1.4's: the test's network (tests/trials/v14-lan), its router's cable at lanPort on Docker's bridge (UDP;
	// docs/testing.md), and the machine told as a Dell Latitude 5490 (its SKU, as Dell's catalog lists it) with a BIOS
	// older than the catalog's
	lanImage   = "wmanager-e2e-lan:e2e"
	lanName    = "wmanager-e2e-lan"
	lanPort    = "55446"
	lanSubnet  = "192.168.77.0/24"
	lanRouter  = "00:16:3e:77:00:01"
	dellBIOS   = "1.20.0"
	dellSMBIOS = "type=0,vendor=Dell Inc.,version=" + dellBIOS + ",date=03/02/2024;type=1,manufacturer=Dell Inc.,product=Latitude 5490,sku=0816"
	lokiKeep   = 90 // the kit's Loki's retention in days (WMANAGER_LOKI_KEEP)
)

// testPassword is a password made for one run: letters, digits and dashes only (Samba's start passes it through
// echo -e, a docker env file takes it as it is, a PowerShell string in single quotes too).
func testPassword() string {
	b := make([]byte, 8)
	rand.Read(b)
	return "Wm-" + hex.EncodeToString(b) + "-E2e"
}

// testTLS makes a CA of the test's own and a server certificate it signed for the name (P-256, two days): PEM.
func testTLS(t *testing.T, name string) (ca, cert, key []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wmanager e2e CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
}
