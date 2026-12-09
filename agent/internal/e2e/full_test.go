package e2e

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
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
// alerts, the compliance report, and a lost computer locked, its key typed, locked again, found and unlocked.
//
//	WMANAGER_VM_FULL=pro go test -run TestFullOnWindowsVM -timeout 6h -v ./agent/internal/e2e/
//
// Needs docker (with compose), git, go, openssl, osslsigncode and zip; WMANAGER_E2E_RELEASES=<folder> keeps the two
// releases built there for another run (built again only when missing), WMANAGER_E2E_KEEP=<folder> the screens
// shot (the recovery screen, one a step didn't come on). It reverts the machine to "clean", starts it (4096 MB) and
// stops it at the end.
func TestFullOnWindowsVM(t *testing.T) {
	vm := os.Getenv("WMANAGER_VM_FULL")
	if vm == "" {
		t.Skip("WMANAGER_VM_FULL=pro (a test machine with a saved state \"clean\": tests/vm/vm.sh)")
	}
	for _, c := range []string{"docker", "git", "go", "openssl", "osslsigncode", "zip", "curl"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Fatalf("%s not found", c)
		}
	}
	_, file, _, _ := runtime.Caller(0)
	root, _ := filepath.Abs(filepath.Join(filepath.Dir(file), "..", "..", ".."))
	work := t.TempDir()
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

	// --- The self-hosting kit, as a release's folder holds it, with the server's sources for its image -----------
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
	// The test's own: the database reachable from here (a network that isn't internal), the releases as a folder
	os.WriteFile(filepath.Join(kit, "e2e.yml"), []byte(`services:
  postgres:
    networks: [data, monitor, e2e]
    ports: ["127.0.0.1:`+dbPort+`:5432"]
  wmanager:
    environment:
      WMANAGER_RELEASES: file:///releases
    volumes:
      - `+rels+`:/releases:ro
networks:
  e2e: {}
`), 0o644)
	env := []string{"COMPOSE_PROJECT_NAME=" + project, "COMPOSE_FILE=docker-compose.yml:e2e.yml",
		"WMANAGER_IMAGE=wmanager-server:e2e-" + project, "CADDY_HTTP_PORT=" + free(), "CADDY_HTTPS_PORT=" + https,
		"CADDY_GLOBAL=local_certs", "PANEL_PORT_SUFFIX=:" + https, "GRAFANA_DOMAIN=grafana.e2e.test",
		"PANEL_DOMAIN=" + panelName, "ACME_EMAIL=e2e@example.test", "WMANAGER_RELEASES=file://" + rels}
	t.Cleanup(func() {
		down := exec.Command("docker", "compose", "down", "-v")
		down.Dir, down.Env = kit, append(os.Environ(), env...)
		down.Run()
		exec.Command("docker", "image", "rm", "wmanager-server:e2e-"+project).Run()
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
	serial := int64(0)
	var maint *verify.Maintenance // v1.1's maintenance, none before its part
	signState := func(tag string, computers []verify.Computer, files map[string]string) {
		t.Helper()
		serial++
		raw, err := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
			Company: companyHex, Admins: 1, Serial: serial, Server: srv.URL, Release: certHash[tag], Settings: verify.DefaultSettings(),
			Computers: computers, Files: files, Version: verify.Version{Name: tag, Files: relFiles[tag]}, Secrets: map[string]string{},
			Maintenance: maint})
		if err != nil {
			t.Fatal(err)
		}
		st, err := key.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		srv.SubmitState(admin, company, st)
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
	run(root, nil, vmsh, "start", vm, "4096")
	t.Cleanup(func() { exec.Command(vmsh, "stop", vm).Run() })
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
	// Of a new inventory, with BitLocker on: the server takes one an hour at most (inventory.Every), so the one before
	// is let age, the payload's file removed and the jobs run again
	last, _ := srv.Inventory(admin, company, computer)
	if last == nil {
		t.Fatal("no inventory on the server before the compliance report")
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
				start.Env = append(os.Environ(), "WM_VM_WAIT=0")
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
}
