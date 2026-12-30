// Package e2e runs wmanager-agent on a Windows test machine (tests/vm/vm.sh) against a test server on this
// computer: enrolled at the console with its key in the machine's TPM, installed as the service, taking a state
// kept on the server, then removed. It runs only when asked: WMANAGER_VM=pro (a machine that runs) and
// WMANAGER_TEST_DATABASE_URL.
package e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/certtag"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The test machine reaches this computer's loopback at 10.0.2.2 (QEMU's user network); the server's certificate is
// for example.com, which the machine's hosts file points there for the test.
const hostsLine = "10.0.2.2 example.com # wmanager e2e"

func TestOnWindowsVM(t *testing.T) {
	vm := os.Getenv("WMANAGER_VM")
	if vm == "" {
		t.Skip("WMANAGER_VM=pro (a test machine that runs: tests/vm/vm.sh start pro)")
	}
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..", "..")
	vmsh := filepath.Join(root, "tests", "vm", "vm.sh")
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

	// The server, a company with its first admin list, and a token; its clock keeps up with the machine's (the test
	// takes longer than a signed request's minutes)
	srv := servertest.NewAt(t, "example.com")
	stopClock := make(chan struct{})
	t.Cleanup(func() { close(stopClock) })
	go func() {
		last := time.Now()
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-stopClock:
				return
			case now := <-tick.C:
				srv.Advance(now.Sub(last))
				last = now
			}
		}
	}()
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
	token := srv.EnrollmentToken(admin, company, 1)

	// The program, the server's certificate and the answers, to the machine
	work := t.TempDir()
	exe := filepath.Join(work, "wmanager-agent.exe")
	build := exec.Command("go", "build", "-o", exe, "./agent/cmd/wmanager-agent")
	build.Dir, build.Env = root, append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	cert := filepath.Join(work, "server.cer")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate.Raw}), 0o600)
	answers := filepath.Join(work, "answers.txt")
	os.WriteFile(answers, []byte(token+"\n"+fingerprint+"\nVM-E2E\n"), 0o600)
	ssh(`New-Item -ItemType Directory -Force C:\wmtest | Out-Null`)
	copyIn(exe, `C:/wmtest/wmanager-agent.exe`)
	copyIn(cert, `C:/wmtest/server.cer`)
	copyIn(answers, `C:/wmtest/answers.txt`)
	cleanup := `$ErrorActionPreference = 'SilentlyContinue'
		Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 'C:\wmtest\server.cer').Thumbprint | Remove-Item
		$h = "$env:SystemRoot\System32\drivers\etc\hosts"; (Get-Content $h) | Where-Object { $_ -notlike '*# wmanager e2e' } | Set-Content $h
		Remove-Item -Recurse -Force C:\wmtest`
	t.Cleanup(func() { exec.Command(vmsh, "ssh", vm, cleanup).Run() })
	// An agent a run cut short left (its cleanup refused, say): removed by this one first
	ssh(`if (Test-Path 'C:\Program Files\wmanager\wmanager-agent.exe') { 'yes' | & C:\wmtest\wmanager-agent.exe uninstall -lang en }`)
	// The payload's records of a run before (a script done, the inventory made): the VM isn't reverted between runs
	ssh(`$s = "$env:ProgramData\wmanager\state"
		foreach ($f in 'scripts-done.txt', 'scripts-failed.txt', 'jobs-state.txt', 'inventory.json') {
			if (Test-Path "$s\$f") { Remove-Item "$s\$f" -Force }
		}`)
	ssh(`$ErrorActionPreference = 'Stop'
		Import-Certificate -FilePath C:\wmtest\server.cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
		Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "` + "`r`n" + hostsLine + `"`)
	// Removed at the end whatever happens before, so that the next run starts clean
	t.Cleanup(func() {
		exec.Command(vmsh, "ssh", vm, `$p = 'C:\Program Files\wmanager\wmanager-agent.exe'
			if (-not (Test-Path $p)) { $p = 'C:\wmtest\wmanager-agent.exe' }
			if (Test-Path $p) { 'yes' | & $p uninstall -lang en }`).Run()
	})

	// The company's first state, before the computer is enrolled: its version's payload is a release the server
	// keeps (here one whose Provision.ps1 only says it ran), which the installer provisions the computer with (7a)
	var stub bytes.Buffer
	zw := zip.NewWriter(&stub)
	pw, _ := zw.Create("wmanager/Provision.ps1")
	pw.Write([]byte("param([string]$ComputerName, [string]$Lang)\r\n\"provisioned name=$ComputerName lang=$Lang\" | Set-Content C:\\wmtest\\provisioned.txt\r\nexit 0\r\n"))
	zw.Close()
	stubRel, stubCert := srv.ReleaseOf("v0.9.0", []byte("MZ not taken: the state names no agent"), stub.Bytes())
	stubZipHash := sha256.Sum256(stubRel["wmanager-v0.9.0.zip"])
	raw, _ = verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
		Company: hex.EncodeToString(func() []byte { h := first.Hash(); return h[:] }()), Admins: 1, Serial: 1, Server: srv.URL,
		Release: stubCert, Settings: verify.DefaultSettings(), Computers: []verify.Computer{}, Files: map[string]string{},
		Version: verify.Version{Name: "v0.9.0", Files: map[string]string{"wmanager-v0.9.0.zip": hex.EncodeToString(stubZipHash[:])}},
		Secrets: map[string]string{}})
	st, _ := key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(admin, company, st)

	// Enrolled at the console, its key in the TPM, the service installed as SYSTEM
	out := ssh(`Get-Content C:\wmtest\answers.txt | & C:\wmtest\wmanager-agent.exe enroll -lang en -server ` + srv.URL + `; Remove-Item C:\wmtest\answers.txt; "exit $LASTEXITCODE"`)
	t.Log(out)
	for _, want := range []string{"says the token is for the company Acme", "The fingerprint matches", "made in its TPM",
		"The computer's fingerprint is", "The service wmanager is installed and running", "Provisioning with wmanager v0.9.0", "exit 0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("enrolling: no %q", want)
		}
	}
	// ... and provisioned in the same console, with the payload the state names
	if got := ssh(`Get-Content C:\wmtest\provisioned.txt; Remove-Item C:\wmtest\provisioned.txt`); !strings.Contains(got, "provisioned name=VM-E2E lang=en") {
		t.Fatalf("provisioned: %q", got)
	}
	if got := ssh(`(Get-CimInstance Win32_Service -Filter "Name='wmanager'").StartName`); !strings.Contains(got, "LocalSystem") {
		t.Fatalf("the service runs as %q", got)
	}
	// By the accounts' SIDs (their names depend on Windows' language): the folder and its files, SYSTEM's and the
	// administrators' only, and theirs to own
	acl := ssh(`$d = "$env:ProgramData\wmanager\state\agent"
		foreach ($p in @($d) + (Get-ChildItem $d -Force).FullName) {
			$a = Get-Acl $p
			$who = $a.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique
			"$((Split-Path $p -Leaf)) owner=$($a.GetOwner([Security.Principal.SecurityIdentifier]).Value) access=$($who -join ',')"
		}`)
	t.Log(acl)
	for _, line := range strings.Split(strings.TrimSpace(acl), "\n") {
		line = strings.TrimSpace(line)
		_, rest, _ := strings.Cut(line, " owner=")
		owner, access, _ := strings.Cut(rest, " access=")
		if owner != "S-1-5-32-544" && owner != "S-1-5-18" || access != "S-1-5-18,S-1-5-32-544" {
			t.Fatalf("the folder's security: %s", line)
		}
	}

	// A state kept on the server reaches the service (the first, signed before the computer was enrolled)
	status := ""
	for i := 0; i < 30; i++ {
		status = ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' status -lang en`)
		if strings.Contains(status, "State held: 1, under admin list 1.") {
			break
		}
		time.Sleep(2 * time.Second)
	}
	t.Log(status)
	if !strings.Contains(status, "State held: 1, under admin list 1.") || !strings.Contains(status, "The service wmanager: running.") ||
		!strings.Contains(status, fingerprint) {
		t.Fatalf("the service didn't take the state:\n%s\n%s", status, ssh(`Get-Content "$env:ProgramData\wmanager\state\agent\agent.log" -Tail 20`))
	}

	// A state listing the computer, with its group's files: the verified copy written, SYSTEM's and the
	// administrators' only, and its view as wmanager-agent verify gives it
	computer := strings.TrimSpace(ssh(`(Get-Content "$env:ProgramData\wmanager\state\agent\identity.json" | ConvertFrom-Json).computer`))
	list := srv.File(admin, company, []byte("vlc\n"))
	// The group's script declares a secret, and writes what it gets where the test reads it
	script := srv.File(admin, company, []byte("# wmanager-secrets: Wifi\nSet-Content C:\\wmtest\\secret.txt $env:WMANAGER_SECRET_WIFI\n"+
		"Write-Output \"the secret: $env:WMANAGER_SECRET_WIFI\"\nWrite-Output 'hello from the office'\n"))
	companyHex := hex.EncodeToString(func() []byte { h := first.Hash(); return h[:] }())
	wifiSalt := bytes.Repeat([]byte{9}, 16)
	other := srv.File(admin, company, []byte("Write-Output 'not for this computer'\n"))
	raw, _ = verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
		Company: hex.EncodeToString(func() []byte { h := first.Hash(); return h[:] }()), Admins: 1, Serial: 2, Server: srv.URL,
		Release: strings.Repeat("ab", 32), Settings: verify.DefaultSettings(),
		Computers: []verify.Computer{{ID: computer, Name: "WM-TEST", Groups: []string{"office"}}},
		Files:     map[string]string{"choco-reqs.txt": list, "groups/office/scripts/10-hello.ps1": script, "groups/finance/x.ps1": other},
		Version:   verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets:   map[string]string{"Wifi": verify.SecretHash(companyHex, "Wifi", wifiSalt, []byte("wifi-from-the-state"))}})
	st, _ = key.SignStatement(raw, softkey.Options{})
	srv.SubmitStateSecrets(admin, company, st, []servertest.Secret{{Name: "Wifi", Salt: wifiSalt, Value: []byte("wifi-from-the-state")}})
	view := ""
	for i := 0; i < 30; i++ {
		view = ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' verify; "exit $LASTEXITCODE"`)
		if strings.Contains(view, `"serial":2`) {
			break
		}
		time.Sleep(2 * time.Second)
	}
	t.Log(view)
	for _, want := range []string{`"serial":2`, `"groups":["office"]`, `"listed":true`, `"name":"WM-TEST"`,
		`"groups/office/scripts/10-hello.ps1":"` + script + `"`, `"choco-reqs.txt":"` + list + `"`, "exit 0"} {
		if !strings.Contains(view, want) {
			t.Fatalf("verify: no %s\n%s", want, ssh(`Get-Content "$env:ProgramData\wmanager\state\agent\agent.log" -Tail 20`))
		}
	}
	if strings.Contains(view, "finance") {
		t.Fatal("another group's file in the view")
	}
	copied := ssh(`$m = "$env:ProgramData\wmanager\state\managed"
		Get-Content "$m\files\groups\office\scripts\10-hello.ps1"
		"finance: " + (Test-Path "$m\files\groups\finance")
		$a = Get-Acl $m
		$who = $a.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique
		"owner=$($a.GetOwner([Security.Principal.SecurityIdentifier]).Value) access=$($who -join ',')"`)
	t.Log(copied)
	if !strings.Contains(copied, "hello from the office") || !strings.Contains(copied, "finance: False") ||
		!strings.Contains(copied, "access=S-1-5-18,S-1-5-32-544") {
		t.Fatalf("the verified copy:\n%s", copied)
	}
	// The payload runs it, as SYSTEM from a scheduled task as its tasks do (verify's input and output redirected, a
	// console of its own): the content of the agent's view, the group's script run once checked against its hash
	copyIn(filepath.Join(root, "lib"), "C:/wmtest/payload-lib")
	copyIn(filepath.Join(root, "lang"), "C:/wmtest/payload-lang")
	ran := ssh(`New-Item -ItemType Directory -Force C:\wmtest\payload | Out-Null
		if (Test-Path C:\wmtest\payload\lib) { Remove-Item C:\wmtest\payload\lib, C:\wmtest\payload\lang -Recurse -Force }
		Move-Item C:\wmtest\payload-lib C:\wmtest\payload\lib; Move-Item C:\wmtest\payload-lang C:\wmtest\payload\lang
		Set-Content C:\wmtest\payload\run.ps1 @'
& {
    $ErrorActionPreference = 'Stop'
    try {
        . C:\wmtest\payload\lib\Common.ps1; . C:\wmtest\payload\lib\Choco.ps1; . C:\wmtest\payload\lib\Managed.ps1
        Initialize-WmLanguage -Lang 'en'
        $started = Get-Date
        $c = Get-WmManagedContent -Config @{}
        "agent=$(Test-WmAgentMode) seconds=$([int]((Get-Date) - $started).TotalSeconds)"
        "scripts=" + ((@($c.Scripts) | ForEach-Object Path) -join ',')
        "packages=" + ((@($c.Requirements) | ForEach-Object Name) -join ',')
        $cfg = @{ UpdateTime = '06:00' }
        Use-WmAgentConfig $cfg
        "update=" + $cfg.UpdateTime + " " + (@($cfg.UpdateDays) -join ',') + " log=" + $cfg.LogRetentionDays
        Invoke-WmGroupScripts -Config @{}
        "done=" + (Get-Content "$env:ProgramData\wmanager\state\scripts-done.txt" -Raw)
        "secret=" + (Get-Content C:\wmtest\secret.txt -Raw).Trim()
        . C:\wmtest\payload\lib\Inventory.ps1
        $started = Get-Date
        "inventory=$(Invoke-WmInventory -Hours 20) seconds=$([int]((Get-Date) - $started).TotalSeconds)"
    } catch { "error: " + $_ }
} *>&1 | Out-File C:\wmtest\payload\out.txt -Encoding utf8
'@
		$t = 'wmanager-e2e-payload'
		$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\wmtest\payload\run.ps1'
		Register-ScheduledTask -TaskName $t -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null
		Start-ScheduledTask -TaskName $t
		$deadline = (Get-Date).AddMinutes(4)
		do { Start-Sleep 2 } while ((Get-ScheduledTask -TaskName $t).State -eq 'Running' -and (Get-Date) -lt $deadline)
		Unregister-ScheduledTask -TaskName $t -Confirm:$false
		Get-Content C:\wmtest\payload\out.txt`)
	t.Log(ran)
	// The value sealed: not in the file as it is, nor as the JSON it is sealed in has it (base64)
	sealed := ssh(`[IO.File]::ReadAllText("$env:ProgramData\wmanager\state\agent\secrets.bin")`)
	if strings.Contains(sealed, "wifi-from-the-state") || strings.Contains(sealed, base64.StdEncoding.EncodeToString([]byte("wifi-from-the-state"))) ||
		strings.Contains(sealed, `"hash"`) {
		t.Fatal("the secrets kept unsealed")
	}
	for _, want := range []string{"agent=True", "scripts=groups/office/scripts/10-hello.ps1", "packages=vlc",
		"update=12:00 Monday,Tuesday,Wednesday,Thursday,Friday,Saturday,Sunday log=90", "done=groups/office/scripts/10-hello.ps1",
		"secret=wifi-from-the-state", "the secret: ***"} {
		if !strings.Contains(ran, want) {
			t.Fatalf("the payload on the agent's copy: no %s\n%s", want, ran)
		}
	}
	if strings.Contains(ran, "error:") {
		t.Fatalf("the payload on the agent's copy:\n%s", ran)
	}
	// The inventory the payload wrote, as SYSTEM, given the server by the agent at its next round
	inv, _ := srv.Inventory(admin, company, computer)
	for i := 0; i < 60 && inv == nil; i++ {
		time.Sleep(2 * time.Second)
		inv, _ = srv.Inventory(admin, company, computer)
	}
	if inv == nil {
		t.Fatalf("no inventory reached the server:\n%s", ran)
	}
	sys, _ := inv.Inventory["system"].(map[string]any)
	progs, _ := inv.Inventory["programs"].(map[string]any)
	sec, _ := inv.Inventory["security"].(map[string]any)
	var sections []string
	for k := range inv.Inventory {
		sections = append(sections, k)
	}
	slices.Sort(sections)
	t.Logf("the inventory: sections %v, errors %v, build %v, %d programs, last user %v, admins %v, secure boot %v",
		sections, inv.Errors, sys["build"], len(progs), inv.Inventory["last_user"], inv.Inventory["local_admins"], sec["secure_boot"])
	if !strings.Contains(ran, "inventory=True") || sys["build"] == nil || sys["serial"] == nil || len(progs) == 0 ||
		inv.Inventory["local_admins"] == nil || sec == nil || inv.Errors["system"] != "" || inv.Errors["programs"] != "" {
		t.Fatalf("the inventory: %+v", inv)
	}

	// A signed job, as SYSTEM: handed at the poll, run with its secret; its output (masked, an accented letter read
	// through the console's code page) and its exit code on the server
	jobScript := srv.File(admin, company, []byte("Write-Output \"job as $env:USERNAME, the secret: $env:WMANAGER_SECRET_WIFI\"\n"+
		"Write-Output 'café'\nWrite-Error 'to the error stream'\nexit 7\n"))
	jobID := strings.Repeat("ab", 16)
	jobAt := srv.Now().Truncate(time.Second)
	raw, _ = verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: jobAt, Company: companyHex, ID: jobID,
		Computers: []string{computer}, Script: jobScript, RunAs: "system", Secrets: []string{"Wifi"}, StartAfter: jobAt,
		Expires: jobAt.Add(time.Hour), Limit: 120})
	js, _ := key.SignStatement(raw, softkey.Options{})
	srv.SubmitJob(admin, company, js)
	var jr servertest.Run
	for i := 0; i < 60; i++ {
		if jr = srv.JobRun(company, jobID, computer); jr.Status == "done" || jr.Status == "failed" || jr.Status == "refused" {
			break
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("the job: %s %v %q %s", jr.Status, jr.ExitCode, jr.Output, jr.Reason)
	if jr.Status != "done" || jr.ExitCode == nil || *jr.ExitCode != 7 || !strings.Contains(jr.Output, "the secret: ***") ||
		strings.Contains(jr.Output, "wifi-from-the-state") || !strings.Contains(jr.Output, "café") || !strings.Contains(jr.Output, "to the error stream") {
		t.Fatalf("the signed job: %+v", jr)
	}

	// A signed job run as the person signed in (the test's VM signs one in at start): in their session, as them
	userScript := srv.File(admin, company, []byte("Write-Output \"user=$env:USERNAME session=$((Get-Process -Id $PID).SessionId) secret=$env:WMANAGER_SECRET_WIFI\"\n"+
		"Set-Content relative.txt 'written where it runs' -ErrorAction Stop\nGet-Content relative.txt\n"))
	userJobID := strings.Repeat("cd", 16)
	userAt := srv.Now().Truncate(time.Second)
	raw, _ = verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: userAt, Company: companyHex, ID: userJobID,
		Computers: []string{computer}, Script: userScript, RunAs: "user", Secrets: []string{"Wifi"}, StartAfter: userAt,
		Expires: userAt.Add(4 * time.Minute), Limit: 120})
	us, _ := key.SignStatement(raw, softkey.Options{})
	srv.SubmitJob(admin, company, us)
	var ur servertest.Run
	for i := 0; i < 150; i++ {
		if ur = srv.JobRun(company, userJobID, computer); ur.Status == "done" || ur.Status == "failed" || ur.Status == "refused" {
			break
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("the job as the user: %s %q %s", ur.Status, ur.Output, ur.Reason)
	if ur.Status != "done" || ur.ExitCode == nil || *ur.ExitCode != 0 || !strings.Contains(ur.Output, "user=tester ") ||
		strings.Contains(ur.Output, "session=0 ") || !strings.Contains(ur.Output, "secret=***") || strings.Contains(ur.Output, "wifi-from-the-state") ||
		!strings.Contains(ur.Output, `(as `) || !strings.Contains(ur.Output, "written where it runs") {
		t.Fatalf("the job as the user: %+v", ur)
	}

	// An older copy put back is refused: state 3 applied, then state 2's put back
	ssh(`Copy-Item "$env:ProgramData\wmanager\state\managed\state.json" C:\wmtest\state2.json`)
	raw, _ = verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
		Company: hex.EncodeToString(func() []byte { h := first.Hash(); return h[:] }()), Admins: 1, Serial: 3, Server: srv.URL,
		Release: strings.Repeat("ab", 32), Settings: verify.DefaultSettings(),
		Computers: []verify.Computer{{ID: computer, Name: "WM-TEST", Groups: []string{"office"}}},
		Files:     map[string]string{"choco-reqs.txt": list, "groups/office/scripts/10-hello.ps1": script},
		Version:   verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ = key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(admin, company, st)
	for i := 0; i < 30; i++ {
		if view = ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' verify; "exit $LASTEXITCODE"`); strings.Contains(view, `"serial":3`) {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if !strings.Contains(view, `"serial":3`) {
		t.Fatalf("state 3 not applied:\n%s", view)
	}
	refused := ssh(`Copy-Item C:\wmtest\state2.json "$env:ProgramData\wmanager\state\managed\state.json" -Force
		& 'C:\Program Files\wmanager\wmanager-agent.exe' verify; "exit $LASTEXITCODE"`)
	t.Log(refused)
	if !strings.Contains(refused, "exit 1") || !strings.Contains(refused, "isn't the state applied") {
		t.Fatalf("an older copy put back verified:\n%s", refused)
	}
	// ... and written again by the agent after the poll under way (50 seconds at most): the copy isn't the one applied
	// any more
	for i := 0; i < 45; i++ {
		if view = ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' verify; "exit $LASTEXITCODE"`); strings.Contains(view, `"serial":3`) {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if !strings.Contains(view, `"serial":3`) {
		t.Fatalf("the copy not written again:\n%s", view)
	}

	// An action approved in advance (a state with one), started from the panel without a key: run with its parameter
	actScript := srv.File(admin, company, []byte("Write-Output \"action n=$env:WMANAGER_PARAM_N as $env:USERNAME\"\n"))
	lo, hi := int64(0), int64(9)
	raw, _ = verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
		Company: companyHex, Admins: 1, Serial: 4, Server: srv.URL, Release: strings.Repeat("ab", 32), Settings: verify.DefaultSettings(),
		Computers: []verify.Computer{{ID: computer, Name: "WM-TEST", Groups: []string{"office"}}},
		Files:     map[string]string{"choco-reqs.txt": list, "groups/office/scripts/10-hello.ps1": script, "actions/vmtest.ps1": actScript},
		Version:   verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets:   map[string]string{"Wifi": verify.SecretHash(companyHex, "Wifi", wifiSalt, []byte("wifi-from-the-state"))},
		Actions: []verify.Action{{Name: "vmtest", Script: "actions/vmtest.ps1", Groups: []string{"office"}, RunAs: "system",
			Params: []verify.ActionParam{{Name: "n", Min: &lo, Max: &hi}}, PerHour: 2, Limit: 60}}})
	st, _ = key.SignStatement(raw, softkey.Options{})
	srv.SubmitStateSecrets(admin, company, st, []servertest.Secret{{Name: "Wifi", Salt: wifiSalt, Value: []byte("wifi-from-the-state")}})
	for i := 0; i < 30; i++ {
		if view = ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' verify; "exit $LASTEXITCODE"`); strings.Contains(view, `"serial":4`) {
			break
		}
		time.Sleep(2 * time.Second)
	}
	actID, err := srv.StartAction(admin, company, "vmtest", []string{computer}, map[string]string{"n": "7"})
	if err != nil {
		t.Fatal(err)
	}
	var ar servertest.Run
	for i := 0; i < 60; i++ {
		if ar = srv.ActionRun(company, actID, computer); ar.Status == "done" || ar.Status == "failed" || ar.Status == "refused" {
			break
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("the action: %s %q %s", ar.Status, ar.Output, ar.Reason)
	if ar.Status != "done" || !strings.Contains(ar.Output, "action n=7") {
		t.Fatalf("the action: %+v", ar)
	}

	// Isolating the computer (5b-2): the library's isolate and release, with the payload's lib where the real one has
	// it; a probe run as an action (ssh is cut off while isolated), and the local way out run as one too
	runAction := func(name string, params map[string]string) servertest.Run {
		t.Helper()
		id, err := srv.StartAction(admin, company, name, []string{computer}, params)
		if err != nil {
			t.Fatal(err)
		}
		var r servertest.Run
		for i := 0; i < 450; i++ { // turning a couple of hundred rules off or on takes Windows minutes
			if r = srv.ActionRun(company, id, computer); r.Status == "done" || r.Status == "failed" || r.Status == "refused" {
				break
			}
			time.Sleep(2 * time.Second)
		}
		t.Logf("the action %s: %s %q %s", name, r.Status, r.Output, r.Reason)
		if r.Status == "done" && (r.ExitCode == nil || *r.ExitCode != 0) {
			r.Status = "done, not 0" // the checks below want it ended well
		}
		return r
	}
	libThere := ssh(`Test-Path "$env:ProgramData\wmanager\lib"`)
	ssh(`foreach ($d in 'lib', 'lang') { New-Item -ItemType Directory -Force "$env:ProgramData\wmanager\$d" | Out-Null
			Copy-Item "C:\wmtest\payload\$d\*" "$env:ProgramData\wmanager\$d" -Recurse -Force }`)
	firewall := `Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object { "$($_.Name) $($_.Enabled) $($_.DefaultInboundAction) $($_.DefaultOutboundAction)" }
		"allowing: " + @(Get-NetFirewallRule -PolicyStore PersistentStore -Enabled True -Action Allow).Count
		"isolated: " + (Test-Path "$env:ProgramData\wmanager\state\isolation.json")`
	// An isolation left by a run cut short: lifted first
	ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' isolation off -lang en`)
	before := ssh(firewall)
	libFile := func(name string) string {
		b, err := os.ReadFile(filepath.Join(root, "library", "actions", name))
		if err != nil {
			t.Fatal(err)
		}
		return srv.File(admin, company, b)
	}
	probe := srv.File(admin, company, []byte(`$u = [Uri]'`+srv.URL+`'
Clear-DnsClientCache   # a name asked of a DNS server through Windows' DNS client, not from its cache
try { [void][Net.Dns]::GetHostAddresses('www.microsoft.com'); 'dns resolves' } catch { 'dns fails' }
foreach ($to in @(@($u.Host, $u.Port), @('1.1.1.1', 443))) {
    $c = New-Object Net.Sockets.TcpClient
    try { $ok = $c.ConnectAsync($to[0], $to[1]).Wait(3000) -and $c.Connected } catch { $ok = $false } finally { $c.Close() }
    "$($to[0]):$($to[1]) $(if ($ok) { 'open' } else { 'blocked' })"
}
`))
	lift := srv.File(admin, company, []byte("& 'C:\\Program Files\\wmanager\\wmanager-agent.exe' isolation off -lang en\n"))
	settings := verify.DefaultSettings()
	settings.RustDeskServer = "192.0.2.7"
	system := func(name string, perHour int) verify.Action {
		return verify.Action{Name: name, Script: "actions/" + name + ".ps1", Groups: []string{"office"}, RunAs: "system", PerHour: perHour, Limit: 900}
	}
	raw, _ = verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
		Company: companyHex, Admins: 1, Serial: 5, Server: srv.URL, Release: strings.Repeat("ab", 32), Settings: settings,
		Computers: []verify.Computer{{ID: computer, Name: "WM-TEST", Groups: []string{"office"}}},
		Files: map[string]string{"choco-reqs.txt": list, "groups/office/scripts/10-hello.ps1": script,
			"actions/isolate.ps1": libFile("isolate.ps1"), "actions/release.ps1": libFile("release.ps1"),
			"actions/vmprobe.ps1": probe, "actions/vmlift.ps1": lift},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{"Wifi": verify.SecretHash(companyHex, "Wifi", wifiSalt, []byte("wifi-from-the-state"))},
		Actions: []verify.Action{system("isolate", 5), system("release", 4), system("vmprobe", 5), system("vmlift", 2)}})
	st, _ = key.SignStatement(raw, softkey.Options{})
	srv.SubmitStateSecrets(admin, company, st, []servertest.Secret{{Name: "Wifi", Salt: wifiSalt, Value: []byte("wifi-from-the-state")}})
	for i := 0; i < 30; i++ {
		if view = ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' verify; "exit $LASTEXITCODE"`); strings.Contains(view, `"serial":5`) {
			break
		}
		time.Sleep(2 * time.Second)
	}
	host := strings.TrimPrefix(srv.URL, "https://")
	if r := runAction("vmprobe", map[string]string{}); r.Status != "done" || !strings.Contains(r.Output, host+" open") {
		t.Fatalf("the probe before: %+v", r)
	}
	// A run cut short while the machine is isolated (ssh cut off) lets it out through the server first
	isolated := false
	t.Cleanup(func() {
		if !isolated {
			return
		}
		id, err := srv.StartAction(admin, company, "release", []string{computer}, map[string]string{})
		for i := 0; err == nil && i < 450; i++ {
			if r := srv.ActionRun(company, id, computer); r.Status == "done" || r.Status == "failed" || r.Status == "refused" {
				return
			}
			time.Sleep(2 * time.Second)
		}
	})
	isolated = true
	for range 2 { // isolated twice in a row: the second refreshes it, its rules made anew before the old ones go
		if r := runAction("isolate", map[string]string{}); r.Status != "done" || !strings.Contains(r.Output, "Isolated: only wmanager-agent") ||
			!strings.Contains(r.Output, "RustDesk server 192.0.2.7") {
			t.Fatalf("isolate: %+v", r)
		}
	}
	// Cut off: ssh doesn't get in; a program other than the agent doesn't reach the server
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	cut, err := exec.CommandContext(ctx, vmsh, "ssh", vm, "'in'").CombinedOutput()
	cancel()
	if err == nil {
		t.Fatalf("ssh got in while isolated:\n%s", cut)
	}
	// ... DNS still answers (through Windows' DNS client), other programs reach nothing
	if r := runAction("vmprobe", map[string]string{}); r.Status != "done" || !strings.Contains(r.Output, host+" blocked") ||
		!strings.Contains(r.Output, "1.1.1.1:443 blocked") || !strings.Contains(r.Output, "dns resolves") {
		t.Fatalf("the probe while isolated: %+v", r)
	}
	if r := runAction("release", map[string]string{}); r.Status != "done" || !strings.Contains(r.Output, "Isolation lifted: the firewall is as it was") {
		t.Fatalf("release: %+v", r)
	}
	isolated = false
	if after := ssh(firewall); after != before {
		t.Fatalf("the firewall after release:\n%s\nbefore:\n%s", after, before)
	}
	// Isolated again, and let out by wmanager-agent isolation off (run as SYSTEM here: an administrator's at the computer)
	isolated = true
	if r := runAction("isolate", map[string]string{}); r.Status != "done" {
		t.Fatalf("isolate again: %+v", r)
	}
	if r := runAction("vmlift", map[string]string{}); r.Status != "done" || !strings.Contains(r.Output, "Isolation lifted: the firewall is as it was") {
		t.Fatalf("isolation off: %+v", r)
	}
	isolated = false
	if after := ssh(firewall); after != before {
		t.Fatalf("the firewall after isolation off:\n%s\nbefore:\n%s", after, before)
	}
	// The diagnostics bundle (5b-3): collected as SYSTEM, given to the server in parts, a zip with its parts
	diagState := func() {
		raw, _ = verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
			Company: companyHex, Admins: 1, Serial: 6, Server: srv.URL, Release: strings.Repeat("ab", 32), Settings: settings,
			Computers: []verify.Computer{{ID: computer, Name: "WM-TEST", Groups: []string{"office"}}},
			Files: map[string]string{"choco-reqs.txt": list, "groups/office/scripts/10-hello.ps1": script,
				"actions/diagnostics.ps1": libFile("diagnostics.ps1")},
			Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
			Secrets: map[string]string{"Wifi": verify.SecretHash(companyHex, "Wifi", wifiSalt, []byte("wifi-from-the-state"))},
			Actions: []verify.Action{system("diagnostics", 2)}})
		st, _ = key.SignStatement(raw, softkey.Options{})
		srv.SubmitStateSecrets(admin, company, st, []servertest.Secret{{Name: "Wifi", Salt: wifiSalt, Value: []byte("wifi-from-the-state")}})
		for i := 0; i < 30; i++ {
			if view = ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' verify; "exit $LASTEXITCODE"`); strings.Contains(view, `"serial":6`) {
				break
			}
			time.Sleep(2 * time.Second)
		}
	}
	diagState()
	diagID, err := srv.StartAction(admin, company, "diagnostics", []string{computer}, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	var dr servertest.Run
	for i := 0; i < 300; i++ {
		if dr = srv.ActionRun(company, diagID, computer); dr.Status == "done" || dr.Status == "failed" || dr.Status == "refused" {
			break
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("the diagnostics: %s %q %s", dr.Status, dr.Output, dr.Reason)
	if dr.Status != "done" || dr.ExitCode == nil || *dr.ExitCode != 0 || !strings.Contains(dr.Output, "is given to the server") {
		t.Fatalf("the diagnostics: %+v", dr)
	}
	zipped, err := srv.ActionFile(admin, company, diagID, computer)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	if err != nil {
		t.Fatalf("the bundle isn't a zip: %v", err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	t.Logf("the bundle (%d bytes): %v", len(zipped), names)
	for _, want := range []string{"manifest.txt", "events-system.csv", "systeminfo.txt", "ipconfig.txt", "disks.txt"} {
		if !slices.Contains(names, want) {
			t.Fatalf("the bundle has no %s: %v", want, names)
		}
	}

	// The agent's own update (6c): the state names a release's agent (another build of it), which passes its check
	// on the computer and stays; then one that fails it (failUpdateCheck), which is put back and not tried again
	buildAgent := func(fail string) []byte {
		out := filepath.Join(work, "agent-"+fail+".exe")
		b := exec.Command("go", "build", "-ldflags", "-X github.com/lechup/wmanager/agent/internal/winagent.failUpdateCheck="+fail,
			"-o", out, "./agent/cmd/wmanager-agent")
		b.Dir, b.Env = root, append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
		if o, err := b.CombinedOutput(); err != nil {
			t.Fatalf("build: %v %s", err, o)
		}
		exe, _ := os.ReadFile(out)
		return exe
	}
	hashOf := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	updateTo := func(serial int64, tag string, exe []byte) {
		rel, releaseCert := srv.ReleaseOf(tag, exe, []byte("PK the payload of "+tag))
		raw, _ = verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
			Company: companyHex, Admins: 1, Serial: serial, Server: srv.URL, Release: releaseCert, Settings: settings,
			Computers: []verify.Computer{{ID: computer, Name: "WM-TEST", Groups: []string{"office"}}},
			Files:     map[string]string{"choco-reqs.txt": list, "groups/office/scripts/10-hello.ps1": script},
			Version: verify.Version{Name: tag, Files: map[string]string{"wmanager-" + tag + ".zip": hashOf(rel["wmanager-"+tag+".zip"]),
				"wmanager-agent.exe": hashOf(exe)}},
			Secrets: map[string]string{"Wifi": verify.SecretHash(companyHex, "Wifi", wifiSalt, []byte("wifi-from-the-state"))},
			Actions: []verify.Action{}})
		st, _ = key.SignStatement(raw, softkey.Options{})
		srv.SubmitStateSecrets(admin, company, st, []servertest.Secret{{Name: "Wifi", Salt: wifiSalt, Value: []byte("wifi-from-the-state")}})
	}
	program := `$u = Get-Content "$env:ProgramData\wmanager\state\agent\update.json" -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
		"program=" + (Get-FileHash 'C:\Program Files\wmanager\wmanager-agent.exe' -Algorithm SHA256).Hash.ToLower()
		"state=$($u.state) to=$($u.to) why=$($u.why)"
		"task=" + [bool](Get-ScheduledTask -TaskPath '\wmanager\' -TaskName 'wmanager-agent-rollback' -ErrorAction SilentlyContinue)`
	waitFor := func(what string, done func(string) bool) string {
		t.Helper()
		var out string
		for i := 0; i < 100; i++ { // a poll, the swap, Windows starting the service again a minute later, the check
			if out = ssh(program); done(out) {
				return out
			}
			time.Sleep(6 * time.Second)
		}
		t.Fatalf("%s:\n%s", what, out)
		return out
	}
	good, bad := buildAgent("0"), buildAgent("1")
	updateTo(7, "v9.0.0", good)
	out = waitFor("the update to a release's agent", func(o string) bool {
		return strings.Contains(o, "program="+hashOf(good)) && strings.Contains(o, "state=passed") && strings.Contains(o, "task=False")
	})
	t.Logf("updated:\n%s", out)
	updateTo(8, "v9.0.1", bad)
	out = waitFor("an agent that fails its check put back", func(o string) bool {
		return strings.Contains(o, "program="+hashOf(good)) && strings.Contains(o, "state=failed to="+hashOf(bad)) &&
			strings.Contains(o, "on purpose") && strings.Contains(o, "task=False")
	})
	t.Logf("put back:\n%s", out)
	time.Sleep(2 * time.Minute) // a few polls: not tried again
	if out = ssh(program); !strings.Contains(out, "program="+hashOf(good)) || !strings.Contains(out, "state=failed") {
		t.Fatalf("a version that failed tried again:\n%s", out)
	}

	if !strings.Contains(libThere, "True") {
		ssh(`Remove-Item "$env:ProgramData\wmanager\lib", "$env:ProgramData\wmanager\lang" -Recurse -Force`)
	}

	// Removed: the service, the key, the folder
	out = ssh(`'yes' | & 'C:\Program Files\wmanager\wmanager-agent.exe' uninstall -lang en; "exit $LASTEXITCODE"`)
	if !strings.Contains(out, "Removed.") || !strings.Contains(out, "exit 0") {
		t.Fatalf("uninstall:\n%s", out)
	}
	left := ssh(`"service: " + [bool](Get-Service wmanager -ErrorAction SilentlyContinue); "folder: " + (Test-Path "$env:ProgramData\wmanager\state\agent")
		"copy: " + (Test-Path "$env:ProgramData\wmanager\state\managed")`)
	if !strings.Contains(left, "service: False") || !strings.Contains(left, "folder: False") || !strings.Contains(left, "copy: False") {
		t.Fatalf("after uninstall:\n%s", left)
	}
}

// signWithTestCert signs an exe the way a release is signed (osslsigncode, in a container: the host needn't have
// it), with a self-signed certificate for code signing made here, and returns the signed file and the certificate.
func signWithTestCert(t *testing.T, work, exe string) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wmanager e2e release (not a publisher's)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	os.WriteFile(filepath.Join(work, "release.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(filepath.Join(work, "release.key"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o644)
	plain, _ := os.ReadFile(exe)
	os.WriteFile(filepath.Join(work, "plain.exe"), plain, 0o644)
	sign := exec.Command("docker", "run", "--rm", "-e", "DEBIAN_FRONTEND=noninteractive", "-v", work+":/w", "debian:13.8@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c", "sh", "-c",
		"apt-get -qq update >/dev/null && apt-get -qq install -y --no-install-recommends osslsigncode >/dev/null && "+
			"osslsigncode sign -certs /w/release.pem -key /w/release.key -h sha256 -in /w/plain.exe -out /w/signed.exe >/dev/null && chmod 644 /w/signed.exe")
	if out, err := sign.CombinedOutput(); err != nil {
		t.Fatalf("signing in a container: %v %s", err, out)
	}
	signed, err := os.ReadFile(filepath.Join(work, "signed.exe"))
	if err != nil {
		t.Fatal(err)
	}
	return signed, cert
}

// A tagged installer, as the panel makes one: the release's signed agent with the server, a token and the chain in
// its tag. At the computer only the fingerprint and the name are typed; the copy it installs has no tag (no token
// for every user to read), its signature as the release's.
func TestTaggedInstallerOnWindowsVM(t *testing.T) {
	vm := os.Getenv("WMANAGER_VM")
	if vm == "" {
		t.Skip("WMANAGER_VM=pro (a test machine that runs: tests/vm/vm.sh start pro)")
	}
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..", "..")
	vmsh := filepath.Join(root, "tests", "vm", "vm.sh")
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
	srv := servertest.NewAt(t, "example.com")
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

	work := t.TempDir()
	exe := filepath.Join(work, "wmanager-agent.exe")
	build := exec.Command("go", "build", "-trimpath", "-o", exe, "./agent/cmd/wmanager-agent")
	build.Dir, build.Env = root, append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	signed, releaseCert := signWithTestCert(t, work, exe)
	installer := filepath.Join(work, "wmanager-agent-Acme.exe")
	os.WriteFile(installer, srv.Installer(admin, company, signed, 1), 0o644)
	cert := filepath.Join(work, "server.cer")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate.Raw}), 0o600)
	answers := filepath.Join(work, "answers.txt")
	os.WriteFile(answers, []byte(fingerprint+"\nVM-TAGGED\n"), 0o600)

	// Cleaned up whatever fails below: the installer holds a token
	t.Cleanup(func() {
		exec.Command(vmsh, "ssh", vm, `$ErrorActionPreference = 'SilentlyContinue'
			Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 'C:\wmtest\server.cer').Thumbprint | Remove-Item
			$h = "$env:SystemRoot\System32\drivers\etc\hosts"; (Get-Content $h) | Where-Object { $_ -notlike '*# wmanager e2e' } | Set-Content $h
			Remove-Item -Recurse -Force C:\wmtest`).Run()
	})
	ssh(`New-Item -ItemType Directory -Force C:\wmtest | Out-Null`)
	copyIn(installer, `C:/wmtest/wmanager-agent-Acme.exe`)
	copyIn(cert, `C:/wmtest/server.cer`)
	copyIn(answers, `C:/wmtest/answers.txt`)
	ssh(`$ErrorActionPreference = 'Stop'
		Import-Certificate -FilePath C:\wmtest\server.cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
		Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "` + "`r`n" + hostsLine + `"`)
	t.Cleanup(func() {
		exec.Command(vmsh, "ssh", vm, `$p = 'C:\Program Files\wmanager\wmanager-agent.exe'
			if (-not (Test-Path $p)) { $p = 'C:\wmtest\wmanager-agent-Acme.exe' }
			if (Test-Path $p) { 'yes' | & $p uninstall -lang en }`).Run()
	})

	// Run as it is (no command): not enrolled, so it enrolls; only the fingerprint and the name typed
	out := ssh(`Get-Content C:\wmtest\answers.txt | & C:\wmtest\wmanager-agent-Acme.exe -lang en; Remove-Item C:\wmtest\answers.txt; "exit $LASTEXITCODE"`)
	t.Log(out)
	for _, want := range []string{"This installer is for the company Acme on the server " + srv.URL, "The fingerprint matches",
		"made in its TPM", "Enrolled as VM-TAGGED", "The service wmanager is installed and running", "exit 0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the tagged installer: no %q", want)
		}
	}
	if strings.Contains(out, "The enrollment token:") || strings.Contains(out, "The server's address") {
		t.Fatal("the tagged installer asked for the server or the token")
	}
	// The copy under Program Files: the release's signed file, byte for byte, with no tag
	back := filepath.Join(work, "installed.exe")
	ssh(`Copy-Item 'C:\Program Files\wmanager\wmanager-agent.exe' C:\wmtest\installed.exe`)
	if out, err := exec.Command(vmsh, "copyout", vm, `C:/wmtest/installed.exe`, back).CombinedOutput(); err != nil {
		t.Fatalf("copy back: %v %s", err, out)
	}
	installed, _ := os.ReadFile(back)
	if !bytes.Equal(installed, signed) {
		t.Fatal("the program installed isn't the release's signed file")
	}
	if got, err := certtag.Signer(installed); err != nil || !got.Equal(releaseCert) {
		t.Fatalf("the installed program's signature: %v", err)
	}
	if status := ssh(`& 'C:\Program Files\wmanager\wmanager-agent.exe' status -lang en`); !strings.Contains(status, "The service wmanager: running.") {
		t.Fatalf("the status: %s", status)
	}
}
