// Package e2e runs wmanager-agent on a Windows test machine (tests/vm/vm.sh) against a test server on this
// computer: enrolled at the console with its key in the machine's TPM, installed as the service, taking a state
// kept on the server, then removed. It runs only when asked: WMANAGER_VM=pro (a machine that runs) and
// WMANAGER_TEST_DATABASE_URL.
package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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

	// The server, a company with its first admin list, and a token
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
	ssh(`$ErrorActionPreference = 'Stop'
		Import-Certificate -FilePath C:\wmtest\server.cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
		Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "` + "`r`n" + hostsLine + `"`)
	// Removed at the end whatever happens before, so that the next run starts clean
	t.Cleanup(func() {
		exec.Command(vmsh, "ssh", vm, `$p = 'C:\Program Files\wmanager\wmanager-agent.exe'
			if (-not (Test-Path $p)) { $p = 'C:\wmtest\wmanager-agent.exe' }
			if (Test-Path $p) { 'yes' | & $p uninstall -lang en }`).Run()
	})

	// Enrolled at the console, its key in the TPM, the service installed as SYSTEM
	out := ssh(`Get-Content C:\wmtest\answers.txt | & C:\wmtest\wmanager-agent.exe enroll -lang en -server ` + srv.URL + `; Remove-Item C:\wmtest\answers.txt; "exit $LASTEXITCODE"`)
	t.Log(out)
	for _, want := range []string{"says the token is for the company Acme", "The fingerprint matches", "made in its TPM",
		"Its id begins with", "The service wmanager is installed and running", "exit 0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("enrolling: no %q", want)
		}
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

	// A state kept on the server reaches the service
	raw, _ = verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
		Company: hex.EncodeToString(func() []byte { h := first.Hash(); return h[:] }()), Admins: 1, Serial: 1, Server: srv.URL,
		Release: strings.Repeat("ab", 32), Computers: []verify.Computer{}, Files: map[string]string{},
		Version: verify.Version{Name: "v1", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(admin, company, st)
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

	// Removed: the service, the key, the folder
	out = ssh(`'yes' | & 'C:\Program Files\wmanager\wmanager-agent.exe' uninstall -lang en; "exit $LASTEXITCODE"`)
	if !strings.Contains(out, "Removed.") || !strings.Contains(out, "exit 0") {
		t.Fatalf("uninstall:\n%s", out)
	}
	left := ssh(`"service: " + [bool](Get-Service wmanager -ErrorAction SilentlyContinue); "folder: " + (Test-Path "$env:ProgramData\wmanager\state\agent")`)
	if !strings.Contains(left, "service: False") || !strings.Contains(left, "folder: False") {
		t.Fatalf("after uninstall:\n%s", left)
	}
}
