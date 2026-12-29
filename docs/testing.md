# Tests

On Windows with Pester 5:

```powershell
Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser
Invoke-Pester .\tests
```

The integration tests change the computer (local accounts, `C:\Program Files\wmanager`, `C:\ProgramData\wmanager`,
scheduled tasks), so they are skipped unless `WM_CI_INTEGRATION` or `WM_CI_AGENT` is set; they run in CI.

**CI** (`.github/workflows/tests.yml`, every push and pull request, free on a public repository):

1. Windows Server 2025, Windows PowerShell 5.1: every `.ps1`/`.psd1` parsed (and checked for a BOM), the Pester tests,
   the integration tests of the accounts and of Chocolatey, then the payload with wmanager-agent
   (`tests\Agent.Integration.Tests.ps1`): CI builds a fake agent (`tests/ci/fakeagent`, whose `verify` prints a view the
   test writes, as the real one prints the computer's view of the state), and the payload's real code runs on it: group
   scripts once per content and a failing one again, the secrets given and hidden in the log, jobs when due with their
   JSON lines in the Loki batch, the scheduled tasks, `Invoke-Jobs.ps1`, `Invoke-Logon.ps1` and `Invoke-Startup.ps1`
   from start to end, a script as the user, an event script from its task, a new state. The makers' BIOS interfaces that
   the item `wake-on-lan` sets (v1.4, part 17d) are mocked in its unit tests (`tests/WakeOnLan.Tests.ps1`: no Dell,
   Lenovo or HP at hand); a real one of each, woken by a real magic packet, is tried before the release (decided
   2026-12-19).
2. Linux, Docker: the Grafana dashboard and the alert rules against a real Loki and Grafana, and the self-hosting
   kit end to end, wmanager-server in it (built from the repository, behind Caddy, its owner, a sign-in, the audit
   heads in Loki, a backup and a restore).
3. Linux, Go: the Go code ([Implementation plan](implementation.md)): `gofmt`, `go vet` (also for Windows),
   `go test -race` (the agent's SNMP against net-snmp in a container, `tests/snmp`), `wmanager-sign` with
   libfido2, the Windows build, `govulncheck`, `go-licenses` (fails on a dependency whose license doesn't fit GPL v3),
   the installer's tag keeping osslsigncode's signature valid, and the release: built twice the same, signed, checked
   ([Releases](releases.md)); the workflows' actions named by their commit, every image by its version and digest,
   the release's Debian packages by a snapshot (`tests/ci/check-pins.sh`); the test machines' pid files checked
   against the process, so one left by a crash kills nothing (`tests/ci/check-vm-pids.sh`). Windows, Go: the tests
   that need Windows (the service, the TPM's absence, the folder's security). A network's link (v1.4, part 38c)
   needs a router to the internet, which CI's runners don't give (no ICMP out): on a Windows computer behind one,
   `WMANAGER_TEST_LINK=1 go test -run TestLinkCalls ./agent/internal/winagent` checks that the hop past it answers.
   The makers' BIOS catalogs (v1.4, part 33a) are read from cases made in their forms; their real ones, downloaded and
   unpacked into a directory, by `WMANAGER_TEST_CATALOGS=<dir> go test -run TestRealCatalogs ./agent/internal/firmware`
   (its comment names the files), so a change of their forms is seen.
   The agent's reading of them on Windows (Windows read, the catalog downloaded, a cabinet's signature checked and
   unpacked) by `WMANAGER_TEST_FIRMWARE_LIVE=1 go test -run TestFirmwareLive ./agent/internal/agent` as administrator,
   on a real Dell, Lenovo or HP, or the VM test's machine told as one (`WM_VM_SMBIOS`, as `type=1,manufacturer=Dell
   Inc.,sku=0816`): run on 2026-12-19 as a Latitude 5490, an EliteBook 840 G6 and a ThinkPad T14 Gen 5.
   The BIOS update (v1.4, part 33d) by `WMANAGER_TEST_BIOS_UPDATE_LIVE=1 go test -run TestBIOSUpdateLive
   ./agent/internal/agent` (`WMANAGER_TEST_BIOS_INSTALL_ROOT`: the payload's install too, the test machine's only);
   a real flash, and a real device's firmware capsule from Windows Update with it (part 33d-2b-2), on a real Dell,
   Lenovo or HP before the release (stage 8).
4. Linux, PowerShell 7: the languages, the groups' content, and the cases shared with Go (below).

**Shared cases.** What the panel shows before anything is signed must be what the payload does, so the formats both
read are tested from the same cases: `tests/fixtures/package-lists.json` is read by the payload's parser and merge
(`tests/PackageLists.Tests.ps1`, PowerShell 5.1 and 7) and by the panel's (`internal/pkglist`, Go), and
`tests/fixtures/script-lines.json`, the comment lines of the scripts (secrets, run as, a job's time, events), by the
payload's functions (`tests/ScriptLines.Tests.ps1`) and the panel's (`internal/scriptlines`). A case added there is
checked on both sides; one marked `panel_only` is refused by the panel where the payload's culture could read it
otherwise (a long s in a line's name, a no-break space).

CI runs on Windows Server, not Windows 11 Home/Pro, so it doesn't replace the checks below.

Before rolling out to computers: Windows 11 Home and Pro virtual machines (with a snapshot), two consecutive runs
(the second run must not report errors), a manual run of the task, a missed schedule, the restart notification,
then one pilot computer for a week.

Also check on the virtual machine, with the agent enrolled (below), that a script runs once, not again in the next
run, and again after it changes; that `wmanager-Jobs` repeats every hour and the daily report reaches Loki.

## Test virtual machines

`tests/vm/vm.sh` (Linux, KVM/QEMU) sets up Windows 11 Pro and Home virtual machines from the official Polish ISO
(microsoft.com/software-download/windows11), without a product key: unattended installation with TPM 2.0
(swtpm) and Secure Boot (OVMF), a local administrator `tester` signed in automatically, and an OpenSSH server for
commands from the terminal. The machines live in `~/vm/wmanager`, outside the repository.

```bash
sudo apt install -y qemu-system-x86 qemu-utils ovmf swtpm swtpm-tools xorriso
sudo usermod -aG kvm $USER
tests/vm/vm.sh create pro ~/Downloads/Win11_pl.iso    # 30-60 min; done when: tests/vm/vm.sh ssh pro hostname
tests/vm/vm.sh installed pro                          # boot from the disk only from now on
tests/vm/vm.sh stop pro && tests/vm/vm.sh snapshot pro clean
tests/vm/vm.sh start pro                              # waits for SSH; or with less memory: tests/vm/vm.sh start pro 4096
tests/vm/vm.sh deploy pro                             # the working tree -> C:\wmanager
tests/vm/vm.sh run pro Provision.ps1 -ComputerName WM-TEST-PRO
tests/vm/vm.sh stop pro && tests/vm/vm.sh revert pro clean
```

`deploy` copies the repository as it is on disk (uncommitted changes included). The payload runs only with
wmanager-agent, so a machine is set up for it by the agent's test below, which enrolls it and provisions it.

A machine gets 6144 MB by default: give another amount as the last parameter of `start` or `create` (e.g.
`tests/vm/vm.sh start pro 4096`) or in `WM_VM_MEMORY`; at least 4096, which Windows 11 needs (provisioning works there
too, slower). `start` refuses when the host has less memory available than that plus 1 GB for itself, so a machine
doesn't push the host into swapping or other programs out (`WM_VM_MEMORY_CHECK=0` starts it anyway); two machines at
once rarely fit. `vm.sh stop` shuts Windows down fully over SSH: the power button only
hibernates the kernel while Fast Startup is on (the Windows default), so a new computer name or a pending update would
wait for a restart. Over SSH there is no console, so provisioning takes the default answers (as in a scheduled task).

**wmanager-agent on a machine:** `WMANAGER_VM=pro go test ./agent/internal/e2e/` (with `WMANAGER_TEST_DATABASE_URL`,
the machine started) runs a test server on this computer, which the machine reaches at 10.0.2.2 (QEMU's user network)
under the name example.com, its test certificate's: the test trusts that certificate on the machine and points
example.com there in its hosts file, for the test only. It builds `wmanager-agent.exe`, enrolls the machine at the
console (the answers piped in, the key in the machine's TPM), checks the service runs as SYSTEM and the folder's
security, keeps a state on the server and waits for the service to take it, then one listing the machine with its
group's files: the verified copy written (its group's files, not another's; SYSTEM's and the administrators' only),
`wmanager-agent verify`'s view of it, and a changed copy refused. Then it removes the agent and checks nothing is
left, the copy neither. A second test runs a tagged installer, as the panel makes one: the agent signed with osslsigncode
(in a container, by a self-signed certificate for code signing) and tagged with the server, a token and the chain.
Only the fingerprint and the computer's name are typed, and the copy installed under Program Files must be the
signed file byte for byte, its tag taken off. `tests/vm/vm.sh copyout` copies a file back from the machine.

**The full test** (stage 8, decided 2026-12-01): `WMANAGER_VM_FULL=pro WMANAGER_E2E_RESET=1 go test -run
TestFullOnWindowsVM -timeout 14h -v ./agent/internal/e2e/` runs wmanager as a company would, from a clean Windows 11:

- two releases of this repository (the second's agent changed by a line), built with `tools/build-release.sh` and
  signed with `tools/sign-release.sh` and a throwaway release certificate (`WMANAGER_RELEASE_TEST`);
  `WMANAGER_E2E_RELEASES=<folder>` keeps them for the next run (`WMANAGER_E2E_KEEP=<folder>` the screens shot: the
  recovery screen, one a step didn't come on);
- the self-hosting kit in Docker as the server (Caddy's own certificates, which the machine trusts; the releases
  given as a folder, `WMANAGER_RELEASES=file://`; its database reachable from the test through a compose file of
  the test's own, `servertest.Connect`), and the company made in it, its first admin list and states signed by the
  test with a key in memory;
- the machine reverted to its saved state `clean` and started (4096 MB): the company's installer enrolls it and
  provisions it with the first release (the real `Provision.ps1`); a state puts it in a group with a script and an
  hourly job, which run; a signed job runs; its lines are in the company's tenant in Loki; a state names the second
  release, and the agent updates itself, then the payload at its scheduled update; a state names the first again,
  and both go back;
- then v1.1's (added 2026-12-03): the inventory's new sections on the server (the Chocolatey packages, as the
  panel's versions per group read them; what the health reads; Windows' updates waiting); the library's
  `vpn-windows` in the group through a state, its connection made by the group scripts and removed with its record
  when a state leaves it out; the maintenance window: the scheduled update outside it leaves Windows' updates for
  it, inside it installs them (those of more than 300 MB hidden first, as SYSTEM: a cumulative update of gigabytes
  would take hours; Windows' own restart after them kept off while someone is signed in), and a restart the payload
  flagged is made by the agent in the window, after its notice of a minute to the person signed in at the screen
  (the machine signs `tester` in by itself): its log says the notice was shown and the restart came at its end, its
  record kept (`restart.json`);
- then v1.2's (added 2026-12-07, when asked): the library's `bitlocker` in the group through a state, the jobs run
  until the system drive is encrypted (XTS-AES 256, the TPM), its recovery key on the server; security events made
  on the machine (a local administrator added and removed, 12 failed sign-ins over the network, the Application log
  cleared), kept by the server, and their alerts evaluated; the compliance report of a new inventory (the server
  takes one an hour: the test waits for that), BitLocker, the TPM, the firewall, Windows and the contact ok; the
  computer marked lost (lock): locked, its recovery key, as the server holds it, typed on the recovery screen
  (`tests/vm/vm.sh keys`), locked again as it started without a found, found and its key typed again: unlocked, the
  TPM back, the typed key changed, a restart that needs none. The wipe isn't in it (tried on its own, 30b);
- then v1.3's (added 2026-12-16, when asked), with two containers of the test's own, labelled as this project's
  (`com.docker.compose.project.working_dir`, the repository's folder) and removed at its end: `wmanager-e2e-syslog`
  (socat over TLS, on the kit's network as `siem.e2e.test`, a private address the kit's server is let reach,
  `WMANAGER_PRIVATE_TARGETS=allow`) is the company's syslog receiver from its start, with a CA of the test's and the
  client certificate the server makes; `wmanager-e2e-samba` (Samba) is published on `127.0.0.1:55445` and the
  machine reaches it as `\\10.0.2.100` (QEMU's guestfwd, `WM_VM_GUESTFWD` of `vm.sh`: a netcat for each
  connection). An employee's account is made by the library's `employee-join` and an older account adopted by
  `employee-adopt` (signed jobs with values); the employee's first sign-in (their password set, then the machine's
  automatic sign-in as them) maps the library's `network-drive` with `{user}` to their folder on the share, with
  their own login; `employee-leave` disables them, signs them out and copies the profile to the share with the
  share's own login (the job's secrets `LeaversShareUser` and `LeaversSharePassword`: NTLM to another computer), the
  copy checked on the Samba side; `employee-remove` removes the profile and the account. The company is closed (the
  agent refused with 403, its log saying so, the service running) and opened again (the agent asks again); the
  library's `uninstall` leaves nothing of wmanager (the service, its tasks, its key, its registry key, its program
  after a restart; its folder kept empty; its end in the Application log), and the machine is enrolled again as a
  new computer, the old one removed. The receiver got the company's events (the enrollments, the removal, the lost
  mark's steps, the jobs' runs, security events, audit entries, the company's removal announced, its closing and
  opening again), and the kit's Loki holds the server's request to delete the company's lines past its Loki period
  of 7 days (carried out after Loki's cancel period of 24 hours, which the test doesn't wait for). Last, with
  `WMANAGER_E2E_RESET=1`, the library's `reset`: the server's mark at the run's start, the recovery keys the agent
  gave again after the new enrollment deleted then; SSH gone for good (OpenSSH goes with the old Windows); the
  screen the same for 15 minutes and at least half an hour on (a screen shot every 30 seconds, none for 5 minutes a
  failure: a machine turned off has none), shot as `reset-done.png` for a person to see it is the first page of
  Windows' setup (the test compares screens, it doesn't read them), with one every 15 minutes before it; the mark
  still standing;
- then v1.4's (added 2026-12-23, when asked), before the company is closed, with a third container of the test's,
  `wmanager-e2e-lan`: the router of trial 43 (`tests/trials/v14-lan`, its log without TCP), cabled to the machine's
  second card from its first start (`WM_VM_LAN`, its end on Docker's bridge at UDP 55446), the machine told as a Dell
  Latitude 5490 with a BIOS older than Dell's catalog lists (`WM_VM_SMBIOS`). The server learns of the network from a
  new inventory, which also holds Dell's newer BIOS; the network gets a site, then a state with discovery, monitoring
  and waking on there, an SNMP v3 login among its secrets, the machine's MAC address and a computer to wake (enrolled,
  never started). The discovery finds the router with its NetBIOS and mDNS names and its printer's ports; watched as a
  printer, it is read by SNMP v3 (its toner at 7%, alerted), an address nothing answers at is alerted after 15 minutes
  down, and the link is measured; the wake action's magic packet is caught on the network (`tcpdump` in the router). The
  library's `bios-update` with `now` fetches Dell's file and checks it; the agent runs Dell's program (no one signed in:
  no notice) and, as on QEMU it waits for Dell's BIOS interface, the test ends it after 2 minutes: the install failed,
  the machine restarted (BitLocker as before), the update's mark dropped, its states (`restarting`, then `dropped`) at
  the server. A real flash, and a real wake, wait for real hardware.

The machine is stopped at the end, the kit taken down, the test's containers removed: also when the start fails
waiting for Windows (QEMU running), on Ctrl-C or a SIGTERM, and 25 minutes before `-timeout` would end the test (go
test's panic runs no cleanup), when the test ends at once with `FAIL` after them; their commands run in a process
group of their own, so a second Ctrl-C doesn't cut them short. Only a `kill -9` of the test leaves them:
`tests/vm/vm.sh status`, `docker ps --filter name=wmanager-e2e` and `docker compose ls` (its kit is `wme2e<pid>`) show
what is left.

It needs docker with compose, git, go, openssl, osslsigncode, zip and OpenBSD's nc (with `-N`: netcat-openbsd), the port
55445 free on 127.0.0.1 (Samba's) and 55446 on Docker's bridge (the test network's cable), and the memory of the kit and
the machine together (about 6 GB available before it starts: the machine needs 5 GB when the kit runs; the three
containers take little). It takes up to about 12 hours, 1 to 3 of them the reset's and up to 3 v1.4's (passed on
2026-12-17 in 5 hours 50 minutes, the reset's 1 hour 24 minutes; with v1.4's part on 2026-12-24 in 6 hours 4 minutes,
the reset's 2 hours 21 minutes on a busy host). QEMU runs at the test's priority: under `nice -n 19` on a host other
work keeps busy (a load of about 20 on 4 cores), a first boot didn't answer within 20 minutes, where it took 2 at the
normal priority. Start it when the load is low, or give the boots longer (`WM_VM_BOOT_MINUTES=40`).

`WM_VM_GUESTFWD` adds QEMU's guestfwd rules when a machine starts (`;` between them, none by default): a service of
this computer at an address of the machine's network, as the full test's Samba share
(`tcp:10.0.2.100:445-cmd:nc -N 127.0.0.1 55445`, a netcat for each connection).

`WM_VM_LAN='<local address>:<port>=<peer address>:<port>'` gives the machine a second network card, cabled to a
network of its own: QEMU's socket network, each Ethernet frame one UDP datagram between the two ends (v1.4's trial
43, its router a container: `tests/trials/v14-lan`). `WM_VM_SMBIOS` gives QEMU `-smbios` values (`;` between them),
so the machine tells Windows it is another maker's model (trial 43: the host's ThinkPad).

`start` returns once Windows answers over SSH twice, 10 seconds apart (a Windows still starting may answer once, then
close the next session; `WM_VM_WAIT=0`: right after the machine starts), also for a machine that is already running;
`vm.sh wait pro` waits the same way. `vm.sh restart pro` restarts Windows within a test and returns once the new one
answers (it first waits for the old one to stop answering, which it still does right after the command; a busy host's
SSH may fail to answer one that never went down, so the new one is told by a volatile registry key put in first, and the
command is sent again up to twice; a key SSH doesn't tell leaves it to SSH going away, as before). On a busy host a boot
sometimes hangs: the spinner stops and SSH never comes. No SSH and the same screen for 5 minutes is taken for that, and
the machine is reset once (two cut-off boots in a row would send Windows into Automatic Repair); a turning spinner or
the percentage of a boot that installs updates keeps it waiting. After 20 minutes without SSH (`WM_VM_BOOT_MINUTES`) it
gives up and says how to look at the screen.
