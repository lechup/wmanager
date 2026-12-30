# Groups

A company's computers are put into **groups**, and each group brings its own packages, scripts and jobs. Groups are
part of the [company's state](state.md): the administrators edit them in the panel, one of them signs the state in
[wmanager-sign](sign.md), and each computer's agent checks it and keeps a verified copy, which the payload runs. The
state holds these files (each named by its SHA-256):

```
choco-reqs.txt                       common list (every computer the state lists)
groups/<group>/choco-reqs.txt        extra packages for the group (optional)
groups/<group>/scripts/*.ps1         scripts run as SYSTEM when their content changes (optional)
groups/<group>/jobs/<when>/*.ps1     jobs run as SYSTEM on a schedule: hourly, daily, weekly (optional)
groups/<group>/logon/*.ps1           sign-in scripts, run as the user at every sign-in (optional)
groups/<group>/startup/*.ps1         startup scripts, run as SYSTEM at every start of the computer (optional)
groups/<group>/events/*.ps1          event scripts, run as SYSTEM at the events they name (optional)
groups/<group>/...                   other files the scripts use (installers, drivers...)
```

**Which groups a computer has** (the panel's Groups and Computers pages): a computer the state lists gets the common
list, then the groups of `default`, then its own groups, each once, in that order. A computer the state doesn't list
yet (just enrolled) gets only the groups of `default_new`, which is empty unless an administrator fills it, and not
the common list ([The company's state](state.md#what-a-state-holds)). Moving a computer to another group is a change
of the next state; nothing has to be done on the computer.

A new state reaches the computers as soon as the server has it: the agent waits for news, checks the state against
the company's admin list, fetches its files and writes the verified copy ([The agent](agent.md)). The payload then
uses it at its next run: the hourly task (`wmanager-Jobs`), the scheduled update, a sign-in, a start or an event.

- **Packages:** the group lists use the package list format ([Package lists](provisioning.md#package-lists)). A
  group entry replaces the common entry for the same package on that group's computers; if two groups of one
  computer describe the same package differently, the first group in the computer's list wins (with a warning).
  Packages are never uninstalled, also when a computer leaves a group or a package disappears from a list.
- **Scripts:** run by Windows PowerShell 5.1 as SYSTEM, in a separate process, group by group in the computer's
  order, files by name (number them: `10-`, `20-`). They are run by the hourly `wmanager-Jobs` task (first a few
  minutes after provisioning) and checked again by the scheduled update. A script runs once and again whenever its
  content changes, a file of its group's folder it names by name does (v1.1: a new `.ovpn` or certificate), or the
  value of a secret it names does (v1.1: a password changed reaches the computers; the
  record of its run keeps a hash of the values keyed by the computer's own key, `state\script-mark.key`, private to
  SYSTEM and the administrators, so it tells nothing of them; a script naming secrets runs once more after the update
  to v1.1, its record then made so, while one naming only files of its group's folder keeps being done; the files'
  hashes are the state's, checked by the agent, not computed again at each run; a secret not given at a run leaves a
  script done as it was); it doesn't run for the same content again. Exit code `0` = done, `3010` = done and the
  computer needs a restart (the user gets the notification), `75` = not now (v1.1, decided 2026-12-03: nothing to do
  on this computer yet, as `wifi` on a computer without a Wi-Fi adapter; neither done nor an error, tried again at
  the next run, the hourly one too, whose tries of an unchanged one are told only in the computer's own log), anything else, an exception or the time limit (the state's
  `script_timeout_minutes`, 15 by default) = error: the hourly task and the scheduled update try a failed script
  again after 20 hours (at once if its content changes, or a secret's value it names). A failed script doesn't stop the scripts after it. Output
  goes to the log (and, through the server, to Loki). Debloat repeats with every scheduled update while a script
  doesn't, so a script can't permanently turn back on something debloat removes. Removing a script or leaving a
  group doesn't undo what it did.
- **Jobs:** like scripts, but on a schedule: the `wmanager-Jobs` task (SYSTEM) starts every hour and runs each job of
  the computer's groups whose time has come, by folder: `jobs/hourly`, `jobs/daily`, `jobs/weekly`. A computer that
  was off catches up at the next hour it is on. The start time is recorded before the job runs, so a failed job
  waits for its next turn (the error is in the log). **At a fixed time:** a daily or weekly job with the line
  `# wmanager-at: 18:00` runs at 18:00 (local time, also after the clocks change for summer or winter) instead;
  `# wmanager-at: Mon-Fri 18:00` or `Mon, Wed, Fri 07:30` on some days, and a weekly job names one day:
  `# wmanager-at: Fri 17:00` (English day names, `Mon` or `Monday`). The times become triggers of `wmanager-Jobs`. A
  computer that was off at the time runs the job at the next hour it is on, once, unless its next time comes within
  the hour: that run then stands for both. A time that comes while the scheduled update is busy runs right after it;
  while an earlier run of `wmanager-Jobs` is still busy (one run at a time), at the next hour. A new job waits for its
  first time. The panel reads the line as it is typed and shows the time. Time limit: the state's
  `job_timeout_minutes` (10 by default). Every line a job prints goes to Loki unchanged, with the label
  `task="<group>/<file name>"` (`job="jobs"`): print one JSON object per line and Grafana can read it with `| json`.
  The local log is `logs\jobs-YYYY-MM-DD.log`. Example: the library's `system-report`, a daily report (model and
  serial number, disks, RAM, uptime, Windows Update, Defender, BitLocker, TPM, Secure Boot, firewall, local
  administrators, disk health, battery):

  ```
  {service_name="wmanager", task="all/system-report"} | json | kind="disk"
  ```
- **Sign-in scripts:** `groups/<group>/logon/*.ps1` run at every sign-in, as the user who signs in, not as SYSTEM:
  for what belongs to the user's session, such as a network drive (a drive SYSTEM maps is SYSTEM's alone). The
  `wmanager-Logon` task (SYSTEM) starts half a minute after a sign-in and runs them in the user's session, hidden,
  group by group and by name, at most 5 minutes each, from the agent's verified copy. Keep them short and safe to
  repeat: do a thing only when it isn't done yet. Exit code `0` = done, anything else is an error in the log
  (`logs\logon-YYYY-MM-DD.log`, and Loki with `job="logon"`); the next sign-in runs them again anyway. They see the
  user's own environment plus `WMANAGER_GROUP` and `WMANAGER_COMPUTER`, but not the group's folder (the verified copy
  is private). They work in a folder of that person's own, `C:\ProgramData\wmanager\state\user-work\<their SID>`,
  which only they (with SYSTEM and the administrators) may change: never the folder their `TEMP` names, which they
  set themselves (a path to another computer would make this one sign in there with its own account). For network
  drives the library has a ready one, see [Network drives](#network-drives).
- **Startup scripts:** `groups/<group>/startup/*.ps1` run as SYSTEM at every start of the computer, before anyone signs
  in as a rule: for what has to be in place from the start (a service setting, a cleanup, a check). The
  `wmanager-Startup` task starts a minute after the computer does, also after a Fast Startup "Shut down" (the Windows
  default, where Windows resumes rather than starts: the task also listens for the boot event Windows logs at every
  start; the system's boot time, `LastBootUpTime`, then stays that of the last full start, so don't take it for the time
  the computer was switched on), and runs them once per start (after it sets the computer's own BIOS password when one
  was removed for a BIOS update: a few minutes, more while the server can't be reached or another run changes the BIOS),
  group by group and by name, hidden, each at most `script_timeout_minutes`, from checked copies of the verified copy.
  The network may not be up yet: a script that needs it waits for it first (tries the server it needs for a minute or
  two). Keep them safe to repeat. Exit code `0` = done, `3010` = done (no restart is made at startup), anything else is
  an error in the log (`logs\startup-YYYY-MM-DD.log`, and Loki with `job="startup"`, sent as soon as the network
  allows); the next start runs them again anyway. Like sign-in scripts they get `WMANAGER_GROUP`, `WMANAGER_COMPUTER`
  and the secrets they name, but not the group's folder.
- **Event scripts:** `groups/<group>/events/*.ps1` run as SYSTEM when something happens on the computer. A script
  names its events, a line each: `# wmanager-event: network` (a network connected, also after a start or a wake),
  `wake` (back from sleep or hibernation), `lock` and `unlock` (a session of any user), or any event of a Windows log:
  its log, its id and, if you like, its source (`# wmanager-event: System 7040 Service Control Manager`, a service's
  start type changed; a log name with spaces goes in double quotes). Check first that Windows logs it at all
  (`Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7040 } -MaxEvents 1`): Windows 11 no longer logs some
  well-known ones, such as 7036 for a service that starts or stops. Each event gets its own task,
  `wmanager-Event-<group>+<name>-<n>` (SYSTEM), which `wmanager-Jobs` makes, changes and removes as the state says, at
  every run. One event script runs at a time on the computer, and a script doesn't run again within 5 minutes of its
  last run, whichever of its events comes (`# wmanager-event-gap: <minutes>` for another gap, `0` for none): a burst
  of events (a network that comes and goes) runs it once. It gets `WMANAGER_EVENT`, the event that came as its line
  writes it; for an event of a log `WMANAGER_EVENT_LOG` and `WMANAGER_EVENT_RECORD`, which read that event:
  `Get-WinEvent -LogName $env:WMANAGER_EVENT_LOG -FilterXPath "*[System[EventRecordID=$env:WMANAGER_EVENT_RECORD]]"`;
  for `lock` and `unlock` `WMANAGER_EVENT_SESSION` and `WMANAGER_EVENT_USER`, the session at the screen and its user
  (Windows doesn't say which session it was, so with a remote desktop session it may be another one). Like startup
  scripts they run hidden, each at most `script_timeout_minutes`, from checked copies, with `WMANAGER_GROUP`,
  `WMANAGER_COMPUTER` and the secrets they name; exit code `0` or `3010` = done (no restart is made for an event),
  anything else is an error in the log (`logs\events-YYYY-MM-DD.log`, and Loki with `job="events"`).
- **For both scripts and jobs:** run as SYSTEM (startup and event scripts too), they work in a folder of wmanager's
  own, `C:\ProgramData\wmanager\state\script-work`, which only SYSTEM and the administrators may open: not the
  system TEMP, where any user may put a program that `cmd`, or a program started by a bare name, would find there
  first. It isn't emptied: a script that writes files there removes them itself. Use `$PSScriptRoot` or
  `WMANAGER_GROUP_DIR` (the group's folder) for the group's files; other variables: `WMANAGER_GROUP`,
  `WMANAGER_COMPUTER`, `WMANAGER_SCRIPT` (its path in the state, e.g. `groups/office/scripts/10-wifi-office.ps1`,
  v1.1), `WMANAGER_COMPUTER_NAME` (the computer's name in the state, as the panel lists it: `WMANAGER_COMPUTER` is
  Windows' own, cut to 15 characters; v1.1) and `WMANAGER_JOB` for jobs. The group folders are replaced with every
  new state, so don't run programs or services from them: copy what has to stay (e.g. an agent) elsewhere first. The
  panel saves scripts as UTF-8 with BOM (5.1 garbles letters outside ASCII otherwise). A file that isn't text (an
  installer, a driver) is added with [`wmanager-sign add-file`](sign.md#files-from-your-own-disk).
- **As the user:** a script or job runs as SYSTEM unless it says otherwise, see
  [Scripts and jobs as the user](#scripts-and-jobs-as-the-user).

### Scripts and jobs as the user

What belongs to a person rather than to the computer (their profile, `HKCU`, a shortcut on their desktop, a mail
profile) is better done as that person. A script or job with the line

```powershell
# wmanager-run-as: user
```

runs in the session of each person signed in when its run comes, as that person and without administrator rights
(the way SYSTEM runs [sign-in scripts](#network-drives)):

- a **script** once per person and content: each person who signs in on the computer gets it once, and again when the
  file changes; it fails, waits and retries per person, like a script as SYSTEM;
- a **job** on its schedule per person: a daily job runs once a day for each person signed in that day.

Nobody signed in: it waits. After a sign-in, `wmanager-Logon` starts `wmanager-Jobs`, so a person who signs in gets
what is due for them within a minute. It runs from a copy checked against the state, without `WMANAGER_GROUP_DIR`
(the verified copy is private), in the person's own working folder as a sign-in script does; the log names the person
(`groups/office/scripts/10-outlook.ps1 (anna): done.`). The line takes `user` or `system`; it doesn't belong in a
sign-in script, which always runs as the user, nor in a startup script, which always runs as SYSTEM. The panel shows
what runs as each person.

### Secrets for scripts

A password a script needs (a share's login, a Wi-Fi key, an agent's enrolment key) doesn't go into the script: the
state is signed, not encrypted, so whoever reads it (the server, the computers) would read the password. It is a
**secret** of the company instead: its name is in the state (added in the panel), its value is typed in
`wmanager-sign`, which puts its salted hash into the next state, and the server keeps the value for
the computers whose scripts name it ([Secrets](state.md#secrets)):

```bash
wmanager-sign secret set Acme SharePassword
```

The script names what it needs in a comment line, anywhere in the file, and gets only those, as environment
variables:

```powershell
# wmanager-secrets: ShareUser, SharePassword
$user = $env:WMANAGER_SECRET_SHAREUSER
$password = $env:WMANAGER_SECRET_SHAREPASSWORD
```

- Names: letters, digits and `_`, starting with a letter (at most 64); the variable is the name in capitals. The
  panel reads the line as the payload does and shows its mistakes, and doesn't remove a secret a script still
  names.
- The agent fetches the values a computer's scripts name, checks each against its hash in the state, and keeps them
  for SYSTEM with DPAPI. A script or job naming a secret whose value the computer hasn't doesn't run: an error in the
  log (the script is tried again like a failed one).
- Whatever a script or job prints, the log and Loki show `***` instead of a secret's value.
- A secret a computer can use is readable by that computer's administrators; give each company its own logins, with
  only the rights the scripts need.
- A [sign-in script](#network-drives), or a script or job [as the user](#scripts-and-jobs-as-the-user), gets the
  secrets it names the same way, in the environment of its own process only (nothing is written to disk). But it runs
  as the user, and **the user can read what their own processes hold**: a secret given to it is as good as given to
  every user of its group's computers. Use it only for a login that reaches nothing more than the script needs, such
  as one share.

### Network drives

A drive that SYSTEM maps is SYSTEM's alone (Windows keeps each sign-in's network connections apart), so a group
script can't give users a drive; a sign-in script can. The library has one ready, `network-drive`: add it to a group
on the panel's library page (it becomes `groups/<group>/logon/10-network-drive.ps1`).

At the top of the copy go the drives (`Z:` and `\\nas\documents`, one line each). At every sign-in it leaves a
drive that is there and reachable as it is and maps any other, remembered like a drive mapped in Explorer. Two ways:

- **Each person's own login** (as it comes; no secret anywhere): it maps a drive with the login Windows remembers for
  its server (`net use`); when there is none, or it no longer works, a Windows login window asks for it ("Your login to
  \\\\nas\\documents, for drive Z:"), with "Remember my password" ticked: the script keeps the login in the person's
  Credential Manager (as `cmdkey /add` does) and the drive is mapped without asking from then on. Three tries for a
  wrong password; cancelled, the next sign-in asks again; not answered within the 5 minutes, the window closes, the
  log has an error and the next sign-in asks again.
- **One login for everyone**: delete `off: ` in its line `# off: wmanager-secrets: ShareUser, SharePassword` and add
  the two [secrets](#secrets-for-scripts) (`wmanager-sign secret set <company> ShareUser`); it then maps the drives
  with that login, without asking. Every user of the group's computers can read it (see above): give it access to
  these shares only.

**Each person's own folder:** `{user}` in a share's path (after the server, in any case) is the name of the account
signing in, so one line, `@{ Drive = 'H:'; Share = '\\nas\home\{user}' }`, gives every employee a drive of their
own (`\\nas\home\jkowalski` for `jkowalski`). The name is the one Windows has for the account (from its sign-in,
not `%USERNAME%`, which the person can change): a local account's (wmanager's employees' too), a domain account's
(its `sAMAccountName`); for an account of Entra ID or Microsoft, the one Windows made at its first sign-in
(`JanKowalski` for `AzureAD\JanKowalski`; for a Microsoft account, the start of its address), not the address: name
the folders so, or use the NAS's own per-person share (Synology's `home`) without `{user}`.

Only with each person's own login: with the shared one the script refuses such a line (its log says why, the script
ends with exit code 1) and maps none of the drives, as that login would open every person's folder to everyone. That
sees this copy's secrets only: a copy of another group that maps a share of the same server with the shared login,
run first, gives Windows that login for the server (see below), so don't use one there. A name that can't be a folder
(a period or a space at either end, `\`, `:` and the like) is refused too, and so is another name in braces
(`{username}`, taken as mistyped); braces that name nothing (`backup{2024}`) are a folder's own. Windows takes one
login per server: shares of one server with two logins fail with error 1219, so give a person's drives of one server
the same login.

What the VM tests showed, for a script of your own: `WNetAddConnection2` (behind Explorer's "Map network drive")
without a login logs on anonymously instead of taking the remembered one, which `net use` does; what the "Remember"
box of Windows' own login window keeps was not taken when the drive reconnected (wrong password at the server), while
a login kept as `cmdkey /add` keeps it was; `net use` for a login Windows doesn't remember asks for it on its input,
which a sign-in script doesn't have (it is empty, so it fails at once); opening the share in Explorer doesn't ask at
all.

## Library of ready scripts and jobs

`library/` holds scripts and jobs for common office settings and checks, built into the server and `wmanager-sign`.
The panel's library page adds one to a group: the copy is the group's own, its settings are at the top of the file
(edited in the panel), and like any group file it runs on the computers of that group once a state with it is
signed. `wmanager-sign` shows a copy as its changes from the library's revision, mostly its settings.

| Name | Kind | What it does | Settings (top of the file) |
| --- | --- | --- | --- |
| `windows-update` | script | Windows Update for Business policies: no automatic restart during active hours, new Windows versions (feature updates) deferred, monthly updates optionally deferred, drivers optionally excluded, and a target version of Windows to move to and stay on (v1.1: a rollout's pilot group names the new one, the others the one they have; promoting is setting it in their copies, and a copy moving at once sets the feature deferral to 0 too, which applies to the target as well). Its product is the computer's own unless named: `Windows 11` moves a Windows 10 computer to Windows 11, accepting its licence for the organization. Home ignores the deferrals. | active hours (7-19), feature deferral (90 days), quality deferral (0), exclude drivers (no), target version (none) and its product (the computer's own) |
| `wifi` | script | A Wi-Fi network for every user (`netsh wlan add profile user=all`): WPA2 or WPA3, Personal (the password a secret) or Enterprise with PEAP (the Windows sign-in of the person, or of the computer in a domain, or a login from two secrets set for every user of the computer with `WlanSetProfileEapXmlUserData`: it connects once someone signs in, not at the sign-in screen) or TLS (the computer's certificate, a `.pfx` in the group's folder, its password a secret); for Enterprise the RADIUS server's name and its root certificate (a `.cer` in the group's folder, imported into the computer's trusted roots) are required, and Windows checks the server against them without asking anyone. WPA3-Enterprise needs Windows 11; the name can't have a double quote. A computer without Wi-Fi (no adapter, or its service stopped) is left alone, without an error, and tried again at the next run (exit 75: a card plugged in later gets the network). Needs the payload of v1.1. Runs again when the password's secret changes; the profile is removed when the item leaves the group (or the computer the group), and the one before when the name changes. Certificates it imported stay. While a cable is connected Windows doesn't join a network on its own (its default: minimize simultaneous connections); it does once unplugged. | the network's name, security, password's secret, EAP (PEAP or TLS), PEAP's sign-in and its login's two secrets, server name, root certificate, PFX and its password's secret, hidden, auto-connect |
| `vpn-windows` | script | Windows' own VPN connection for every user (`Add-VpnConnection -AllUserConnection`, updated by `Set-VpnConnection`): IKEv2 (EAP: the person's login, or the computer's certificate), SSTP (EAP or MSChapv2) or L2TP with a pre-shared key from a secret (its name in `PskSecret` and in a `# wmanager-secrets:` line under the header), split tunnelling with the company's routes, a DNS suffix. Removed when the item leaves the group (or the computer the group), the one before when the name changes; one in use stays until disconnected (an update of one in use may wait for that too: tried again). Needs the payload of v1.1. | name, server, protocol, authentication, the key's secret, split tunnelling, routes, DNS suffix, remember the login |
| `vpn-wireguard` | script | A WireGuard tunnel as a service, up from the computer's start (decided 2026-12-02: each computer its own key, made once on it and never leaving it; its public key signed with the computer's own key, for an administrator to add on the server from `wmanager-sign wireguard <company>`, which checks the signature (decided 2026-12-03; the inventory and the panel show it too, as the server says it); the computer's address in the copy's list `NAME=address`; one without its address makes its key and stops, exit 1; a new tunnel name is a new key). Needs the package `wireguard` in the group's list (the first run may come before the daily update installs it: update-now and inventory-refresh bring it and the key at once); a pre-shared key is an optional secret. No `/0` in its networks (WireGuard's kill switch would block wmanager while the tunnel is down): everything is `0.0.0.0/1, 128.0.0.0/1`. The tunnel must start (a server that doesn't resolve is an error, tried again). Removed when the item leaves the group (or the computer the group), the computer's key kept; the payload of v1.1. | name, each computer's address, DNS, the server's public key and address, the networks through it, a pre-shared key's secret, keepalive |
| `vpn-openvpn` | script | An OpenVPN configuration from the group's folder (a `.ovpn` with its certificates and keys inline): Mode auto, OpenVPN's service runs it from the computer's start (the service added to OpenVPN when its MSI didn't install it), readable by SYSTEM and the administrators only, with an optional login from two secrets; Mode user, OpenVPN GUI lists it for each person, who connects with their own login (every user of the computer can read its keys then). Mode auto refuses an `.ovpn` asking a login without one from secrets (nobody to ask). A new `.ovpn` in the group's folder reaches the computers by itself; one certificate for every computer needs `duplicate-cn` on the server. An update of OpenVPN that disables its service is repaired by the next run of the group scripts. Needs the package `openvpn` in the group's list. Removed when the item leaves the group (or the computer the group), the one before when the name changes; the payload of v1.1. | name, the `.ovpn` file, mode, the login's two secrets |
| `bitlocker` | script | BitLocker on the system drive (v1.2, requirement 27; decided 2026-12-05): the TPM only (Windows starts by itself), XTS-AES 256, the used space only, its recovery password given to the server first (`wmanager-agent bitlocker-keys`; only the company's administrators see it, each showing in the audit log) and protection turned on only once the server holds it (until then exit 75, tried again at the next run). A drive encrypted with another method (Windows' device encryption, XTS-AES 128) is decrypted first, then encrypted again at a later run (hours, the drive unprotected meanwhile; exit 75 while it decrypts). Windows Home can't turn BitLocker on: its device encryption is finished instead (the key on the server, the TPM, protection on; XTS-AES 128), an unencrypted Home left as it is. No TPM ready: nothing turned on (an error). BitLocker set by Group Policy or another MDM is left to it, its keys given. A suspended drive (a firmware update's restart) is looked at again at the next run, not resumed. Fixed data drives when set, once the system drive is encrypted: encrypted with their own recovery password on the server (XTS-AES 256; device encryption decrypted first), unlocked with the system drive; a locked one left alone; removable drives left alone. BitLocker set by Group Policy means the system drive's policies (or MBAM, or an MDM), not the security baselines' other FVE values. Removing the item leaves BitLocker on. Needs the payload of v1.2. | fixed data drives, the machine account lockout threshold |
| `power` | script | Screen-off and sleep times, plugged in and on battery; Fast Startup off, so "Shut down" is a real one and pending updates get their restart | 15 / never, 5 / 20 min; Fast Startup off |
| `wake-on-lan` | script | Sets the computers up for the wake action ([Wake-on-LAN](v1.4.md#17-wake-on-lan)): each cable adapter (a dock's too; Wi-Fi doesn't wake a computer that is off) wakes on a magic packet, by its driver's keywords (`*WakeOnMagicPacket`; Realtek's `S5WakeOnLan` and Intel's `EnablePME` when it has them), and may wake the computer, only on a magic packet (an adapter Windows may not turn off, as some images set, is said: it doesn't wake from sleep); Fast Startup off (after it many adapters don't wake from a shutdown; `power` with its Fast Startup setting off turns it on again, and a group policy requiring it keeps it on, which the output says); on a Dell, Lenovo or HP the BIOS's own wake on LAN on through the maker's WMI, which the BIOS brings (Dell: Deep Sleep off too, a wake to the network (PXE) turned to one to the disk; Lenovo: a ThinkPad's dock too, what it starts from being its network boot setting, left as it is; HP: a notebook's wake to the disk, else by its boot order, a desktop's S5 wake on LAN with its wake to the disk, S5 maximum power savings off). With the BIOS's administrator password when one is set: the computer's own, which `bios-password` sets, when the agent holds one (revision 2, part 33c-4); else the company's, its secret named in the setting and in a wmanager-secrets line; while the job `bios-password` changes the computer's own, a BIOS that has a password is left until the next run (exit 75; the adapters are set first, the agent failing too), one item at a time changing the BIOS. Another maker's BIOS, or an older one without the interface, is set by hand (the output says so). It takes effect after the next restart; the adapters aren't restarted. A computer without a cable adapter now exits 75 (tried again at the next run); an adapter that fails fails the run after the others and the BIOS. Needs the payload of v1.4. The makers' interfaces are tested against mocks: a real Dell, Lenovo and HP are tried before the release. | Fast Startup off (yes), the BIOS (yes), the BIOS password's secret (none) |
| `defender-hardening` | script | Microsoft Defender: potentially unwanted apps blocked, network protection (malicious sites), 14 attack surface reduction rules in **audit mode** (they only record what they would block: event 1122 in the Defender log); after a few weeks without surprises set `$AsrAction = 'Enabled'`. Changes nothing when another antivirus is active; fails when Defender doesn't keep a rule (e.g. a policy overrules it). | PUA, network protection, ASR action, the list of rules |
| `network-hardening` | script | SMBv1 off (exit 3010 when that needs a restart), LLMNR and NetBIOS name guessing off (a common way to capture passwords in an office network), firewall on in every profile. NetBIOS off can stop very old devices (an old NAS) from being found by name; it is set per network adapter present when the script runs. | each of the four on or off |
| `check-disk-space` | job, daily | One JSON line per local disk; **fails** when a disk is low: less than both thresholds free | 15 GB and 10 % |
| `check-updates` | job, daily | Last successful Windows Update installation, a restart pending for too long (pending and the computer up for that many days); **fails** when behind | 40 days, 7 days |
| `check-defender` | job, daily | Real-time protection, signature age, last scan, threats found; **fails** on a problem; passes when another antivirus is registered and Defender is passive | 3 days, 14 days, 1 day |
| `system-report` | job, daily | The daily report described under **Jobs** above (no thresholds) | none |
| `bios-password` | job, hourly | Each computer's own BIOS password ([Each computer's own BIOS password](agent.md#each-computers-own-bios-password); v1.4, part 33c, decided 2026-12-19; a job each hour, decided 2026-12-20): a company's secret can be read by an administrator of any computer of its groups, so the agent makes one for each computer (12 lowercase letters typed alike on QWERTY, QWERTZ and AZERTY), sends it to the server, and only then the job sets it through the BIOS's maker's WMI (Dell, Lenovo, HP; no maker's tool), telling the agent the BIOS took it; until the server holds it nothing is set. Each hour it asks the agent whether a change waits (a computer without one, `bios-password-new` not finished, a password given to the computer later, its disk restored, a BIOS updated) and finishes it; with none it does nothing. The BIOS's password before (none, the company's, one wmanager set) is changed to it; a password the BIOS refuses is tried once a run, the next one at the next run, at most two wrong tries a start of the computer (the makers' BIOSes lock after a few, until a restart), the next start going on with the next ones; a set whose answer was lost tries the new one first. A Lenovo's first supervisor password can't be set through its interface: a person sets the company's temporary one (its secret named) by hand in the BIOS's setup, and the job then changes it; with none named it says what to do (an error). A BIOS with a password wmanager doesn't hold is changed from the company's when named, else left (an error); another maker's BIOS, or one without the interface, is left. It says what it did or why it can't once, not each hour (a failure an error in the log and Loki once, until it changes); why it can't goes to the panel through the agent (a Lenovo waiting, a password unknown, every one refused, not a Dell, Lenovo or HP). One item at a time changes the BIOS (`bios-password`, `bios-password-new`, `wake-on-lan`). Only the company's administrators see a password, each showing in the audit log; after one, the panel prepares the single job `bios-password-new`. A computer enrolled again, given its record, gets its old one, which the job changes. Removing the job leaves the password in the BIOS; the agent keeps it, and `wake-on-lan` uses it. Needs the payload of v1.4. The makers' interfaces are tested against mocks: a real Dell, Lenovo and HP are tried before the release. | the company's BIOS password's secret (none) |
| `network-drive` | sign-in script | Network drives at every sign-in, see [Network drives](#network-drives): with each person's own login (asked once, then kept in their Credential Manager) or, after one line is changed, a shared login from the secrets; `{user}` in a share's path gives each person their own folder | the drives (letter and `\\server\share`, `{user}` for the account's name) |

`library/actions/` holds the actions an administrator approves in advance (restart, a Defender scan, isolating the
computer, a diagnostics bundle...), which the panel then starts without a signature each time ([Actions approved in
advance](agent.md#actions-approved-in-advance)). `library/once/` holds single jobs' scripts, never a group's (the panel
doesn't add one to a group): `bitlocker-new-key` (v1.2, 27b), which the panel prepares after a recovery key is shown
([v1.2](v1.2.md#27-bitlocker-with-key-escrow)), `bios-password-new` (v1.4, 33c-4), a new BIOS password of the computer's
own, given to the server first, then set (as the job `bios-password` does, which finishes it when it can't at once;
tried for 3 minutes while the server doesn't hold it), which the panel prepares after one is shown, `bios-update` (v1.4,
33d-2), the computer's BIOS updated from its maker's catalog at the end of the restart's notice in its next maintenance
window, or at once with its value `when` set to `now` ([A BIOS update in the
window](agent.md#a-bios-update-in-the-window)), and `employee-join`, `employee-adopt`, `employee-leave` and
`employee-remove` (v1.3, 31), an employee's local account made, one from before wmanager made theirs, one disabled with
its profile copied to the company's share when they leave, and one removed after, and `reset`, Windows' reset for a
computer that goes to someone new: jobs with values ([Single jobs](architecture.md#single-jobs), [Employees'
accounts](employees.md)). `uninstall` (v1.3, 26c) removes wmanager from a computer as its company leaves the server. It
registers a task `\wmanager-uninstall-<id>`, which runs `wmanager-agent uninstall -yes` two minutes later and then
deletes itself; the job's own process would stop with the service. A computer that is off by then runs it once it
starts, and the run ends with "uninstall started" ([The program on Windows](agent.md#the-program-on-windows), [trial
42](trials.md#trial-42-uninstall-from-a-single-job-v13-26c-1)). The task goes through the Task Scheduler's COM: the
ScheduledTasks module can take minutes to load as SYSTEM. The task's name is new each run, so one a user made first (any
user may make a task at the root) can't stand in its way, and the task is SYSTEM's and the administrators' only. The
uninstall's end is written in Windows' Application log.

- **Alerts:** a check job that finds a problem ends with exit code 1, which wmanager logs as an error with
  `job="jobs"`, so one Grafana alert covers every check (`WmanagerJobErrors`,
  [Logs and monitoring](monitoring.md)). Its JSON lines (`| json | kind="check" | ok="false"`) say what and where.
- **Scripts run once per content**, like every group script: changing a setting runs the script again on every
  computer of the group. Removing a script or a computer leaving the group doesn't undo what it set, except for the
  network profiles of `wifi` (and the VPN items to come): those are recorded by the script that made them
  (`HKLM\SOFTWARE\wmanager\Profiles`, a record per script by `WMANAGER_SCRIPT`), and after the group scripts ran,
  the records of scripts the computer no longer has go, a profile with its last one (decided 2026-12-02: the full
  cleanup), so a network two of its groups have stays while either has it. Wi-Fi networks' names are told apart by
  case, as SSIDs are; VPN connections' and tunnels' names not, as Windows takes them. An item whose profile fails to
  be made over one of that name wmanager didn't make (one made by hand) lets go of its record again, so the cleanup
  never removes that one; a WireGuard tunnel of that name made otherwise is refused, never restarted or removed. A Wi-Fi profile is removed with netsh,
  then from Windows' own files for an interface unplugged or off; one that can't be removed then is tried again at
  the next run.
- **New revisions:** each library file starts with `# wmanager library: <name>, revision <n>`, kept in the group's
  copy. When a newer wmanager brings a newer revision, the library page says which copies are older; compare the two,
  carry the settings over and sign the state (the computers run the script again). Adding doesn't overwrite a copy.
- **One copy per computer:** when a computer would get the same item from two of its groups, both run, and the
  later one's settings win.
