# The agent's protocol

> How `wmanager-agent` enrolls a computer and talks to `wmanager-server` (stage 3a of the
> [Implementation plan](implementation.md)). The design behind it is [Enrolling a computer](architecture.md#enrolling-a-computer)
> and [The agent inside](architecture.md#the-agent-inside). The agent trusts the server for nothing it acts on:
> everything that makes a computer run something is a signed statement it checks itself ([Statements](statements.md)).

## The computer's key

The agent makes an ECDSA P-256 key on the computer, in its TPM (`internal/tpmkey`, NCrypt's Platform Crypto
Provider); a computer without one isn't enrolled ([Enrolling](#enrolling)). The key never leaves the TPM. The computer's **id** is the SHA-256
of the key's public key in its PKIX form (SubjectPublicKeyInfo, DER), in lower-case hex; the installer shows its
fingerprint (its first 128 bits in 8 groups of 4, as keys' fingerprints are shown), which an administrator types when
the computer is added to a signed state.

## Enrolling

An administrator makes an **enrollment token** for a company on the company's page in the panel: valid for 7 days
by default (1 to 30 days), for a number of computers (1 to 1000). It is shown once, kept as a hash, and ended
on the same page. The installer carries it in its tag, or a person types it. Only the company's administrators see
and make its tokens.

**An installer** is made on the same page ("Make an installer", for so many days and computers): the release's
signed `wmanager-agent.exe` (`WMANAGER_AGENT_DIR`), with a tag (`internal/certtag`, outside the signature) of
`{"format": 1, "type": "wmanager-installer", "server", "token", "company", "name", "lists"}`: the server's address,
a new token, the company's id and name on the server, and its admin lists. The token is in the file only: keep the
file as the token, and end the token if the file is lost. The server never signs anything there. Run at the
computer, the agent reads its own tag strictly (anyone can tag a file) and asks only for the fingerprint, which it
checks the tag's lists against, and the computer's name; untagged (the release's exe as it is, or a program built
from source and not signed), it asks for the server and the token too. The copy it installs under Program Files is
the program without its tag: the token isn't left where every user of the computer can read it.

The fingerprint pins the company's first admin list, not its newest: a hacked server can give a new computer an
older chain, from before a key was removed. The enrollment lists the administrators of the chain it got, for the
person at the computer to compare, and `wmanager-sign check-installer` refuses an installer whose chain is older
than the one it holds.

First the installer asks which company the token enrolls in:

```
POST /api/agent/v1/company
{"token": "...", "public_key": "<SPKI, base64>"}
```

The answer, for a token that hasn't expired or been ended and has uses left, is
`{"company": "<the server's id of it>", "name": "<its name on the server>", "lists": [<its admin lists>]}`. A used-up
one answers only the computer it enrolled (by its public key), which enrolling still takes it from: an installer run
again after its answer was lost. Failures count as failed enrollments do. The installer shows the name and the server, asks for the fingerprint written down
when the company was made, and checks the lists against it before it asks for the computer's name and enrolls. The
name is only the server's word; the fingerprint is what counts, so a server that isn't the company's can't pass
for it.

```
POST /api/agent/v1/enroll
{"token": "...", "public_key": "<SPKI, base64>", "name": "OFFICE-03", "time": "<RFC 3339>", "proof": "<base64>"}
```

- `proof` is the key's ECDSA signature (ASN.1) over the SHA-256 of
  `wmanager-agent enroll v1\0<server>\0<the token's hash, hex>\0<computer id>\0<name>\0<time>`, where server is
  the server's address as the agent reached it (`https://host[:port]`), so a proof made for one server and token
  can't be used with another; the token's hash is the SHA-256 of `wmanager enrollment token\0` and the token in
  capitals without its dashes; the time is the request's `time` as it is written (RFC 3339), within 10 minutes of
  the server's.
- The name is the one typed at the computer, 1 to 100 characters with no control or formatting character; only a
  signed state names a computer for good.
- The answer is `{"computer": "<id>", "company": "<the server's id of it>"}`. Each enrollment uses the token once;
  a token used up or ended enrolls nothing more. A computer whose key is enrolled already gets its id again,
  within the same company only: with any valid token of it, or with the token that enrolled it until that one
  expires (an answer lost, an installer run twice); an ended token has expired.
- Failed enrollments (a wrong token, a proof that doesn't check) are limited to 20 a minute per address (an IPv6
  address by its /64) and logged; a room of computers enrolling behind one address isn't limited.
- An administrator removes a computer on the company's page: it can't ask for anything any more, and enrolls again
  only with a valid token. A computer that came with a token that may have leaked: end the token too.

### Provisioning

Stage 7a (architecture step 5, decided 2026-12-01). Once the service is installed, the installer provisions the
computer in the same console: it waits (10 minutes at most) until the service has applied the company's state and
fetched the payload's ZIP of the version the state names, checked three ways ([Updates](#updates)), then unpacks it
in the agent's folder and runs its `Provision.ps1` (the computer's name, the language), which copies itself into
`C:\ProgramData\wmanager` and asks what it asks (the computer's name, the administrator account's passwords). A state that names no files of its
version stops it, saying to name a release the server keeps on the panel's version page and sign the next state;
`wmanager-agent provision` (as an administrator) runs it again later, or again on a computer provisioned before.
Windows PowerShell, which runs it (as it runs every script the agent starts), is given the console's environment
without `PSModulePath`, so that the installer started from a PowerShell 7 window works: PowerShell 7's module path
would hide Windows PowerShell's own cmdlets from it.

## Every request after it

Each request carries the computer's signature:

```
Authorization: WM-Agent id=<computer id>, time=<RFC 3339 with nanoseconds>, sig=<base64>
```

`sig` is the key's ECDSA signature (ASN.1) over the SHA-256 of
`wmanager-agent request v1\0<server>\0<method>\0<path and query>\0<time>\0<SHA-256 of the body, hex>`. The server
takes it only within 5 minutes of its own time, and each request once: one seen before, the same computer and what
it signed, is refused, whichever of ECDSA's two forms the signature takes. That memory is the server process's own
(the kit runs one). The prefix is the request's own, so a signature made for a request can't pass for the key of a
remote session (v2), which has another; the server's address in it keeps a request for one server from being taken
by another that has the same key enrolled.

The body is read before its signature can be checked: the signature covers the body's hash, which only the body
gives (a header with that hash, so that the signature could be checked first, was decided against for now,
2026-12-29). Anyone who knows an enrolled computer's id (no secret) can so make the server read a body of the
route's size. That is bounded: the uploads (logs, an inventory, security events, outages, a network's work, a state
held, a part of an action's file) each take one of the server's few places for their kind while it is read and
taken, and a computer's id takes at most one of them, as a computer has one upload of a kind under way at a time
(another is answered 429); an address whose uploads' signatures didn't check 20 times in a minute (or that sent
one already taken) gets 429 for them, before anything is read, until the minute ends. A body cut short (a slow link,
a computer gone to sleep) isn't counted, so an office behind one address isn't held back by its own computers.

## Waiting for news

```
GET /api/agent/v1/poll?lists=<admin lists held>&admins=<the held state's admin list>&serial=<its serial>
    &held_hash=<the SHA-256 of its statement>
    &applied_admins=<the admin list of the state its verified copy has>&applied_serial=<its serial>
    &jobs=<the seq of the job handed last>&stops=<the seq of the stop handed last>
    &actions=<the seq of the action's run handed last>
    &mark_after=<the signing time of the newest lost or found mark received that checked (RFC 3339), or 0>
    &level=<the level of the state's format it takes>
    &networks=<id>:cable|wifi,...&mains=1|0
    &work=<the seq of the network's work handed last>
```

The server answers at once when it has something newer for the computer's company (admin lists after the number
held, a state after the one held: under a later admin list, or the same with a higher serial; only one under the
newest list, the only kind the computer takes), else after up to 50 seconds, with nothing new. A computer has at most two polls
waiting at once. The answer is
`{"lists": [...], "state": <signed state or null>, "jobs": [{"seq": <n>, "signed": <signed job>}], "time": "<server time>"}`
(`jobs` only to an agent that says `jobs`: [Single jobs](#single-jobs)). The agent checks everything in it
itself; the server's time is only for the agent's display and logs. Each request marks the computer's **last
contact**, which the panel shows and Grafana watches. What the computer says it holds and has applied is kept (only
when it changes, every 10 seconds at most) and shown on the company's page ("holds 3, runs 2" for a computer that
couldn't apply its newest state yet). An agent of v1.2 says `mark_after`: the answer then has `"mark": <signed lost or
found>` when the computer's newest mark by signing time was signed after that time and still checks against the
company's admin lists (an ended one isn't given, nor an older one in its place), and the poll answers at once
([A lost computer](v1.2.md#30-a-lost-computer), [lost and found](statements.md#lost-and-found)); an agent that
doesn't say it gets none. An agent of v1.4 says `networks`
([The common base](v1.4.md#the-common-base-the-companys-networks)): the networks of its verified state it is in now,
each by its id, `cable` when any of its adapters in it is a cable's (else `wifi`), and with them `mains=1` (else `0`)
when the computer runs on mains power (its AC line online, or a computer without a battery). It is in a network when a
connected physical adapter has an IPv4 address in its subnet and its gateway's MAC address (from the ARP table, or an
ARP answer) is the network's (`agentproto.InNetworks`); the agent reads that at most once a minute (sooner for another
state), and says none when isolated (or when its isolation or adapters can't be read). Nothing about other networks is
said. The server keeps the list and the power on the computer (`networks_now`, `on_mains`; written only when they
change; an agent that doesn't say `networks`, one put back before v1.4, is in none; a list that doesn't read leaves
them), and the network's page shows the computers polling now whose last poll said they were in it; the work of 16, 38
and 17 is given to one of them: an agent that can do it says `work`, and the answer then has `"work": [{"seq": <n>,
"id": "<uuid>", "kind": "discovery", "network": "<id>"}]` when the server picked it for a network's work
([A network's discovery](#a-networks-discovery)). What it holds counts only **proven** (decided 2026-11-29): the
server has that state (its hash), or the computer sent it. When the server doesn't have it (a backup restored after
it was kept), the poll's answer says `"send_held": true`, and the agent sends it once:

```
POST /api/agent/v1/held          the signed state held, as JSON
```

The server checks it as a computer checks a state it holds (signed under the admin list it names, by a key of it,
of the company, naming this server) and that it is the one the computer said, and keeps it. `wmanager-sign` hears
the newest state held under the newest admin list, proven: it signs no state whose serial isn't above it (such a
state, kept by the server, isn't given to `wmanager-sign` yet: until then the administrator who signed it gives it
again from the `wmanager-sign` that signed it, as it says). The server takes 4 such states at once at most. A key
taken from a computer can't block the signing with a serial no state has; a report that doesn't read is left out
and the poll goes on. None of it is trusted for anything else.

## Fetching a state's files

```
GET /api/agent/v1/files/<SHA-256 of the file, lower-case hex>
```

Signed like every request. The server sends a file only when the company's newest state (under the newest admin
list) gives it to that computer: the files of its groups, `groups/<group>/...` (the group regardless of case, as
the computers' folders are), and, for a computer the state lists, the common list `choco-reqs.txt`
(`verify.State.FilesOf`, with the groups of `ViewOf`). Any other file is "not found", as one the server doesn't
have: a computer enrolled with a leaked token gets only what `default_new` holds. The file comes from the database
or, added with `wmanager-sign add-file`, from the server's disk, for as long as it keeps coming (at least 1 MB a
minute). The agent writes it as it comes and checks its SHA-256 against the state before it uses it
(`client.File`); a file that doesn't match is refused.

## The payload's logs

```
POST /api/agent/v1/logs
```

Signed like every request, with a batch of the payload's lines in Loki's push format, as the payload writes one for
each run in `C:\ProgramData\wmanager\logs\outbox` (`Send-WmLokiLog`, whole: written as `.tmp`, then renamed). The
payload sends nothing itself and holds no Loki token: each connection of the agent is the computer's sign of life.

- **The agent** gives the outbox between its polls, at most once a minute: at most 20 batches and a minute at a time,
  oldest first, files of their own (not links) of at most 4 MB. It removes each the server takes; one it will never
  take (400, 413) goes to `outbox\rejected`; on anything else (429, 503, no answer) the rest waits for the next round.
  The payload drops what is older than 30 days.
- **The server** takes at most 8 batches at once (before their signatures are checked) and one of each computer, of
  at most 1000 streams of at most 10 labels, 50,000 lines and 256 KB a line, each time in nanoseconds. It keeps the
  labels the payload writes (`service_name`, `job`, `level`, `task`), sets `host` (the computer's name on the server,
  lower case, as enrolled) and `computer` (its id) itself, whatever the batch says, and passes the batch to the
  company's tenant in Loki, `X-Scope-OrgID` the company's id (decided 2026-11-30), or to the company's own Loki
  with its user and token ([Grafana Cloud instead](monitoring.md#grafana-cloud-instead), decided 2026-12-01). Loki's refusal (400, 413: a line
  older than it takes, 30 days in the kit's Loki, a week by Loki's default, or too long) comes back as 400; without Loki (`WMANAGER_LOKI_URL`) or with
  Loki down the answer is 503, and the computer keeps its lines.
- **The dashboard and alerts** (`examples/grafana`) read the tenant once it has a Grafana data source: with the self-hosting kit,
  `./selfhosted.sh add-company <name> <id>`, the id from the company's page in the panel (Logs)
  ([Hosting Grafana and Loki yourself](monitoring.md#hosting-grafana-and-loki-yourself)).

A computer's lines are its own words: a hacked computer can write false lines, in its own company's tenant
only, under its own name.

## The inventory

```
POST /api/agent/v1/inventory
```

Requirement 12 (decided 2026-11-30: built into the payload). On a computer with the agent, the payload's hourly jobs
task (`Invoke-Jobs.ps1`, `lib\Inventory.ps1`) writes the computer's report once in 20 hours to
`C:\ProgramData\wmanager\state\inventory.json` (whole: `.tmp`, then renamed), also while the copy waits for its
first state, whatever the company's state says. It is the daily system report of the library
(`library/jobs/daily/system-report.ps1`, which stays for Loki), with the programs and the last signed-in user:

```json
{ "version": 1, "at": "2026-11-30T12:00:00Z",
  "inventory": { "system": { "os": "...", "edition": "Professional", "version": "24H2", "build": "26100.2314", ... },
                 "bios": { "maker": "LENOVO", "version": "GLET99WW (2.53 )", "date": "2019-05-21",
                           "chassis": "laptop" },
                 "last_user": "AzureAD\\JanKowalski", "local_admins": ["PC\\Administrator"],
                 "security": { "tpm_present": true, "secure_boot": "on", "firewall": { "Domain": true }, ... },
                 "bitlocker": { "C:": { "type": "system", "protection": "on", "status": "encrypted",
                                        "method": "xts-aes-256",
                                        "protectors": { "{6C46DBD8-...}": "recovery password", "{F7E73FA7-...}": "tpm" } } },
                 "defender": { "mode": "Normal", "realtime": true, ...,
                               "antivirus": { "Windows Defender": { "on": true, "up_to_date": true } } },
                 "updates": { ... }, "disks": { "C:": { "size_gb": 237.9 } },
                 "physical_disks": { ... }, "battery": { ... },
                 "activation": { "licensed": true, "channel": "OEM:DM", "product": "Windows(R), Professional edition" },
                 "certificates": { "<thumbprint>": { "subject": "CN=...", "issuer": "CN=...", "not_after": "2027-06-01T00:00:00Z" } },
                 "programs": { "7-Zip 24.08 (x64)": { "version": "24.08", "publisher": "Igor Pavlov" } },
                 "user_programs": { "C:\\Users\\anna": { "Zoom Workplace": { "version": "6.2.11" } } },
                 "packages": { "7zip": "24.08", "vlc": "3.0.21" },
                 "local_accounts": { "jkowalski": { "enabled": true, "source": "Local", "admin": false, "builtin": false,
                                                    "employee": "<the employee's id, 32 hex digits>",
                                                    "password_change": true, "password_required": false } } },
  "now": { "uptime_days": 1.5, "disks": { "C:": { "free_gb": 80.2, "free_pct": 34 } },
           "adapters": { "00:16:3e:77:01:22": { "kind": "cable", "ipv4": ["192.168.10.20/24"],
                                                "gateway": "192.168.10.1", "gateway_mac": "00:16:3e:77:00:01",
                                                "dns_suffix": "office.example" } },
           "firmware": { "checked": "2026-12-19T12:17:04Z", "maker": "hp", "bios": "R70 Ver. 01.30.00",
                         "latest": { "name": "HP BIOS and System Firmware (R70)", "version": "01.37.01",
                                     "released": "2026-12-11", "importance": "critical", "size": 21768288 },
                         "newer": true },
           "updates": { "failed_30d": 0, "last_search": "2026-12-01T07:00:00Z",
                        "waiting": { "<update id>": { "kb": "KB5046617", "title": "...", "kind": "security", "size_mb": 812.4,
                                                      "optional": false, "wanted": true } } }, ... },
  "errors": { "programs": "Access denied", "user_programs/C:\\Users\\jan": "not signed in: its programs as last read" } }
```

- **`bios`** (v1.4, [requirement 33](v1.4.md#33-drivers-and-bios)) is the BIOS's maker, version and date (as
  Windows' `Win32_BIOS` gives them; the date UTC's) and the computer's kind by its chassis (`laptop`, `tablet`,
  `desktop`, `server` or `other`): in the history, so a BIOS updated is a change.
- **`now.adapters`** (v1.4, [the company's networks](v1.4.md#the-common-base-the-companys-networks)) are the
  computer's connected physical network adapters, a cable's or Wi-Fi's (one with a connector, as `Get-NetAdapter
  -Physical` takes it: not a VPN's, a tunnel's or a Hyper-V switch's), by their MAC address: the kind, the IPv4
  addresses with their prefix lengths, the IPv4 default gateway and its MAC address from the ARP table (asked for
  when it isn't there), the DNS suffix, and a Wi-Fi network's name (which Windows 11 may not tell without the
  location's consent). The agent reads them through Windows' own functions as it gives the report, not the payload
  (trial 43 found PowerShell's network cmdlets too slow as SYSTEM on a busy computer): one that can't be read is
  `errors.adapters`. Only IPv4. A computer whose only cable is a Hyper-V switch's (an external switch on its own
  Hyper-V) has none.
- **`now.firmware`** (v1.4, [part 33a](v1.4.md#33-drivers-and-bios)) is the BIOS its maker's catalog lists for the
  computer, on a Dell, a Lenovo or an HP: when the agent read the catalog, whose, the computer's BIOS as it was
  compared, the newest BIOS listed (its name, version, date, importance from the catalog's own: `critical`,
  `recommended` or `optional`, and size; none: a model it doesn't list, or one its catalog can't be looked for by, as an
  HP whose Windows doesn't tell its version or a Lenovo whose model isn't a machine type) and whether it is newer than
  the computer's. The agent reads the catalog once a day, not the payload: Windows read
  (`agent/internal/winagent/firmware.ps1`), the catalog downloaded from its maker's address built into the agent over
  HTTPS (a redirect only on the same host), asked for only when it changed (with its `ETag` and `Last-Modified`: Dell's
  host answers only the second), Dell's and HP's cabinet unpacked by `expand.exe` once Windows' check of its
  Authenticode signature passed and its signer's certificate names the maker as its subject's name and organization,
  Lenovo's descriptors checked against its list's SHA-256. What it found goes with the next report (the server takes a
  report once); the last reading's error is `errors.firmware`, `now.firmware` then the one found before, with its time
  and the BIOS it was compared with. A reading that failed is tried again 15 minutes later, twice as long each time up
  to 12 hours; an isolated computer reads none. The computer's page in the panel shows it as its BIOS updates (v1.4,
  part 33b), with its own BIOS, the last reading's error and how many firmware updates Windows Update offers.
- **`local_accounts`** (v1.3, requirement 31) are the computer's local accounts by name: enabled, where it signs in
  from (`PrincipalSource`), an administrator itself, one Windows makes, the employee's id of an account whose
  description holds an employee's mark ([v1.3](v1.3.md#31-an-employee-joining-and-leaving)), and from its flags (never
  by trying a sign-in, which would log a failed one) whether its password must be changed at the next sign-in and
  whether one is required; the first 200 by name, one that can't be read in the errors (`local_accounts/<name>`).
  The employee's page lists their accounts; an enabled one without a password of their own ("password not required")
  alerts after 24 hours ([Alerts](server.md#alerts)). The hourly run of the group scripts sets "password required"
  and "the password never expires" on an employee's account once it has a password of its own, and reads the
  inventory again when one of them changed, keeping their state once that report is written. A report the server
  didn't keep, given sooner than it takes them (once an hour), the agent gives again 61 minutes later, unless a newer
  one comes first: an employee's account read again isn't lost for a day.
- **The payload** reads each section under `Stop`: an error a command only writes (a WMI hiccup) puts the section in
  errors, rather than values made empty or "off" by it. The programs are the computer's (`programs`) and, by the
  profile's folder, those of each user signed in at the time (`user_programs`): no hive is loaded for it (a user signing
  in meanwhile would get a temporary profile), and a profile not signed in is named in errors
  (`user_programs/C:\Users\jan`), so the server keeps its programs as it last read them. `packages` (v1.1, requirement
  32) are the Chocolatey packages installed, by id in lower case, as `choco list` gives them (Chocolatey 2 or newer: 1.x
  lists its feed; older or none is the section's error): the panel's versions per group. `wireguard` (v1.1, requirement
  40) is the public key of each WireGuard tunnel the library's `vpn-wireguard` made, by the tunnel's name: the
  computer's own key, for an administrator to add on the server. The agent gives them again, signed ([WireGuard
  keys](#wireguard-keys)). `bitlocker` (v1.2, requirement 27) is each fixed drive with a letter (removable ones,
  BitLocker To Go, are left out: they may be an employee's own): its kind (`system` or `fixed`), protection, conversion,
  encryption method, and its protectors by id with their kind, never a key (v1.2's `wmanager-agent bitlocker-keys` gives
  the server the recovery passwords); a drive with device encryption still waiting has none. A drive whose BitLocker
  can't be read (a locked one) is its own error (`bitlocker/D:`), so the server keeps what it had of it, and the other
  drives are reported. `system.edition` is Windows' `EditionID` (Core is Home), which isn't translated, unlike `os`.
  `defender.antivirus` (v1.2, requirement 14) is each antivirus Windows' Security Center knows, by name, with its
  state from its `productState`'s bits (0x1000 real-time scanning on, 0x10 signatures out of date; the decoding
  every tool uses, as Microsoft documents none): the compliance report's other antivirus. By name, as the server keeps
  no list of objects.
- **The inventory** is objects keyed by what names them (a drive, a program's name) down to its values, so each
  value has a path; a list (the local administrators) is one value. A program installed twice under one name keeps
  its lowest version and says `count`. **now** is what changes all the time (free space, uptime, the age of
  Defender's signatures, wear), kept only as last seen. **errors** names the sections it couldn't read.
- **The Windows updates waiting** (v1.1, requirement 15; `lib\WindowsUpdate.ps1`) are those Windows Update's last search
  found and didn't install, read from its own API at once (no search of the inventory's: no network), by their id: each
  with its KB, title, kind (from its classification, the same in every language: security, critical, rollup, definition,
  update, driver, firmware, feature, upgrade, other; `firmware` a driver of the device class Firmware, a BIOS's, or
  naming firmware in its title or model, a dock's or a disk's: v1.4, part 33a), size (unknown past 4 GB, which Windows
  gives a cumulative update as every way of getting it), whether Windows offers it as optional, and whether wmanager
  installs it (decided 2026-12-02: security, critical, rollups, definitions and plain updates; not optional ones, nor
  new versions of Windows; the inventory counts drivers out, which a state may let wmanager install too, and never
  firmware: the signed job `bios-update` installs a device's only with a newer BIOS from its maker, part 33d), at most
  100, those it installs first. `last_search` is the Windows Update Agent's own date of its last search, which Windows
  11's Update Orchestrator doesn't always set (none on the test machine, with updates found): shown only when known. A
  search that fails leaves the rest of the section, with `waiting_error` and no `waiting`: the panel then says it
  doesn't know, as for a payload of v1.0, rather than "none". The panel shows them on the computer's page and, as how
  many to install, in the list, which can choose the computers with some.
- **Health** (v1.1, requirement 37): the panel reads from the newest report what is wrong (`inventory.HealthOf`): a
  physical disk Windows doesn't call healthy or worn 90 % or more, a battery holding less than half its design
  capacity, Windows not activated (its own licence, not an add-on's), a certificate of the computer's
  (`LocalMachine\My`, the 50 that expire first, without those expired over 30 days ago) expiring within 30 days or
  expired within them. The company's list shows it per computer and filters "only those with something wrong"; the
  computer's page has it on top. The alerts of v1.1 (requirement 13) will be made of it.
- **The agent** gives each new file (its time changed) at its next round; one the server will never take (400) not
  again, until the payload writes another; on anything else it tries again.
- **The server** refuses a report of more than 1 MB, 50,000 values (counted before it is read) or 6 levels; an odd
  value it cleans instead (texts cut to 4 KB, names of more than 300 bytes or lists of objects left out, NUL taken
  out), so one value doesn't keep a computer's inventory away for good. It takes one report of a computer an
  hour (`inventory.Every`), not the same one again (an agent started anew), and answers either as taken. It keeps
  the newest, and each value's change from the one before (added, changed, removed, with its old and new value),
  for the company's period (two years by default, [Retention](server.md#retention); the first report's time moves
  with them); more than 2,000 changes of one report are kept as one,
  saying how many. A part in errors (a section, or a path in one) keeps what the server had of it, whatever of it
  the report has; a report that with those parts kept would be past the limits above is kept as given, without
  them. The computer's page in the panel shows
  the report, when each value last changed (or the first report), and the newest changes.
- **The company's list** (the panel's "The computers' inventory", for its members): each computer's Windows and build,
  its maker and model and its BIOS's version (a newer one its maker's catalog lists, and how many firmware updates
  Windows Update offers, in red: v1.4, part 33b), BitLocker by drive, the TPM, Secure Boot, Defender in real time, the
  local administrators, the last user and when it reported, with a filter: a program (the computer's, or a user's) whose
  name contains a text, older than a version (compared by its numbers, part by part: 1.10 is above 1.9); a drive without
  BitLocker on; a recovery key the inventory names that the server doesn't hold, or a protected drive that names none
  (v1.2); the administrators allowed (a name with `\` is that account, one without any account of that name, e.g.
  `Administrator` whatever the computer's name), the others shown in red; firmware to update (a newer BIOS its maker's
  catalog lists, or firmware Windows Update offers); a maker and model containing a text (a Lenovo's model is its
  machine type, as Windows gives it), so that a BIOS update can be signed for every computer of one model at once
  (v1.4). A computer without a report is shown only without a filter.
- **Reporting needs no signature:** the computer only tells. A hacked computer can show false values of its own, a
  hacked server false values of any, like anything else in the panel; nothing runs from them. The WireGuard keys
  are the exception, below.

### WireGuard keys

```
POST /api/agent/v1/wireguard     {"keys": [{"tunnel": "office", "key": "<44 characters>",
                                            "signed_at": "2026-12-03T10:00:00Z", "signature": "<base64>"}]}
```

Decided 2026-12-03. A tunnel's public key, added on the company's VPN server, lets in whoever has its private key as
that computer; a hacked server could show a key of its own in the computer's place. So the agent reads the report's
`wireguard` itself each time the payload writes a new report, whatever becomes of the report (one the server refuses,
or too large for it, still brings its keys): a tunnel's name as `lib\WireGuard.ps1` takes it (`[A-Za-z0-9_=+.-]`, 1 to
32), a key in canonical base64 as wg reads it (`[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=`), any other left out. When
those keys aren't the ones it gave last, once after it starts (none too, so that a tunnel removed meanwhile goes),
and again whenever it gave them 20 hours ago (`agentproto.WireGuardResign`), it signs each with the computer's key
(ECDSA P-256, ASN.1), at that time (UTC, to the second), over the SHA-256 of

```
"wmanager-agent wireguard key v1\x00" + computer id + "\x00" + tunnel + "\x00" + key + "\x00" + signed_at
```

(`agentproto.WireGuardDigest`: a prefix of its own, so no request's signature is one) and gives all of them, in place
of those given before. A report whose `errors` name `wireguard` (the folder not read) changes nothing. The server
checks each (the forms, a time no more than 5 minutes after its own, the signature with the computer's key), keeps
the set (at most 64; a key the same keeps when it was first given, its newest signature kept) or, for any key that
doesn't check, none of it (400: the agent doesn't give that set again until it changes or 20 hours pass; on anything
else it tries again at its next round), and passes them on to the company's administrators' `wmanager-sign` with the
computer's public key (`GET /api/sign/v1/companies/<id>/wireguard`). `wmanager-sign wireguard` checks them again
against the signed state, and takes none signed more than 7 days ago: a key the computer had before a new one can
be passed off as its key for 7 days at most ([WireGuard keys](sign.md#wireguard-keys)). The private keys never leave
the computers.

### The sealing keys

v1.5, part 45a (part A of [Identity](identity.md#the-order-a-pull-request-or-more-each)): the way a secret reaches one
computer alone, the server passing it on unread. The second factor's TOTP secrets are sealed so to each computer an
employee's account is on (part 45c), and the domain's secrets of 2.1 after them. Built in steps: the key, the format
and its checks (45a-2); the key given to the server and passed on (45a-3); the `seal` and `open` commands for scripts
(45a-4), which nothing before them uses.

- **The key:** an RSA-2048 machine key named `wmanager-agent-seal` in the computer's TPM (`internal/tpmkey`,
  `winagent.SealKey`), for decryption alone (OAEP with SHA-256; the TPM's provider's own usage,
  `PCP_KEY_USAGE_POLICY`, set to an encryption key, without which it makes one that signs too: [trial
  72](trials.md#trial-72-the-sealing-key-in-the-tpm-as-system-v15-45a-4)), never exportable, owned by SYSTEM and
  usable by SYSTEM alone, as [trial 20](trials.md#trial-20-a-totp-secret-sealed-by-the-tpm-v2-trial-4) made it (the
  elevated administrator refused). A key of the name that isn't so (usable for more than decryption, exportable, another
  owner, anyone else let use it, an access list entry of another kind, not RSA-2048 with 65537) is deleted, whatever
  its kind, and a new one made; a new key can't open what was sealed to the one before, so the agent gives it again.
  A key's kind is read as the key store names it (`Algorithm Group`: the TPM's provider refuses an ECDSA key's
  export as RSA as not supported). A key that can't be opened or whose properties can't be read is kept and the error
  given, never deleted for it;
  a key made is opened again and checked as the next start will check it, and deleted and refused if it reads
  otherwise (`ErrSealKeyMadeWrong`): tried again only 20 hours later or at the agent's next start, not made anew each
  10 minutes. A computer without a TPM isn't enrolled at all
  ([Enrolling](#enrolling)).
- **Given signed:** the computer's own key signs the sealing key's public key (PKIX DER in standard base64) at a
  time (UTC, to the second), over the SHA-256 of

  ```
  "wmanager-agent sealing key v1\x00" + computer id + "\x00" + key + "\x00" + signed_at
  ```

  (`agentproto.SealKeyDigest`). Whoever seals checks it with the computer's public key, whose SHA-256 is the
  computer's id as the state it verified names it, and takes none signed more than 7 days ago or more than 5 minutes
  ahead of its own time, nor any key but RSA-2048 with the exponent 65537 (`seal.CheckKey`): a hacked server can't
  pass off a key of its own, as with [WireGuard keys](#wireguard-keys).
- **Given to the server and passed on** (45a-3):

  ```
  POST /api/agent/v1/seal-key    {"key": "<base64>", "signed_at": "2027-01-02T10:00:00Z", "signature": "<base64>"}
  POST /api/agent/v1/seal-keys   {"computers": ["<id>", ...]}
                                 → {"keys": [{"computer": "<id>", "computer_key": "<base64>", "key": ..., "signed_at": ..., "signature": ...}]}
  ```

  The agent opens the key (or makes it) and gives it, signed then, once after it starts and again whenever it gave
  it 20 hours ago (`agentproto.SealKeyResign`), opened anew each time, so a key made anew meanwhile goes (within 20
  hours). A key it can't have is logged once (an error: nothing can be sealed to the computer) and tried again every
  10 minutes; a key made is logged, one made in place of a key not wmanager's as a warning with why. The server
  checks it as whoever seals will (`seal.CheckKey`, against the computer's key it enrolled with) and keeps the one
  given last (`seal_keys`, migration 00086), or none (400; the agent doesn't give it again within 20 hours, nor after
  404, a server without the call, or 413; a server not reached, or another answer, is tried again in a minute). A
  computer about to seal asks for the keys of the computers the state it verified names, at most 256 at once
  (`agentproto.MaxSealKeys`): the server answers those of its company that gave one signed within the last 7 days,
  with each computer's public key; none of a computer marked lost, and none to a computer marked lost. The agent
  takes only those it asked for whose key checks against the id (`receivers`): one that doesn't, or a computer the
  answer names twice, is missing, and logged. A computer offline longer than 7 days has no key passed on, and gets
  its secrets sealed when it is back.
- **For scripts** (45a-4; decided 2027-01-02): a script run as SYSTEM seals a secret and opens one:

  ```
  wmanager-agent seal <name> <job> <computer id>...   the secret on stdin (64 KiB at most)
    → {"sealed": [<a sealed blob for each computer>], "unsealed": [{"computer": ..., "why": ...}]}
  wmanager-agent open <name> <job>                    a sealed blob on stdin → the secret on stdout
  ```

  The purpose is `script:` and the name (a lower-case letter, then up to 56 of `a-z`, `0-9`, `.`, `-`); the job is a
  label both ends agree on (`[0-9A-Za-z-]{1,128}`). Through these commands a script seals and opens for scripts'
  purposes alone: it can't open what the agent seals for itself (a TOTP secret), nor seal for the agent's own
  purposes, so it can't plant on other computers what the agent would take as its own. That holds for the commands,
  not against a script meaning harm: a script runs as SYSTEM, the key's one user, and could use the key itself (as it
  could the computer's key); what keeps a script from the agent's own secrets is the administrators' signature on
  each script, as for all a script does as SYSTEM (a hacked server runs none of its own). Both check the state
  applied as the payload's view is checked (`wmanager-agent verify`): `seal` seals only to computers it lists, each
  once, whose sealing key the server passes on and checks (the rest unsealed, with why: exit code 3); `open` opens
  only what a computer it lists sealed to this one, for that name and job (exit code 1 otherwise). Neither makes the
  key: `open` opens the one the service made (`winagent.OpenSealKey`, "no sealing key yet" before it), and refuses one
  not wmanager's, left for the service to replace. How a blob goes from one computer to the other is the script's (a
  share, a file of a run); it is signed, and opens only where it was sealed to. What a script must take care of:
  - **The output of `open`** goes to the script alone: capture it, never let it through to the run's output, which
    goes to the server and its logs (the runner hides the job's own secrets only).
  - **An older blob:** a blob carries no time, so whoever carries it (a share's writer, the server with a run's file)
    can give an older one of the same name and job again. A job label of its own for each value (its version, its
    date) keeps an old value from opening as the new one.
  - **The bytes** are taken and given as they are. Windows PowerShell's own pipe to a program turns characters
    outside ASCII to `?` and adds a line end, and a process's `StandardInput` writes in the console's input code
    page (.NET Framework has no encoding of its own for it), a byte order mark first where that is UTF-8's. So a
    script sets `[Console]::InputEncoding = New-Object Text.UTF8Encoding $false` before it starts the process, then
    writes the secret to `StandardInput` and closes it (or seals its base64); and reads what `open` gives with
    `StandardOutputEncoding` set to UTF-8, as `Invoke-WmAgentVerify` (`lib/Common.ps1`) reads `wmanager-agent
    verify`'s.
  - **Many computers:** a Windows command line holds about 32,000 characters, so about 490 ids; more in more runs.
- **Sealing** (`seal.Seal`): a random AES-256 key seals the secret with AES-GCM (a random 12-byte nonce), the
  ciphertext bound to who sealed it, to whom, for what purpose and job; the AES key is wrapped by the receiver's
  sealing key (RSA-OAEP, SHA-256, no label); the sealing computer signs the whole over the SHA-256 of

  ```
  "wmanager-agent sealed v1\x00" + sealer + "\x00" + receiver + "\x00" + purpose + "\x00" + job + "\x00" + hex(blob)
  ```

  (`agentproto.SealedDigest`), `blob` the SHA-256 of the wrapped key, the nonce and the ciphertext, each after its
  length (4 bytes, big-endian). The blob carries the sealer's public key. A purpose is a lower-case word
  (`[a-z][a-z0-9:.-]{0,63}`); the job is the hash of the job it was sealed for, or an id standing for it (the
  enrolment's, for the second factor); a secret is 64 KiB at most.
- **Opening** (`seal.Open`), on the receiver alone: the blob must be sealed to this computer, for the purpose and the
  job the opener expects, by a computer of the state it verified, its public key the one of its id and its
  signature checking; only then does the TPM unwrap the AES key, and AES-GCM opens the secret only under the same
  header. Another computer of the state can't pass off one's blob as its own: its signature would check, the
  ciphertext's header wouldn't.

```mermaid
sequenceDiagram
  participant A as The sealing computer
  participant S as wmanager-server
  participant B as The receiver
  B->>B: its sealing key in its TPM, SYSTEM's alone
  B->>S: the key's public part, signed by its own key (SealKeyDigest), POST seal-key
  A->>S: the keys of the computers its state names, POST seal-keys
  S->>A: passed on, with B's public key
  A->>A: B's id in its verified state, the signature checked (seal.CheckKey)
  A->>A: AES-256-GCM, its key wrapped by RSA-OAEP, signed by A's key (SealedDigest)
  A->>S: the sealed blob
  S->>B: passed on, unread
  B->>B: for it, purpose and job as expected, A a computer of its state, A's signature checked
  B->>B: the TPM unwraps the AES key, AES-GCM opens the secret
```

### BitLocker's recovery keys

```
POST /api/agent/v1/bitlocker-keys   {"keys": [{"drive": "C:", "protector": "{52809F70-...}",
                                               "password": "<48 digits>"}], "unread": ["E:"],
                                     "read_at": "2026-12-06T10:00:00.123Z"}
                                    → {"held": ["{52809F70-...}"]}
GET  /api/agent/v1/poll?...&bitlocker   → {..., "bitlocker_held": ["{52809F70-...}"]}
```

v1.2, requirement 27 (decided 2026-12-05, [v1.2](v1.2.md#27-bitlocker-with-key-escrow)). The agent gives the recovery
password of each fixed drive (the system drive's too; removable ones, BitLocker To Go, are left out), all of them each
time, in place of those it gave before: a drive's letter, the protector's id (a GUID in braces, upper case, as
BitLocker's recovery screen shows it) and the password (8 groups of 6 digits, each a multiple of 11 below 720896, as
BitLocker checks what is typed). The server checks their forms and keeps the set (at most 32) or, for any not in form,
none of it (400; the error names the key's id, never its password), and answers the ids it holds of the computer. A key
the computer no longer has is deleted with its password, except a drive's it couldn't read (`unread`: a locked one),
whose keys stay; one given again keeps when it came. `read_at` is when the computer read them, by its own clock: the
server takes the sets of a computer one at a time, and one read before the set it took last changes nothing, so the
service's and a job's sends crossing never take a newer key off; it answers the ids held all the same. An agent of v1.2
says `bitlocker` in its poll, whose answer then lists the ids the server holds (none listed when it doesn't know): when
one the computer has is missing (a backup restored), the agent gives its keys again. The passwords are in a table of the
server's own work only, as the secrets' values; the company's members see the ids and since when; a computer marked
lost with a wipe has its keys deleted, the poll leaves `bitlocker_held` out and none is taken (409; [A computer marked
lost](#a-computer-marked-lost)), and so has one being reset, from its reset's run's start (v1.3, the library's
`reset`; the agent tells that start as the reset's script starts and gives no keys for an hour and 5 minutes after,
[Employees' accounts](employees.md#reset)); one of its
administrators sees a password on the computer's page (a form, POST), the showing in the company's audit log
(`bitlocker.key_shown`, with the computer, the drive and the id). Neither the request's body nor a password is ever
logged.

The agent (`agent/internal/agent/bitlocker.go`, `agent/internal/winagent/bitlocker*.go`) reads the keys with Windows
PowerShell through WMI's `Win32_EncryptableVolume` (`GetKeyProtectors` of kind 3, `GetKeyProtectorNumericalPassword`),
on its output only, which nothing logs; an error names a drive, never a password. The service reads them once after
it starts and every 5 minutes (`agent.BitLockerEvery`), and gives them when they aren't those given last, or when its
poll says the server lacks one; a set the server refuses (400) isn't given again until it changes, one that couldn't
be given is given at the next read. `wmanager-agent bitlocker-keys`, as an administrator, does the same at once and
prints each key's drive and id and whether the server holds it (exit code 1 when one isn't), never a password: the
key change (27b) runs it. The reading tried on the test machine's Windows 11 (2026-12-07): no key, then one added.

### Each computer's own BIOS password

```
POST /api/agent/v1/bios-password   {"pending": {"id": "<32 hex>", "password": "<12 letters>"}}
                                   {"current": {"id": "<32 hex>", "password": "<12 letters>",
                                                "taken": "2026-12-19T10:00:00Z"}}
                                   {"ask": true, "pending": {...}}
                                   {"problem": "lenovo-first" | "unknown" | "refused" | "maker" | "removed" | ""}
                                   → {"current": "<id>", "pending": "<id>",
                                      "given": {"id": ..., "password": ..., "taken": ...},
                                      "given_pending": {"id": ..., "password": ...},
                                      "given_other": true, "given_pending_other": true}
GET  /api/agent/v1/poll?...&bios   → {..., "bios_password": "<id>"}
```

v1.4, [part 33c](v1.4.md#33-drivers-and-bios) (decided 2026-12-19). The agent makes the computer's own BIOS password (12
of the letters `bcdefghjknprstuvx`, typed alike on QWERTY, QWERTZ and AZERTY, from Go's `crypto/rand`, each letter as
likely; its id 16 random bytes in hex, not from the password) and sends it as `pending` before the library's item
`bios-password` sets it; once the BIOS took it, it sends it as `current`, with when the BIOS took it (`taken`, by the
computer's clock), which ends it being pending. The server keeps the current one and the pending one (a new pending one
in place of the one before; the current one sent again as new changes nothing) with the computer's equipment record,
which every enrolled computer has (part 33c-1), and answers the ids it holds; one not in form, a current one without
`taken`, one sent as both, or one of an id it holds with another password is refused (400). An agent of v1.4 says `bios`
in its poll, whose answer then names the current one's id the server holds ("" none; left out when not known): when it
differs from the agent's, the agent gives its current one again. The newer one stays (decided 2026-12-19): a current one
the server holds no pending one of replaces the server's only when the BIOS took it later (a server restored from a
backup; a `taken` ahead of the server's clock counts as its now), the server's then deleted; an older one (a disk
restored from a backup, which a BIOS isn't in) isn't kept. To it, and to an agent that holds no current one and says
`ask` (a computer enrolled again, which an administrator gave its record), the server gives its current one as `given`
and its pending one as `given_pending`, which the agent keeps in place of its own (a pending one's outcome isn't known:
the item tries both in turn), each with `given_other` or `given_pending_other` when another computer gave the server
that one (a computer enrolled again, given its record: the server keeps which computer gave each, the pending one's
staying with it when the BIOS takes it), and takes no pending one of the agent's in that request. A computer marked lost
changes nothing but that its BIOS took the pending one, and is given none ([A computer marked
lost](#a-computer-marked-lost)). A current one the BIOS took that isn't the pending one drops a pending one another
computer gave (older than it; a computer enrolled again), not the computer's own (maybe the BIOS's). Each new pending
one, each change of the current one and each given is in the company's audit log (`bios_password.sent`,
`bios_password.set` with the one it `replaced` or `dropped`, `bios_password.given` with `why`: `asked` or `older`), but
for a pending one given back, with no current one, that the computer made or holds already (it asks at each of the
item's runs, sending the pending one it holds: nothing given away), with the computer, the record and the ids, never a
password. The passwords are in a table of the server's own work only, as BitLocker's; the company's members see the ids
and when they came. The record keeps them when the computer is reset, wiped or removed (a record holding one isn't
empty, so it stays without the computer); a record of an enrolled computer removed gives them to the empty one in its
place, and a computer enrolled again given its old record brings its own, the newer staying
([Records](server.md#hardware-records)). A record without a computer that holds one, the only copy, is removed only in
the panel, the administrator ticking that the password goes with it (the audit entry says so); the API refuses (409).
The library's item says why it can't set one (part 33c-4) as `problem`: `lenovo-first` (a Lenovo without a supervisor
password, whose first one a person sets by hand, the company's temporary one, which the item then changes), `unknown`
(the BIOS has a password the agent doesn't hold, and the item names no company's one), `refused` (the BIOS refused every
one the agent holds and the company's: another one set by hand, or locked after wrong tries until a restart), `maker`
(not a Dell, Lenovo or HP, or a BIOS without its maker's interface) or `removed` (part 33d-3c, decided 2026-12-23: a
Dell's or an HP's removed for a BIOS update and not set again yet, the BIOS without one, told when it is removed and by
the item's runs once a day while the BIOS has none, until it takes the computer's own: [A BIOS update in the
window](#a-bios-update-in-the-window)); `""` none now. The record keeps it, since when it was first said, and the panel
shows it with the passwords' ids to the members who see them; a password the BIOS took clears it, and a computer marked
lost changes none; it goes with the computer to a record an administrator gives it, a stale one another computer said
there dropped. Neither the request's body nor a password is ever logged.

The agent (`agent/internal/agent/biospassword.go`, part 33c-2b) keeps them in its folder as `bios-password.dat`, sealed
with DPAPI for SYSTEM as the secrets' values: the current one (with `taken`), the pending one, whether the server holds
it, whether the server was told of the current one, and earlier ones the BIOS may have still (below). The service and
the command change it one at a time (the lock file `bios-password.lock` in its folder, not the payload's, which the
hourly job holds; the library's items change the BIOS one at a time with one of their own, the file
`bios-password-item.lock` in the agent's folder).
`wmanager-agent bios-password`, which runs as SYSTEM only (the library's items), prints the current and the
pending one, and the earlier ones, as JSON on its standard output (`{"current": {...}, "pending": {...}, "earlier":
[...]}`), which the item keeps in a variable, trying them in turn: holding none, it first asks the server (a computer
marked lost, whose record holds one, exits 75; holding none either, it makes one, kept, which the server doesn't take:
75 as well); each run it first gives the server its current one (nothing changes when the server's is the same) or asks
holding none (with the pending one it holds), keeping what the server gives, so that one made before its disk was
restored isn't sent beside the server's newer one, and a computer enrolled again learns its record's (the server not
reached, what it holds is printed all the same, but a pending one the server doesn't hold, or nothing); with no current
one, or earlier ones, and none pending it makes one; `new` makes one beside the current one when none is pending (the
job `bios-password-new`, a new one after a BIOS update); one another computer gave the server (`given_other`: a computer
enrolled again, which an administrator gave its record) is changed the same way, one made beside it, and so is such a
pending one given with it, once the BIOS took it (part 33c-4); the computer's own given back (its disk restored, with or
without the file) changes nothing. A new one is kept before it is sent, and printed only once the server holds it; none
is sent while the server wasn't told of the current one (it would take the place of the server's pending one, maybe that
one): told first, or 75. `held` (part 33c-4: the items that set the BIOS, `wake-on-lan`) prints what it holds, nothing
made, asked or sent: the current one whole, the pending and the earlier ones by their ids only (75 while the service
holds the lock). `problem <problem>` tells the server why the item can't set one (`none`: cleared), 75 when the server
isn't told (not reached, or refusing it: the item says it again at its next run). `wmanager-agent bios-password taken
<id>`, the item's when the BIOS took the pending one, makes it the current one, kept at once and told to the server: as
newer than the server's when the server says its own is (the computer's clock behind), as the BIOS has it just then;
when the server can't be reached, the service tells it at its next round, also on a computer marked lost (the server
takes its own pending one). Told by the service, or by the command later, which one the BIOS has isn't known when the
server says its own is newer (the agent's disk may have been restored from a copy made before it was told): the server's
becomes the current one, with its pending one (maybe the BIOS's: set, its taking not told), and the agent's an earlier
one, the agent's only, tried last until the BIOS takes a pending one, never set again (part 33c-4: it may be older, and
shown since); the server holding no pending one, the command makes a new one, which the item sets from whichever the
BIOS has (until then the one the BIOS took may be the agent's only, not the server's: the computer's clock behind and
the command not reaching the server). The item's next run tries them all. Exit codes: 0, also for a `taken` the server
isn't told of yet; 75 while the server doesn't hold a new one, or the service holds the lock for more than a minute (the
item exits 75, its next run takes the same one, and tries which one the BIOS has); 1 on an error (the file unreadable or
not written, a `taken` id not the pending one's); 2 on a wrong call. Its errors go to standard error, in English, for
the payload's log, never a password. The service's poll says `bios`; at most every 5 minutes (`agent.BIOSPasswordEvery`)
it reads the file, and when the id the server says differs from its current one's it gives its current one, or asks when
it holds none, and keeps what the server gives in place of its own, but for one the server wasn't told of, which it
tells as above. A current one given with no pending one is newer than all the agent holds (the server gives its own only
to an agent holding none or an older one: its disk restored): the agent's pending and earlier ones are dropped, never
set again; a given pending one taking the place of the agent's own one the server held keeps that one as an earlier one
(maybe set while an administrator gave the computer its record) (part 33c-4).

```mermaid
flowchart TD
    T["the item: the BIOS took the pending one<br/>(bios-password taken id)"] --> K["the current one, kept untold"]
    K --> C{"the command tells the server"}
    C -->|"taken (its own pending one, or newer)"| D["told"]
    C -->|"the server's own newer:<br/>the computer's clock behind"| R["told again as newer: the BIOS has it"]
    R --> D
    C -->|"no answer"| L["the service tells it at its next round<br/>(also on a computer marked lost)"]
    L --> N{"the server's own newer?"}
    N -->|"no"| D
    N -->|"yes, a pending one held<br/>(maybe the BIOS's)"| E["the server's current and pending one kept;<br/>the agent's an earlier one, tried last"]
    N -->|"yes, none pending"| P["the server's current one kept;<br/>the agent's an earlier one, never set again"]
    P --> M["the command makes a new one"]
    E --> I["the item's next run tries them all,<br/>sets the pending one, says taken"]
    M --> I
```

A computer enrolled again, a disk restored, and why the item can't set one (part 33c-4):

```mermaid
flowchart TD
    E["a computer enrolled again, its record given"] -->|"asks or gives its own<br/>(the command or the service)"| G["the record's current one given,<br/>and its pending one: given_other"]
    G -->|"a pending one given"| B["the item sets it first: taken"]
    G -->|"none pending"| N["the command: a new one made beside it, sent first"]
    B -->|"another computer's"| N
    N --> I["the item sets it: bios-password taken id"]
    R["the agent's disk restored:<br/>it holds an older one, a pending one, or none"] -->|"the service's round,<br/>or the command first"| K["the server's newer one kept, its own:<br/>nothing older set again"]
    P["the item can't set one<br/>(a Lenovo by hand, unknown, refused, maker)"] -->|"bios-password problem"| S["the server keeps it with the record,<br/>since it was first said"]
    S --> V["the panel shows why, until the item clears it<br/>or the BIOS takes one"]
```

### A BIOS update's file

v1.4, [part 33d-1](v1.4.md#33-drivers-and-bios), for the job `bios-update`'s mark ([A BIOS update in the
window](#a-bios-update-in-the-window)). `wmanager-agent bios-update fetch`, run as SYSTEM only, does nothing without the
mark; with it, it reads the computer and its maker's catalog again, as the daily reading does ([The
inventory](#the-inventory)), but into a folder of its own, `bios-update\` in the agent's folder, made anew each time:
the daily reading's copy isn't used, since the service may be changing it. When the catalog lists a BIOS newer than the
computer's, it downloads its file from the maker's host (the address checked as the catalog was read, a redirect only on
the same host, at most 512 MB, the size the catalog's; not in the catalogs' 10 minutes, so that a slow link's file
comes: as long as it keeps coming, a minute at most between two parts, 64 KB a second on average after 10 minutes,
within the command's 30 minutes, the catalog's reading with them: a link slower than about 300 KB a second doesn't
bring a file of 512 MB in them, nor one slower than about 60 KB a second one of 100 MB; that window's fetch fails
then, and is tried again at the next window), checks its hash against the catalog's (SHA-256; Dell's MD5, its
catalog having no other), and has Windows check its Authenticode signature, its signer's certificate naming the maker as
its subject's name and organization (`Dell Technologies Inc.` or `Dell Inc.`, `HP Inc.`, `Lenovo`; trial 43). A Lenovo's
package is unpacked by the extract command its descriptor gives (`/VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"`), taken
only when its first word is the file's name and the rest those switches, each once, with only Inno Setup's quieting ones
besides (`/SILENT`, `/SUPPRESSMSGBOXES`, `/NORESTART`): Lenovo's list and descriptors are protected by HTTPS only, not a
signature, so no other folder, log or settings file is taken (nor a letter outside ASCII, which upper case may make
another, `ſ` an `S`), the switches are given as written here, and the agent puts the folder (`unpacked\`) for
`%PACKAGEPATH%`. An HP's SoftPaq is unpacked by its own switches (`/s /e /f <folder>`, ending with 1168 whenever it only
extracts: taken as unpacked); a Dell's update runs as it is. The unpacking runs with a temporary folder of its own
(`bios-update\temp`, not Windows' shared one) in a job object that ends whatever it started when it ends or its 10
minutes are up. The program the catalog's silent install runs must then be in the package (a path inside it, an `.exe`,
Lenovo's after `%PACKAGEPATH%\`), its arguments plain switches and values in ASCII (but the en dash; a path only as
`%PACKAGEPATH%\<file>`); the arguments it is run with leave out the maker's own restart (HP's and Lenovo's `-r`) and
give a Dell's update its silent switch and log (`/s /l=<folder>\dup.log`; the makers' switches as their tools' help
gives them, tried on each maker's computer in stage 8). What was fetched is kept in the record, `bios-update.json`:
the maker, the computer's BIOS, the newer one's name, version, date, importance, file, the folder its install runs in,
the catalog's silent install, `program` and `arguments` (the catalog's name and version clipped to 255 bytes, as the
inventory's; an install or extract command longer than 1 KB refused). Anything failing removes the folder and keeps
the mark for
the next window (exit 1, the error on standard error); none newer, or another maker, drops the mark. Each form of the
command prints the record as JSON. It takes a lock of its own (the file `bios-update.lock` in its folder), as the
service's install does. Nothing is installed before the restart's notice ends (a file installed would be flashed at a
restart of any kind), and no BIOS password is involved in the fetch (the install's: below).

```mermaid
flowchart TD
    J["bios-update fetch (SYSTEM),<br/>with the job's mark"] --> C{"a Dell, Lenovo or HP?"}
    C -->|"no"| N["the mark dropped (0)"]
    C --> K["its maker's catalog read again<br/>(a folder of its own)"]
    K -->|"none newer"| N
    K --> D["the file from the maker's host<br/>(size and hash the catalog's)"]
    D --> S["Windows' Authenticode check,<br/>signed by the maker"]
    S -->|"a Lenovo's, an HP's"| U["unpacked: Lenovo's extract command,<br/>HP's SoftPaq switches"]
    S -->|"a Dell's"| P["kept in the record: the file, its folder,<br/>the program and arguments its install runs (0)"]
    U -->|"its install's program there"| P
    D -->|"another hash or size"| F["the folder removed,<br/>the mark kept for the next window (1)"]
    S -->|"not the maker's"| F
    U -->|"another exit code, no program"| F
```

### A BIOS update in the window

v1.4, [part 33d-2](v1.4.md#33-drivers-and-bios) (decided 2026-12-22; built as 33d-2a, the agent's, and 33d-2b, the
payload's). The library's single job `bios-update` ([Library](groups.md#library-of-ready-scripts-and-jobs)), signed for
chosen computers, marks the computer (`wmanager-agent bios-update mark`, its time in the record `bios-update.json`), its
value `when` saying for when: `window`, its next maintenance window, or `now`, at once. The scheduled update fetches it
at the window's start (`bios-update fetch`, [A BIOS update's file](#a-bios-updates-file); its step "The BIOS update",
`lib\BiosUpdate.ps1`, with a mark, what changed said in its log; one fetched before is kept while its file is there and
the computer's BIOS is the one it was fetched for, fetched again when it is gone or the BIOS changed); the job asking
for it at once fetches it itself (given 30 minutes as its limit: cut short or failing, its mark waits for the window's
fetch). Fetched and checked, it is a reason for the restart's notice ([The restart in the maintenance
window](#the-restart-in-the-maintenance-window)), the same notice with the same choices, whatever the maintenance's
restart, but only while the computer is on mains power, its battery charged to 50% at least (`BIOSMinCharge`, as the
install checks again; once its notice is up, only mains power is asked, so a charge held about 50% doesn't end it);
asked for at once, its notice comes outside the window too, from the job's time to the first window after it. A
postponement postpones the BIOS update too: nothing is installed before the notice ends. At its end (the person's
"Restart now", or its time up; nobody signed in: at once), just before the restart, the service runs the payload's
`Install-BiosUpdate.ps1` as SYSTEM with what was fetched, in a job object, the record saying it is installing; what it
started and didn't wait for is waited for too, all of it ended when its 45 minutes are up. Its exit code: 0 installed;
10 nothing changed for now (not on mains power or its battery low, its own check; a Dell's or an HP's BIOS password not
removed, or a Lenovo's setting not changed, for now, below): the mark kept, its notice again in the next window, not in
this one; 12 firmware Windows staged on its own waits for a restart (below), or a Lenovo's setting changed to let the
flash go without its password (below): the restart for it, as the notice said, the mark kept, its notice again in the
next window, the computer's BIOS read again at its start (changed, fetched again: none newer drops the mark; its file
gone only, fetched again, what was found kept), the mark dropped when the install finds the same (its devices, with the
versions the ESRT gives; the Lenovo's setting) again after the agent's restart for it (no restart window after window);
11 not installed for a reason another window won't change, said in its output: the mark dropped, as when the install
doesn't start (no payload's script). 10 and 11 change nothing: no restart comes unless something else needs one. Any
other outcome (another code, an error, its time up) may have staged something: the computer restarts as after an
install, the mark dropped after it (an install failing isn't tried window after window), said. Not tried at all (the
agent's own update under way, the service stopping), its notice comes again. Once the install ran, the restart comes at
once, outside the window too (BitLocker is suspended for it), after a job or action under way; a person signed in who
didn't see the notice end (signed in during the install, the computer asleep through it, a job run meanwhile) first gets
a short notice, 5 minutes, not to be postponed (decided 2026-12-22; its end slept through, it is shown again once, then
the restart comes). The computer started again after the install (a volatile registry key made at it,
`HKLM\SOFTWARE\wmanager\BIOSUpdateBoot`, gone; without it, its start's time), the record says it was installed and the
mark is dropped (the day's catalog reading shows the BIOS); after two restarts started for it, it is taken as restarted,
said, not restarted at each start. The install isn't ended by the agent: the service's stop (the agent's removal's too)
waits for the restart's step under way, the install and the restart after it, and its own update waits until the install
ended; an install found under way by another of the agent's runs (the one before ended, its job object ending the
install) is taken as maybe done: the restart, the record saying it was cut short. A mark waits 30 days at most (a fetch
failing window after window), then is dropped, said. `bios-update status` prints the record; `bios-update clear` drops
the mark and what was fetched, and forgets an install that ran (an administrator's way out: no restart is made for it).
Each outcome is in the record and the agent's log, and given the server with the mark's state (below).

**Its state in the panel** (part 33d-3c-2; decided 2026-12-23: the state in the panel's language, the outcome in English
as the agent's log has it, given by a message of its own at each change, not with the day's inventory). The server takes
the BIOS update's state (`agentproto.BIOSUpdateState`): where the mark stands, one of `none`, `marked` (waiting for its
window, or at once, to fetch it), `fetched` (installed at the end of the restart's notice), `later` (not installed for
now: in the next window), `restart-first` (a restart first, the update in the next window), `restarting` (its install
ran, the restart finishing it), `installed` (installed, restarted after) and `dropped` (the mark dropped without it:
none newer, refused, failed, cleared, 30 days); the BIOS fetched or installed; and the agent's last outcome, at most
2048 bytes of UTF-8 without a NUL (cut at a character's boundary, a NUL left out), with its time by the computer's
clock. It keeps the last one with the computer, refusing one not as an agent gives it (400), and the computer's page
shows it with its BIOS updates (before its first inventory too), the state in the panel's language with when the server
took it, and the outcome as it is. The agent (part 33d-3c-2b) reads it from the BIOS update's record at each of its
rounds, so the command's mark and fetch are seen too, and gives it when it changed (once after it starts; a computer
never marked, without a record, gives none): not taken (the server not reached, or not now: a company closed, the server
busy), again a minute later, quietly; refused (400), or a server before the call (404), not again until it changes. The
record keeps how the last mark ended (`installed` with its version, or `dropped`), and a BIOS update fetched that waits
for mains power (off it, or its battery under 50%) is recorded once a window it passes so, as the outcome: "its notice
waits: off mains power, or its battery under 50%, found in its window (it comes once they are back, in this window or
the next)", the state staying where it was. An install under way is `restarting` (its outcome saying it installs: the
restart comes at its end). Given again once after each start of the agent, the server's time of it moves with it.

```
POST /api/agent/v1/bios-update   {"state": "later", "version": "1.41.0", "outcome_at": "2026-12-23T02:10:00Z",
                                  "outcome": "not installed for now: its notice again in the next window"}
```

**The install and the notices' words** (part 33d-2b). `Install-BiosUpdate.ps1`, at the payload's root, checks the power
first: a laptop off mains power, or its battery under 50% (the highest the makers' tools ask for), ends with 10 (the
agent checks the same before the notice, so it comes rarely: its battery drained during the notice); a computer without
a battery is on mains power, a battery whose state isn't known is taken as there. It suspends BitLocker's protection of
the system drive for one restart (when on; a Windows without BitLocker's module has none to suspend; its cmdlets told to
stop at an error, as their module doesn't take the script's preference, and the protection read back: not suspended,
nothing is installed, 11), runs the maker's program in the update's folder with its arguments, hidden, waiting for it
(`Start-Process -Wait`), and reads its exit code: Dell's as its update packages' guide gives them (0, 2 and 6 installed;
3 the same version or newer, 4 a requirement not met, 5 not for this computer, 7 a BIOS password, 8 a downgrade refused:
11, BitLocker resumed), HP's 0 and 3010 installed, Lenovo's 0 and 1 (its packages' success codes, `rc="0,1"`) installed;
any other failed (the restart comes, BitLocker still suspended for it), the makers' codes to be checked on real hardware
in stage 8. A program missing or not started changes nothing: 11, BitLocker resumed; BitLocker not resumed after nothing
was installed ends with 1, the restart ending its suspension. The restart's notice says when the BIOS update waits for
it: installed first, the computer kept on mains power and not switched off, maybe restarting more than once. During the
install a person signed in sees a window without time or choices saying so, minimized rather than closed, ended with the
install; the short notice after it says the update is installed and finishes at the restart, and that it waits for that
restart. Their words are in the ten languages (`lang\<l>\Notify.psd1`, `Show-RestartNotice.ps1`'s `-Bios`, `-Final` and
`-Installing`).

**Windows Update's device firmware with it** (part 33d-2b-2, decided 2026-12-22: only together with the maker's BIOS).
Once the maker's BIOS is installed, `Install-BiosUpdate.ps1` installs the firmware Windows Update offers for the
computer's devices (a dock's, a disk's, a Thunderbolt controller's; optional ones too, as the signed job asks for them;
none asking for input), in a PowerShell job of its own given 15 minutes at most of the 40 the script keeps of the
agent's 45 (none when fewer than 8 of those 40 are left), so the BIOS's outcome is told in time; past them an install
Windows Update's service began is waited for (its installer busy) within those 40, so the restart doesn't come in the
middle of a device's flash: `Install-WmDeviceFirmware` in `lib\WindowsUpdate.ps1` searches online, downloads and
installs them, as the window's Windows updates are. A UEFI capsule (its hardware id `UEFI\RES_{GUID}`) is taken only
when the computer's ESRT (`HKLM\HARDWARE\UEFI\ESRT`) lists its GUID as a device's firmware (type 2): never the system's
(type 1, its BIOS: two of the system's firmware aren't staged together, and the maker's own is the one installed), nor
one the ESRT doesn't list; a device's own firmware driver, not a capsule, is taken, never one without a hardware id,
another UEFI id, nor one naming the platform's own (a BIOS, the system's firmware, Intel's Management Engine, the
embedded controller, the TPM), which the maker's BIOS package may bring too. Firmware Windows staged on its own and
waiting for a restart (a device of the class Firmware whose problem is 14, needs a restart: its automatic updates may
have staged its BIOS) stops the maker's install before it starts (12, decided 2026-12-23: nothing changed, the computer
restarted for Windows' own, as the notice said, the maintenance's restart off too, the BIOS update's notice in the next
window; a person signed in who didn't see the notice end, or a run begun during the install: no restart for it, another
reason's restart keeping its deadline, the notice in the next window). What came of it is in the output (installed, not
installed, none offered, no answer in its time), never the exit code: the BIOS's outcome stands; the outcome keeps the
install's output (`installed 1.41.0: restarting (…)`, its last 300 bytes, the whole of it in the agent's log when
longer) until the restart after it, then the agent's log has it. Without a newer BIOS from the maker's catalog, or with
its install not done, none is installed; Windows' own automatic updates may install it, as before. The item
`windows-update`'s `ExcludeDrivers` may leave drivers, and so device firmware, out of Windows Update's search: none is
installed then.

**A Dell's or an HP's BIOS password removed for it** (part 33d-3a; decided 2026-12-19, set after the restart by the
start task `wmanager-Startup` 2026-12-23). A BIOS password is never on the maker's command line. Before the install,
with the payload's BIOS lock (the file `bios-password-item.lock` in the agent's folder) held to its end so that the
hourly job `bios-password` sets nothing meanwhile (the lock not had within 2 minutes: nothing installed, 10),
`Install-BiosUpdate.ps1` removes a Dell's or an HP's administrator password through its maker's WMI
(`Remove-WmBiosPasswordForFlash` in `lib\BiosPassword.ps1`: Dell's `SetnewPassword`, HP's `SetBIOSSetting` with an empty
new one, `Set-WmBiosAdminPassword -Remove`, never an empty new one by mistake) with the computer's own the agent holds
(`wmanager-agent bios-password held`), keeping when in the items' state (`state\bios-password.json`, SYSTEM's and the
administrators') and making a volatile registry key, `HKLM\SOFTWARE\wmanager\BiosFlashWaits`, which Windows keeps in
memory only: gone at the restart that flashes, kept through a Fast Startup "Shut down" (which flashes nothing), and not
misled by a corrected clock as the boot's reported time is. Nothing changed for now ends with 10 (the next window): a
change of the computer's own under way (a pending or earlier one) or the agent busy with it, the agent or the BIOS not
answering, any error, the BIOS's wrong tries of this start used (two, as the hourly job counts them); the BIOS's answer
lost, its password is read again: none, the install goes on as with it removed; not known (its maker's interface not
seen too), the hourly job sets a new one at its next run if it was removed; a try whose answer is lost counts as a wrong
one, as the hourly job counts them. A password the agent doesn't hold (set by hand), or the BIOS refusing to remove it
or the one the agent holds (a wrong try counted), installs nothing (11, said, and shown in the panel with the BIOS
update's state, part 33d-3c). Nothing installed, or the install failed, the password is set back at once (not set back,
the hourly job sets a new one at its next run, or the start task at the next start). Installed, the hourly job sets none
while the key is there (the flash may need the BIOS without one): at the next start the payload's start task
(`Invoke-Startup.ps1`, the task `wmanager-Startup`, a minute after each start, before the groups' startup scripts;
`Invoke-WmBiosPasswordAfterFlash`) runs the item at once, a few tries a minute apart while the network comes up, which
sets a new one of the computer's own, sent to the server first; the hourly job tries again until the server holds it and
the BIOS took it. The BIOS is without a password until then, which the panel shows with the BIOS password's problem
`removed` (part 33d-3c), told as it is removed (by the agent's command `bios-password problem`, which a server not
answering holds at most 2 minutes, the flash after it; without a network it fails at once and the item's next run tells
it) and cleared as the BIOS takes one (set back, it is cleared too). A Lenovo's is never removed (below).

**A Lenovo's BIOS let to flash without its password** (part 33d-3b; decided 2026-12-23). A Lenovo's supervisor password
is never removed (its first one can't be set again through WMI). Under the same lock, `Enable-WmLenovoFlash`
(`lib\BiosPassword.ps1`) reads the setting that lets a flash go without it, as Lenovo's CDRT documents name them: a
ThinkPad's "Flash BIOS Updating by End-Users" (`BIOSUpdateByEndUsers`, `Enable`), a ThinkStation's and a ThinkCentre's
"Require SVP when Flashing" (`RequireSVPwhenFlashing`, `No`). One that lets it, or a BIOS without a supervisor password,
is flashed as any; an older Lenovo with neither setting is tried as without a password (its outcome's line says so: the
maker's program refusing is an install failed). One that doesn't, wmanager turns on with the computer's own password the
agent holds (`Lenovo_SetBiosSetting`, then `Lenovo_SaveBiosSettings`, through WMI, never on a command line), and leaves
on after the flash, as Lenovo's default (decided 2026-12-23: the next updates need no restart of their own for it;
Secure RollBack Prevention still keeps older versions out). The change counts from the next start: nothing is installed,
the exit code is 12, the agent restarts for it as the notice said and the BIOS is flashed in the next window. A volatile
key, `HKLM\SOFTWARE\wmanager\BiosSettingWaits`, made before the change, keeps the same 12 until that restart (a start
after Fast Startup's "Shut down", which keeps the key but runs the BIOS's start, counts: the items' state keeps the
start it was changed in); the same 12 again after the agent's restart for it drops the mark. A password the agent
doesn't hold, the BIOS refusing the one it holds or the change, or a setting without the value that lets it is no update
(11); a change of the computer's own under way, the BIOS's wrong tries of this start used (counted as the hourly job
counts them), the BIOS busy, or any error puts it off to the next window (10; a change maybe made, its answer lost or
its keeping failed, keeps the key: its restart first, its 12 saying the change maybe made, so that one made after that
restart isn't the same 12 again). BitLocker isn't suspended for that restart: Windows' default protection (PCR 7 and 11)
doesn't measure the BIOS's settings, as when wake-on-lan changes them. The settings and the makers' exit codes are to be
tried on a real ThinkPad, ThinkCentre and ThinkStation in stage 8.

```mermaid
sequenceDiagram
    participant J as job bios-update (SYSTEM)
    participant U as scheduled update
    participant G as agent (service)
    participant P as person signed in
    participant I as Install-BiosUpdate.ps1
    J->>G: bios-update mark [now]
    U->>G: at the window's start: bios-update fetch
    G->>G: fetched and checked, on mains power
    G->>P: the restart's notice, its BIOS words (postponable)
    P-->>G: restart now, or its time up
    G->>P: installing: kept on mains, not switched off
    G->>I: the install, as SYSTEM
    I->>I: power checked, a Dell's or HP's password removed (a Lenovo's setting turned on: 12)
    I->>I: BitLocker suspended, the maker's program
    I->>I: installed: Windows Update's device firmware (not the system's)
    I-->>G: 0 installed / 10 for now / 12 a restart first (Windows' firmware, a Lenovo's setting) / 11 refused / another
    G->>G: restart at once (installed, a restart first, or another outcome)
    Note over G,I: 12 again for the same firmware or setting after the agent's restart for it: dropped, no restart
    G->>G: started again: installed, the mark dropped
    Note over G,I: at the start: wmanager-Startup sets the computer's own BIOS password (the hourly job too)
```

## Fetching the secrets' values

```
GET /api/agent/v1/secrets
```

Signed like every request. The server gives the values of the secrets the computer's scripts declare
(`# wmanager-secrets:` in the scripts its groups name in the company's newest state, those kept as UTF-8 text as
`wmanager-sign` shows them, names regardless of case) and, for a computer the state lists, of its package sources'
passwords, each with its salt: `{"secrets": [{"name", "salt", "value"}]}` (the bytes in base64), the names as the
state names them. A value the server lacks is left out; it works out 16 answers at once, a 429 past them. The agent
fetches them with the files of a state that names secrets, before its copy is put in place (a fetch that fails
keeps the copy before, tried again as a file is), and checks each against the hash the state names
(`verify.SecretHash`): a hacked server can read the values, as the computers' own, but not change them. One that
doesn't check (a newer state's, or a hacked server's), isn't text, or that the state doesn't name is left out and
logged once, and a script that declares it doesn't run; a value kept for the state before that the new one names
unchanged stays. A server that doesn't know this request (an older one) gives none.

## Single jobs

Stage 5a (docs/architecture.md, Single jobs). When a job is kept (`wmanager-sign`'s `job`), the server makes its
**runs**, one for each computer it names, and hands each computer its jobs waiting at its polls, after the `seq` the
agent asks after (a poll with them answers at once; the next asks after them; an agent started anew asks after 0, and
is handed those still waiting). A run's time past by the server's clock is marked expired and not handed. The agent
runs a job only when:

- it checks against the chain held: signed under the newest admin list by an administrator, or by a person with the
  right `jobs` whose units hold every computer it names, and who may use every secret it names (the state held);
- it names this computer;
- its time has come and isn't past: the agent's time is at least the newest signing time of the jobs it has checked,
  of the state it holds and of its lost or found mark (its **floor**, in `jobs.json`), so a clock set back doesn't
  bring an expired job back;
  the floor rises only from what was signed at most 24 hours ahead of the clock. A job whose start hasn't come waits
  for it (checked again then);
- it hasn't run its id before: the id is written to `jobs.json` before the job starts (a job not written down
  doesn't run), and forgotten only when the floor is 60 days past the job's expiry. A `jobs.json` that can't be read
  (only one that isn't there is empty) runs no job: one run before could run again; it is read again at each check.

A job waiting for one of the 4 places is checked again when its turn comes (it may have expired meanwhile, or its
signer been removed).

```
POST /api/agent/v1/jobs/<id>/start       409: the server doesn't have it waiting (the job isn't run)
GET  /api/agent/v1/files/<script hash>   the job's script (a computer fetches a job's while it waits or runs)
GET  /api/agent/v1/secrets?job=<id>      the values of the secrets it names
POST /api/agent/v1/jobs/<id>/output      its output as it comes (text, at most 64 KB at once)
POST /api/agent/v1/jobs/<id>/end         {"status": "done" | "failed" | "refused", "exit_code": n, "took_ms": n, "reason": "..."}
```

The script is checked against the job's hash, and each secret against the state held (a job without all its
secrets doesn't run). A script is kept in memory, so one the server says is larger than 16 MiB (twice what the panel
takes typed) is refused before it is read: "failed", its size named.
They are fetched for 2 jobs at a time (the server gives a computer 2 files at once), and asked
again while the server is busy (429), down (5xx) or out of reach, a while later each time, until the job expires: a
job's id is written down before it runs, so one failed for a passing reason would never run. A job whose start the
clock went back before while it waited for its place waits for it. At most 4 jobs run at once. On Windows (`winagent.JobRunner`) a job run as SYSTEM is Windows
PowerShell on the script (written to the agent's folder for the run, with its BOM), started in a working folder of
the agent's own (`jobs\work` in its folder, SYSTEM's and the administrators' only: the working folder is where Windows
looks first for a DLL loaded by name or a program `cmd.exe` starts by name, so not the system's temp folder, which
users may write to on older Windows), its secrets as
`WMANAGER_SECRET_<NAME>` in its environment (never on its command line), with `WMANAGER_JOB`; its output, standard
and error as they come, read by lines in the console's code page, given the server at least every 2 seconds, whole
lines with the secrets' values masked (`***`, the longest first, and as the console's code page writes them);
at its time limit the script and what it started are ended (`taskkill /T`, by its full path): "failed". A job run as
the signed-in user (decided 2026-11-30) runs once, in the session of the person signed in at the computer (the
console; on a computer without one, its only session signed in, e.g. a single RDP session), started with their
token on their desktop (`winsta0\default`): its script in a folder of its own only they
(with SYSTEM and the administrators) may read, its secrets in its environment (theirs to read, as a group script run
as the user), the writing end of its output's pipe the only handle it inherits; its output says who it runs as; its working folder one of its own they may write to (not their %TEMP%, which they set: a path to another host
would make the computer's account sign in there). A person signed in who is an administrator
runs it with their filtered token (not elevated, as their own programs run). With nobody signed in the job waits
for a sign-in (looking every 30 seconds) before it is written down or takes a place (the server shows it waiting), and
is checked again whole when one signs in, until it expires; one who signs out between that and its start leaves it
failed. Its time limit counts from its start. The
end is told with the exit code ("done", whatever the code) and the time taken; a job refused says why (the check
that failed). The server keeps 1 MB of a run's output, then answers 413 and the agent gives no more. The output (up to 20,000
lines or 2 MB) and the end go to Loki too, as a group job's lines (`job="signed-job"`, `task` the job's id). The
agent stopping (the computer shutting down, the agent stopped or updated) ends the jobs running and waits 20 seconds
for them to tell it ("failed", saying so); a job it couldn't tell of (a crash) is told when the agent starts again
(the jobs started are in `jobs.json` until they end). Its own update waits until no job or action runs
([Updates](#updates)), so that only one started meanwhile is ended so. What the computer tells is only shown; it is
the signature that the agent checks.

**A signed stop** (`wmanager-sign`'s stop of a job on some of its computers; the server keeps one only for a job it
has): a run still waiting on the server is stopped there at once (not handed); each computer it names is handed it
at its polls (`"stops"`, after the `seq` asked after), whatever its run's state. The agent checks it against the chain
(an administrator's stops any job; a person's only the jobs a person of their name signed: `verify.MayStop`) and that
it names this computer; then a job running is ended (as at its time limit: the script and what it started) and told
as "stopped", by whom; a job waiting for its place or its start, or not come yet, doesn't run (the stop kept in
`jobs.json` until its job can't run any more), told as "stopped" too.

**In the panel** (the company's page, "Single jobs"): the company's jobs with how their runs stand; a job's page
with its runs (status, exit code, time taken, why it was refused or failed, its output), for an administrator a
stop's draft of those still waiting or running (signed in `wmanager-sign`), and its script, reloading
itself every 5 seconds while a run waits or runs (until the job's expiry and time limit, and 10 minutes at most: an
open tab doesn't keep the session for days); and, for an administrator, a new job's draft: computers or groups of
the newest state (its default groups and the computers' own, regardless of case, as `wmanager-sign` turns a group
into its computers when it signs; the panel's check of an old agent counts them the same way), a script from the
library or typed (kept with Windows' line ends; `wmanager-sign` shows it without them, nor the BOM, as letters), run
as SYSTEM or as the person signed in, its secrets, valid for 1 to 168 hours, a time limit of 1 to 1440 minutes, and a
start if not at once. The draft waits for `wmanager-sign`, which shows the computers by name
and the whole script before it signs.

## Actions approved in advance

Stage 5b (requirement 18, docs/architecture.md "Actions approved in advance"). The state lists them, signed once
([statements](statements.md#state)); an administrator starts one from the panel's "Actions approved in advance" page
on the computers chosen, with its parameters, without a key. The server checks the request as the computers will
(the newest state's action, a computer of its groups, the parameters within their bounds, its runs on the computer in
the last hour fewer than its limit) only to spare them one they would refuse, keeps a run for each computer (the
audit log names it), and hands each computer its runs at its polls (`"actions"`, after the `seq` asked after); one
not taken in an hour expires. The agent runs one only when, by its verified state:

- the action is in it, for one of the computer's groups;
- the parameters are each of its own once, nothing else, a whole number within its bounds (written plainly) or one
  of its choices: never free text;
- its runs on this computer in the last hour are fewer than its limit (kept in `jobs.json`, as are the requests
  taken: one request runs once);
- its script is in the verified copy, its hash the state's.

```
POST /api/agent/v1/actions/<id>/start | output | end      as a job's run's
```

The run's id isn't signed: the agent takes only the server's kind (128 random bits in hex; anything else is not even
told), and the run's files are named `action-<id>`, apart from the jobs'. It runs as a job does (SYSTEM or the person
signed in, its time limit the state's), in the jobs' slots (`MaxRunning`: long actions wait with the jobs), its
parameters as `WMANAGER_PARAM_<NAME>` in its environment; one refused is told with why. One running when the agent
stopped (a restart with no delay, say) is in `jobs.json` and told cut short when it starts again, as a job's run. The
panel shows the company's newest runs to its members, reloading while one just started may change (10 minutes at most,
as a job's page). The library's actions (`library/actions`): `restart` (a delay of 0 to 240 minutes, the person signed
in told in Windows' language), `defender-scan` (quick or full), `inventory-refresh` (the inventory now: the server
takes one an hour), `update-now` (the scheduled update), `install-windows-updates` (below), `isolate` and `release`,
and `diagnostics` (below).

The wake action (`wake`, v1.4, part 17, [v1.4](v1.4.md#17-wake-on-lan)) is the agent's own code, not a script: its
groups are the computers that may send it, its targets the groups whose computers it may wake, its one parameter the
computer to wake (a computer's id). Besides the checks above (but the script's), the agent sends it only when the
state lists the computer itself (as for a network's work: not one only enrolled), for a computer of the state in one
of its targets, not itself, that the state gives a MAC address (its cable adapter's, signed with it: never one the
server tells), while not isolated, and only in the state's networks with waking on that the computer is in now. A
request taken before, or past the hour's runs, is seen first, before the computer's adapters are read. It goes at
once, not waiting in the jobs' slots, so what was checked of the computer stays so: in each such network the agent
sends the magic packet (6 bytes `ff`, then the MAC address 16 times) from its address there to the broadcast address
of that address's prefix (the adapter's, the segment it is on now), UDP port 9, 3 times, from a socket bound to that
address. The run's output says where it went; it is done when any packet went, failed only when none did.

## The restart in the maintenance window

v1.1, requirement 34 ([its design](v1.1.md#34-maintenance-windows); decided 2026-12-02). With a held state whose
`maintenance` turns the restart on ([The company's state](state.md#what-a-state-holds)), the agent looks every 20
seconds whether the computer needs a restart: Windows' servicing or Windows Update waits for one, or the payload
flagged one of its own (a package's, a group script's, the computer's new name: the value `Restart` of its volatile
key `HKLM\SOFTWARE\wmanager\RebootRequired`; files waiting to be replaced, which some programs ask for after each
update, only tell the user, as before). Its record is `restart.json` in its folder (since when one is needed, kept an
hour after it isn't so a flag written again keeps its deadline; until when it is postponed; the notice under way;
its last restart). Nothing happens in the window's first 5 minutes (the scheduled update starts there and takes the
payload's lock within them), nor while the payload runs, a job or an action (installing Windows' updates, say): the
update first, then the restart. In the computer's window (its group's, else the company's):

- with nobody signed in (at the screen or in a disconnected session), it restarts at once;
- else it shows the notice in the session of the person signed in (the console's, as a job run as the user): the
  payload's `Show-RestartNotice.ps1`, a small window on top of the others with the time left (`notice_minutes`) and
  its choices, "Restart now" (it asks to confirm: unsaved work is lost), "In 1 hour" (the default button: Enter
  postpones), "In 4 hours" and "In the next window". The person's choice is the notice's exit code (10 to 13), which
  the agent reads through the process it started and checks (nothing the person may write is read by it: no file of
  theirs to make it follow a link, read a huge file or wait on one held open; the process is noted in the agent's own
  folder, so an agent started again finds it): a postponement lasts until
  then, at most until the deadline (`deadline_days` from when the restart was first needed; a state shortening it
  since cuts a postponement too), and the notice comes again in the window after it. No choice is the restart at the
  notice's end. The window can be minimized, not closed, and comes back 5 and 1 minutes before; past the deadline it
  offers no postponing.

With a person signed in, nothing restarts unseen. A notice starts only when it ends in the window (a minute before its
end at the latest, so the step at its end is still in it), and one left from a window gone by (the computer asleep)
restarts nothing: the next window shows it again. Past the deadline a notice that wouldn't fit is shortened to the
window's end instead (with under a minute for one, the restart is at once): closing each notice can't hold the
restart off window after window. Its end seen more than a
minute late in the window (the computer asleep, the agent stopped) shows it again rather than restart at once; so
does a run (the payload, a job, an action) under way at its end: the restart waits for it, then comes after a notice
again. "Restart now" chosen while such a run goes on restarts as soon as it ends, in that window (else the next
window shows the notice). One that ends before its time without a choice (it failed to show) is shown again before
the deadline; past it, as is a postponement that came too late (chosen just before the deadline, taken just after
it), it is shown again without the postponing, once in the window, and then the restart is at its time; so is one
whose end went by unseen past the deadline (a computer put to sleep before each notice's end): once again, then the
restart. The restart
is `shutdown.exe /r /f` (its programs closed), at most once in each of the window's occurrences, so a restart
Windows keeps asking for doesn't loop; one that failed is tried again. A restart no longer needed ends the notice.
The window's end is the next day's when its `end` (HH:mm) isn't after its `start`, by the clock's times as the
payload tells it (on the day the clocks go forward, "02:00-03:00" is an hour that doesn't happen, not a day; a time
the clocks skip is the change's moment, one they repeat its first, as the payload's clock rule reads them). The
payload's scheduled update starts at the start of the computer's group's window when it has one (the company's is
the update's time).

**The BIOS update in the window** (v1.4, part 33d-2): a BIOS update fetched for the job `bios-update` is a reason for
the notice too, whatever the maintenance's restart, on mains power only, outside the window as well when the job asked
for it at once; at the notice's end it is installed just before the restart, which doesn't come when the install changed
nothing and nothing else needs one (firmware Windows staged waiting for a restart: the restart for it, the BIOS update
in the next window), and comes at once whenever it ran, after a short notice not to be postponed for a person who didn't
see the notice end ([A BIOS update in the window](#a-bios-update-in-the-window)).

**Windows' updates in the window** (v1.1, requirement 15; decided 2026-12-02: on by default). With `install_updates`
on, the scheduled update's step "Windows' updates" (`lib\WindowsUpdate.ps1`, `Invoke-WmWindowsUpdates`) searches
Windows Update online, accepts the licences and downloads and installs what wmanager installs (security, critical,
rollups, definitions and plain updates; drivers with `update_drivers`; firmware never), started in the computer's
window only: the scheduled update also runs at a start after a window missed or from the panel's update-now, and then
it leaves them
for the window (the retry at a sign-in never installs them). The window is looked at again once they downloaded: one
gone by meanwhile leaves them, downloaded, for the next; an install begun goes on to its end (Windows' own isn't cut
short). The scheduled update's time limit is 6 hours for them (2 before v1.1; an older task's raised at its next
run). A restart they need is the payload's flag with its value `Restart`: the agent restarts in the window, after
its notice. The library's action `install-windows-updates` installs the same now, from the panel (drivers when
asked; at most 4 hours; one started while Windows installs others fails, Windows Update taking one install at a
time). `update_drivers` is wmanager's own installing: Windows' own automatic updates follow the policies of the
library's `windows-update` item, and with its drivers' exclusion on, Windows Update likely leaves drivers out of
wmanager's search too, so the two are best not mixed. The inventory's updates waiting count drivers as installed by
wmanager when the maintenance the last scheduled update kept says so.

## Isolating a computer

Stage 5b-2 (requirement 28). When an infection is suspected, the action `isolate` cuts the computer off the network
with Windows' firewall (`lib\Isolation.ps1`, the payload's), but for what keeps it managed, reachable and on time:

- The agent's service, wherever it connects: its server directly, through a proxy, or at addresses its name gets
  later. It only ever talks to the server it was enrolled with, and the rule is for its program running as the
  service `wmanager`, with the service's own SID in its token (`ServiceSidType`, set when it is installed): a copy of
  the program started otherwise, by malware say, isn't let out. An agent installed before it had one refuses to be
  isolated until it is updated, rather than be cut off.
- DNS through Windows' DNS client (the service Dnscache, to any server: a laptop moving between networks), the time
  through Windows' time service (a clock drifting past the server's minutes would cut the agent off), DHCP (v4 and
  v6), and the ICMP the network needs (IPv4's and IPv6's path MTU, IPv6's neighbor, router and multicast listener
  discovery).
- The company's RustDesk server (TCP 21115-21119, UDP 21116), when the state's settings name one
  (`rustdesk_server`), so a technician still reaches the computer through its relay (decided 2026-11-30). Its
  addresses are those its name has when isolating; isolating again refreshes them.

The RustDesk server is the verified state's (`wmanager-agent verify`), never the request's: a hacked server can't
widen an isolation. Everything else is blocked, both ways: the profiles on and blocking by default, every rule of the
local store (`PersistentStore`) that allows something turned off. Group Policy that would keep the agent's rule from
counting (local rules not applied) or a profile from blocking refuses it before anything changes; Group Policy's
rules that allow something stay, and are told. The firewall as it was (the profiles' settings, the rules turned off)
is written first, to `state\isolation.json`; isolating again makes its rules anew before the old ones go, and turns
off the rules made since.

Lifting it is built into the agent (`wmanager-agent isolation off`, `agent/internal/winagent/lift.ps1`), so the way
out depends neither on the payload nor on a file in ProgramData a person other than an administrator could have
written: the record is used only when it and its folders are an administrator's, as the agent's folder is. It puts
the firewall back as the record says it was (a rule removed meanwhile stays removed); without a record (or with one
not to be trusted, which is told, and neither read nor removed), its rules still there, the profiles are set as
Windows has them, never left blocking. The action `release` runs it, and so
can an administrator at the computer when the server can't (gone, or not to be trusted); `wmanager-agent status`
and `isolation status` say the computer is isolated, and `uninstall` lifts it first (no agent would be left to).
Nothing lifts it by itself: an infected computer comes back when a person decides (decided 2026-11-30). `release`,
like `isolate`, is approved in advance: a hacked server can lift an isolation (the state signs that it may), never
widen one. The inventory says it too (`security.isolated`).

What it doesn't do: hold back a program running as an administrator, which can change the firewall itself, or DNS
over HTTPS (Windows' own, to a server not otherwise let through).

## A computer marked lost

v1.2, requirement 30 ([A lost computer](v1.2.md#30-a-lost-computer)). While a computer's newest mark is a `lost`
(an ended one too: only a `found` ends it) the server answers it as for a computer cut off:

- `GET files/<hash>`: 404, but for the `isolate` action's script while the state lets its groups run it;
- `GET secrets`: an empty list, as when the values are withheld; `GET secrets?job=<id>` and `secrets?work=<id>`
  (v1.4): 404 (no network's work is picked for it either);
- the poll: no job; of the actions, `isolate` only (the others wait, and expire); stops, lists, states and marks as
  ever;
- `POST jobs/<id>/start`: 409; `POST actions/<id>/start`: 409 but for `isolate`;
- with a wipe: `bitlocker_held` left out, `POST bitlocker-keys` 409;
- its own BIOS password (v1.4): `bios_password` left out; `POST bios-password` takes only that the BIOS took the pending
  one, gives none, and changes nothing else.

Releases, logs, the inventory and the WireGuard keys go on. The address of each request is kept for the company's
administrators ([The server](server.md)).

The agent (30b) asks for its marks at each poll once it can act on them (its platform's built-in steps; before
that it asks for none, so the panel doesn't show it as taking them). It takes a mark only when it checks against the
chain it holds, with the lists of the same answer (an administrator's key of the admin list the mark names and of
every one since, of its company), names this computer, and was signed after the one it holds; it keeps it
(`mark.json`, checked again at each start), raises the jobs' time floor to its signing time, as any statement, and
acts on it when it changes. A `lost` standing is acted on again at each start, once a poll has answered (a `found` the
server holds comes first: the computer may start before its network) or two minutes have passed; a `found`, or a mark
ended, is acted on once, when it comes.
Its standing mark is the one it holds while that still checks against the chain: an admin list that drops its
signer's key ends it, the computer is then acted on with none standing (an older mark doesn't come back), and it
still asks for marks after that one's time.

```
POST /api/agent/v1/mark-step   {"mark": "<the mark's SHA-256>", "step": "locked", "detail": "..."}
```

What it does is built in (`lost.ps1`, in the agent's program, written for each step to a file of its own in the
agent's folder, SYSTEM's and the administrators' only, which a short command reads into a script block run by Windows
PowerShell as SYSTEM: the script with its call is longer than a command line takes, and a script block isn't stopped
by a Group Policy execution policy as a script file would be; the order in `agent/internal/agent/lost.go`), each step
told to the server (best effort: a lost computer may not reach it), which
shows the last in the panel and writes each to the company's audit log (`lost.step`, and to its receivers; at most
16 an hour of a computer's, past them a report only shown, and its repeat within the hour written once the limit
allows; the same step repeated within an hour of one written isn't written again):

- **The lock:** protection resumed when BitLocker is suspended, and checked on; a new recovery password made and
  given to the server with the others, kept when the server holds it (with no answer, the ones the server said it
  holds at the last poll are kept and the new one goes; none such: not locked, as nobody could open the drive even
  after a `found`, but shut down at each start until the server takes one, decided 2026-12-07); every other recovery
  password, external key and password removed; `locking` told; the recovery screen's message set as Group Policy
  does (`HKLM\SOFTWARE\Policies\Microsoft\FVE`, `RecoveryKeyMessageSource` 2, `RecoveryKeyMessage`) and
  `manage-bde -forcerecovery` (its exit code checked: refused while suspended); `locked` told; the computer
  restarted (`shutdown /r /f`: the users' programs closed). What it did is kept (`lost.json`): started again without a
  `found` (the recovery key typed), it forces the recovery again (`relocked`), with no new key; a lock whose recovery
  wasn't forced yet goes on from its keys (`locked` when forced).
- **Windows Home** (no BitLocker lock: its TPM protector can't be removed), or a system drive without BitLocker's
  protection: `shutdown` told, and the computer shut down, at each start while it is marked lost.
- **Found**, or the mark ended: after a lock, the TPM protector back, protection on, the message removed, and the
  recovery key changed (it was shown, to be typed): a new one, given to the server, the others removed once the
  server holds it; `found` told.
- A step of the lock that fails (BitLocker read, resumed, a key made or removed, the recovery forced) is told
  (`failed`, what failed) and the computer shut down, not left in use: it goes on at its next start. One the agent
  can't tell (its own folder not written, the restart itself) is in its log. The server writes a step to the audit
  log once an hour at most while it is the same step of the same mark (`shutdown` at each start), the row each time.
- **The wipe** (a `lost` that wipes doesn't lock first; the server deleted the keys when it got it, and the agent
  gives it none while the wipe stands): `wiping` told; the system drive left to its TPM alone (the TPM protector put
  back when a lock removed it, any of the TPM's own kept, protection on, every recovery password, external key and
  password removed: only this computer opens it until the reset formats it), the fixed data drives' recovery
  passwords and passwords removed (their auto-unlock keys go with the system drive); Windows' recovery environment
  put back when it is off (`reagentc /enable`, its location read, not its words: without it the reset can't start);
  then Windows' own wipe, `MDM_RemoteWipe.doWipeProtectedMethod` through WMI, which restarts into "reset this PC,
  remove everything" and goes on after a power loss. The agent waits 10 minutes for that restart. The reset that
  can't start, or doesn't (the agent still running then, or started again under the same mark): every protector
  replaced with a recovery password made and never sent, the recovery forced (`wipefallback`), the computer
  restarted: the data unreadable, the computer to be installed again from a medium. On Windows Home (its TPM
  protector can't be removed), or a drive without BitLocker, it is shut down at each start instead, and tries the
  reset again at each. A `found` before the reset ran puts the TPM back and gives the drive a new key, as after a
  lock; a drive without BitLocker is left as it was.

## Security events

```
POST /api/agent/v1/events   {"send": "<32 hex>", "events": [{"kind": "signin_failed", "at": "...", "log": "Security",
                                         "id": 4625, "record": 1201, "fields": {"account": "anna", ...}}],
                             "dropped": {"signin_failed": 12}, "lost": [{"log": "Security", "from": 100, "to": 900}]}
                            → {"kept": 1, "dropped": {"signin_failed": 12}}
```

v1.2, requirement 29 ([Security events](v1.2.md#29-security-events)). The computer gives what it read from
Windows' event logs, of six kinds, and its own refusals (a seventh), each from its own logs with its own ids and with
its own fields only
(`agentproto.EventSources`, `EventFields`): `admins` (Security 4732, 4733 of the local Administrators: action,
member, member_sid, by), `signin_failed` (Security 4625: account, logon_type, status, sub_status, address, process),
`service` (System 7045: name, program, account), `usb` (Partition/Diagnostic 1006: maker, model, serial, size,
device), `log_cleared` (Security 1102 for the Security log, System 104 for another, the event log service's: log,
by; decided 2026-12-07) and `threat` (v1.3: Defender's 1116, a threat found, and 1117, an action taken, in
`Microsoft-Windows-Windows Defender/Operational`: threat, threat_id, severity, category, source, process, user, path,
action, status, detection, error; its ids, not Windows' names in its language, which the panel gives in its own); and
`refused` (v1.3: the agent's own, in its log `wmanager`, id 1: what, why, statement, signer), each signed statement it
refused: an admin list, a state, a lost computer's mark, a job or a job's stop whose signature doesn't verify, whose key
isn't in the admin list or hasn't the right, that is older than the one held or isn't for this computer; a statement
handed as a job that isn't one is `statement`. Not a refusal: a job past its expiry, which is normal; the statement
held offered again; and a job or a stop taken before (ran, running, or its stop kept), checked again since its signer
left or replaced a key (an agent started anew is handed the last days' stops again), or a job checked again when its
turn comes. The agent keeps them in `refused.json` (at most 100 waiting, the rest counted dropped; each statement once,
by its SHA-256, the last 500 remembered: the server offers a refused state again at each poll), each numbered at least
from its time in microseconds (a removed file, or an older one put back, gives no record the server has), and gives
them first with the next send of the events read, also when Windows' logs can't be read; forgotten once the server
took it, and one whose time is now far off the clock counted dropped. Each event names its log and record: one given again is kept once; its time is within the
last year and not more than 10 minutes ahead. A send has an id of its own (the same when it is given again, its answer lost: it counts
nothing twice), at most 500 events, each field one line of at most 256 characters; one event not in form refuses the
whole send (400; no field's value said back). The server keeps at most 600 a computer's in an hour, counting the rest
(those new to it) by kind with those the computer says it dropped over its own limit, and at most 12 stretches of a
log it lost an hour (rolled over while it was off); one send of a computer at a time. After its answer it passes the
events new to it to the company's Loki as its logs (`job` security-events, at the time it took them, the event's own
in the line; best effort: kept here either way). They are kept the company's period (a year by default,
[Retention](server.md#retention)), also after the computer's removal (with its name). Reporting needs no signature:
the computer only tells.

The agent reads them itself (`events.ps1`, built in, run by Windows PowerShell as SYSTEM), each log from its last
record (`events.json`: a first read only sets the bookmarks, from then on, not the whole log; a log empty or not
there, from its first event once it has one), at most once a minute, at most 500 at a read, the small logs before
the Security log (a flood of failed sign-ins doesn't keep the others' places):

- the local Administrators' changes (4732, 4733 of `S-1-5-32-544`, the member's account from its SID);
- failed sign-ins (4625; an account name no account the computer knows is masked, `(not an account)`: users type a
  password there by mistake);
- new services (7045);
- USB drives (1006 of bus 7: maker, model, serial, size, the device's id; no partition table's bytes);
- a log cleared (Security 1102, System 104 of the event log service: which log, who cleared it; from `UserData`);
- Defender's detections (1116 and 1117 of Defender's own provider: the threat's name and id, the ids of its severity,
  category, source, action and status, the process, the user, the path, the detection's id their two share, the
  action's error; as Defender's XML names them, `Threat Name` and so on, trial 38).

Names are looked up once a read. A query's error fails the read (the bookmarks stay); an event that can't be read
is counted with those dropped, the others read. A log whose oldest record is past its bookmark lost the records
between (rolled over while the computer was off, or cleared: Windows keeps numbering a cleared log's records, tested
on the VM): the stretch is given. A log whose newest record is before its bookmark was made anew (its file removed:
an attacker's step, too), its records numbered from 1, so the agent gives them in an epoch of their own (`epoch <<
40` added, `agentproto.RecordOf`; the server would take them for ones it has), and the stretch from the bookmark to
the old epoch's end (`LostEvents.Renumbered`). A log made anew and filled past its bookmark while the agent didn't
read it (stopped by an administrator) isn't seen as such.

At most 600 an hour are given, the rest counted by kind. A send is kept (`events.json`) before it is given: one the
server didn't answer is given again as it was (its id, events, counts and stretches; the server counts it once), and
the logs aren't read meanwhile; the bookmarks move once the server took it. A send the server refuses (400) has its
events checked again by the server's clock (its answer's time) and is given again at once: one read while the
computer's clock was wrong, put right since, is counted by kind instead of given (the server refuses the whole send
for it); not before, so that a clock wrong now (a start before Windows set it) drops nothing. A send the server
refuses for good (400 again, 413: one of its
events or counts the server's own check refuses, a server older than the agent, a send too large) is dropped, so it
doesn't hold every send after it: its events and counts are told as dropped, by kind, with the next send (not again
when that one is refused too), the bookmarks move past it and the logs are read again; the stretches lost it told
aren't told.

The payload turns the audit of Logon's failures and Security Group Management's successes on again every hour
(`lib\Audit.ps1`, by the subcategories' GUIDs, as their names are translated), where a policy turned it off;
Logon's successes are left as a policy has them (many, and not read).

The panel shows them (29b) to those with the right "data" for their computers (an administrator: all, a removed
computer's too, under its name then): the company's "Security events" page, the newest first by the computers' own
times, by computer and kind, 100 a page; and a computer's page, its 20 newest. Each in words of its kind (the
failed sign-in's type and the common reasons named), its fields under it. Both say, for the last 30 days, the events
not kept (by hour and kind: over the computer's limit an hour, or unreadable) and the stretches of a log lost
(rolled over or cleared before they were read, or the log made anew).

## Diagnostics bundle

Stage 5b-3. The action `diagnostics` collects, as SYSTEM, a bundle for the company's administrators (decided
2026-11-30): wmanager's logs (the payload's runs of the last 7 days, the agent's own), Windows' System and
Application events of the last 7 days (errors and warnings, the newest 5000 of each), `systeminfo`, `ipconfig /all`,
Defender's and Windows Update's state, and the disks' free space; no secrets, no users' files. A manifest names the
parts, and those that couldn't be collected.

Any action run as SYSTEM may leave one file: the agent tells it where (`WMANAGER_ACTION_FILE`, in its own folder),
and after the script ends, while the run is still running, gives it to the server in parts, then its size and
SHA-256:

```
POST /api/agent/v1/actions/<id>/file?part=<n>    a part (the agent's are 1 MB; the server takes up to 4 MB)
POST /api/agent/v1/actions/<id>/file/end         {"size": ..., "sha256": "<hex>"}
GET  /api/agent/v1/releases/<tag>/<name>        a release the server keeps (stage 6c): its ZIP, the agent,
                                                SHA256SUMS, SHA256SUMS.sig, release-certificate.cer
```

A release's file is sent as a file of the state is, for as long as it keeps coming (at least 1 MB a minute), in
places of its own: 2 a computer at once and 128 on the whole server (429 past them, the agent asks again within 2.5
to 7.5 minutes), so a rollout doesn't hold up the state's files. `SHA256SUMS`, its signature and the certificate take
none.

The server takes the parts of a run running on that computer, in their order (part 0 begins the file anew), at most
50 MB in all and two parts at once on the whole server; the end completes it only when the size and SHA-256 are its
parts'. The run's output says what became of it. Only the company's administrators see the link on the run, and
download it (the audit log names each download, `action.file_downloaded`); the server keeps it the company's period
of diagnostics from when it began (14 days by default, [Retention](server.md#retention)), and removes a file never
completed after a day. A run as the person signed in is given no place for one.

## A network's discovery

v1.4, requirement 16 ([16 Network discovery](v1.4.md#16-network-discovery)): the agent's own code
(`agent/internal/discover`, Windows' calls in `winagent`), given the work in a poll (part 16b). In the network the
computer is in, at its adapter's address, out of that adapter only:

1. **The sweep**: every address of a subnet of /24 or smaller pinged (an ICMP echo through `IcmpSendEcho`, no raw
   socket), at most 50 addresses a second; a larger subnet isn't swept. Windows computers don't answer a ping by
   default, but they answer the ARP it takes.
2. **The ARP table** (`GetIpNetTable`, the adapter's rows only): each address of the subnet with its MAC address is a
   device, by its MAC address (the computer's own address and the subnet's network and broadcast addresses left
   out). A random MAC address (locally administered: its second hex digit 2, 6, A or E, as phones give on a Wi-Fi) is
   only counted: nothing more is asked of it.
3. **Of each device**, at its first address, one device at each tick of the same pace (at most 50 devices a second,
   all their queries at once):
   - its NetBIOS name: a node status query to UDP 137, its unique workstation and server names, from that address's
     answer only;
   - its mDNS name: a PTR query of its reverse name sent to 224.0.0.251:5353 from the agent's own port (a "legacy
     unicast" query: the answer comes back to that port, which Windows' firewall lets in), read for 2.5 seconds after
     the last query; a name is taken only from the device's own answer (no host names another);
   - the fixed ports (`agentproto.DiscoveryPorts`: 9100 and 631 a printer's, 445 a computer's or a NAS's, 80 and 443
     a device's web page, 22, 3389), a TCP connect each with nothing sent, 0.7 seconds, closed with a reset.
4. **SSDP**: before them, one M-SEARCH (`MX: 2`, a TTL of 1: no router carries it to another network) to
   239.255.255.250:1900, answers read until 2.5 seconds after the last device's queries (Windows' firewall lets
   answers to a multicast in for 3). A device that answers from its own address with an `http` `LOCATION` at that
   address, on port 80 or 1024 and above but 9100 to 9102 (a GET to a raw printing port would be printed), then has
   its UPnP description fetched from that address only, at the same pace, at most 8 at once (no redirect, no proxy,
   no compression, 2 seconds, at most 64 KB): its friendly name, maker and model.

Without the adapter (Windows not telling it) the multicast queries aren't sent. A subnet above /24 isn't swept, so
only the devices the ARP table already has are found.

Never SNMP: a new device is a stranger's until an administrator knows it. Everything a device answers is read as
untrusted: a NetBIOS answer's bounds checked, DNS read with `golang.org/x/net/dns/dnsmessage`, the description's XML
(UTF-8 or ISO-8859-1) with its control characters made spaces; names, makers and models kept as
`agentproto.FoundText` keeps them (valid UTF-8, no control or formatting character, at most 255 bytes), at most 3
names of each kind. The result (`agentproto.Discovery`: each device's MAC address, addresses, names, open ports, maker
and model; the count of random addresses; whether the subnet was swept) is for `Discovery.Valid` to check, in the
agent and on the server (part 16b): at most 4096 devices, each once, its addresses in the subnet, its ports among the
fixed ones.

**The work** (part 16b, [Which computer does the work](v1.4.md#the-common-base-the-companys-networks)). The server
hands a discovery in the poll (`work`, [Waiting for news](#waiting-for-news)) to the computer it picked; the agent
keeps the seq of the one handed last in memory (from 0 at each start: work handed once isn't handed again; the same
handed again while it is being done, by two polls at once, is done once), and does it only when:

- its verified state lists it and the network with `discovery` on (else `not_in_state`; a kind of work it doesn't know
  too; a computer only enrolled does none);
- it isn't isolated, its isolation read now (else `isolated`; isolation that can't be read counts as isolated);
- it is in the network now, its adapters read again (not the poll's minute-old reading): a connected adapter with an
  IPv4 address in the subnet whose gateway answers with the network's MAC address, a cable's first
  (`agentproto.LocalIn`; else `not_in`); the discovery goes from that address, out of that adapter;
- it is doing no other (else `busy`), and its last discovery, of any network, started 10 minutes ago at least (else
  `too_soon`; kept in `work.json` in its folder, so a restart doesn't end it): a hacked server, changing computers,
  can ask more often of a network, never of one computer.

```mermaid
sequenceDiagram
    participant B as Another computer's poll
    participant S as Server (work)
    participant A as The computer picked
    Note over S: the day's discovery, or an administrator's "Discover now"
    B->>S: poll: networks=office:wifi, work=n
    S->>S: lock the network, pick the best computer of the state in it now
    S-->>B: nothing for it, the picked one's poll woken
    A->>S: poll: networks=office:cable, work=n
    S-->>A: work: discovery of office (given)
    A->>A: state lists office with discovery? not isolated? in it now? not busy, not too soon?
    alt all checks pass
        A->>A: discover.Run from its address in office, at most 5 minutes
        A->>S: POST work/id: the devices found
        S->>S: Discovery.Valid for the subnet, kept (done)
    else a check fails
        A->>S: POST work/id: refused, and why
        S->>S: the next one picked at the next poll (busy, too soon: it again after 10 minutes)
    end
    Note over S: nothing back in 15 minutes: tried, the next one picked. Nobody in a day: expired
```

A discovery may take 5 minutes at most. What came of it goes back once, or up to 4 times 15 seconds apart while the
server answers 429 (taking too many at once; the server gives the work to another computer when nothing comes in
time):

```
POST /api/agent/v1/work/<id>     {"discovery": <agentproto.Discovery>}
                                 {"refused": "not_in_state|not_in|isolated|busy|too_soon"}
                                 {"refused": "failed", "error": "<at most 500 bytes>"}
```

The server takes it only from the computer it handed the work to, and a discovery only when `Discovery.Valid` holds
for the network's subnet (else 400); 16 MB at most, 4 at once on the whole server. An agent that can't discover
(before v1.4's part 16b) doesn't say `work` and is handed none.

## A network's monitoring

v1.4, requirement 38 ([38 Network devices and the internet link](v1.4.md#38-network-devices-and-the-internet-link)),
part 38a: a network's watched devices, checked every few minutes by one computer of the state in the network, which
measures the network's internet link meanwhile ([Its internet link](#its-internet-link), part 38c). The server hands
the work in the poll as it hands a discovery (kind `monitor`), with the devices to check (none: the link only): each
by the server's id, its address in the network and its MAC address as known (none yet for a device added by hand),
and the secret its SNMP credentials come from, when it is to be read ([Its SNMP](#its-snmp), part 38b):

```json
{"seq": 42, "id": "<work id>", "kind": "monitor", "network": "<network id>",
 "devices": [{"id": "<device id>", "address": "192.168.10.7", "mac": "00:80:77:12:34:56", "snmp": "SnmpPrinters"},
             {"id": "<device id>", "address": "192.168.10.8"}]}
```

The agent checks them under the same conditions as a discovery, with `monitoring` on instead of `discovery`, and:

- the devices valid for the network (`agentproto.ValidWatched`): none (an agent that can't measure the link refuses
  that, as `not_in_state`) to 100, each id and address once,
  each address a host's of the subnet (not its network's or broadcast address), a secret named only for a device
  with a MAC address; else `failed`, with its error;
- its last monitoring of that network started a minute ago at least (`agent.CheckEvery`, kept in memory: a restart
  forgets it; else `too_soon`): this computer starts a monitoring of a network once a minute at most, whatever the
  server asks. A hacked server, changing computers, can ask more often of a network, never of one computer. A
  discovery's limit is its own: a monitoring doesn't delay a discovery, nor the other way round, but one runs at a
  time (`busy`).

Each device (`discover.Check`, Windows' calls in `winagent`), 8 at a time, all within 2 minutes:

1. **A ping** at its address from the computer's address in the network, through `IcmpSendEcho2Ex`, 2 seconds at
   most: answered or not, and the round trip in milliseconds that Windows tells (0, left out, under a millisecond).
2. **Its MAC address there**: answered, the ARP table's (the echo went to that MAC address); not answered, asked anew
   by ARP from the computer's address (`SendARP`, the table's entry dropped first with `DeleteIpNetEntry`, as an old
   entry would still name a device gone or one whose address another took). A Windows computer or a device that
   doesn't answer pings is still there by ARP.

Nothing else is sent to a device but SNMP ([Its SNMP](#its-snmp)). The server
([Networks](server.md#networks)) tells from the checks whether each device is up, whether another device took its
address (a MAC address other than the one known), and, for a device added by hand, its MAC address. Stopped before
all are checked (the agent stopping, its 2 minutes up), or with its address gone from its adapters meanwhile (a cable
pulled), it gives back no checks: a device not checked isn't told down.

```mermaid
sequenceDiagram
    participant S as Server (work)
    participant A as The computer picked
    participant D as A watched device
    A->>S: poll: networks=office:cable, work=n
    S-->>A: work: monitor of office, its watched devices
    A->>A: state lists office with monitoring? devices valid? not isolated? in it now? not busy?
    A->>A: its last monitoring of office a minute ago at least?
    alt all checks pass
        loop each device, 8 at a time, 2 minutes at most
            A->>D: ICMP echo from its address in office
            alt answered
                A->>A: the MAC address from the ARP table
            else not answered
                A->>D: ARP request, its old entry dropped first
            end
        end
        A->>S: POST work/id: the checks
    else a check fails
        A->>S: POST work/id: refused, and why
    end
```

```
POST /api/agent/v1/work/<id>     {"checks": [{"id": "<device id>", "answered": true, "rtt_ms": 3,
                                              "mac": "00:80:77:12:34:56"},
                                             {"id": "<device id>", "answered": false}]}
```

The checks are of the devices handed, in their order, a round trip (at most 10000 ms) only for one answered, each MAC
address as `agentproto.NormalMAC` gives it (`WorkResult.Valid`, in the agent, and on the server against the devices it
handed, from part 38a-2).

### Its SNMP

Part 38b ([SNMP only to devices an administrator knows](v1.4.md#38-network-devices-and-the-internet-link)): a device
the work names a secret for is also read over SNMP. Once all are checked, each such device, 8 at a time and within
the same 2 minutes, is read only when:

- the verified state lists that secret for the network (its `snmp`; else `not_allowed`);
- its check found the device's own MAC address at its address (else `other_device`: DHCP may have given the address
  to another device, which would read a v2c community sent to it);
- it wasn't read in the last 5 minutes (`agent.SNMPEvery`, by its network and MAC address, whatever ids the server
  gives it; kept in memory; else `too_soon`): the server asks every 15;
- the server gave the secret's value with the work and it checks: `GET secrets?work=<id>`, asked once a monitoring has
  a device to read, each value against the state's hash, then as SNMP's credentials (else `secret`). It isn't kept
  after the work, nor are v3's keys made from its passwords (gosnmp's cache of them is off).

```
GET /api/agent/v1/secrets?work=<id>     the values of the secrets the work names (as secrets?job=<id> gives a job's)
```

The credentials are the secret's value, typed as JSON in `wmanager-sign` (`agentproto.ParseSNMPSecret`):

```json
{"version": "2c", "community": "office-ro"}
{"version": "3", "user": "wmanager", "auth": "sha256", "auth_pass": "...", "priv": "aes128", "priv_pass": "..."}
```

v2c's community is 1 to 255 printable characters. v3's user is 1 to 32 characters; its authentication `sha1`, `sha256`
or `sha512`; its privacy `aes128`, `aes256` (Blumenthal's key extension, which net-snmp and most devices use),
`aes256c` (Reeder's, which Cisco's use), or none (authNoPriv, without `priv` and `priv_pass`); each password 8 to 255
characters. SNMP v1, MD5 and DES aren't taken, nor any other member.

`agent/internal/snmp` (`gosnmp`, which works the same on any system) reads from the computer's address in the network
to port 161, each request waiting 2 seconds and sent once more, a device 20 seconds at most. It sends only GET and
GETBULK of fixed objects: never a write, nor anything the server names. A GET asks for 16 objects at most, half as
many when the device answers that its answer would be too big (a printer's messages may be 484 bytes).

| Objects | MIB | Read as |
| --- | --- | --- |
| `sysUpTime` | SNMPv2-MIB | the time since the device's SNMP agent started, in seconds |
| `ifDescr`, `ifOperStatus` | IF-MIB | each interface's name and whether it is up (one whose state isn't given left out, not told down); 64 at most |
| `prtMarkerSuppliesDescription`, `MaxCapacity`, `Level` | Printer-MIB | each supply's name, its most and its level (-1 other, -2 unknown, -3 some left, as the MIB has them); 32 at most |
| `hrStorageType`, `Descr`, `AllocationUnits`, `Size`, `Used` | HOST-RESOURCES-MIB | each fixed or network disk's name, size and use in bytes; 32 at most |

A table the device doesn't have stays empty. A name is read as untrusted text, as a discovery's names
(`agentproto.CleanSNMPName`: bytes that aren't UTF-8, control and formatting characters, bidirectional and zero-width
ones among them, as spaces, collapsed, at most 128 bytes). A read that failed says why: `no_answer` (no answer in
time: a wrong v2c community is never answered, nor, on Windows, a device without SNMP), `refused` (an error answered:
a wrong v3 user or password, an error status) or `no_time` (the monitoring's 2 minutes up first). Each check carries
its read (`agentproto.SNMPRead`), one for each device that names a secret and none for another (`WorkResult.Valid`):
`other_device` only with another MAC address, `not_allowed` with any, anything else, read or not, only with the
device's own:

```
POST /api/agent/v1/work/<id>     {"checks": [{"id": "<device id>", "answered": true, "mac": "00:80:77:12:34:56",
                                              "snmp": {"uptime_s": 86400, "interfaces": [{"name": "eth0", "up": true}],
                                                       "supplies": [{"name": "Black Toner", "level": 7, "max": 100}]}},
                                             {"id": "<device id>", "answered": true, "mac": "00:16:3e:99:00:01",
                                              "snmp": {"error": "other_device"}}]}
```

```mermaid
sequenceDiagram
    participant S as Server (work)
    participant A as The computer picked
    participant D as A watched device
    A->>A: checks done, D at its own MAC address
    A->>A: the state lists D's secret for the network? not read in the last 5 minutes?
    A->>S: GET secrets?work=id
    S-->>A: the secret's value
    A->>A: checks against the state's hash, SNMP's credentials?
    A->>D: SNMP GET and GETBULK of the fixed objects, from its address in the network
    D-->>A: uptime, interfaces, supplies, disks
    A->>S: POST work/id: the checks, D's with its read
```

The server's side ([Networks](server.md#networks), part 38b-2): an administrator picks a watched device's secret; a
monitoring names it every 15 minutes while the newest signed state lists it there and the device's MAC address is
known; `GET secrets?work=` gives its value only to the computer given that monitoring (404 to another, and to a lost
computer); the device's newest try and read are kept and shown on its page. `tests/snmp` is the device the tests
read, net-snmp in a container, also on CI: v2c, v3 with SHA-1 and no privacy, SHA-256 with AES-128, SHA-512 with
AES-256; a wrong community, password or user. Reeder's AES-256 isn't in net-snmp: a real device tests it.

### Its internet link

v1.4, part 38c ([The internet link of each site](v1.4.md#38-network-devices-and-the-internet-link)): the computer a
monitoring is given to measures the network's link with its checks, at the same time (`discover.MeasureLink`,
Windows' calls in `winagent`), within the monitoring's 2 minutes (some 110 seconds at most, a few in most cases; the
computer is busy with the monitoring meanwhile):

1. **The server's name looked up by DNS**, past the DNS client's cache (`DnsQuery` with `DNS_QUERY_BYPASS_CACHE`,
   the hosts file still read; by the DNS servers Windows asks, a VPN's maybe), 10 seconds at most: `ok` with its
   time, `failed`, or `none` for a server named by its address.
2. **The first hop past the network's router**, found by a probe with a TTL of 2 from the computer's address in the
   network, through `IcmpSendEcho2Ex`, 3 tries 300 ms apart, 2 seconds each at most: it ends at that hop, which
   answers that its time ran out (`IP_TTL_EXPIRED_TRANSIT`) with its address. Toward the server's address (decided
   2026-12-18), or toward `1.1.1.1` when the server is in the site: its address a private one (or the ISP's shared
   `100.64.0.0/10`, or in the network's subnet), reached within 2 hops (a router's own address, forwarded to it), its
   probes unanswered (a server's firewall drops them), or not known (the lookup failed). `1.1.1.1` never gets them:
   they die at the hop, as those toward the server do. A hop answering from an address no hop has (link-local,
   loopback, `0.0.0.0/8`, `240.0.0.0/4`) isn't one.
3. **Ten pings of that hop**, 300 ms apart, 2 seconds each at most: how many it answered, the median and longest round
   trip. A hop that answers no ping gets ten probes with a TTL of 2 in their place, a second apart (Linux's routers
   answer those once a second, after a few at once: closer, some would look lost).
4. **A request to the server**: `GET /healthz`, unsigned, from the computer's address in the network on a connection
   of its own, 30 seconds at most, timed (its answer waits on the server's database too).

Its result goes with the checks (none when the computer's address went meanwhile). A hop never found (some
providers' don't answer) leaves the DNS lookup and the request to tell how the link is. A computer on Wi-Fi measures
the Wi-Fi too: the server picks a cable's computer first.

```mermaid
sequenceDiagram
    participant A as The computer picked
    participant R as The network's router
    participant H as The first hop past it
    participant N as DNS
    participant S as Server
    A->>N: the server's name, past the cache
    N-->>A: its address, in how long
    A->>R: ICMP echo toward the server, TTL 2
    R->>H: TTL 1
    H-->>A: time exceeded, from its address
    loop 10 pings, 300 ms apart
        A->>H: ICMP echo
        H-->>A: echo reply, the round trip
    end
    A->>S: GET /healthz, timed
    A->>S: POST work/id: the checks and the link
```

```
POST /api/agent/v1/work/<id>     {"checks": [], "link": {"target": "server", "hop": "83.1.2.3", "sent": 10,
                                  "answered": 9, "rtt_ms": 4, "rtt_max_ms": 12, "dns": "ok", "dns_ms": 18,
                                  "request": "ok", "request_ms": 41}}
```

`agentproto.Link.Valid` checks it, in the agent and on the server: 10 sent, a hop (`agentproto.LinkHop`) and round
trips (10000 ms at most) only when some answered, the median not above the longest, each time only when done.

**Its outages.** The link can't be measured while it is down, and a computer can't tell the server then: the agent
notes it instead (`outages.json`). A poll that gets no answer at all (the server's name not found, no connection, one
cut or timed out; not a refusal: a 502 of a proxy is an answer, as is a TLS handshake a firewall looking into HTTPS
refuses), while the computer is in signed networks, begins an outage or goes on with it; a poll answered ends it.
Once a poll is answered, the outages ended are given to the server (again 5 minutes later when it didn't take them):

```
POST /api/agent/v1/outages     {"outages": [{"from": "2026-12-18T10:02:11Z", "to": "2026-12-18T10:31:40Z",
                                             "fails": 9, "networks": ["<network id>"]}]}
```

Each from its first failure to its last, with how many failed and the networks the polls told (in other networks
meanwhile, a laptop carried off, or more than 10 minutes after its last failure, the computer asleep: one ends,
another begins; in none, it ends). In signed networks the agent asks again within a minute and a half of a failure.
Told only when a minute long at least, with two failures or more, 30 days at most, in order; 20 kept at most (the
oldest dropped). A restart ends the one going on where it was (a computer shut down during an outage). Given, or
refused for good (404: a server that doesn't take them; 400, 413), they are dropped. The times are the wall clock's:
a clock set back during one makes it not one to tell. The server judges from them, from what else reached it
meanwhile and from its own internet whether a network's link was down (part 38c-2b, [Networks](server.md#networks)).

## Updates

Stage 6c (docs/architecture.md "Updates"): a version reaches a computer only when a state an administrator signed
names it for the computer (its own groups' version first, then the company's), with its files' SHA-256, which the
panel fills in from the release the server keeps ([Releases](server.md#releases)).

**The payload.** Each round, the agent fetches the payload's ZIP of that version from the server
(`GET releases/<tag>/...`) once it isn't kept yet, and keeps it (`releases\<tag>\` in its own folder, where only
administrators and SYSTEM write; the ZIPs of other versions go) only when:

- the release certificate the server gives is the one the state names (its SHA-256);
- `SHA256SUMS` is signed with that certificate's key (`SHA256SUMS.sig`, `verify.VerifyRelease`);
- the ZIP is the one the state names, and the one `SHA256SUMS` names.

One that doesn't check is tried again an hour later (the log says why); one the server was too busy to send (429)
within 2.5 to 7.5 minutes, spread. `wmanager-agent verify` names the kept ZIP
(`release_zip`) as long as it is whole, and the payload's scheduled update installs it as its self-update installed
one before (`lib\SelfUpdate.ps1`: unpacked, the new version's `Update-Packages.ps1 -SelfInstall` copies itself in),
the version named in its logs.

**The agent itself.** When the state names another agent than the one running (its SHA-256), and nothing the agent
runs would be cut off by its end (no job or action running, no network's work being done, no BIOS update installing;
jobs waiting for their time or a sign-in don't count), the agent fetches it the same way and checks it the same three
ways, then records the update (`update.json`: from, to, the version, a
deadline 10 minutes on, "trying") and puts it in place: on Windows the new program is copied beside the running one,
the running one renamed aside (`wmanager-agent.old.exe`; Windows lets a running program's file be renamed, not
overwritten), the new one renamed into its place, and a scheduled task made (`\wmanager\wmanager-agent-rollback`,
SYSTEM, after the deadline and at a start of the computer) that runs the old program's `update-check`. Then the
service ends and Windows starts it again a minute later (its recovery): the new program. A job or an action started
while the new agent was fetched (its time came) is ended first, and told "failed", as at a stop.

The new program checks itself at its start, before anything else: it started (its key, its folder, its record), it
verifies the state applied, and the payload reads the state through it (`Get-WmAgentView`, when the payload is
there). Reaching the server is not part of it, so a server can't cause a rollback (docs/architecture.md). Passed,
the update is done: the task and the old program go. Failed, it puts the old program back at once and ends, and
Windows starts the old one. One that doesn't start or hangs is put back by the task after the deadline (the service
stopped, the programs swapped back, the service started). A task that finds the deadline past late, the computer off
or asleep over it (started since the swap, or more than 3 minutes past the deadline), first starts the service and
gives the new program 10 minutes more, reading the record, so that one shut down before it could check itself isn't
put back for it. Either way the record says "failed" and why, and that
version's agent isn't tried again until the state names another. `wmanager-agent uninstall` removes the task too.

## The statistics' gathering

v1.5's statistics of the computers' use ([requirement 44](v1.5.md#requirement-44-statistics-of-the-computers-use)):
the service starts a helper, `wmanager-agent activity`, in each session of an employee's account, and sums its
samples per person and day (`agent/internal/activity`, the service's side in `agent/internal/winagent`'s
`Activity`). The service runs it while the agent runs (part 44e-3); its helpers are started only while the
computer gathers ([The notice and the computer's 14 days](#the-notice-and-the-computers-14-days)), turned off they
are ended and nothing of the sessions is kept. The service takes Windows' notices of the sessions (a sign-in or out,
a lock, a connection), each a cue to read the sessions again, never the notice's own data
([trial 53](trials.md#trial-53-a-helper-in-each-session-v15-s1)).

- **Whose sessions:** it reads the sessions at each notice and every 30 seconds (`WTSEnumerateSessions`, each one's
  `WTSSessionInfoEx`: its state, its lock, its sign-in's time), and the account of each signed-in one from its token:
  an employee's is a local account, not tied to a Microsoft account (`NetUserGetInfo`), whose description is the mark
  `wmanager:e:` and the employee's id, as the payload tells one (`Test-WmEmployeeAccount`). A session is told by its
  ID and its sign-in's time, so an ID used again is another session.
- **The helper:** started in a connected session (`WTSActive`) with its token (`WTSQueryUserToken`,
  `CreateProcessAsUser` on `winsta0\default`, below normal priority), its output a pipe that only it gets (a handle
  list), from the agent's own program under Program Files, which the users may run and not change. It ends when its
  pipe is gone (the service stopped), at the next sample. One that ends with the sign-out's code (`0x40010004`), or
  started into a session being closed (`0xC0000142`), isn't started into that session again while it is being closed:
  one still signed in 3 minutes later wasn't (the employee may end the helper with that code), and its helper is
  started again, the time since its end counted as not gathered. One that ends otherwise is started again after 5
  seconds, twice as long each time up to 5 minutes, from 5 seconds again after it ran 10 minutes. The service ends
  one whose line isn't a sample's shape, is longer than 4096 bytes, or comes more than 20 times a minute, and one
  that gives no sample for a minute in a connected, unlocked session (hung, or its samples kept back), closing its
  end of the pipe too (another process of the account may hold the other end); each is started again so.
- **The samples:** each line is taken with the time it came and the session's lock read by the service, at most one
  per 5 seconds ([The helper is the employee's own](v1.5.md#the-helper-is-the-employees-own)); a program's path in the
  account's profile is written `%USERPROFILE%`.
- **Not gathered:** the time of an employee's connected session without a helper, or whose helper gives no samples
  for more than a minute, counts as not gathered; a shorter stretch is counted when it ends, at the helper's next
  sample or at its end, unless the sign-out's (a sign-out stops the samples a while before Windows ends the helper).
  A disconnected or locked session's time isn't counted (none of it could count active; a computer in Modern Standby
  suspends the helper, its service running on), nor a stretch over a sleep (two looks more than 90 seconds apart); a
  lock or a disconnection doesn't hide the time not gathered before it, which counts once that stretch ends (unless
  by a sign-out).
- **Kept:** the dates changed each minute and at the service's stop, in `activity\` in the agent's folder
  (`activity-<date>.json`, written whole and renamed into place), 14 days; taken back when the service starts.

The sources besides the helpers (part 44b), read by the service every 10 minutes through Windows' own functions (the
event log's `wevtapi`, the audit policy's `AuditQuerySystemPolicy`), no text of Windows' language read:

- **The periods:** the stretches gathering was on, kept 60 days after they end (past the oldest a source reads back);
  only what falls in them counts, as a log may hold older events of a policy that turned their auditing on before.
- **The programs started:** the Security log's events 4688 after a bookmark, none older than the first period (the
  log's own query leaves them), at most 20,000 a read: the account the program runs for is the event's target where
  it names one (a program Windows started for the person), else its subject ([trial
  55](trials.md#trial-55-the-programs-started-v15-s3)); an employee's only, as the sessions' accounts are told; the
  path in the account's profile written `%USERPROFILE%`; a program under Windows' folder counted as Windows' own.
  A read stops at an event whose account couldn't be told, to go on from it the next time (six reads in a row: taken
  as not an employee's). After a period ends, the reads go on until one comes to the log's newest. A log rolled over
  or made anew since the bookmark is written in the agent's log.
- **The prints:** the PrintService log's events 307 after its bookmark, read as the programs started are: the
  account is the event's user, an employee's only; the printer and the pages counted per person and day (at most 100
  printers), never the document's name nor the port (a file's path, for a printer to a file)
  ([trial 57](trials.md#trial-57-prints-and-power-v15-s5),
  [trial 68](trials.md#trial-68-the-prints-and-the-print-log-cleared-v15-44b-2)). Where the service turned the log on
  itself, it clears it once its read is kept and nothing was printed since (else at the next read), so the
  documents' names don't stay there; once gathering stops, it reads and clears it once more before it sets it back
  off, at every read till it is off and holds nothing (a clear that keeps failing leaves the log on, warned at each
  read). Windows writes each clear in the System log (104), and the security events
  leave out the service's own (the log's clears within 10 seconds of one it keeps, kept 60 days), any other clear
  still given. What it doesn't do: a log found off is cleared with the records it held from before (never read: they
  are older than the first period); a log an administrator turns on after the service did can't be told from the
  service's own (one to be kept is turned on before gathering starts, then left as it is); a print in the moment
  between the read and the clear is gone uncounted, the next read giving it as lost; uninstalling clears the log with
  the prints not read yet.
- **Power and battery,** the computer's rather than a person's, in a row of its own per day (its `employee` empty):
  - **Sleeps:** the System log's Power-Troubleshooter events 1 after their bookmark (a return from sleep, or from
    hibernation when its state is S4), counted on their wake's day; their time asleep, its part in a period gathering
    was on, on the days it falls on. A sleep is taken by its own time, not its event's (written seconds after the
    wake), and a period's end is read on till a read a minute after it. A "hibernation" whose boot was Fast
    Startup's (Kernel-Boot 27, its type 1: a shutdown that hibernated Windows' own session) is the computer off, not
    counted; a resume from hibernation is type 2.
  - **Active time, on the mains and on battery:** Windows' battery report (`powercfg /batteryreport /xml`, written in
    the activity's folder and removed once read), hourly while gathering is on and once more after a period's end:
    its recent usage's active stretches (each from its time for its length, in 100 ns, up to the report's), their
    part in a period, on the days they fall on; each date keeps the end of the stretches it counted, so a stretch
    read again in a later report, longer, counts only what is new. A report that fails three times after a period's
    end is left (at once where it failed before the end too: Windows Server makes none), told in the log once in a
    row. The report's recent usage covers 3 days: a sleep or a time off of 3 days or more loses the active time
    before it since the last hourly read.
  - **The batteries:** as the day's last report gives them, each its id (its maker's model), its capacity as designed
    and at full charge (mWh), its cycles; none on a computer without a battery.
  - ([trial 69](trials.md#trial-69-power-a-hibernation-and-the-battery-report-v15-44b-3)). The report's "suspended"
    stretches are the computer's off time as well as its sleeps, so they aren't counted: sleeps come from the events.
- **The network per program:** Windows' SRUM (its database `C:\Windows\System32\sru\SRUDB.dat`):
  - **When:** toward a target, the time its rows are to be decided up to: the computer's last midnight while
    gathering is on, a period's end while off (however long the computer was off after it). A read is tried from four
    hours after the target (the margin below and SRUM's hourly writes past it), an hour apart, at most three times
    toward it (a failed one, one that fell short or one the service ended or crashed in counted, the try kept before
    it starts); toward the next target anew. So once a day from 04:00 while on.
  - **The copy:** in a goroutine of its own (seconds to minutes, the activity's loop going on meanwhile), through a
    shadow copy (`esentutl /y … /vss`, given up with the service) into `activity\srum\`, repaired (`esentutl /p`:
    it is left as Windows was writing it), read read-only through Windows' own engine (`esent.dll`, recovery off,
    the page size from the database's header), removed once read and at the service's start (a read it ended in). A
    database over 1 GB isn't copied. A database without a network table (Windows Server's) has none to count. A row
    after the copy's time but an hour (a clock once set ahead) is left; a read keeps at most 2,000,000 rows, those
    from the oldest not kept the next read's.
  - **Decided:** each read takes the rows after `network_to` (none before the periods) up to its copy's newest row
    but two hours, at most its copy's time but two hours (a copy without the database's logs may lack its last
    writes' rows: there at the next read), and moves `network_to` there, kept after the days. So no row is counted
    twice, whatever was forgotten, sent or changed since (the days kept, the computer's zone, an account made an
    employee's later: only the rows since the last read are theirs).
  - **Counted:** the rows of a program by its path (a volume's device path given by its drive; SRUM's paths are
    lower case) and of an employee's account, whose hour (SRUM's rows are about an hour's) lies in a period, on
    their day among the days kept: per person, day and program (at most 500, then "other"). A service's rows and a
    Store package's (by their names) are Windows', not a person's. Each date keeps its newest row counted besides,
    should the service end between the days kept and `network_to`. An account not told stops the count: all of it
    again at the next try.
  - ([trial 70](trials.md#trial-70-srums-network-read-by-the-service-v15-44b-4)).
- **Windows' settings:** while gathering is on, the audit of process creation (its subcategory by its GUID) is on,
  the PrintService's operational log on, and the Security log at least 192 MB (196,608 KB, Microsoft's security baselines'), set again at each read where a
  policy set them back. The first time it sets them, the service keeps them as it found them, before it sets
  anything; once gathering stops, it sets back what is still as it set it (another's change since stays), and the
  agent's uninstall does the same (`SetBackSources`, part 44e)
  ([trial 67](trials.md#trial-67-the-programs-started-and-the-audit-set-back-v15-44b-1)).
- **Kept:** `activity\sources.json`: the periods, each log's bookmark (System's too, for the sleeps), SRUM's rows
  decided up to and its tries, the settings as found (when they can't be kept, nothing is set), the service's own clears of the print
  log (those of the last 60 days). The days' sums are kept before the bookmark after them, each day with the newest
  record of each log counted into it, so an event read again after a stop between the two isn't counted twice.
- **The state's changes:** gathering turned on or off is read at once (`CueSources`, part 44e), not at the next read.

```mermaid
stateDiagram-v2
    [*] --> Off
    Off --> On: the state turns gathering on (a period opens; the settings as found kept, then set)
    On --> On: every 10 min, the settings set again where a policy set them back, the events after the bookmark read, the print log cleared once read where the service turned it on
    On --> Stopped: gathering off (the period closes)
    Stopped --> Stopped: the print log not emptied yet (a read not complete, a print since): left on, read and cleared again
    Stopped --> Off: the events up to its end read once more, the print log cleared, the settings still as set set back as found
```

```mermaid
stateDiagram-v2
    [*] --> Started: a look finds an employee's connected session
    Started --> Gathering: a sample
    Gathering --> Quiet: no sample for 10 s
    Quiet --> Gathering: a sample (the stretch counted not gathered)
    Quiet --> Stalled: no sample for a minute (counted not gathered)
    Gathering --> Ended: the helper ends
    Quiet --> Ended: the helper ends
    Stalled --> Ended: the service ends it
    Ended --> Closing: the sign-out's code (nothing counted)
    Ended --> Backoff: another code (the quiet stretch counted)
    Backoff --> Started: after 5 s, twice as long each time, at most 5 min
    Closing --> [*]: the session is gone
    Closing --> Started: still signed in 3 min later (counted not gathered)
```

### The notice and the computer's 14 days

Part 44e-3 ([The notice and the start date](v1.5.md#the-notice-and-the-start-date)); `agent/internal/agent`'s
`syncNotice` and `Gathering`, each round of the agent's loop:

- **Where the held state has the computer gather** (on, none of its groups left out, `State.Gathers`): its notice is
  Windows' legal notice at the sign-in (`LegalNoticeCaption` and `LegalNoticeText` under
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, the values the security policy's "Interactive
  logon: Message title/text" sets): one language's title and text, or the titles together (`Title / Tytuł`) and each
  text under its title. A computer in a group left out shows nothing, and takes its own notice off (decided
  2027-01-01).
- **Where the sign-in screen can't show it:** a legal notice of the company's own there (some of its title or text
  neither empty nor the agent's, as it wrote it or would write it: one the agent's write left half done is its own;
  a value that isn't text, as a `REG_MULTI_SZ` one, which Windows shows too), which the agent leaves as it is; a
  legal notice in Winlogon's older place (`Winlogon\LegalNoticeCaption` and `LegalNoticeText`), which Windows shows
  while the policy's place is empty and hides once the agent's is there
  ([trial 71](trials.md#trial-71-the-notices-window-and-the-sign-ins-legal-notice-v15-44e-3b)); or Windows signing
  in by itself (`AutoAdminLogon`), which the legal notice would hold until someone presses OK (trial 53). In those two
  the agent's own is taken off (`LegalNotice.Held`). There the service shows it itself (part
  44e-3b): in each employee's connected session, one already open too, a window of its own (`wmanager-agent
  activity-notice`, started with the session's token as the helper is, the notice given on its input: the title,
  the text to scroll, OK, no other way to close it), until an employee first presses its OK (decided 2027-01-01);
  then no window again until a new announced day. The text has the focus first and Enter presses the OK only once it
  has it (Tab), so a key that wakes the screen, or typed elsewhere, doesn't. A window ended otherwise (by the
  employee, or not started) is shown again a minute after; one of a text no longer to show is ended, its OK not
  counted, and the new one shown at once; none is shown while the clock is behind the setting it follows.
- **Shown:** at the first sign-in of an employee's session (its sign-in's time, `WTSSessionInfoEx`) after the agent
  set the notice, while the sign-in shows it; or, where it can't, when an employee presses the window's OK
  (`NoticeOK`, the service's time; with the clock behind the setting it follows, no window is shown). Shown
  once, the computer gathers whatever the sign-in shows since (decided 2027-01-01). At the sign-in: a setting the sign-in stopped showing before anyone signed in (the
  company's own set over it, an automatic sign-in) is void, and the notice set again counts from then; so does one
  written again before it was shown. A sign-in ahead of the clock doesn't count, and a setting or a showing ahead of
  it (a clock set back since) is never moved back: it waits for the clock. A notice set again (the sign-in free again,
  another text) is set no earlier than the setting before it, so no sign-in while the clock is behind that setting
  counts; a new announced day counts from the clock as it is. The computer gathers from the start date (00:00 by its
  clock), but never before 14 days after that sign-in: each computer counts its own, one enrolled later or installed
  again too, so a state hidden from an administrator can't skip the notice (decided 2027-01-01). A new announced day
  is a new notice, shown and counted again; a notice's text changed with the same day is written again, its days as
  they were.
- **Kept:** `activity-notice.json`: the announced day, when the notice was set and shown, the legal notice as the
  agent wrote it, kept before it is written at the sign-in with the agent's the sign-in held then (so a write that
  fails, or is half done, leaves none of the agent's there unknown), read when the agent loads (the gathering starts
  before its loop). Gathering turned off, or the computer left out: its days
  made void first, then the agent's own legal notice taken off (the company's set since left as it is) and the file
  removed. The uninstall takes it off too, or half of it (`ClearNotice`), and sets back the settings the gathering set
  (`SetBackSources`), with the agent stopped, before its folder goes.
- **Turned on or off:** told to the gathering at once (`OnGathering`: the sources read and the sessions looked at),
  as is the window's notice coming or going (`NoticeToShow`), each look and each read asking `Gathering` again. The print log's clears the gathering made are noted before the
  security events are read, at the service's start (`NoteSourcesClears`), so none is taken for another's.

```mermaid
stateDiagram-v2
    [*] --> None
    None --> Set: the state has the computer gather (the legal notice written)
    None --> Helper: the company's own legal notice, or an automatic sign-in (the window in the sessions)
    Helper --> Set: the sign-in screen free again
    Set --> Helper: the company's own set over it, or an automatic sign-in (the setting void)
    Set --> Shown: an employee signs in after it
    Helper --> Shown: an employee presses the window's OK
    Shown --> Gathering: the start date, and 14 days after it was shown
    Set --> Set: another text, the same announced day
    Shown --> Set: a new announced day
    Gathering --> Set: a new announced day
    Set --> None: gathering off, or a group left out (the agent's notice taken off)
    Shown --> None: gathering off, or a group left out
    Gathering --> None: gathering off, or a group left out
```

Shown, or gathering, a computer stays so whatever the sign-in shows since: the agent's notice written there again
when it is free, taken off for an automatic sign-in, the window not shown.

### The days to the server

```
POST /api/agent/v1/activity   {"rev": 1735689600000, "day": {"date": "2027-03-01", "employee": "<32 hex>",
                                 "active_ms": 25200000, "hours_ms": [0, ..., 3600000, ...], "programs": [...],
                                 "titles": [...], "started": [...], "prints": [...], "network": [...], ...}}
                              → {"kept": true}
```

v1.5, part 44c-1 ([How it reaches the server](v1.5.md#how-it-reaches-the-server)): a computer gives each day it
summed, one a call: a person's (`employee` their id on the company's list) with its sums as kept on the computer
(their marks left out), or the computer's own (`employee` empty) with its `power` only. `rev` is when the computer
made the call (Unix milliseconds): a day changed since it was given (a late source's) is given again whole, and the
server keeps the one made last, whatever the order they reach it in (a `rev` more than a day after the server's
time refused). The limits are `agentproto`'s: the agent's own (500 programs, page titles, programs started and
network's programs, 100 printers, 4 batteries), a path of 1,040 characters, a name, title or printer of 200, no
control character. A day is fitted to them, by the agent before it gives one and by the server as it takes one
(`NormalActivityDay`): each text without its control characters, cut to its length; an item whose counts are out of
their bounds, or that names nothing, left out; a list past its most cut; the day's own times and counts (its active
time, each hour's, the time not gathered, the power's) brought within their bounds (a person's time not gathered
counted in two sessions at once past the day's, say); so an odd program or count doesn't cost the day. A member the
call doesn't know is left out, not refused (a newer agent's day kept by an older server). A body is 8 MB at most, 2
calls at once on the server. 400 is a day the server will never take (its date, its employee, a computer's own day
without its power or holding more, a person's holding power: the computer drops it); 429 one to give again later (the computer past 300 days kept in
the hour); 200 with `kept` false one it has a later of, one older than it keeps (90 days), an employee's not on the
company's list, or one past 200 people on the computer that date.

The agent gives them (part 44c-2) from the days its gathering keeps (`activity\`): each date once it is over, the
day before from 02:00 (a late source's change given again after), today's never; the oldest dates first; a day once,
and again whole whenever it changed since the server answered it (`activity-sent.json` keeps each day's hash as
answered, and the last `rev`). It looks every 10 minutes and gives at most 50 days a round, for a minute at most
(the polls aren't kept waiting, as with the logs), the rest at the next: 300 an hour, as the server takes. A day stays on the computer its 14 days, given or not (decided 2026-12-31): a late
source that changes it, SRUM's network read from 04:00 say, is given whole in place of the one before, never a part of
one over a whole. A day the server refuses (400, 413) isn't given again unless it changes; one it can't take now (429,
an older server's 404, no answer) is given again at the next round, the rest of the round with it. A date before the
computer's enrollment isn't given. A `rev` is later than the one before, whatever the clock did. One left more than
an hour ahead of the clock (a clock that was ahead, set right since) starts again from the clock, or from after the
latest the server answered when that is later: the server's clock was ahead with the computer's then (it takes a
signed call within 5 minutes of its time), up to 12 hours ahead (a day given with a rev ahead by more is kept false
after, a late source's change of it not given). The gathering's write of a date the agent is reading (Windows
refuses to rename over a file open) is tried again for half a second.

```mermaid
sequenceDiagram
  participant C as The computer
  participant S as wmanager-server
  C->>S: the day of 1 March, rev 1 (summed after its end)
  S->>S: kept
  C->>C: a late source (SRUM's last hours) changes the day
  C->>S: the day of 1 March again, whole, rev 2
  S->>S: kept in place of rev 1
  C-->>S: rev 1 given again late (its answer lost)
  S->>C: kept false: the one made later stays
```

```mermaid
flowchart TD
  R["every 10 minutes: the dates kept, the oldest first"] --> D{"over? the day before from 02:00;<br/>after the enrollment?"}
  D -- no --> N["not given (yet)"]
  D -- yes --> H{"its hash as the server answered it?"}
  H -- the same --> N
  H -- changed or never --> G["given whole, rev = later than the last"]
  G --> A{"the server's answer"}
  A -- "200 (kept or not)" --> K["hash kept as answered"]
  A -- "400, 413" --> K
  A -- "429, 404, no answer" --> L["the round ends: at the next one again"]
```

## The second factor at the sign-in

v1.5, requirement 45 ([v1.5](v1.5.md#requirement-45-a-second-factor-at-windows-sign-in-without-the-internet)), built
in parts from 45b. Nothing turns it on before 45c: the state's `second_factor` member is 45c's, so no computer
registers the provider or serves its pipe yet. What 45b-1 built:

- **The provider,** `wmanager-cp.dll` (`agent/internal/cpdll/src`, grown from trial 58's), wraps Windows' password
  provider, adds a code field hidden as a password is to each of its tiles, and asks the agent, for the account the
  password provider's serialization names (not the tile's), before it hands that serialization on. Its filter keeps
  no other provider, in every scenario. It holds no secret, decides nothing and logs nothing. A password's change
  (`CPUS_CHANGE_PASSWORD`) isn't asked: whoever knows an account's password can change it through Windows' own call
  anyway (`NetUserChangePassword`, no provider asked), and the code still guards the sign-in. Its words (the field's
  label, "the agent isn't answering", "the account can't be read", "can't be checked") come from
  `HKLM\SOFTWARE\wmanager\SecondFactor` (`CodeLabel`, `NoAgent`, `NoAccount`, `BadRequest`), which the agent writes
  in the computer's language when it registers the provider (45b-4), English without them; each refusal's message is
  the agent's.
- **Embedded in the agent** (decided 2027-01-02): built with mingw-w64 (`agent/internal/cpdll/src/build.sh`; in a
  release and in CI, `tools/build-cp.sh` in Debian trixie's pinned image, mingw-w64 from the Debian snapshot,
  [Releases](releases.md#building-the-same-bytes-everywhere)), the agent built with the
  tag `cpdll` holding it (`cpdll.DLL`), so one signed program carries both and the agent checks the DLL on disk
  against its own copy (45b-4). A build without the tag (a developer's) holds none, and turns the second factor on
  nowhere.
- **The pipes** (`winagent.ServeSecondFactor`), two, SYSTEM's, their names under `ProtectedPrefix\Administrators`, the
  prefix Windows lets only the administrators (SYSTEM among them) make pipes in: no signed-in account's program takes
  a name while the agent doesn't serve it (trial 73 found one could, leaving no one signing in), and an
  administrator's program holding one is logged, nothing served.
  - `\\.\pipe\ProtectedPrefix\Administrators\wmanager-2fa`, the sign-in's, the unlock's, UAC's and a PLAP's:
    SYSTEM's alone (`O:SYD:P(A;;GA;;;SY)`; LogonUI and `consent.exe` run as SYSTEM), so no signed-in account's
    program can keep it busy; an asker not SYSTEM is answered nothing.
  - `…\wmanager-2fa-programs`, a program's prompt's: the signed-in accounts read and write it too
    (`(A;;0x12019b;;;AU)`, as Windows' credential prompt runs the provider as the account) but make no instance of it.
  - The provider asks through the first when it runs as SYSTEM, else the second, opens it for identification only and
    takes no answer from a pipe whose owner isn't SYSTEM: no agent, no sign-in.
  - Each pipe's first instance the agent's (`FILE_FLAG_FIRST_PIPE_INSTANCE`), no client from the network; eight
    instances each, made at the start and kept, each serving one ask after another, so no one else makes the pipe
    between two asks and no ask, however it ends (leaving before it is served, sending no line, never reading its
    answer), stops the others. An ask's line within 2 seconds of its connection, the whole ask, its answer read,
    within 10; nothing waits without a bound.
- **Who asks** is read from the pipe's other side's token, after its line: SYSTEM (LogonUI, UAC's `consent.exe`) or
  the account a program's prompt runs as.
- **The request,** one line of UTF-8, at most 2048 bytes: `1`, the scenario (`logon`, `unlock`, `change-password`,
  `credui`, `plap`), the user and the domain as the serialization names them, and the code, tab-separated, no control
  character (`secondfactor.ParseRequest`). No password. The answer: `ok`, or `no`, why
  (`bad-request`, `not-covered`, `other-account`, `no-code`, `wrong-code`, `used-before`, `failed`) and the person's
  message in the computer's language (the console's words `2fa.*`).
- **The account** is read as Windows reads the name here (`secondfactor.LocalName`, `winagent.ResolveAccount`): `.\name`,
  the computer's own name before the backslash, or a bare name; off a domain, any host's name and a UPN's part before
  the @ too (trial 64: Windows takes `OTHERHOST\emp1` as the local `emp1`); on a computer of a domain, a bare name,
  another host's and a UPN are the domain's; a Microsoft account's or Entra ID's never this computer's (`MicrosoftAccount`
  or `AzureAD` before the backslash or as the domain). Then the local user's SID.
- **The decision** (`secondfactor.Checker`): an account not found or not covered is refused where SYSTEM asks (the
  sign-in screen, UAC's prompt) and passed unchecked in a program's prompt; a covered account named in another
  account's program is refused (`other-account`, counted nowhere) before its secret is unsealed; else its code: TOTP (RFC 6238, SHA-1, six digits,
  30 seconds, a step each way), spaces and dashes left out, each step taken once, the account's last step kept in
  `second-factor-steps.json` in the agent's folder, written before the `ok` (so a right code with a mistyped password
  spends its step: the agent answers before Windows checks the password, trial 73b). A factor or a record that can't be read
  refuses (`failed`). Each ask is logged: who asked, the scenario, the account's SID, why; never a code. Every ask of
  SYSTEM's is logged, at most 20 a minute of another asker's (any program of a signed-in account can ask at will,
  and the log is kept to a size), the first past them telling so; an ask that ends before its line is logged at the
  debug level only, and asks not answered (too long a line, an anonymous connection) are warned of at most 20 a minute
  over both pipes. The tries' limits, the clock's floor, the session guard and the DLL's guard come in 45b-2 to
  45b-4.

```mermaid
sequenceDiagram
    participant P as Person at the console
    participant L as LogonUI with wmanager-cp.dll
    participant A as wmanager-agent (SYSTEM)
    P->>L: the password, then the code
    L->>L: the password provider's serialization: its user and domain
    L->>A: the sign-in's pipe opened (identification only)
    L->>L: the pipe's owner is SYSTEM, else no sign-in
    L->>A: 1, logon, emp1, OFFICE-01, the code
    A->>A: who asks (SYSTEM), the account (emp1's SID), covered, the code of now, its step not taken
    A->>A: the step kept on disk
    A-->>L: ok (or no, why, the message)
    L-->>P: the serialization handed on, or the message
```

## What the agent keeps

The agent's folder (`C:\ProgramData\wmanager\state\agent`, SYSTEM's only) holds `identity.json` (the server, the
computer's id and name, the company's id in its chain and on the server) and `held.json` (the admin chain and the newest
state), with `applied.json` and the secrets' values (`secrets.bin`, sealed) of the state applied ([The verified
copy](#the-verified-copy)), and `jobs.json` (the jobs' time floor and the ids run: [Single jobs](#single-jobs), and the
actions' runs in the last hour), and `mark.json` (the computer's newest lost or found mark: [A computer marked
lost](#a-computer-marked-lost)), and `outages.json` (the polls that got no answer: [Its internet
link](#its-internet-link)), and `firmware.json` (what its maker's catalog listed, with the catalog kept in `firmware\`:
[The inventory](#the-inventory)), and `bios-password.dat` (the computer's own BIOS password, sealed: [Each computer's
own BIOS password](#each-computers-own-bios-password)), and `bios-update.json` with `bios-update\` (the job
`bios-update`'s mark and the BIOS fetched for it: [A BIOS update in the window](#a-bios-update-in-the-window)), and
`activity\` (the statistics' days, v1.5: [The statistics' gathering](#the-statistics-gathering)) with
`activity-sent.json` (each day's hash as the server answered it: [The days to the server](#the-days-to-the-server))
and `activity-notice.json` (the notice set and shown: [The notice and the computer's 14 days](#the-notice-and-the-computers-14-days)). The key
isn't there: it is in the TPM. Everything in the folder is checked again when the agent starts: the chain from its first
list, which is the company's id, the state against the chain, and the key against the computer's id.

From a poll it takes:

- the admin lists that extend its chain, each signed as the list before it requires;
- a state signed under its newest admin list (the state names it) by one of its keys, of its company, after the
  one held (under a later list, or the same one with a higher serial), and naming this server.

A state under a later list is newer than any under an earlier one, whatever their serials: a key removed from the
list (perhaps stolen) can't keep the computers by signing a state with a serial no other can pass, and a state it
signs under the earlier list is never taken again. The held state is checked again, when the agent starts, under
the list it names: a later list may drop the key that signed it, and the state stays what the computer holds until
one signed under the newest list comes (`wmanager-sign` offers to sign the state again after each new list). What it takes is written before it counts; what can't be written is taken
again from the next poll.

The rest it refuses and logs, and keeps what it held; it asks again a minute later, since the server would send the
same at once. A poll that brings nothing before 10 seconds is followed by a wait of 10 seconds, so a server that
answers at once with nothing isn't asked again and again. A request waits 80 seconds at most for its answer to begin,
and 60 seconds at most for each next part of it (a state of several MB on a slow line comes slowly, but comes). No
redirect is followed: it would send the token or a signed request elsewhere. A server it can't reach it asks again
after 5 seconds, twice as long each time up to 5 minutes; in signed networks up to a minute, those polls noted
([Its internet link](#its-internet-link); decided 2026-12-18: an outage's end known to a minute or so, a router's
restart not taken for the link down). A 401
(the computer removed, or its clock more than 5 minutes off: the log says how far off, from the answer's `Date`)
waits 5 minutes, as does the 403 saying its company is closed by the server's owner ([Removing a
company](server.md#removing-a-company)): it keeps its last signed state, and works as before once the company is
opened again. Each wait is a half to one and a half of its time, so that a room of computers doesn't ask at
once.

## The verified copy

The state held is **applied** before each poll while it isn't yet ([On the computer](state.md#on-the-computer)):
every file its groups name (`verify.State.FilesOf`) is taken from the copy before when that has it unchanged
(checked again against its hash), else fetched ([Fetching a state's files](#fetching-a-states-files)), and written to
`C:\ProgramData\wmanager\state\managed.new` (SYSTEM's and the administrators' only, what is in it inheriting that),
with `state.json`, the signed state as taken. Then, under the payload's lock (waited for 2 minutes at most), it is
put in the place of `managed`, whole: the one before set aside as `managed.old-<time>` and removed if it can be (a
program started from it may still hold it; it is removed later), a swap cut short put back first. It is recorded in
the agent's folder as `applied.json` (the statement's SHA-256 and position), where putting
an old copy back can't change the record; a copy removed, or not the one recorded (put in its place by hand,
say), is written again. A file that can't be fetched (a server withholding it, a disk full) leaves the copy
before as it was, and the files fetched before it in `managed.new` for the next attempt (each checked again as it
is taken): a server withholding one file can't have the others fetched again and again. The next attempt comes
after the poll under way, at the earliest 5 seconds later, twice as long each time up to 5 minutes, at once for a
newer state. Applying comes before the poll: a large file delays the news while it comes.

The payload's lock is the file `run.lock` in the agent's folder, held open sharing nothing by whoever holds it: the
payload's runs (provisioning, the scheduled update, the hourly jobs, the restore; `Enter-WmLock`, all as SYSTEM or an
administrator) and the agent's swap. Closing it lets it go, as does the end of the process holding it. A script started
from PowerShell 7 (the restore, say) takes it the same way, through .NET's own call for a file made with a security, as
Windows PowerShell's .NET Framework has another. Only SYSTEM and the administrators may open anything in that folder, so
no user can hold the lock to keep a state from being applied, the payload from running or the computer from restarting
in its window (as any user could a named mutex in `Global\`, the lock before 2026-12-29, by making it first). Without
the agent's folder as the agent makes it the payload has no lock, and doesn't run: provisioning and the restore then say
so (exit code 2), as they do a lock file that can't be opened, not that another run holds the lock (3, after waiting up
to 10 minutes for it); a lock file it makes is the administrators' (the agent's check of its folder refuses a file of
the person who ran provisioning). The agent's own locks are files there too: `bios-password.lock` and
`bios-update.lock`; and so are the payload's own, taken the same way (`Enter-WmFileLock`): `events.lock` (one event
script at a time) and `bios-password-item.lock` (one of the items changing the BIOS at a time), both taken by SYSTEM's
runs only. The agent and the payload of one release go together: an agent or a payload from before the lock files took
the mutex, which the files don't exclude (nor it them); no release had the mutex (none before v2.0).

`wmanager-agent verify`, which the payload runs as SYSTEM before it acts on the copy, checks the agent's folder and
the copy's (neither a link, both SYSTEM's and the administrators' only), the agent's chain from its first list, the
copy's state under the admin list it names and naming this server, and that it is the state applied. It prints the
computer's view of it as JSON (`agent.Copy`): the statement's hash and position, the computer's id and name, whether
the state lists it, its groups in order, the files it has (by path under `managed\files`, with their SHA-256), the
wmanager version it takes and the settings. The payload acts on that view only, not on `state.json` read again, and
checks each file's hash as it reads it. It exits with 1, the reason on stderr, when anything doesn't check.
`uninstall` removes the copy with the agent's folder, and the rest of what is in `C:\ProgramData\wmanager` with it.

The secrets' values the agent fetched for the state applied are kept in its folder (`secrets.bin`), sealed with
DPAPI for SYSTEM, written once the copy is in place: that stops plain reading of the file, not a local
administrator, who can become SYSTEM. A copy whose values aren't the state applied's is applied again.
`wmanager-agent verify -secrets` adds them to the view (`secrets`, by name), for the payload only, which runs it as
SYSTEM, reads it on a pipe and gives each script those it declares; without `-secrets` they aren't printed. Values
that can't be unsealed (`verify -secrets` run by an administrator, not SYSTEM) leave the rest of the view standing,
with none and the reason (`secrets_problem`).

## The program on Windows

`wmanager-agent.exe` (`agent/cmd/wmanager-agent`) is one program, run by a person at the computer and by Windows as
the service:

```
wmanager-agent [enroll]      enroll the computer (as an administrator), then install and start the service
wmanager-agent status        what the computer is enrolled as, and the service's state
wmanager-agent bitlocker-keys  give the server BitLocker's recovery keys now, and say which it holds (v1.2)
wmanager-agent bios-password [new | taken <id> | held | problem <problem>]  the computer's own BIOS password, for the library's items (v1.4)
wmanager-agent bios-update mark [now] | fetch | status | clear  the job bios-update's mark, its BIOS fetched and checked (v1.4)
wmanager-agent seal <name> <job> <id>... | open <name> <job>  a script's secret sealed to computers of the state, or opened (v1.5)
wmanager-agent uninstall     remove wmanager: the service, the key, its tasks and networks, what is in C:\ProgramData\wmanager
wmanager-agent activity      the helper the service starts in an employee's session while the statistics are gathered (v1.5)
wmanager-agent activity-notice  the statistics' notice the service shows in an employee's session where the sign-in can't (v1.5)
```

Without a command it enrolls a computer that isn't enrolled, and shows the status of one that is. `-server` gives
the server's address (else it is asked) and `-lang` the language (else `WMANAGER_LANG`, else Windows' display
language; English by default, wmanager's ten languages). The token is always typed, never given on the command
line. Run by a double click, it waits for Enter at the end so that its last words can be read.

`uninstall` asks first, as the word to type, and `-yes` leaves that out. The library's single job `uninstall` runs
it so from a task, as a company leaves the server (v1.3, 26c), and the run doesn't wait for Enter. It lifts an
isolation, then checks wmanager's folder `C:\ProgramData\wmanager`, all of it on the thing at the path itself (a
link not followed). Any user may make a folder in `ProgramData`, so one there that isn't wmanager's (a link, not owned
by SYSTEM or the administrators, or one others may change) is put aside as `wmanager.untrusted-<time>-<random>`, as
the payload puts aside one it doesn't trust, and a new one made. One that is wmanager's can't be renamed nor replaced
by anybody else after: under `ProgramData`'s own security they have no right to delete it, nor to delete in
`ProgramData` what isn't theirs. The payload's scripts in it (`lib`) are run only when they are the administrators'
only. Then it removes, in this order:
- the payload's tasks (`\wmanager\` in the Task Scheduler, the folder with them), each stopped first while it runs,
  so none starts while the rest goes;
- the network profiles the payload made (decided 2026-12-15: all of them), those its records name, each through the
  payload's own removal: the Wi-Fi networks, Windows' VPN connections, WireGuard's tunnel services and OpenVPN's
  configurations. Then any WireGuard tunnel service still running a file of wmanager's folder, and the payload's
  registry key `HKLM\SOFTWARE\wmanager` (a record of a profile that couldn't be removed is kept, and a later
  enrollment removes it);
- the service and the program (put aside until the next restart while it runs, the program's folder after it);
- the computer's key;
- once nothing holds a lock in the agent's folder (a run of the payload, an event script, an item changing the BIOS;
  up to 2 minutes, the locks being files in it, then tried again a few seconds while a file in it is held), the
  agent's folder and the verified copy;
- what is in `C:\ProgramData\wmanager`: the scripts, their logs, the inventory, the undo journal and the computer's
  WireGuard keys.

The tasks and the profiles each have a time limit (10 and 15 minutes), so one that hangs doesn't hold the rest. The
folder `C:\ProgramData\wmanager` itself stays, empty, its security as wmanager makes it (the administrators', written
by SYSTEM and them only): one removed could be made again by somebody else, with files in it something left behind
still runs (decided 2026-12-15). An enrollment after it takes the folder as it is. A user who holds the folder, its
scripts or a file in it open, sharing nothing, keeps that from being read or removed while they do (the users may
read the payload's scripts): the uninstall then says so, and what stays is wmanager's, which nothing left runs and
only the administrators may change. Held so, the payload's scripts aren't run, and then only WireGuard's tunnel
services running a file of the folder go: the Wi-Fi networks, Windows' VPN connections, OpenVPN's configurations and
their records in the registry stay (a later enrollment removes them).

Each step is tried when one before it fails, and `uninstall` then says what failed, with exit code 1; what is under
wmanager's folder only once the folder is checked. Its end goes to Windows' Application log under the source
`wmanager` (decided 2026-12-15), as a run by a task has nobody else to tell: "wmanager was removed from this
computer", or what wasn't. The source is removed after it, so the viewer shows the text after Windows' note that the
event's description can't be found, as the information included with the event. One that fails before anything is removed (the isolation not lifted) leaves the agent
running: the computer still asks the server, which the panel shows.

What stays is what `Restore-Backup.ps1` leaves too: the separate administrator account and provisioning's changes.
Run `Restore-Backup.ps1` first to undo those, as the question says. A folder put aside (`wmanager.untrusted-*`) stays
too: it may hold a backup. The computer then never asks the server again; enrolled again, it is a new one.

- **The conversation** (`agent/internal/enroll`): the server's address, the token, then the company the server says
  it is for, the fingerprint (checked against the company's admin chain; asked again up to three times), the
  company's administrators from the checked chain, the computer's name (its Windows name offered), where its key
  is, and at the end the computer's fingerprint (the first 128 bits of its id). What comes from the server or a list
  is shown with every character that isn't printable ASCII as its code (`<U+0141>`), as `wmanager-sign` shows it, so
  nothing can be hidden or drawn over.
- **The key** is a machine key named `wmanager-agent`, made in the TPM (Microsoft's Platform Crypto Provider). A
  computer with no TPM, or one that can't make an ECDSA P-256 key, isn't enrolled: the conversation says so and
  wmanager isn't installed there (decided 2027-01-02: Windows 11 needs a TPM, and the sealing keys of v1.5's second
  factor are the TPM's). Windows' software key store is for the tests alone (CI's runner has no TPM). Any other failure
  of the TPM ends the enrollment too. Where the store lets it, the key's security is set before it is finalized: owned by the administrators, usable by SYSTEM and
  them only. Before the server is asked, `key.json` in the agent's folder names the key (its store and id): an
  enrollment run again (its answer lost) takes that key again, so the server takes the same computer, and any other
  key of the name is deleted first, in the software store too. A standard user can make a machine key of any name
  in the software store, with a private key they hold; the folder, theirs to read only, never names it. The identity names the store, and the
  service checks the key is the one the computer enrolled with.
- **The folder** is made under ProgramData with each folder on the way, each made with its security at once, so no
  user can put anything in it first: `wmanager` and `state` as wmanager's scripts make them (the users may read),
  `agent` owned by the administrators, with access for SYSTEM and them only, not inherited from above. A folder on
  the way that is a link (a junction a user could have made to send SYSTEM's writes elsewhere), owned by anyone but
  SYSTEM, the administrators or TrustedInstaller, or that lets anyone else change it, is refused. An `agent` folder
  found with anything in it not SYSTEM's and the administrators' only is emptied first. What the enrollment wrote is then given to the administrators
  (Windows gives a new file its creator for its owner with the built-in Administrator, or UAC off). The service
  checks the folder and every file in it before it trusts any, its log included (no link, owned by SYSTEM or the
  administrators, no access for anyone else); when the check fails, it says so in Windows' event log (source
  `wmanager`), not in its folder. Provisioning, which sets the security of everything else under
  `C:\ProgramData\wmanager` again each time it runs (its owner, and the folder's ACL inherited: `Set-WmFolderAcl`),
  leaves `agent` and the copy (`managed`, `managed.new`, `managed.old-*`) as the agent made them, when they are as it
  makes them (a folder of those names that isn't, which a user could have made, is set as the rest).
- **The program** put under Program Files is copied from the running program's file, opened at the start so that
  no one can change, rename or delete it meanwhile, and checked to be the very file the process runs (Windows
  compares the file behind the image and the one held, whatever their names: `NtAreMappedFilesTheSame`): a user's
  program can't put another in its place while the person types, or as the program starts (the exe is often run
  from a folder its user can write).
- **The service** `wmanager` runs `C:\Program Files\wmanager\wmanager-agent.exe service` as SYSTEM, started at each
  boot and restarted a minute after a failure, its own included (a TPM not ready at boot), three times a day. A
  service of that name that runs another program is refused, not taken over. Its log is `agent.log` in its folder
  (JSON lines, English), the 10 MB before it kept as `agent.log.1`. An enrollment whose service couldn't be
  installed installs it when run again. `uninstall` puts the running program aside under a name of its own, which
  Windows removes at the next restart, so an enrollment before it isn't undone.

The parts that don't depend on Windows are tested on Linux against a real test server (`agent/internal/...`); the
folder's security, the key and the log on the Windows runner; and the whole program, from the enrollment at the
console with the key in the TPM to the service taking a state and its removal, on the test machine
(`WMANAGER_VM=pro go test ./agent/internal/e2e/`, docs/testing.md).

