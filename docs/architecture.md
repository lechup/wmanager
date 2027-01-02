# Architecture of wmanager

> **Status: the architecture as built, kept current.** v1.0 to v1.3 are done, v1.4 (the networks) is being built,
> and v2's remote support and remote work are planned (marked so below). Each pull request checks whether this
> document needs a change ([Keeping this document current](#keeping-this-document-current)). The design of v1 as
> written before the work, with what it kept from the serverless version, its open questions and the projects looked
> at, is in [Design of v1](design-v1.md). The requirements are in [Requirements of v1](requirements.md); the releases
> and what each brings are in the [Implementation plan](implementation.md).

wmanager manages a company's Windows computers. It provisions them (debloat, privacy, accounts, packages, backup),
keeps them as the company's signed state says (groups, package lists, scripts, jobs and triggers, settings, Wi-Fi and
VPN, BitLocker), makes and removes the employees' accounts with signed jobs, runs single jobs and actions on them,
and reports what they have and what goes wrong. One server holds many companies.

One property holds throughout: **the server alone cannot make a computer run anything.** Every script, package list,
setting, secret value, wmanager version and single job that a computer acts on is signed by an administrator of that
company, or by a person the company's signed state gives that right. The signer, `wmanager-sign`, is a program on that
person's own computer, not the panel. A hacked server can read and withhold, but it can't make an enrolled computer
run code. A new computer is safe only when its installer is checked (see
[What a hacked server can and can't do](#what-a-hacked-server-can-and-cant-do)).

## Parts

```mermaid
flowchart LR
  subgraph admin["Administrator's or technician's computer"]
    browser["Browser: the panel<br/>password and second factor, or SSO"]
    sign["wmanager-sign<br/>shows what is signed"]
    key(["Security key<br/>or Windows Hello"])
  end
  subgraph host["Server host: Linux, Docker, the self-hosting kit"]
    caddy["Caddy<br/>HTTPS"]
    server["wmanager-server<br/>panel, APIs, statements,<br/>work, alerts, audit log"]
    db[("PostgreSQL")]
    loki[("Loki and Grafana")]
  end
  subgraph lan["Company network"]
    subgraph pc["Company computer: Windows"]
      agent["wmanager-agent<br/>service as SYSTEM,<br/>checks every signature"]
      tpm(["TPM: the computer's key"])
      payload["Payload: PowerShell<br/>and scheduled tasks"]
    end
    devices["Printers, NAS, phones"]
  end
  subgraph outside["Outside services, each optional"]
    idp["SSO provider<br/>OIDC or SAML"]
    smtp["SMTP"]
    receivers["Event receivers<br/>webhook, syslog, OTLP"]
    ownloki[("The company's own Loki")]
    apiclient["Programs with<br/>an API token"]
  end
  release["GitHub release<br/>signed with the release key"]

  browser -- "HTTPS" --> caddy
  browser -. "sign-in" .-> idp
  key -- "signs" --> sign
  sign -- "signed statements" --> caddy
  apiclient -- "the API" --> caddy
  caddy --> server
  server --> db
  server -- "logs, audit heads" --> loki
  server -- "logs" --> ownloki
  server -- "alerts, notices" --> smtp
  server -- "the company's events" --> receivers
  tpm -- "holds the computer's key" --> agent
  agent -- "HTTPS long poll,<br/>opened by the computer" --> caddy
  agent -- "runs what passed the checks" --> payload
  agent -- "discovery: ping, ARP,<br/>names, a few ports;<br/>watched: ping, ARP, SNMP" --> devices
  release -- "exe files and payload,<br/>fetched and checked" --> server
  release -- "wmanager-sign and<br/>the signed SHA256SUMS" --> sign
```

The administrator works in the panel, and signs in `wmanager-sign` with a security key or Windows Hello. The server
keeps everything and hands it out, but the agent acts only on what passes its checks against the company's admin
list and the rights in its signed state, so a hacked server can't make an enrolled computer run anything. The
computer opens every connection to the server itself: nothing listens on it. In a network the signed state names, a
computer of the state may be handed work (v1.4: a discovery of the network's devices), which it does only as its
verified state allows ([Networks](#networks)). The outside services are each a company's or the owner's choice; none
is needed to run wmanager.

| Part | What it is |
| --- | --- |
| `wmanager-server` | One Go program in a Docker image, with PostgreSQL, behind Caddy. It serves the panel (HTML rendered on the server, two small JavaScript files of its own and no build step), the agents' API, `wmanager-sign`'s API and the API of the companies' tokens, and does its own work in the background ([The server inside](#the-server-inside)). |
| `wmanager-agent` | One Go program for Windows. Started by hand it is the installer; after that it runs as the `wmanager` service as SYSTEM. It lives in `C:\Program Files\wmanager`, and its data stays in `C:\ProgramData\wmanager` (SYSTEM and Administrators only). |
| the payload | The PowerShell code (`Provision.ps1`, `lib\`, `lang\`, `Invoke-*.ps1`), run in Windows PowerShell 5.1 by the agent and by the scheduled tasks it registers (`wmanager-Update`, `-Retry`, `-Jobs`, `-Logon`, `-Startup`, `-Event-*`, `-Notify`), released as a ZIP of its own. It acts only on the agent's verified copy: without the agent it does nothing. |
| `wmanager-sign` | One Go program for the computer of an administrator or of a person with rights, on Linux and Windows. It shows what is to be signed and signs it with that person's security key or Windows Hello. |
| the self-hosting kit | `examples/selfhosted/`: Caddy, the server's image built from the release's second ZIP, PostgreSQL, Loki and Grafana with the dashboard and alerts, and backups, kept 30 days by default ([wmanager-server](server.md#running-it)). |
| remote support (v2, planned) | Our fork of RustDesk (Rust): a part on the computer, set up by the agent, and the technician's viewer, which asks `wmanager-sign` to sign each session ([Remote support](#remote-support)). Employees use the same viewer for [remote work](#remote-work). |

All of them come from the same release. All but the fork of RustDesk come from this repository; the fork lives in a
repository of its own, [lechup/wmanager-remote](https://github.com/lechup/wmanager-remote), its commit to be pinned
in the release build ([v2](v2.md)).

### A change, from the panel to the computer

```mermaid
sequenceDiagram
  actor A as Administrator
  participant P as Panel
  participant S as wmanager-server
  participant W as wmanager-sign
  participant K as Security key
  participant G as wmanager-agent
  A->>P: edits a group, a script or a job
  P->>S: a draft
  W->>S: fetches the draft and the last states
  W->>A: shows the statement and what it changes
  A->>K: touch and PIN
  K-->>W: the signature
  W->>S: the statement with its signature
  G->>S: long poll
  S-->>G: the statement with its signature
  G->>G: the six checks, against the admin list<br/>and the rights in the state
  G->>G: acts on it, or refuses it
  G->>S: output and logs
```

The panel only prepares a draft. What is signed is what `wmanager-sign` shows, and what the computer acts on is what
it has checked itself. The server stands between them, so it can delay or withhold a statement, but it can't change
one without breaking its signature.

### A computer's poll

Everything reaches a computer through one long poll it opens itself (`GET /api/agent/v1/poll`, each request signed
with the computer's key), and everything it gives goes back by its own requests:

```mermaid
sequenceDiagram
  participant G as wmanager-agent
  participant S as wmanager-server
  participant P as The payload
  G->>S: poll: the serial it holds, the level it takes, the networks it is in, work it takes
  S-->>G: news at once or within 50 seconds
  Note over S,G: admin lists, a newer state, jobs and stops,<br/>a lost or found mark, actions, the networks' work
  Note over S,G: BitLocker's keys the server holds,<br/>whether it lacks the state the computer holds
  G->>G: checks each against its chain and its verified state
  G->>S: the state it holds, when the server lacks it
  G->>S: fetches the state's files, its scripts' secrets, a release's files
  G->>P: writes the verified state, runs jobs and actions
  P-->>G: output, logs
  G->>S: the runs' output, logs, inventory, security events
  G->>S: WireGuard keys, the sealing key and BitLocker's recovery keys, a mark's steps, the work's result
```

What the server answers is unchecked until the agent checks it ([Signed statements](#signed-statements)); what the
computer gives needs no signature of a person: the computer only tells, and the server keeps it as the computer's
word ([Inventory](#inventory)). The protocol is in [The agent](agent.md).

## The code

The repository holds every part but the fork of RustDesk: three Go programs, the code they share, and the payload.

```mermaid
flowchart TB
  server["server/: wmanager-server"]
  agent["agent/: wmanager-agent"]
  sign["sign/: wmanager-sign"]
  proto["internal/agentproto<br/>what the agent and the server agree on"]
  verify["verify/<br/>statements and their signatures"]
  shared["internal/: certtag, serveraddr,<br/>show, pkglist, scriptlines, tpmkey"]
  library["library/<br/>the scripts of actions and jobs"]
  payload["The payload: *.ps1, lib/, lang/"]
  server --> library
  sign --> library
  library --> verify
  server --> proto
  agent --> proto
  sign --> proto
  proto --> verify
  server --> verify
  agent --> verify
  sign --> verify
  verify -- "serveraddr" --> shared
  server --> shared
  agent --> shared
  sign --> shared
  agent -- "runs" --> payload
```

`verify` imports nothing of the repository's but `internal/serveraddr` (a state's `server` is written as it writes a
server's address), so the server, the agent and `wmanager-sign` read a statement the same way;
`internal/agentproto` imports only `verify` and `serveraddr`; `internal/seal` only `agentproto`.

| Where | What |
| --- | --- |
| `verify/` | the statements (`admins`, `state`, `job`, `stop`, `session`, `lost`, `found`), their FIDO2 signatures, the admin chain, the rights, the job values, the networks of a state; `verify/softkey` a software key for tests |
| `internal/agentproto` | the agents' protocol: the computer's id, the token's hash, what its key signs (requests, WireGuard keys, the sealing key and a sealed secret, v1.5), the installer's tag, the poll's parameters, the adapters and the inventory's limit, BitLocker's keys, each computer's own BIOS password, security events, the networks' work, a discovery's result, a monitoring's checks and their SNMP reads, SNMP's credentials in a secret, the statistics' days and their limits (v1.5) |
| `internal/seal` | a secret sealed to a computer's sealing key and opened there (v1.5): the sealing key checked against the computer's id, AES-256-GCM with its key wrapped by RSA-OAEP, the sealer's signature |
| `internal/certtag` | the tag of the installer exe (the server's address, the token, the admin chain), outside its signature |
| `internal/show` | text shown so that what is shown is what is signed (`<U+202E>` and the like visible) |
| `internal/serveraddr`, `pkglist`, `scriptlines`, `tpmkey` | a server's address in one form; a package list and a group script's comment lines read as the payload reads them, for the panel to show; the computer's key in the TPM, and its sealing key (v1.5) |
| `server/cmd/wmanager-server` | the program: settings, the database's migrations, the HTTP server and the work in the background |
| `server/internal/store` | PostgreSQL: the pool, the migrations built in (`migrations/`), transactions that tell row-level security who asks |
| `server/internal/web` | the panel: Go templates, ten languages (`lang/`), static files, every page's handler |
| `server/internal/agentapi`, `signapi`, `apiv1` | the three APIs: of the agents (`/api/agent/v1/`), of `wmanager-sign` (`/api/sign/v1/`), of the companies' tokens (`/api/v1/`) |
| `server/internal/accounts`, `auth`, `sso`, `apitokens` | accounts, companies and memberships; the sign-in (password and second factor, sessions, limits); SSO with OIDC and SAML; API tokens |
| `server/internal/chains`, `statements`, `computers` | the admin chains and signing keys; the drafts, signed states, jobs, stops, marks, files and secrets' values; enrollment tokens and the computers' keys, and their sealing keys (v1.5) |
| `server/internal/inventory`, `events`, `networks`, `work`, `oui`, `activity` | the computers' reports (inventory, security events, the statistics' days of v1.5, kept 90 days, read for the panel's pages with their audit entries, the units' and sites' sums of days of at least 5 people kept past them with no names); the networks they are in, their devices and watched devices (their SNMP secrets and reads), their links' measurements and public addresses; the networks' work; what reached the server each minute and the outages judged by it (`reach`); the makers of MAC address prefixes |
| `server/internal/alerts`, `mail`, `notices`, `notify` | the alerts and their e-mail; notices to administrators; waking the agents' polls |
| `server/internal/audit`, `lokihead`, `feed`, `receivers`, `loki` | the audit log and its heads off the database; the company's events and their receivers; the computers' logs passed to Loki |
| `server/internal/retention`, `billing`, `compliance`, `records`, `releases` | retention and the removal of companies; billing; the compliance report; hardware records, employees and sites; the releases kept for the computers |
| `server/internal/config`, `safehttp`, `fonts`, `zipaes` | settings from the environment and files; an HTTP client for addresses an administrator gives; the PDFs' font; the recovery keys' and BIOS passwords' encrypted ZIP |
| `agent/cmd/wmanager-agent` | the program: the installer (`enroll`), the service, and the local commands (`status`, `verify` for the payload, `provision`, `bitlocker-keys`, `bios-password` (`new`, `taken`, `held`, `problem`), `isolation status`, `isolation off`, `update-check`, `uninstall`; `seal` and `open` for scripts, v1.5) |
| `agent/internal/agent`, `client`, `enroll`, `console` | what the agent does with its server (statements, jobs, actions, updates, work, the reports it gives: logs, inventory, events, the statistics' days of v1.5); its side of the API; enrollment at the computer and its console |
| `agent/internal/winagent`, `discover` | the Windows side (its folder, the TPM key, the service, DPAPI, jobs in a user's session, BitLocker, events, isolation, a lost computer, updates, the statistics' helper and its sessions, their notice at the sign-in or in a window of its own, and the sources besides, the event log's and the audit policy's functions, SRUM's database read through `esent.dll`, v1.5; the second factor's pipe and the accounts read as Windows reads them, 45b); a network's discovery, its watched devices' checks and its link's measurement |
| `agent/internal/snmp` | reading a watched device over SNMP (v2c, v3; `gosnmp`): only its fixed objects, never a write; tested against net-snmp in a container (`tests/snmp`) |
| `agent/internal/firmware` | the makers' BIOS catalogs read (Dell's, Lenovo's with its rules, HP's): the newest BIOS listed for the computer and whether it is newer; who signs each maker's BIOS files and how they are unpacked; nothing of Windows in it (v1.4, parts 33a, 33d-1) |
| `agent/internal/secondfactor` | the second factor at the sign-in, the agent's side (v1.5, part 45b): the provider's request read strictly, who asks, the account a name means on this computer, the decision (covered, another account's program, the code), TOTP and each step taken once, kept on disk; nothing of Windows in it |
| `agent/internal/cpdll` | `wmanager-cp.dll`, the second factor's Credential Provider (v1.5, part 45b; its C++ source and build in `src/`, mingw-w64), embedded in a release's agent (the tag `cpdll`) |
| `agent/internal/activity` | the statistics' day sums (v1.5, part 44a-1): the helper's sample's shape and limits, the active time per hour, program and browser's page title, the page titles' rules (Edge's suffix by its texts in each language, `tools/edgetitles`), the days kept on the computer; the service's side of the helpers (which sessions get one, their restarts, the time not gathered); the sources besides (44b): the periods gathering was on, an event's XML read, the programs started (4688) and the prints (307) and whose they are, the computer's power (sleeps, the battery report's stretches and batteries), SRUM's network per program (its paths, a read again counting the new rows only), the sources' state kept; nothing of Windows in it |
| `agent/internal/e2e` | the full test on a Windows test machine ([Testing](testing.md)) |
| `sign/cmd/wmanager-sign`, `sign/internal/*` | the program; its commands, its side of the API, its keys (libfido2, Windows WebAuthn), what it keeps, the differences it shows |
| the payload: `Provision.ps1`, `Update-Packages.ps1`, `Invoke-*.ps1`, `Notify-User.ps1`, `Show-RestartNotice.ps1`, `Restore-Backup.ps1`, `lib/`, `lang/` | provisioning, the scheduled tasks' scripts, the notices to the user, restoring a backup, the library of functions, the computer's ten languages |
| `library/` | the library's scripts for the computers (`actions/`, `once/`), as a Go package the server and `wmanager-sign` read (the job values' rules through `verify`) |
| `server/servertest`, `trials/` | a test server for the agent's and `wmanager-sign`'s tests; the trials' program (`trials/cmd/wmtrial`) |
| `tools/` | the release: `build-release.sh`, `build-cp.sh` (the second factor's provider, v1.5), `sign-release.sh`, `checkrelease`, `release-image`, `release-tag-signers`, `oui` (the IEEE's lists), `edgetitles` (Edge's titles' texts) |
| `tests/` | Pester tests of the payload, CI's checks (`tests/ci`), the test VMs (`tests/vm`), trials |
| `examples/` | the self-hosting kit (`selfhosted/`), Grafana's dashboard and alerts, a sample package list |

## Several companies on one server

One server holds many companies, and each is kept apart:

- **What is the company's own:** its administrators and admin list (so its fingerprint), computers, groups, files,
  settings, secrets, single jobs, installers and audit log. Every row of a company's data names that company, and
  every query of the panel and the API is limited to the companies of the signed-in account; the accounts, the
  releases, the owner's SSO and the server's own audit chain are the server's.
- **The computers stay apart too.** A computer enrolled for a company accepts only statements signed by that
  company's admin list. A statement names its company by the company's id (from its first admin list), so one signed for another company
  is refused, even when the same person, with the same key, administers both.
- **Logs:** each company's lines go to its own Loki tenant, or to the company's own Loki.
- **People:** one account may belong to several companies, with a role in each. The panel shows the companies it
  belongs to and switches between them. In `wmanager-sign`, one key may be on the admin lists of several companies.
- **The server's owner** makes companies and accounts. Like anyone's, the owner's changes reach a company's
  computers only when a key on that company's admin list signs them.

## Who can make a computer run something

### Keys

| Key | Where it is | What it signs | Who checks it |
| --- | --- | --- | --- |
| A company administrator's signing key | a FIDO2 security key (e.g. YubiKey) or Windows Hello, tied to that device (no passkey synced between devices), used only by `wmanager-sign` | the company's admin lists, its states, its single jobs and (v2) its remote sessions | the agent, before acting |
| The signing key of a person who is not an administrator | the same kind of key, used the same way | the single jobs and (v2) remote sessions of the computers in that person's units, and the `stop` of that person's own jobs | the agent, against the person's rights in the signed state |
| A person's remote work key (v2, planned) | a FIDO2 security key or Windows Hello on the device the person works from (a touch and a PIN or biometrics, never a synced passkey), used by the viewer of remote support under the relying party id `wmanager-remote.invalid`. A key is a signing key or a remote work key, never both | the opening of each remote work session on the computers given to that person | the agent, against the key the signed state gives the person |
| A viewer's key (v2, planned) | made by the viewer on the device a person works from, in its TPM where there is one | with a TOTP code, the opening of each remote work session, so a code counts only from that viewer | the agent, against the viewer the signed state gives the person |
| The release key | with the maintainer, off the server | each release's `SHA256SUMS` (every file, including the Linux `wmanager-sign`), and the Windows exe files (Authenticode) | Windows, the agent (the payload and its own updates), `wmanager-sign` (its own updates, and a version before it signs it) |
| A computer's key | made on the computer at enrollment, in its TPM (a computer without one isn't enrolled); the computer's id is the SHA-256 of its public key | the computer's sign-in to the server, its WireGuard tunnels' public keys (v1.1), and (v2) the key it makes for a remote session; each with a fixed prefix of its own, so a signature made for one use can't pass for the other | the server; for a remote session, the viewer, against the computer's id in its verified state |
| A computer's sealing key (v1.5) | made by the agent in the computer's TPM, RSA-2048, decryption alone, SYSTEM's alone; its public part signed by the computer's key | nothing: secrets sealed to it (AES-256-GCM, its key wrapped by RSA-OAEP) are opened only by it, each signed by the sealing computer's key | whoever seals checks its signature against the computer's id in the state it verified; the receiver checks the sealer's ([The sealing keys](agent.md#the-sealing-keys)) |
| The server's TLS certificate | Caddy (Let's Encrypt) | the connection | the agent and the browser |

The release certificate that the agent accepts is named in the company's signed state. So if the release key has to
change (lost or leaked), the administrators move their computers to the new one with a signed state. The installer
brings the current certificate with it.

### The admin list of a company

Every company has an **admin list**: its administrators and the public keys of their signing keys, with a sequence
number.

- **The first version is made by the first administrator in `wmanager-sign`.** It holds that administrator's key and
  is signed by it. Its SHA-256 is the company's id. The first 128 bits of it are the company's **fingerprint**, shown
  as 32 characters, e.g. `7F3A-91C2-04BD-E85F-2C6B-90AE-5D17-3B48`. Write it down when the company is made. The panel shows it too, but a
  hacked server could lie in the panel as well.
- **Each later version must have the next sequence number, name the hash of the version before, and be signed by a
  key from it.** That covers adding an administrator, adding a second key, and removing a lost or leaked one.
- **A computer always checks the whole chain**, from the first version, against the fingerprint, so a fingerprint is
  never just claimed. The installer brings the whole chain (see [Enrolling a computer](#enrolling-a-computer)).
- **Every administrator should have two signing keys** (two security keys, or one and Windows Hello), or the company
  should have two administrators. If every key is lost, no computer accepts anything new any more. The way back is the
  same as for a leaked key: a person runs a new installer at each computer.
- **A leaked key:** sign an admin list without it at once. If the server may be hacked too, the computers may never
  get that list (the server can withhold it), so enroll them again.

### Signed statements

Everything a computer acts on reaches it as a **statement**: the exact bytes of a JSON document, plus a signature over
its SHA-256. The agent hashes the bytes it gets, so nothing needs to be put into a canonical form.

Every statement has a format version, its type and the time it was signed, all set by `wmanager-sign`. Every
statement but the first admin list also names the company's id. The first admin list can't hold its own hash, so it
holds a random 128-bit value instead, which makes each company's id unique.

| Statement | Contents (in short) |
| --- | --- |
| `admins` | sequence number, hash of the previous version, administrators with their keys' public keys and algorithms |
| `state` | serial number, the server's address, the release certificate, the admin list it is signed under, the computers (id, name, groups), the default groups (`default`, `default_new`), the settings, the people who are not administrators (their keys, units and rights), every file with its SHA-256 (package lists, the groups' scripts, jobs and triggers), the wmanager version (and per group) with the hashes of its files, a salted SHA-256 of each secret's value, as JSON ([The company's state](state.md)) |
| `job` | a random 128-bit id, the ids of the computers it targets, the script's SHA-256, run as SYSTEM or the user, the secrets it may use, a time to start after, an expiry (at most 7 days after signing), a time limit |
| `stop` | the id of a job, and the computers to stop it on: it stops the job when it runs, and refuses it when it arrives later |
| `session` (v2, planned: defined in `verify`, signed and checked by no program yet) | a random 128-bit id, the computer, the person, the public key the viewer made for this session, what the session may do (screen, keyboard, files, privacy mode), a time by which it must open (a few minutes after signing), and the longest it may last |
| `lost`, `found` | v1.2, requirement 30: one computer, the admin list it is signed under, and for `lost` lock or wipe and a message for BitLocker's recovery screen; no expiry; an administrator's only, the newest by its signing time standing ([v1.2](v1.2.md#30-a-lost-computer)) |

Their JSON form is in [Statements](statements.md).

`wmanager-sign` makes the serial numbers and job ids, not the server. A new state's serial is one more than the
highest it knows of: the newest state it has verified, and the newest it has signed itself, which it keeps and shows
the next one against even when the server doesn't show it. So a server restored from an older backup, or one that
hides a state signed here, doesn't make the computers refuse the next one, nor have it undo the hidden one unseen.
The computers report the serial they have, through the server; when that is higher than any state `wmanager-sign`
knows, it signs no state, since it can't show what changes from what the computers have (the administrator who
signed that state gives it to the server again). The next state is also shown against every other state some
computers may have: one signed by a key removed since (the computers that took it before the newer admin list
have it), and one signed here that the server never got or refused, next to another administrator's with its
serial. A secret's value the server lacks is typed again.

`wmanager-sign` signs only when its clock is within 10 minutes of the server's. A hacked server can use that only to
stop signing, and a wrong clock on the administrator's computer can't stamp a statement far in the future.

**Signatures** are FIDO2 assertions (the format behind passkeys, ES256, EdDSA or RS256). The key signs its
*authenticator data* followed by the SHA-256 of a client data JSON. `wmanager-sign` builds that JSON itself, with
the statement's hash as the challenge. With a security key on Linux only that hash reaches the key.

The agent accepts a statement only when all of this holds:

1. its format version and type are known, and it has exactly the fields of that type (an unknown field is refused);
2. its company is the computer's company (the id), so a statement signed for another company of the same
   administrator is refused;
3. the client data has the type `webauthn.get`, exactly the origin `wmanager-sign:v1`, no `crossOrigin: true`, and
   the hash of the statement as its challenge;
4. the authenticator data has the hash of the relying party id `wmanager-sign.invalid`, with *user present* and
   *user verified* set (a touch, and a PIN or biometrics), and *backup eligible* not set (a synced passkey is
   refused);
5. the signature is valid, with the algorithm the admin list names for that key, for a key in the company's current
   admin list. A `job`, a `stop` or a `session` may also be signed by the key of a person whom the state gives that
   right for every computer it targets (see [People and their rights](#people-and-their-rights));
6. it fits what the computer already has: a chain of admin lists starts with the one the computer holds, byte for
   byte (an older chain or a fork could bring back a removed key), and each new list has the next sequence number
   and the previous hash; a state
   has a higher serial than the last one; for a job, see [Single jobs](#single-jobs); a session opens once, before
   the time it names; a `stop` signed by a person who is not an administrator is for a job that person signed.

Signing keys are separate from the keys used to sign in to the panel. A browser always puts the page's own
`https://` address in the origin, so no web page, including one served by a hacked server, can make a signature with
the origin `wmanager-sign:v1`. That holds even when the administrator touches the key thinking it is a sign-in. The
relying party id `wmanager-sign.invalid` is a second barrier: no website can claim it.

`wmanager-sign` registers a signing key only when it is tied to its device (*backup eligible* not set), over USB, NFC
or built into the computer. Windows' dialog may offer a phone or another passkey manager. Those keys are synced, and
they are refused.

The *backup eligible* flag is what the key itself reports. A passkey manager or a software authenticator that lies
about it would pass, unless registration also checks the key's attestation against a list of allowed models (see [Open
questions](design-v1.md#open-questions)). An administrator who registers such a key weakens only their own companies.

A new key reaches the administrator through the server, so a hacked server could put a key of its own in its place.
So the new key's owner's `wmanager-sign` shows the key's fingerprint when the key is registered, and the
administrator's `wmanager-sign` asks for all of it to be typed before it signs an admin list or a state that adds the
key. The fingerprint is the first 128 bits of the SHA-256 of the public key, 32 characters like the company's: a
shorter one could be matched by a key the server makes for it. The two compare it in person or by phone.

### wmanager-sign

The panel is for viewing and preparing. Changes are made there and wait as unsigned statements. `wmanager-sign`
signs them:

```
$ wmanager-sign
acme (7F3A-91C2-04BD-E85F-2C6B-90AE-5D17-3B48)  2 waiting
 1) state 42: groups/office/choco-reqs.txt  +1 line, groups/office/jobs/daily/backup.ps1  new (38 lines)
 2) job: OFFICE-03, OFFICE-07  "restart-spooler.ps1" (12 lines) as SYSTEM, expires 27.11. 18:00
Show and sign (1-2), quit (q)?
```

- **It is a program from the signed release**, downloaded from GitHub (not from the server).
  - The release certificate's SHA-256 is compiled into it, and is to be published outside the releases too (in the
    README and `docs/releases.md`, with the first release signed for good), so the first download can be checked by
    hand with a command given there.
  - After that it checks its own updates against the release's signed `SHA256SUMS`, taken only under the tag it
    names, and takes no release older than the newest installed (only with `update -older`).
  - A new release key reaches it in a release signed with the old key, which names the next one
    ([A new release key](releases.md#a-new-release-key)).
- **It shows everything before it signs:** there is no signing without showing. A state is shown as the differences
  from the last state it has verified itself. A job is shown with the script in full, the computers, the user it runs
  as, the secrets and the expiry. Names of computers and the members of groups come from the last verified state, not
  from the server's list.
- **What it shows is what is signed.** Every control character, bidirectional override and non-ASCII character in
  everything it shows is shown visibly (e.g. `<U+202E>`): scripts, computer and group names, settings, package lines,
  secret names and the names of added files. So text can't be hidden or reordered on the screen. File paths are
  limited to letters, digits, `-`, `_`, `.` and `/`.
- **Files that aren't text** (installers, drivers) are added with `wmanager-sign add-file` from the administrator's
  own disk. It hashes the file it read and sends it to the server. Such a file uploaded in the panel can't be signed.
- **Secrets are typed in `wmanager-sign`**, not in the panel. It makes a random 128-bit salt for the value and puts
  the SHA-256 of the company's id, the secret's name, the salt and the value into the next state. It sends the value
  and the salt to the server (see [The company's state](#the-companys-state)).
- **New computers are added by their id.** The installer shows the computer's fingerprint at the end: the first
  128 bits of its id, in 8 groups of 4 as a key's fingerprint is shown. `wmanager-sign` asks for it when the computer
  is added to the state and compares it with the draft's id. So the server can't swap two waiting computers, nor
  name a key of its own in a computer's place: an id that merely starts alike (8 characters are 32 bits, which a
  server can match by trying keys) isn't taken. Listings show the id's first 8 characters only.
- **The company chain:** it keeps each company's fingerprint and the whole chain it has verified, and refuses a
  chain that doesn't start with it: a server showing an older chain, with a key removed since, can't make the next
  list it signs keep that key. It also refuses a serial far above the highest it knows, which a server's report
  could inflate. It makes the first admin list of a new company, adds and removes administrators and keys,
  and prints the fingerprint. It also checks an installer file (`wmanager-sign check-installer <file>`): the release
  signature and the chain in its tag.
- **Keys:** on Linux, a FIDO2 security key over USB or NFC (libfido2). On Windows, Windows Hello or a security key,
  through Windows' own WebAuthn API, which takes any relying party id and the client data from a desktop program
  (tried with Windows Hello, [Trial 1](trials.md#trial-1-fido2-signatures-from-go)). macOS comes later.
- **Rights are shown as they change.** For a state, it shows how each person's rights change, also through a computer
  moved into or out of a group, so a change of groups can't widen someone's rights unseen.
- **Remote sessions** (v2, planned): the viewer of [remote support](#remote-support) asks `wmanager-sign` to sign each
  session. It shows the computer, the person, what the session may do and how long, and signs it like any statement.
- **The audit log:** it remembers the newest head of the company's audit log it has seen, and warns when the history
  the server shows no longer leads to it (see [The server inside](#the-server-inside)). With v1.3 it also remembers
  the heads it saw within the log's signed period, each with its own time, and calls a cut of the log's start broken
  when the period doesn't allow it ([wmanager-sign](sign.md#the-audit-log)).
- **`wmanager-sign` offers no signing from a phone.** This is the price of the property above.

### People and their rights

Requirement 24. A company's administrators can do everything in it. Anyone else gets rights to **units**: groups
(e.g. a site or a department) and single computers (e.g. one laptop).

| Right | What it allows in the person's units | Checked by |
| --- | --- | --- |
| seeing the data | the inventory, reports, logs and the output of jobs, in the panel | the server |
| actions approved in advance | starting them from the panel | the server; the computer still checks the action's own limits |
| statistics (v1.5) | the days people spent on those computers: their statistics of use in the panel (a person's, and its export, a computer's, a unit's or site's sums with no names, those whose every computer is theirs), each person shown, exported or summed in the audit log; an employee invited by an administrator sees their own, bound to their account (one the panel has, one of a passkey alone made at the invitation, never a member, or in a company with an SSO connection of its own one of SSO's made by signing in through it) ([Statistics of the computers' use](server.md#statistics-of-the-computers-use)) | the server |
| remote session (v2, planned) | view, control, files or privacy mode, as given; each session signed in `wmanager-sign` with the person's own key. Control lets the person do what the signed-in user can and answer a UAC prompt, so it can be full control of the computer | the computer |
| remote work (v2, planned) | working on the computers given, in the person's own Windows account without administrator rights, behind a black screen; a second factor the computer checks before every connection (see [Remote work](#remote-work)) | the computer |
| single jobs | scripts, signed with the person's own key, with only the secrets the state grants that person; that is as much as full control of those computers, including the secrets kept on them | the computer |

- **Only an administrator gives rights**, and a person can't pass them on. Rights that the computer checks are part
  of the signed state: each person with the public keys of their signing keys (and, for remote work, of their remote
  work keys or viewers), their units, their rights and the secrets their jobs may use, given in `wmanager-sign` like any change of the state. Rights that only the server
  checks are set in the panel.
- **The agent's check:** a `job` or `session` signed by a person's key is accepted only when the person has that right
  and every computer it targets is in their units, with the groups taken from the verified state. A person's job
  may use only the secrets the state grants that person, but it runs as SYSTEM, so it can read the secrets kept on
  those computers too. A person's `stop` is accepted only for a job that person
  signed; an administrator stops any. A person's key signs nothing else: no state and no admin list.
- **Groups are resolved on the computer.** A server that moves a computer into a person's group in the panel widens
  nothing: the computer goes by the groups in its signed state. A computer the state doesn't list is in no one's
  units, whatever `default_new` holds: it may be one enrolled with a leaked token, and a person's job would bring it
  their secrets (an administrator's job may still name it).
- **Taking rights away** is a new state. A hacked server can withhold it, as it can an admin list that removes a key.
- **The rights only the server checks follow the groups**: given by a group's name (a person's units in the panel, an
  API token's, an SSO rule's), they move with a rename made in the next state's editor and go with a removal made
  there, once the state signed from it is kept, so a name used again later gets none of them; a name no state has
  (yet, or any more) keeps them, given ahead
  ([People's rights in the panel](server.md#peoples-rights-in-the-panel)).

### What a hacked server can and can't do

Someone in control of the server (or of Caddy, or of the database) **can**:

- read everything the server holds: computers, groups, scripts, output, logs, **the secrets' values**, BitLocker's
  recovery keys (v1.2: with the computer in hand, a key opens its disk; see
  [v1.2](v1.2.md#what-a-hacked-server-can-do-with-v12)) and each computer's own BIOS password (v1.4, kept with its
  record once its agent sends it; see [v1.4](v1.4.md#what-a-hacked-server-can-do-with-v14));
- stop sending admin lists, states, jobs or updates, or delay them. That includes an admin list that removes a leaked
  key;
- show a false picture in the panel (wrong names, statuses or output; v1.5, the company's notice on an employee's
  own page too, the computers showing the signed one);
- stop a single job before it starts;
- start an [action approved in advance](#actions-approved-in-advance) at a bad time (e.g. restart every computer),
  within its limits;
- withhold or delay a lost computer's mark, ignore its cut-off, or delete its recovery keys (v1.2, see the same
  list);
- delete what it keeps before its period, as it always could; with v1.3, also a company's lines in the kit's Loki,
  which takes deletions but in the audit heads' tenant, an audit log's entries older than 730 days, which
  `wmanager-sign` calls broken when its signed period doesn't allow the cut, and a whole company with its audit log,
  once it is closed 168 hours by the database's clock (the heads off the host keep what was) (see
  [v1.3](v1.3.md#what-a-hacked-server-can-do-with-v13));
- choose which computer of the state in a signed network does its work, and, changing computers, ask for discoveries
  and checks more often than one computer's limits (a discovery once in 10 minutes, a network's watched devices once
  a minute), and have devices at any host's address of a signed network pinged, its link measured (toward its own
  address or `1.1.1.1` only); have one of a network's SNMP secrets
  sent to any device of it, by the device's MAC address (a v2c community is then read by that device); read what the
  discoveries find (a company network's devices, their names and ports) and the networks without a site (employees'
  homes among them); read the watched devices' checks and what SNMP gives; show false devices and checks (v1.4,
  [v1.4](v1.4.md#what-a-hacked-server-can-do-with-v14));
- enroll a computer of its own with a valid token (it gets what a new computer gets);
- fool a **new** computer, unless its enrollment is checked as [Enrolling a computer](#enrolling-a-computer)
  describes. It can serve an installer of its own or a false chain, or hand it an older signed state.

It **can't**, on an enrolled computer:

- run a script, or change a group's content, a package list, a setting, a secret's value or the wmanager version;
- make anyone sign something other than what `wmanager-sign` shows;
- add an administrator or a key to a company, or give a person rights or widen them;
- run a single job twice, after its expiry, or on a computer it doesn't target;
- stop a job that is running, or make a computer go back to an older agent or state;
- (v2) open a [remote session](#remote-support) or a [remote work](#remote-work) session, or see or take part in one,
  while the viewer, and for remote work the device it runs on, are sound (see below);
- move the computers to another server (the address is part of the signed state);
- make a computer look into a network the state doesn't list (an employee's home among them), or scan more than the
  fixed ports or faster than the fixed rate (v1.4);
- make a computer gather the statistics of its use unannounced (v1.5): gathering is turned on in the signed state,
  from a start at least 14 days after its announced day, and each computer gathers only 14 days after it showed its
  notice of that day (an employee's sign-in past it, or, where the sign-in can't show it, an employee's OK of its
  window), a state hidden from an administrator (below) or a computer enrolled later too ([The notice and the computer's 14 days](agent.md#the-notice-and-the-computers-14-days));
- put a WireGuard key of its own on the company's VPN server in a computer's place (decided 2026-12-03): each
  computer signs its tunnels' public keys with its own key and the time, again at least once in 20 hours, the server
  only passes them on, and `wmanager-sign wireguard` prints for the VPN server only those whose signature checks with
  the key of a computer of the signed state (its id is that key's hash) and is no older than 7 days, with its address
  from the group's copy as signed ([WireGuard keys](sign.md#wireguard-keys); what it still can, below). The panel
  shows them too, as the server says them;
- have a secret sealed to a key of its own in a computer's place (v1.5): each computer signs its sealing key with its
  own key and the time, and a computer seals only to a key whose signature checks with the key of the computer of
  its verified state it seals to, no older than 7 days ([The sealing keys](agent.md#the-sealing-keys)).

What remains:

- **A compromised computer of an administrator, or of a person with rights.** Malware there can change what
  `wmanager-sign` signs. It can also
  ask the key for a signature itself, through Windows' WebAuthn API or libfido2 (where the PIN passes through the
  computer). It still needs a touch. Keep that computer clean.
- **Another administrator's newest state, hidden.** A server that hides from one administrator a state another one
  signed, and lies about the serial the computers report, can have them sign the next state against an older one:
  what the hidden state changed, the next undoes, unseen. Administrators who sign for the same company should know
  of each other's changes.
- **A leaked key together with a hacked server** is a takeover, because the server can withhold the list that removes
  the key. A leaked key of a person who is not an administrator, with a hacked server, is a takeover of that person's
  units, for the same reason: the server can withhold the state that takes the rights away.
- **A faulty viewer of remote support** (v2). The viewer holds the key the `session` statement names, and in remote
  work the person's codes, Windows password and touches pass through it. If a link from a hacked panel exploits a
  fault in it, it can hand those to the server, which then drives a session the technician or the person allowed.
  So the link carries only a computer's id, and the viewer stays small and up to date.
- **A compromised device a person works from** (v2) can watch and drive that person's remote work sessions, as
  malware can drive any session of its user. It gets no other account and no rights beyond the person's.
- **An administrator's password known to someone in remote work** (v2). Elevation and "Run as" are off and any other
  sign-in ends the session, but such a person may still find another way to use the password, e.g. over the
  network. Keep administrators' passwords to administrators.
- **A computer of the state with malware running as SYSTEM** (v1.4) can say it is in a signed network and report
  false devices there. A subnet and a router's MAC address can be copied elsewhere (a home router set to the
  office's), so a network's match tells where a computer is, not proves it.
- **A computer restored from a snapshot** forgets the jobs it ran after the snapshot. It may run one again that hasn't
  expired.
- **A computer's WireGuard key of before, given again.** A key's signature says only that the computer had that key
  when it signed it. After a new key (a tunnel renamed, the computer's key folder lost), a hacked server can keep
  giving `wmanager-sign` the old one, signed within the last 7 days, in place of the new one; a key older than that
  isn't printed. It can also hide a newer state from `wmanager-sign`, which then takes the computers, groups and
  addresses of the older one it checked: each section it prints names that state's serial and when it was signed.
  Compare them with what you signed last, and add a key on the VPN server soon after you take it.
- **A computer's sealing key of before, or a lost computer's** (v1.5). As with a WireGuard key, a hacked server can
  pass on a computer's sealing key of before, signed within the last 7 days, in place of a new one: what is sealed to
  it then can't be opened, and nothing leaks. Leaving out a computer marked lost is the server's doing alone: a
  hacked server can pass on a lost computer's key, and what is sealed to it is opened there by SYSTEM on that
  computer, in its own TPM, for whoever runs as SYSTEM on it (its disk is BitLocker's, opened by the TPM at its start).

## Enrolling a computer

1. **The installer is made in the panel.** An administrator picks the company, how long it is valid (7 days by
   default) and how many computers may use it. The server takes the release's `wmanager-agent.exe` and adds a **tag**:
   the server's address, the enrollment token and the company's whole admin chain.
   - The tag is a certificate of its own, added to the signature's set of certificates, which the signature doesn't
     cover. This is the "superfluous certificate" way of Omaha's `certificate_tag`, which Google uses for Chrome's
     installers. The older way of appending the data after the signature fails when Windows' stricter check of the
     signature padding is on (`EnableCertPaddingCheck`).
   - Anyone can tag a file, so the agent reads the tag strictly. It trusts nothing in it that it can't check (the
     chain against the fingerprint typed in).
   - Each tagged file has its own hash, so SmartScreen judges it only by the certificate. How Windows and SmartScreen
     treat it is checked in trial 2 of the [Implementation plan](implementation.md#stage-0-trials).
2. **Check that the installer is genuine.** A hacked server could serve an installer of its own, and a false program
   shows whatever fingerprint it likes. So the exe must come with one of these:
   - Windows shows the name on a publicly trusted release certificate (see [Open
     questions](design-v1.md#open-questions)). It is the maintainer's or their company's legal name, given in
     `docs/releases.md`. Compare it carefully: a company with a similar name could get a certificate of its own.
   - It was checked with `wmanager-sign check-installer` on the administrator's computer before it went on the USB
     drive.
   - It is the untagged exe, downloaded from GitHub.

   With a self-signed release certificate, only the last two help.
3. **A person at the computer runs it** (it asks for administrator rights). In the computer's language it shows the
   company and the server. Then it asks the person to type the fingerprint written down when the company was made,
   and checks the chain against it. Then it asks for the computer name.
4. **It enrolls the computer.** The computer makes its own key in its TPM (without one it isn't enrolled), and its id is the
   SHA-256 of the public key. It sends the public key with the token. From then on it signs in with that key, and
   the token is no longer needed. The installer holds a token, so treat it as a secret until it expires. The
   computer is in no group of its own until an administrator adds it, by its id and name, in a signed state.
   The installer shows the computer's fingerprint (the first 128 bits of the id) at the end, for that.
5. **It provisions the computer.** It fetches the signed state, checks it, installs the service and the payload, and
   runs provisioning in the same console (with the passwords typed at the computer). Then it registers the scheduled
   tasks.

The untagged release exe asks for the server address and a code made in the panel, and also for the fingerprint.

## The company's state

- **In the panel:** groups and their computers, package lists, scripts, jobs and triggers (by hand or from the
  library), the settings (update time, removed apps, Chocolatey sources,
  administrator account and more), and the wmanager version. Secrets and files that aren't text go in through
  `wmanager-sign`.
- **A change waits as a new state** until it is signed in `wmanager-sign`, then the server offers it to the
  computers.
- **The agent checks the state** (see [Signed statements](#signed-statements)), and that every file matches its hash.
  Then it writes the verified copy, with the statement and its signature, to `state\managed`, where the scheduled
  tasks read it. Each task asks the agent to check that copy again each time it reads it (`wmanager-agent verify`),
  with the same code the agent uses.
- **Secrets:**
  - The agent fetches the values of the secrets that its computer's scripts declare (`# wmanager-secrets:`), each
    with its salt. It checks each against the hash in the signed state, and refuses one that doesn't match. A hacked
    server can read the values, but it can't change them.
  - The salt is not in the state, so the hashes that every computer of the company gets don't help to guess a weak
    password.
  - The computer keeps the values it needs in a file that SYSTEM owns, protected with DPAPI, so startup and event
    scripts, and laptops without a network, have them too. That stops plain reading of the file, not a local
    administrator, who can become SYSTEM.
  - A script gets only those it declares, masked in its output.
- **When the server can't be reached** the computer goes on with its last verified copy.
- **Chocolatey's installer** runs only checked: Chocolatey's own by its Authenticode signature (its certificate's
  name "Chocolatey Software, Inc"), a company's mirror by the SHA-256 the state gives for it (`chocolatey_install_sha256`, the state's level 6).

## Inventory

Requirement 12. Once a day, and when the action approved in advance "inventory refresh" runs, the agent reports the
hardware, the programs and their versions, the Windows version and build, BitLocker, the TPM, Secure Boot, Defender,
the local administrators and the last signed-in user, sent through the server.

- The server keeps the newest report of each computer, and when each value changed, in PostgreSQL.
- The panel searches the company's computers by these values, e.g. a program older than a given version, BitLocker
  off, or a local administrator who shouldn't be one.
- Reporting needs no signature: the computer only tells. A hacked server can show false values, like anything else in
  the panel. Not so the public keys of the computer's WireGuard tunnels, which an administrator adds on the company's
  VPN server: the agent gives them signed with the computer's key, and `wmanager-sign` checks them (decided
  2026-12-03; [WireGuard keys](agent.md#wireguard-keys)).
- Decided 2026-11-30: the inventory is built into the payload (every computer with the agent reports it, whatever
  the company's state), and the panel has a computer's page (the report, when each value changed) and the company's
  list of computers with filters ([The inventory](agent.md#the-inventory)).

## Single jobs

- **In the panel:** the computers or groups, a script (from the library or typed), run as SYSTEM or as the signed-in
  user, the secrets, an expiry (24 hours by default, at most 7 days) and a time limit. Then signing in
  `wmanager-sign`. A group is turned into its computers' ids when the job is signed: `wmanager-sign` takes them from
  the last state it verified and shows them. A computer is in a group through the default groups or its own, the
  case of a group's name ignored (`verify.State.ViewOf`, as everywhere a group counts; the panel's form shows the
  same computers). A computer added to the group later doesn't run the job.
- **The agent runs a job only when** all the checks of [Signed statements](#signed-statements) pass, and also:
  - it names the computer's id;
  - the time is between its start and its expiry. The agent counts the time as at least the time of the newest
    statement it has verified (a job, or the state it holds), so a clock that went back can't revive an expired job.
    It raises that floor only from statements at most 24 hours ahead of its own clock;
  - the computer hasn't run this id before, and no `stop` for it has arrived. The agent writes the id down before it
    starts the job. It forgets an id only when that floor is 60 days past the job's expiry, so a clock thrown forward
    and then set back doesn't make it forget too early.
- **It runs the job with the payload's runner** (secrets masked, time limit, the user's session for run-as user).
- **The output** reaches the panel as it is written, with the exit code and the time taken, and goes to Loki like a
  group job's.
- **A computer that is off** gets the job when it comes back, unless it has expired. The panel shows *waiting*,
  *running*, *done*, *failed* or *expired* for each computer.
- **Stopping a job:**
  - Before it starts, the server can simply not hand it out, so this needs no signature.
  - Stopping a job that is running needs a signed `stop`, because killing a firmware update or a disk change midway
    does harm.
  - A signed `stop` that arrives before its job is kept, and the job is refused when it comes.
  - A person who is not an administrator stops only the jobs they signed (see
    [People and their rights](#people-and-their-rights)).
- **A library item with values** (v1.3, requirement 31a): a `once` item of the release whose script names, in its
  head (the comments before its first line of code), each value it takes with a rule, and the longest life of its
  job:

  ```powershell
  # wmanager-job-value: account ^[A-Za-z0-9._-]{1,20}$
  # wmanager-job-life: 2h
  ```

  - **The job holds the item's name and the values** (`item`, `values`; neither in a job without them, nor either
    empty, so a job an agent of v1.2 reads is as before). It runs as SYSTEM. A rule is Go's RE2, a whole expression
    of its own (its groups closed in it), matched against the whole value, its program at most 1000 instructions
    (reading a script's rules costs little whoever wrote it: a hacked server's draft, a company's administrator on
    the shared server); a value is one line of printable text without space around it, of 1000 bytes at most (no
    control, formatting, invisible or line-separating character), 32 values at most. A job line after the head, or a
    lone CR in it, is refused: what PowerShell and an editor show as two lines is never one rule. A rule folding case
    (`(?i)`) is kept out of the library (RE2 takes the Kelvin sign for k): its letters are named.
  - **The rules come from the script**, fetched by the job's hash, never from the server's word: `verify` reads them
    (`ParseJobRules`) and checks the job against them (`CheckJobScript`): every value the script takes given and as
    its rule says, no other, and the job valid no longer after its signing than the script's life. Checked in the
    panel's draft, in `wmanager-sign` before it shows the job, in the server when it takes it, and on each computer
    after it fetches the script, before its secrets: a job that breaks them is refused there, never run. A plain job
    of a script with rules lacks its values, so it is refused too. The panel prepares a job valid no longer than the
    item's life.
  - **The values reach the script only as environment variables**, `WMANAGER_PARAM_<NAME>` as the actions'
    parameters: a value from the panel, a CSV or an API token never becomes code run as SYSTEM, and a hacked server
    can't stretch a job's life.
  - **`wmanager-sign` shows the item by its name and revision** when the script is word for word the item of its
    own release (the server's word not taken for what it is), then the values in the script's order; else it says so
    and shows the script whole. The server takes a job naming an item only when its script is that item's text.
  - **A job with an item is of the state's level 4** (`verify.JobValuesLevel`): an agent of v1.2 refuses it, so the
    panel prepares one, and the server takes one, only for computers whose agents told the server they take that
    level (a computer the server doesn't know, never enrolled or removed, counts as too old).
  - **The audit log keeps the values** (decided 2026-12-13): who prepared the account `jkowalski` (Jan Kowalski), on
    which computers, when; the signed job and the employees' list hold them anyway.

### Actions approved in advance

Some actions are needed often and do no harm beyond their timing: restart, a Defender scan, an inventory refresh, the
update now, a diagnostics bundle, and isolating a computer (the firewall lets through only the wmanager server, DNS,
DHCP and the company's RustDesk server named in the signed settings: [Isolating a
computer](agent.md#isolating-a-computer)) and lifting that. Wake-on-LAN joins them in v1.4 (requirement 17). They are
started from the panel with one click, without a key:

- **The state lists them.** Each action has its script (from the library), the groups that may run it, run as SYSTEM
  or the user, and the limits of its parameters. A parameter is only a number within bounds or a choice from a fixed
  list (e.g. a restart delay of 0-240 minutes), never free text. Each action also has a limit of runs per hour.
- **The administrator signs that list once**, with the state, in `wmanager-sign`.
- **The panel asks the agent to run an action.** The agent runs it only when it is in its verified state, the
  computer is in one of its groups, the parameters fit their limits and the limit of runs isn't used up.
- **Anything else is signed each time:** any other script, installing or removing a program, and a message to users
  (free text from a hacked server would be a ready phishing message).
- **Wake-on-LAN (v1.4):** a computer's page asks for it to be woken; the server picks a computer polling now in each
  signed network with waking on that the target was last in, and hands it the action. The target is a computer from the
  signed state, and the agent takes its MAC address from there ([agent](agent.md#actions-approved-in-advance), [Waking a
  computer](server.md#networks)). The library's `wake-on-lan` sets the computers up for it: their cable adapters, Fast
  Startup off, and the BIOS of a Dell, Lenovo or HP through its maker's WMI (with the computer's own BIOS password when
  it has one) ([Library](groups.md#library-of-ready-scripts-and-jobs)).

## Networks

v1.4 ([v1.4](v1.4.md), being built). The computers' inventories tell the networks they are in: an IPv4 subnet behind
a gateway's MAC address. An administrator names a network and gives it a site; only a site's network becomes the
company's, and only one the signed state lists has work done in it.

- **In the signed state** (state level 5, `verify.Network`): the network's subnet, its router's MAC address, its
  site, and the work turned on there (discovery, monitoring, waking computers) with the secrets SNMP may use.
- **The work goes to one computer** of the state in the network now. The agent's poll says which of the state's
  networks it is in; the server picks the best computer there (on a cable, on mains power, seen there longest) and
  hands it the work in its poll (`work`). The agent does it only when its verified state lists the network with that
  work on and it is in the network then.
- **A discovery** pings the subnet (up to a /24), reads the ARP table, asks each device its names (NetBIOS, mDNS,
  UPnP) and tries a few ports. The server keeps each device by its MAC address in its network: a company's computer
  (by the MAC addresses its inventory gave), a device an administrator knows (a name and notes), or an unknown one;
  a device with a random MAC address (a phone's) is only counted, per day ([Networks](server.md#networks)).
- **A monitoring** (part 38a): an administrator watches devices of a site's network (one found, or an address); every
  5 minutes the server hands them to a computer there (work `monitor`), which pings each and asks its MAC address by
  ARP (a computer starts one of a network once a minute at most, whatever the server asks); the server keeps each
  check, up or not, and another device at a device's address ([Networks](server.md#networks),
  [A network's monitoring](agent.md#a-networks-monitoring)).
- **SNMP** (part 38b; only a watched device, decided 2026-12-18): an administrator picks one of the network's SNMP
  secrets for a watched device; every 15 minutes a monitoring names it while the newest signed state lists it there,
  and the computer given that monitoring alone gets its value (`GET secrets?work=`). The agent reads the device only
  at its own MAC address, with the value the state's hash checks, once in 5 minutes at most, only its fixed objects
  (uptime, interfaces, a printer's supplies, disks); the server keeps the device's newest try and read
  ([Its SNMP](agent.md#its-snmp), [Networks](server.md#networks)).
- **The internet link** (part 38c-1, the agent): a monitoring's computer measures it too, devices or none: the hop
  past the router found by a probe with a TTL of 2 toward the server's address (toward `1.1.1.1` with the server in
  the site; decided 2026-12-18) and pinged ten times, the server's name looked up past the DNS cache, a request to
  `/healthz` timed; and each agent notes its polls that got no answer, in signed networks, given once one is answered
  (`POST outages`) ([Its internet link](agent.md#its-internet-link)). The server (part 38c-2a) asks a monitoring
  with no devices watched too, keeps each measurement and the address it saw the network's computers from (its
  public address), and shows them on the network's page ([Networks](server.md#networks)). It keeps the outages told
  (part 38c-2b), notes by the minute which networks' computers reached it and whether it had internet of its own (a
  TCP connection to `1.1.1.1:443`, `WMANAGER_SELF_CHECK`; decided 2026-12-18), and judges each outage of 10 minutes
  or more 15 minutes after its end: the network's link down when none of its computers reached the server, the
  server had internet, and other networks' computers reached it over the internet or none tried (a site's networks
  share one link) (`server/internal/reach`).
- **Its alerts** (part 38d): about a network or a device of it, not a computer: a watched device not answering
  for 15 minutes, a printer's supply below 10 %, the link down (an outage judged so) or losing pings, an unknown
  device found; evaluated with the computers' (`server/internal/alerts`), off until turned on, seen by those who see
  the network, sent as the others with the network and device ([Alerts](server.md#alerts)).
- **The BIOS from the makers' catalogs** (part 33a): once a day the agent reads its maker's catalog (Dell's, Lenovo's,
  HP's) from the address built into it, a cabinet's signature checked by Windows, and reports the newest BIOS listed for
  the computer in its inventory's `now.firmware` ([The inventory](agent.md#the-inventory)), which the panel shows on the
  computer's page and in the inventory's list, filtered by firmware to update and by model (part 33b). Each computer's
  own BIOS password (part 33c): the agent makes it and sends it to the server before the library's hourly job
  `bios-password` sets it through the maker's WMI (one wrong try a run, two a start of the computer), finishing any
  change it holds; the server keeps it with the equipment's record, the panel shows only the company's administrators a
  password (a passkey, the audit log), preparing its change (`bios-password-new`, signed in `wmanager-sign`) after a
  showing, and why the item can't set one, and `wake-on-lan` uses it ([Each computer's own BIOS
  password](agent.md#each-computers-own-bios-password), [Library](groups.md#library-of-ready-scripts-and-jobs)). A newer
  BIOS's file (part 33d-1): the agent's command `bios-update fetch` reads the catalog again, downloads the file from the
  maker's host, checks its hash against the catalog's and its signature by the maker with Windows, and unpacks a
  Lenovo's or an HP's ([A BIOS update's file](agent.md#a-bios-updates-file)), for the signed job `bios-update`'s mark
  (part 33d-2): the BIOS fetched at the window's start is a reason for the restart's notice, installed at its end just
  before the restart ([A BIOS update in the window](agent.md#a-bios-update-in-the-window)): the library's single job
  marks the computer for its window or at once, the payload's `Install-BiosUpdate.ps1` checks the power, suspends
  BitLocker for the restart and reads the maker's exit code, then installs the device firmware Windows Update offers
  (never the system's own), a Dell's and an HP's BIOS password removed for it, the computer's own set after the restart,
  a Lenovo's BIOS let to flash without its password (its setting turned on, from the restart). The panel shows a BIOS
  without its password, removed for its update and not set again yet, with its password (part 33d-3c-1), and the BIOS
  update's state its agent gives the server (`POST /api/agent/v1/bios-update`), at each change, why there was none (part
  33d-3c-2).

```mermaid
sequenceDiagram
  participant G as wmanager-agent in the network
  participant S as wmanager-server
  participant D as The network's devices
  G->>S: poll: in the network now, takes work
  S->>S: the day's discovery due, this computer picked
  S-->>G: the work, in the poll's answer
  G->>G: its verified state lists the network with discovery on
  G->>D: ping, ARP, names, a few ports
  G->>S: the result
  S->>S: the devices kept by MAC address, random ones counted
```

## What the server keeps for a company

Besides the statements, the server keeps what the computers report and what the company's people set in the panel.
None of it is signed by a person, so a hacked server can show it false, or withhold it, as it can anything in the
panel. What a computer acts on from it, an action's run, stays within the limits its signed state sets
([Actions approved in advance](#actions-approved-in-advance)).

| What | Since | Where it is described |
| --- | --- | --- |
| the inventory, its history, and the company's list of computers with filters | v1.0 | [The inventory](agent.md#the-inventory) |
| the runs of jobs and actions, with their output and files | v1.0 | [Single jobs](agent.md#single-jobs), [Actions approved in advance](agent.md#actions-approved-in-advance) |
| alerts, evaluated by the server, sent to the company's e-mail addresses and webhooks | v1.1 | [Alerts](server.md#alerts) |
| the audit log, and the notices e-mailed to the administrators | v1.0, v1.3 | [The audit log off the server](server.md#the-audit-log-off-the-server) |
| BitLocker's recovery keys, for the administrators only | v1.2 | [27 BitLocker with key escrow](v1.2.md#27-bitlocker-with-key-escrow) |
| the steps a lost computer took (its mark itself is a signed statement) | v1.2 | [30 A lost computer](v1.2.md#30-a-lost-computer) |
| the public keys of the computers' WireGuard tunnels, signed by the computers | v1.1 | [WireGuard keys](agent.md#wireguard-keys) |
| the public parts of the computers' sealing keys, signed by the computers | v1.5 | [The sealing keys](agent.md#the-sealing-keys) |
| security events from Windows' event logs | v1.2 | [Security events](agent.md#security-events) |
| the monthly compliance report (PDF and CSV) | v1.2 | [Compliance report](server.md#compliance-report) |
| SSO connections, and accounts signing in through them | v1.3 | [SSO](signin.md#sso) |
| API tokens | v1.3 | [The API](api.md) |
| the company's events, and the receivers they go to | v1.3 | [The company's events](server.md#the-companys-events), [Event receivers](server.md#event-receivers) |
| hardware records, sites and employees, with the employees' accounts on the computers | v1.3 | [Hardware records](server.md#hardware-records), [Employees' accounts](employees.md) |
| each kind's retention, and a company's removal | v1.3 | [Retention](server.md#retention), [Removing a company](server.md#removing-a-company) |
| the counts for billing | v1.3 | [Billing](server.md#billing) |
| the networks, their work and devices, the watched devices' checks and newest SNMP reads | v1.4 | [Networks](server.md#networks) |
| each computer's own BIOS password, kept with its record, shown to the administrators only | v1.4 | [Each computer's own BIOS password](agent.md#each-computers-own-bios-password), [Hardware records](server.md#hardware-records) |

## Remote support

Requirement 42, planned for v2 ([v2](v2.md#42-remote-support)); the design as first written, in full, is in
[Design of v1](design-v1.md#remote-support). What is decided:

- **Our own fork of RustDesk** (AGPL-3.0), under a name of its own, in
  [lechup/wmanager-remote](https://github.com/lechup/wmanager-remote). The roles of its ID server and relay move into
  `wmanager-server`; on the computer it runs next to the agent, which installs, updates and sets it up.
- **`wmanager-sign` signs each session** (the statement `session`): the computer, the person, what the session may do
  and how long. The touch with a PIN is the second factor before every connection. The viewer, a program of the
  release like `wmanager-sign`, signs no statement itself.
- **The agent lets in only a session it verified.** The computer's agent makes the session's password itself and gives
  it to the person encrypted to their viewer's key, so the server passes it on without reading it; the session shows
  at the computer, and each one is in the company's audit log.
- **No one in the middle.** The session is encrypted end to end; the computer signs the key it made for the session
  with its own key, which the viewer checks against the computer's id in its verified state. A hacked server, as the
  relay, can block a session but can't see it or take part in it, while the viewer is sound.
- **Privacy mode** (the computer's screen black while the technician works) is a right of its own in the `session`
  statement; the person at the computer ends it with Ctrl+P.

## Remote work

Requirement 43, planned for v2 with [remote support](#remote-support), whose parts it uses
([v2](v2.md#43-remote-work); the first design in full in [Design of v1](design-v1.md#remote-work)). An employee who
is not an administrator works from elsewhere on a computer given to them, as if sitting at it:

- **The right is in the signed state:** the person, the computers, and on each the person's own Windows account, the
  one second factor they use there, and whether the clipboard and files may pass.
- **Through the viewer, never a browser**, set up once on the device the person works from, with the company's
  fingerprint typed in.
- **A second factor the computer checks itself before every connection:** the person's remote work key (a FIDO2 key or
  Windows Hello, under the relying party id `wmanager-remote.invalid`), or a TOTP code set up at the computer, together
  with the viewer's own key, so a code counts only from that viewer.
- **Only the person's own account, without administrator rights**, behind a black screen at the computer; another
  account's sign-in, an elevation or a change of the rules ends the session.

A hacked server can block remote work and see who works when. It can't open a session, see one or take part in one,
while the viewer and the device it runs on are sound.

## Updates

- **One release tag** builds the payload ZIP (without `server/`), the self-hosting kit's ZIP (with it: the kit
  builds the server's image), `wmanager-agent.exe`, `wmanager-sign` (Windows and Linux) and `SHA256SUMS`; from v2
  also the two parts of remote support.
  - The release key signs `SHA256SUMS`, which covers every file, including the payload and the Linux `wmanager-sign`
    that Authenticode can't sign: `SHA256SUMS.sig`, a raw signature with the release certificate's key (decided
    2026-11-30, [Releases](releases.md)).
  - The release key also signs the Windows exe files with Authenticode.
  - The build is reproducible (the build image by its digest, its Debian packages by a snapshot): the maintainer
    signs a release only after building it again and getting the same files, and only of a tag signed by a key of
    `tools/release-tag-signers`, on `main`.
- **The company's state names the version** with the SHA-256 of its files. A group may have its own version (a pilot
  group first), and going back is naming the older version. `wmanager-sign` checks the hashes against the release's
  signed `SHA256SUMS` before signing.
- **The server keeps a copy of the newest releases**, fetched from GitHub (or a folder, `WMANAGER_RELEASES`) and
  checked as the agent checks them, so computers don't need to reach GitHub ([Releases](server.md#releases)).
- **The agent:**
  - It checks the files against the hashes in the state, the signed `SHA256SUMS` and the release certificate named in
    the state.
  - It installs the payload, then replaces itself and restarts the service.
  - The new agent must pass a check on the computer itself within 10 minutes: start, verify the current state, and
    have the payload read it. Reaching the server is not part of it, so a server can't cause a rollback. A computer
    off or asleep over those 10 minutes gives the new agent 10 more once it is back.
  - If the check fails, the old agent comes back and the version is marked failed. It is not tried again until the
    state names another version.
- **The server** is updated with a new image. It updates its database when it starts, and serves every agent from
  v1.0 on by the state level the agent says it takes (an older agent gets no state of a level above it).

## Moving or rebuilding the server

- **Moving to another host:** restore a backup of the database there under the same address (move the DNS name to
  it); the computers sign in to it with the keys it has from the backup. A computer talks only to the server it was
  enrolled with, and refuses a state that names another address: moving the computers to a new address with a signed
  state, as the design of v1 planned, isn't built, so a new address means enrolling them again.
- **The old server is lost** (no backup, or the domain is gone): the computers can't learn a new address. Enroll them
  again, with a person at each computer.
- **After a hack:**
  - Set up a clean server from a backup. The signed data can't have been changed, but check the accounts.
  - Then change every secret, because the attacker could read them. Change the TLS keys and the accounts' passwords
    too.
  - Then move as above.
- **A database restored from an older backup** doesn't stop the computers. The serial numbers and job ids come from
  `wmanager-sign`, so the next state is still higher (see [Signed statements](#signed-statements)), and no job id
  repeats.

## Logs and monitoring

- **Logs go through the server** (decided 2026-11-30). The payload writes its lines and the agent sends them to the
  server; computers hold no Loki token ([The payload's logs](agent.md#the-payloads-logs)).
  - The panel shows the job output, the runs and the audit log from PostgreSQL.
  - The server passes the logs to the company's tenant in the kit's Loki next to it (`loki`), with the Grafana
    dashboard and alerts of `examples/grafana`, or to the company's own Loki (Grafana Cloud, set in the panel, v1.3)
    ([Monitoring](monitoring.md)).
- **A computer's sign of life** is its connection: the server keeps each computer's last contact. Grafana reads it
  from PostgreSQL through a role that sees only a view of its own, for a panel of computers that are off and an
  alert; the server's own alerts go to the company's e-mail addresses and webhooks ([Alerts](server.md#alerts)).
- **The company's events** (v1.3) go to the receivers its administrators set: a webhook, syslog or OTLP, for a SIEM
  ([Event receivers](server.md#event-receivers)).

## The server inside

- **Sign-in:** a password (argon2id) and a mandatory second factor: a passkey or a TOTP code, with recovery codes, or
  SSO through the company's provider (v1.3). It applies to every account, with rate limits and a lockout
  ([Signing in to the panel](signin.md)). An employee's account of a passkey alone, made at their invitation to see
  their own statistics, signs in with that passkey alone, resident and verifying the person (v1.5, [An employee's
  passkey alone](signin.md#an-employees-passkey-alone)); in a company with an SSO connection of its own, the
  invitation's page signs in through it instead, making an account of SSO's with no role ([An employee's account of
  SSO's](signin.md#an-employees-account-of-ssos)).
- **Roles:** the *owner* of the server makes companies and accounts. A company *admin* edits it and prepares
  statements (signing still needs a key in the company's admin list). Anyone else has the rights an administrator
  gave them in their units (see [People and their rights](#people-and-their-rights)); the server checks those it
  shows and starts itself ([People's rights in the panel](server.md#peoples-rights-in-the-panel)).
- **Audit log** (requirement 25): who did what and when, including sign-ins and signatures (and remote sessions, v2),
  in the panel, each entry to the company's event receivers, its heads to Loki. Each entry holds the SHA-256 of the
  one before. The server alone could compute the whole chain again, so its newest head is written down elsewhere: to
  Loki every few minutes (`lokihead`), each entry with its hash to the company's event receivers (a SIEM, v1.3), and
  in `wmanager-sign`, which remembers the head it saw last and warns when the history the server shows no longer leads
  to it. Only the copies off the server's host count against a hack of that host: `wmanager-sign`, a SIEM, or a Loki
  elsewhere (the self-hosting kit puts Loki next to the server). What they protect is the history up to the head they
  saw. The log can be exported, with its hashes, as CSV and JSON. With v1.3 (26b) a chain may be cut at its start past
  a period of 730 days or more (a company's signed in its state, the server's the owner's): it is checked from then on
  from its anchor, the last entry cut, and the database lets the server's role cut nothing younger than 730 days nor
  the newest entry ([Retention](server.md#retention)).
- **The panel** is HTML from Go templates in ten languages, no frontend framework and no build step. JavaScript only
  in two small static files of its own (passkeys, and following SSO's link). A strict Content Security Policy (no
  inline scripts or styles), CSRF tokens, and sessions kept in the database.
- **Data:** PostgreSQL, with the files kept by their SHA-256. The migrations are built into the program and run at its
  start as the role that owns the tables; the server runs as another role, which every table's row-level security
  limits to the companies of the account asking (a member reads, the server's own work writes), and which may only
  read and add audit entries (and cut those older than 730 days, or delete a company closed 168 hours ago with its
  chain, through functions of the owner's, v1.3). A request with an API token reads as the token, which only the
  tables it may read let in ([The API](api.md)). Row-level security is a second barrier against a query that forgets
  its company, not against SQL injection or a hacked server: any SQL can set the settings it goes by. So other
  readers, such as Grafana's role, get only views of their own, never the tables. `selfhosted.sh` backs the database
  up and restores it ([Backup and restore](server.md#backup-and-restore)).
- **Work in the background,** each a loop of the one process (`server/cmd/wmanager-server`):

  | Loop | Every | What it does |
  | --- | --- | --- |
  | `releases` | 6 hours | fetches new releases from GitHub (`WMANAGER_RELEASES`) and checks them |
  | `alerts` | 5 minutes (`WMANAGER_ALERTS_EVERY`) | evaluates the alerts, and sends each one's start and end ([Alerts](server.md#alerts)) |
  | `compliance` | hour | makes each company's monthly report when its month ends |
  | `notices` | minute | e-mails the administrators' notices |
  | `retention` | hour | deletes what each company keeps past its periods, once a day each, and the companies closed 168 hours ago |
  | `feed` | 5 seconds | numbers the company's new events |
  | `receivers` | 10 seconds | sends the events to the receivers |
  | `lokihead` | 5 minutes (`WMANAGER_LOKI_HEAD_EVERY`) | writes the audit chains' heads to Loki |
  | `reach` | minute | writes the networks the polls came from, connects to a public address (`WMANAGER_SELF_CHECK`), judges the outages told ([Networks](server.md#networks)) |

  A network's work has no loop of its own: the agents' polls ask for it and hand it ([Networks](#networks)).

## The agent inside

- **Connection:** HTTPS long polling ([A computer's poll](#a-computers-poll)). The agent asks "anything for me?" and
  the server answers at once or after up to 50 seconds; it wakes the polls of a company when something new for it is
  kept (`notify`). A job starts within seconds. A proxy is used only when the service's environment names one
  (`HTTPS_PROXY`): Windows' proxy settings).
- **Its own data** is in `C:\ProgramData\wmanager\state\agent`: the computer's identity, the admin chain, the last
  serial, the time of the newest statement it verified, the ids of the jobs it ran (60 days past their expiry), the
  stops it holds with who signed each, the versions that failed, when it last started a discovery, and the secrets of
  its scripts (SYSTEM only, DPAPI)
  ([What the agent keeps](agent.md#what-the-agent-keeps)).
- **The verified copy** of the state is in `state\managed`, which the scheduled tasks read; each asks the agent to
  check it again (`wmanager-agent verify`) ([The verified copy](agent.md#the-verified-copy)).
- **Tests:** the signature checks and the protocol run on Linux (`go test`, a test server, PostgreSQL); the service,
  the TPM key and the payload on CI's Windows runner and on the test VMs, where the full test enrolls a computer and
  takes it through two releases ([Testing](testing.md)).

## Where each part is documented

| Document | What it covers |
| --- | --- |
| [README](../README.md) | what wmanager is, the parts, getting started |
| [Requirements of v1](requirements.md), [Implementation plan](implementation.md) | what must be met, and the releases and stages |
| [v1.1](v1.1.md), [v1.2](v1.2.md), [v1.3](v1.3.md), [v1.4](v1.4.md), [v2](v2.md) | each release's design and decisions |
| [wmanager-server](server.md), [Monitoring](monitoring.md), [The API](api.md), [Signing in to the panel](signin.md) | running the server and what its panel does |
| [The agent](agent.md), [Provisioning](provisioning.md), [Groups](groups.md), [Employees' accounts](employees.md) | the computer's side |
| [wmanager-sign](sign.md), [The company's state](state.md), [Signed statements](statements.md) | signing, and the JSON of each statement |
| [Releases](releases.md), [Testing](testing.md), [Trials](trials.md), [Languages](languages.md) | building and signing a release, the tests, the trials before each design, the languages |
| [SIEM](siem.md) | the company's events in a SIEM |
| [Design of v1](design-v1.md) | the design as written before v1 was built: its history |

## License

Every part (the server, the agent, `wmanager-sign`, the payload) is under GPL v3. Each
dependency must have an open-source license that fits GPL v3 (MIT, BSD, Apache 2.0, MPL 2.0, LGPL). Running
wmanager needs no closed component.

The fork of RustDesk for remote support (v2) stays under AGPL-3.0, its own license. GPL v3 and AGPL-3.0 allow a work
to combine the two (section 13 of each). `wmanager-server` takes RustDesk's protocol definitions (the `.proto`
files) for its ID server and relay ([v2](v2.md#42-remote-support)), so AGPL's terms reach that combined server too:
its source must be offered to the people who use it over the network, which the public repository does.
`rustdesk/hbb_common`, RustDesk's common code and the repository of `rendezvous.proto`, names no license; it is
taken as AGPL-3.0, as RustDesk and `rustdesk-server`, both AGPL-3.0, carry it as a submodule (decided 2026-12-05,
[v2](v2.md#trials-first)).

The fork ships no closed driver. Privacy mode's virtual display is RustDeskIddDriver (MS-PL), not Amyuni's closed
driver. MS-PL doesn't fit GPL v3 or AGPL-3.0 within one program, but the driver is a separate program the fork reaches
only through its device interface, shipped beside it with its license and notices (an aggregate, section 5 of each). The
parts of the fork's controller of it (`IddController.c`) taken from Microsoft's MS-PL samples, compiled into one library
with AGPL code, are rewritten in 42a (decided 2026-12-06, [v2](v2.md#trials-first)). The remote printer, whose driver
RustDesk ships only as binaries without a license, is cut. The libraries named here fit: libfido2 (BSD),
Omaha's `certificate_tag` (Apache 2.0), and `gosnmp` (BSD; v1.4, the agent's SNMP). CI lists the licenses of the Go
modules (`go-licenses`) and fails on one that doesn't fit.
The compliance report's PDF (v1.2, requirement 14) is made with `signintech/gopdf` (MIT; with `phpdave11/gofpdi`,
MIT, and `pkg/errors`, BSD) and the font DejaVu Sans 2.37 shipped as data in the server
(`server/internal/fonts/dejavu`, its license beside it: Bitstream Vera's and Arev's terms, DejaVu's changes public domain;
they let the font be shipped with a program, not sold on its own), checked 2026-12-07. The makers of MAC address
prefixes (v1.4, `server/internal/oui/oui.txt`) are the IEEE Registration Authority's public lists cut to each
prefix and its organization's name (no addresses): "IEEE does not assert any copyright in the OUI Public Listing or
attempt to restrict distribution of the listing in any way" (as Debian's `ieee-data` records it), checked
2026-12-17.

## What wmanager doesn't do

- a remote terminal; remote desktop comes in v2 (see [Remote support](#remote-support));
- computers with macOS, and `wmanager-sign` on macOS;
- computers with Linux: they come after Windows (requirement 23);
- more than one server instance;
- secrets the server can't read;
- signing from a phone;
- checking the attestation of signing keys (the key's own *backup eligible* is trusted, decided in stage 2);
- more than one signature per statement. It would have to cover every statement: a script signed once, run as
  SYSTEM, can change anything on the computer, the admin list too;
- noticing on the computer that a server withholds newer statements.

## Keeping this document current

This document describes wmanager as it is, not as it was planned. Each pull request checks it before its review
(decided 2026-12-18): a new part, package, table, API, flow or property of trust is added here in the same pull
request, with its diagram, and what it no longer holds is taken out. The pull request's description says it was
checked ([the template](../.github/pull_request_template.md)). A release's design stays in its own document
([v1.4](v1.4.md) and the others); what it changed in the architecture comes here when it is built.
