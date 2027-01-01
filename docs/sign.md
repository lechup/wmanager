# wmanager-sign

> The signer of wmanager v1 ([Architecture](architecture.md#wmanager-sign)): it connects to the server, makes and
> registers signing keys, keeps and signs each company's chain of admin lists, and signs its states, single jobs and
> stops, new values of its secrets, and a lost computer's marks (v1.2), and adds files from your own disk; it checks the companies' audit logs and
> the versions a state names, prints the VPN server's WireGuard peers with the computers' keys checked, and updates
> itself. On Windows it signs with
> Windows Hello or a security key through Windows' own dialog (stage 2c; tried on Windows Hello, not yet with a
> real security key).

`wmanager-sign` runs on the administrator's own computer, never on the server. A server, even a hacked one, can't
make it sign anything it didn't show, and can't make it take an admin list that doesn't follow the one it holds.

## Building it

Releases will publish it, checked against the signed `SHA256SUMS` (stage 6). Until then, build it from this
repository on Linux, with libfido2:

```bash
sudo apt-get install libfido2-dev        # Debian, Ubuntu; Fedora: libfido2-devel
go build -tags fido2 -o wmanager-sign ./sign/cmd/wmanager-sign
```

Without `-tags fido2` it builds without security keys: it connects and shows, but can't sign.

On Windows, build it without cgo: it uses Windows' own WebAuthn API (`webauthn.dll`, Windows 10 1903 or newer), which
offers Windows Hello or a security key in its own dialog and asks for the PIN or the fingerprint itself:

```powershell
go build -o wmanager-sign.exe ./sign/cmd/wmanager-sign
```

The security key must speak FIDO2 (not only U2F) and have a PIN set (`fido2-token -S <device>`, or the key maker's
tool) or a fingerprint of its own. A phone or a password manager's passkey is synced between devices, and is
refused.

## First steps

1. **Connect.** On the panel's page "Account", choose "Connect wmanager-sign": it shows a code for 5 minutes. Then:

   ```bash
   wmanager-sign connect https://wm.example.com
   ```

   and type the code (it isn't shown as you type). The connection lasts 12 hours; then make a new code. It works
   over SSH too: the code is typed wherever `wmanager-sign` runs. The address is kept in the one form a state writes
   ([`server`](statements.md#state)): since December 2026, before the first release, a host name whose last label
   starts with a digit, an IPv4 address with leading zeros and an IPv4-mapped IPv6 one are refused, and an IPv6
   address is kept in its short form.

2. **Make a signing key** on your security key, with its PIN and two touches:

   ```bash
   wmanager-sign key new
   ```

   It registers the key with the server, with the key's proof that you register it for your account on this
   server, and shows the key's fingerprint: 32 characters, like `F154-46CC-3083-D07B-FE21-A17F-F9CB-565D`. An
   administrator adds your key to a company by typing them. **Read them out in person or by phone**, never through
   the panel or an e-mail, which a hacked server could change.

   Make a second key on a second security key, so that losing one doesn't lock you out.

3. **A new company:** its first administrator makes its first admin list, with their name and key:

   ```bash
   wmanager-sign company init Acme
   ```

   It shows the company's fingerprint, and keeps the list even when the server's answer is lost on the way (it
   gives the server the list the next time). **Write it down and keep it**: computers are checked against it when they
   are installed, and other administrators type it in. The panel shows it too, but a hacked server could show
   another one there.

4. **A company that has a list already:** take its chain, typing its fingerprint as it was written down or as an
   administrator reads it to you:

   ```bash
   wmanager-sign company trust Acme
   ```

## The admin list

```bash
wmanager-sign admins Acme               # the administrators and their keys
wmanager-sign admins add Acme           # a new administrator: their name, and their key's fingerprint typed
wmanager-sign admins add-key Acme       # another key for an administrator
wmanager-sign admins remove-key Acme    # a lost or leaked key
wmanager-sign admins remove Acme        # an administrator
wmanager-sign fingerprint Acme          # the company's fingerprint
wmanager-sign                           # your companies, and the lists new since you looked
```

Each change is a new admin list, signed by a key of the list before. `wmanager-sign` shows what changes (`+` for
what is added, `-` for what is removed), with every key's fingerprint, and signs only when you type `yes`. Names
are shown as they are signed: anything but printable ASCII appears as its code (e.g. `<U+202E>`), and a name with a
control or formatting character is refused.

A **leaked key**: sign a list without it at once. If the server may be hacked too, it can keep that list from the
computers: install them again.

After a new list, the computers take no new state until one is signed under it (a state names the list it is
signed under, and a state under a later list always replaces one under an earlier one: a removed key's states
can't hold the computers). `wmanager-sign` offers to sign the state held again under the new list at once, the
same in all else; `wmanager-sign restate Acme` does it later. Until then the computers keep the state they have.
A state signed by an administrator removed since isn't signed again that way (it would reach the computers that
never took it, unseen): sign the next state from a draft, which shows what it changes from it.

## States

What the company's computers have (their groups, files, wmanager's version and secrets) is a signed **state**.
Changes are made in the panel (stage 4a) and wait there as drafts; `wmanager-sign` shows each one and signs it:

```bash
wmanager-sign                  # each company's state, and how many drafts wait
wmanager-sign sign Acme        # pick a draft, see what it changes, and sign it
```

It shows the difference from the newest state it has checked itself, not from what the server says:

```
State 2 of Acme (7F3A-91C2-04BD-E85F-2C6B-90AE-5D17-3B48):
Computers:
  + OFFICE-07 (13123709), groups: office, finance
  - OFFICE-03 (63c34cb3)
Files:
  ~ groups/office/hello.ps1 (+1 -1)
         1   Write-Output 'hello'
         2 - Write-Output 'old'
         2 + Write-Output 'bye'
```

- v1.4's members (level 5, [The company's state](state.md#what-a-state-holds)) are shown as each changes: a
  computer's MAC address with its groups; each network (`+`, `~`, `-`) with its name, site, subnet, router, the work
  turned on there and its SNMP secrets; the wake action with the groups that send it and those it may wake.
- A setting written only when set (level 6's `chocolatey_install_sha256`) is shown added (`- -> value`) and taken
  out (`value -> -`) as any other.
- v1.5's activity member (level 7) is shown when anything of it changes, with what it was before: on (the announced
  day this program sets, by its own date, and the start) or off; when it turns on anew, that each computer shows the
  notice first and gathers only 14 days after it; the groups left out; and each language's notice, whole (its title
  and every line of its text, as the employees will read it, their letters as they are) when new or changed, its
  title when unchanged or taken out. Whenever gathering is on before or after, the computers that start or stop
  gathering by the state are named, a group left out or a computer's groups changed alike. A start less than 14
  days after the announced day is refused.
- A new file is shown whole, a changed one as its changed lines with two around each. Each is fetched by its hash
  and checked; a file that can't be shown isn't signed. That includes a file that isn't text, unless it was added
  here with `add-file` (see below).
- A new file that is a copy of an item of the library (its first line, `# wmanager library: <name>, revision <n>`)
  is shown as its changes from the item of the same revision in this `wmanager-sign`'s own release (its settings,
  mostly), not taken from the server. One of another revision, or in a folder that runs it as another kind (a
  sign-in script among the startup scripts would run as SYSTEM), is shown whole, and said so.
- Lines are compared with their line ends: a line whose end changes (CRLF, LF) is shown changed, and a change of how
  a file's lines end is said. In a file whose every line ends in CRLF (a script's, as Windows PowerShell 5.1 has it)
  the line ends aren't shown; any other CR is (`<U+000D>`). A script without a BOM that isn't plain ASCII is said so:
  Windows PowerShell 5.1 reads it in the computer's ANSI code page, not as the UTF-8 shown.
- The difference is from the newer of the state it verified and the one it signed itself, which it keeps even
  when the server doesn't show it. When the computers report a newer state than either, it signs nothing. When
  some computers may have another state (one signed by an administrator removed since, or one signed here that
  the server never got, next to another administrator's with its serial), the difference from that one is shown
  too.
- A secret whose value the server lacks (a state signed here may never have reached it) is typed again.
- A change of wmanager's version or of the release certificate is shown with the new hashes; until stage 6
  `wmanager-sign` doesn't check them against the signed releases, and says so.
- **A new computer** is added only with its fingerprint typed (the first 128 bits of its id, in 8 groups of 4), as
  its installer showed it; case, dashes and spaces don't matter. The server can't name a key of its own whose id
  merely starts like the computer's: the screen shows only the id's first 8 characters, which aren't enough.
- **A person's new key** (a key the person didn't have in the state held) is taken only with its fingerprint typed,
  as the person's own `wmanager-sign` shows it (`wmanager-sign key list`): the server can't give a person a key of
  its own, whose single jobs would run as SYSTEM on that person's computers. A key not in the state held isn't shown by its
  fingerprint, in any of the states the next one is shown against, so that it is read from the person, not copied
  from the screen. A person with an administrator's key or name is refused before anything is typed, whatever signs
  the state; an administrator added while a person of the state held has their name or key is refused too.
- **A new secret's value** is typed here, twice; `wmanager-sign` makes its salt and puts its hash into the state,
  and gives the value and the salt to the server.
- The serial is one more than the highest it knows under the newest admin list, 1 for the first state under it:
  states are shown as "State 1 (admin list 3)".
- States signed by others are shown, in short, as they arrive, checked under the admin list they name. One signed
  by a key removed since is kept apart: the next state is shown against it too, and has a higher serial. When the
  newest state is under an earlier list than the newest, it says so, with the command that signs it again.

### Versions

Stage 6d (decided 2026-12-01). Before it signs a state whose versions (the company's, the groups') change their
files, or whose release certificate changes, `wmanager-sign` fetches each such version's `SHA256SUMS`,
`SHA256SUMS.sig` and `release-certificate.cer` from GitHub's releases (`https://github.com/lechup/wmanager/releases/download/<tag>/`),
never from the server, and checks that:

- the release certificate is the one the state names (its SHA-256);
- `SHA256SUMS` is signed with its key (`verify.VerifyRelease`);
- every file the version names has the SHA-256 `SHA256SUMS` gives it.

A change it can't check (GitHub unreachable, a release not there, another certificate's, a file that doesn't match)
isn't signed, and it says why: a hacked server can't have a version's files swapped under an administrator's
signature. A version that names no files (the server doesn't keep its release) is only said: its computers take
none. A version signed before, unchanged, isn't fetched again.

### Updating wmanager-sign

`wmanager-sign update` takes the newest release's `wmanager-sign` from GitHub (decided 2026-12-01): only when its
`SHA256SUMS` is signed with the release certificate it trusts, the one compiled in (`ReleaseCert`, published in the
README and [Releases](releases.md)) or one a release signed with it named next, and the program is the one
`SHA256SUMS` names. It is put in place of the running one (on Windows the running one renamed aside first). A next
release certificate a release names is kept in its folder (`release-certificate`, written whole or not at all) and
trusted from then on, once that release's program is in place or is the running one: an update that fails on the way
(a download cut, a folder it can't write) leaves the old certificate trusted, so the same release is taken on the
next try. Until a release certificate is compiled in, it refuses: the first download is checked by hand.

It doesn't go back. The signature covers `SHA256SUMS` only, so the sums are taken as the tag's only when they name
that tag's payload (`wmanager-<tag>.zip`, as every release's do): an older release's signed files uploaded under a
newer tag are refused. The newest release it installed, or found running, is kept in its folder
(`release-installed`), and a release older than that one (or than the program's own tag, when its build compiled
one in: `app.Version`) is refused, naming both, with nothing installed. Whoever controls the GitHub repository's
releases, but not the release key, can't make administrators run an older signed `wmanager-sign` again. Going back
on purpose (the maintainer withdrew a release and said so) takes `wmanager-sign update -older`; the newest release
kept stays, so the next plain `update` again takes only newer ones. Versions are ordered as semantic versioning
orders them: major, minor and patch as numbers, `v2.1.0-rc1` before `v2.1.0`.

## Jobs and secrets

A single job's draft (from the panel, stage 4a; when a computer runs it is stage 5) is signed the same way, with
`wmanager-sign sign Acme`:

```
Job 85f0c63c8e4ecdf41b0650b01b7926de of Acme (7F3A-91C2-04BD-E85F-2C6B-90AE-5D17-3B48):
Computers (1): OFFICE-07
  from the groups finance, as the state verified here has them
Runs as SYSTEM: everything on these computers.
Secrets it may use: wifi
From 2026-11-28 13:22 until 2026-11-29 13:22, for at most 10m0s each time.
The script (2 lines):
       1 | Restart-Service Spooler
       2 | Write-Output 'done'
```

- Its groups become their computers when it is signed, from the state verified here, as everywhere a group counts
  (`verify.State.ViewOf`): the default groups and each computer's own, regardless of case. A group no computer of
  that state is in, a computer or a secret that state doesn't have is refused. Its id is made here, and it expires
  at most 7 days after signing.
- A **stop** names a signed job and some of its computers: it stops the job where it runs, and refuses it where it
  comes later. `wmanager-sign` fetches the job by its id, checks its signature against the company's chain (an
  administrator removed since may have signed it), and shows it whole before signing the stop.
- **A secret's new value** is typed here and goes into the next state, with nothing else changed:

  ```bash
  wmanager-sign secret set Acme WifiOffice
  ```

## Drafts made together

v1.3, requirement 31b. One action of the panel may make several drafts at once:
- giving an employee a computer makes the next state with the computer's groups and `employee-join`;
- an employee leaving makes `employee-leave` on each of their computers.

These drafts are a batch. `wmanager-sign sign Acme` lists the batch as one choice:

```
1) job, by anna@example.com, 2026-12-14 15:37
2) 3 drafts made together: state, job, job, by anna@example.com, 2026-12-14 15:37
Which one to show and sign (1-2)? 2
Draft 1 of 3 (state):
...
```

Choosing it signs its drafts one after the other, in the panel's order:
- Each draft is shown in full, with who made it, and confirmed with `yes`, exactly as if it were alone; nothing is
  signed unseen.
- The security key is opened at the first signature and kept for the rest: with libfido2 (Linux, macOS) its PIN is
  asked once, and each signature needs its own touch. On Windows, Windows' own dialog asks at each signature.
- A state signed earlier in the batch is the base for the drafts after it.
- A draft that is cancelled, or that can't be signed (a computer gone from the state), keeps waiting.
  `wmanager-sign` then asks whether to go on with the next one, so one draft doesn't hold back the others. When the
  answer is no, the rest keep waiting too, still together, and the next `sign` lists them again. The drafts signed
  before stay signed. At the end it says how many still wait.

```mermaid
sequenceDiagram
    actor Admin as Administrator
    participant Panel
    participant Server
    participant Sign as wmanager-sign
    participant Key as Security key
    Admin->>Panel: one action (e.g. an employee leaves)
    Panel->>Server: the drafts, kept together (all or none)
    Admin->>Sign: sign Acme, chooses the batch
    loop each draft, in the panel's order
        Sign->>Server: fetches the draft (and the state, after a state signed)
        Sign->>Admin: shows it whole, asks for yes
        Admin-->>Sign: yes
        Sign->>Key: signs, a touch (opened at the first, the PIN typed once)
        Sign->>Server: the signed statement
    end
    Note over Sign,Admin: one cancelled or refused waits: go on with the next one, or leave the rest waiting
```

## A lost computer

v1.2, requirement 30 ([A lost computer](v1.2.md#30-a-lost-computer), [lost and found](statements.md#lost-and-found)).
An administrator marks a computer lost (to be locked, or wiped) or found in the panel, which makes a draft, and
signs it here with `wmanager-sign sign Acme`, as any draft:

```
Mark a computer of Acme (ABCD-EFGH-...) as lost:
Computer: OFFICE-03, its id beginning 3f9a01c2 (its name from the state verified here)
Marked found, signed 2026-11-20 10:02 by Anna
It locks the computer at once, whatever its maintenance window, without a notice: ...
The message on the recovery screen: Lost laptop of ACME: please call +48 600 100 200
Type the first 8 characters of the id of OFFICE-03, as the panel shows them:
```

- The computer's name is the one the state verified here gives it (a server can't swap two computers' names); the
  start of its id, typed as the panel shows it, guards against a slip. A computer that state doesn't list is refused,
  and so is any mark while the newest state was signed by an administrator removed since (it names the computers as
  it liked): sign the next state from a draft first.
- The marks the server gives are shown, checked against the company's chain, the newest first, with who signed them
  (the name in the admin list the mark names); one that ended (a later admin list dropped its signer's key) says so,
  and one that checks under no list (forged, or signed by a removed key after its removal) is left out. The newest
  mark of each computer seen or signed here is kept: one the server no longer gives is shown as withheld. A server
  can still hide a mark this computer never saw. A mark not signed after the newest is refused (the server refuses it
  too), as is a message the computers wouldn't take (one line of plain text, at most 300 characters).
- A found that ended and was first seen here after its signer's key was dropped (not the mark kept here for its
  computer) is shown as such and ends no lost: whoever holds a dropped key can sign one dated at any time before the
  list that dropped it, so it doesn't count when the computer's newest mark is picked (for `wireguard`, for signing
  again, for what is kept here). A found that really ended unseen here leaves the computer lost here, the safe side:
  the panel's computer page offers to confirm a found that ended again (a found over it, its draft signed here under
  the newest list). A lost seen so counts as any ended lost (it can only keep a computer lost).
- What will happen is said: a lock (BitLocker's recovery at once; on Windows Home or without BitLocker, a shutdown
  at each start), a wipe (Windows reset, the server's copy of the recovery keys deleted at once; it can't be undone),
  or a found.
- **A new admin list** that drops a key ends that key's marks. Signing it (and `wmanager-sign restate`) then offers
  to sign again, under the newest list, each computer whose newest mark is a lost that ended (by this list or an
  earlier one), one by one, each shown with who signed it: the key may have been dropped because it was stolen, and
  its mark the thief's. A re-signed mark stands from then, over any later one the server hides, so nothing is offered
  for a computer whose newest mark seen here the server no longer gives, nor while the newest state is a removed
  key's. A found that ended needs nothing. Before a new list is signed, the marks as they stand are read and kept as
  seen here, so a found it ends isn't first seen after it (it would end no lost, and the lost before it be offered);
  a lost offered with a found after it that doesn't count here (one a hacked server hid until then) shows that found
  first: if the computer was found, answer no and sign a found again from the panel.

## WireGuard keys

The library's `vpn-wireguard` (v1.1) has each computer make its own WireGuard key; its public key goes on the
company's VPN server. It reaches you through the server, which could show a key of its own in a computer's place, so
the computer signs it with its own key and the time, again at least once in 20 hours (decided 2026-12-03;
[WireGuard keys](agent.md#wireguard-keys)). Take the keys for the VPN server from here, not from the panel:

```bash
wmanager-sign wireguard Acme > acme-peers.conf
```

The server gives them to the company's administrators only. It brings the company's chain and state up to the
server's, as the other commands do (refusing without a state verified here, or with one signed by an administrator
removed since), and fetches the keys the computers gave. A key counts only when the computer's public key the server
gives with it hashes to the computer's id, the state verified here lists that computer, the key is ECDSA P-256, its
signature of the tunnel's name, the key and the time checks, and that time is within the last 7 days (and no more than
5 minutes after this computer's clock). Then, for each group's copy of `vpn-wireguard` in that state
(`groups/<group>/scripts/`, its content checked against its hash), it prints a section for the VPN server's
configuration, its tunnel and addresses from the copy's settings (`$Name`, `$Addresses`, as the library writes them):

```
# Acme · group office · tunnel office · state 12 signed 2026-12-03 09:12 by Anna
# PC-03: no address in the copy's Addresses (add it there); its public key: TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=
# PC-04: no key of this tunnel signed by the computer yet (it makes it at the item's first run and gives it with its inventory)

[Peer]
# PC-01 · key signed 2026-12-03 10:00
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 10.8.0.2/32
```

- Each computer of the group in the state (its default groups too), found in `Addresses` by its name in the state,
  regardless of case. The computer finds itself there by that name first (`WMANAGER_COMPUTER_NAME`), then by its
  Windows names; `wmanager-sign` and the panel go by the state's name only, so write the list with the state's names.
  Each of its addresses is its own on the VPN server (`/32`, `/128`), whatever network its interface takes with it.
- A computer with a key but no address, one without a key yet, and one whose key isn't printed are comments. A key
  isn't printed when it doesn't check (the server changed it, another computer's key signed it, the computer's key
  the server gives isn't the computer's, or the computer isn't in the state), was signed more than 7 days ago (a
  computer off that long; it signs it again within a day once it is on), when the server gives two of one tunnel, or
  when two computers signed the same key (one's disk copied from the other's: which of them it lets in isn't known):
  a warning says which and why, on the error output. So does a copy whose settings don't read as the library writes
  them. A computer whose newest mark is a `lost` (an ended one too, until its `found`) is no peer: its key is a
  comment, to be taken off the VPN server ([A lost computer](#a-lost-computer)). A found first seen here after its
  signer's key was dropped doesn't count, and a warning says the computer stays lost because of it: confirm the found
  again from the computer's page in the panel, and sign it here.
- The section names the state it was taken from, its serial and when it was signed, and each peer when its computer
  signed its key: a hacked server can hide a newer state from you, or give a key the computer had before a new one,
  signed within the 7 days ([What a hacked server can and can't do](architecture.md#what-a-hacked-server-can-and-cant-do)).
- Only the configuration goes to the standard output: what the chain and the state bring, and the warnings, go to
  the error output.

## Files from your own disk

A file that isn't text (an installer, a driver) can't be shown, so it is never signed from the panel. Add it from
your own disk instead, at its path in the company's state:

```bash
wmanager-sign add-file Acme groups/office/files/printer-driver.cab ~/Downloads/driver.cab
```

`wmanager-sign` hashes the file as it reads it, gives it to the server (up to 4 GB; the server checks the hash), and
signs the next state with it, showing it as added from that file, when, its size and the start of its hash. Once
that state is signed, it remembers the file as added here, so a later state that keeps it, or names it at another
path, is shown and signed here; a file you didn't sign the state of isn't remembered, and another administrator's
`wmanager-sign`, which didn't add it, signs no state that adds it.

## Installers

An installer made on the company's page is the release's signed `wmanager-agent.exe` with a tag (the server, a
token, the company and its admin chain). A hacked server can make an installer of its own: the agent checks the
chain against the fingerprint typed at the computer, but not who made the program. Check it before it goes on a USB
drive:

```bash
wmanager-sign check-installer Acme wmanager-agent-Acme.exe                         # against the state's certificate
wmanager-sign check-installer Acme wmanager-agent-Acme.exe release-certificate.cer # before a state names one
```

It checks the Authenticode signature (SHA-256, RSA or ECDSA, a certificate whose extended key usage is code signing,
which the release's certificate must have; `internal/certtag`):
the file's hash as the signature names it, the signed attributes, and the signer's signature, by the release's
certificate, which the company's state names by its SHA-256. The `release-certificate.cer` given counts only before
a state names one, from the release's page: one that isn't the state's is refused, not taken instead (a hacked
panel could say "check with this one"). Then the tag: this server, this company, and an admin chain that checks
against the company's fingerprint, is no older than the chain held here (an older one would bring back the keys
removed since) and doesn't leave it. An untagged file is said to be the release's agent as it is. Until releases are signed for good (stage 6),
their certificate is a self-signed test one, for which Windows shows an unknown publisher: this check is then what
tells a genuine installer.

## The audit log

Each time `wmanager-sign` lists your companies, it reads each company's whole audit log from the server, links it
itself from the first entry (each entry's hash is the SHA-256 of the hash before and the entry's bytes), and checks
that it leads to the newest entry it saw from that server. It shows that entry as `<number>:<hash>`, which can be
compared with the heads in Loki (`wmanager-server audit verify company:<id> <number>:<hash>`). When the history no
longer leads there (changed, or restored from an older backup), it says so, keeps the entry it saw, and the run
ends with an error. Once you know why (a server moved or restored), take the log as it is now:

```bash
wmanager-sign audit accept Acme
```

**A log cut at its start** (v1.3, [Retention](server.md#retention)): a company's state may sign a period for its audit
log (`audit_keep`, 730 days or more), past which the server cuts the oldest entries off, leaving an anchor (the last
entry cut) that the log is linked from. `wmanager-sign` remembers the entries it saw within the period, the first of
each day and the newest, each with the time it saw it by this computer's clock (older ones it forgets; keeping the
first of a day lets a cut reach up to a day further than the leeway below). A new cut is broken when the newest state
held here keeps the log whole, when its anchor passes an entry seen here less than the period ago (a day's leeway for
the clocks: the entries after one were added after it was seen, and a cut takes only entries older than the period),
when it stands on an entry seen here with another hash, or when it takes the log's newest entry; otherwise the log
is checked from the anchor on. A cut taken once isn't judged again (a period changed later doesn't make it broken),
and the first time a log is seen here, nothing judges its cut, as nothing judges its history before. An entry seen by
a `wmanager-sign` older than v1.3 has no time: it counts as seen now. `audit accept` shows the anchor, takes it with
the newest entry, and keeps the entries seen before for their times only (the entries numbered after one were added
after it was seen, whatever history the server shows now). A `wmanager-sign` older than v1.3 calls a cut log broken:
update it first.

## What it refuses

- **A chain that doesn't start with the one it holds**, whatever id the server lists the company under. A server
  showing an older chain gets the lists it lacks back (from an administrator), and nothing is signed on the older
  one. A server showing a chain that leaves the held one, or another chain for the company, is an alarm (it could
  bring back a removed key): nothing is signed, and the other administrators should know.
- **A key whose fingerprint wasn't typed.** The server only says which keys its members registered; the 32
  characters typed, as the key's owner reads them out, decide which one goes into the list.
- **A clock more than 10 minutes off the server's**, before it signs.
- **A state it can't show whole**, another state with the serial it holds (an alarm), and a newer one not signed
  by a key of the newest admin list.
- **A synced passkey**, and a key made without your PIN (or fingerprint) and touch.
- **A computer's WireGuard key it didn't sign**, or signed more than 7 days ago, as a peer for the VPN server
  ([WireGuard keys](#wireguard-keys)), and a lost computer's.
- **A lost or found mark** of a computer the state verified here doesn't list, or with the start of its id typed
  wrong ([A lost computer](#a-lost-computer)).
- **A company the server says is closed** by its owner (v1.3, requirement 26c; [Removing a
  company](server.md#removing-a-company)): `wmanager-sign` (and `companies`) lists it as closed, under the name it
  is held as, with when and the time after which it is deleted unless opened again, and signs nothing for it (the
  server refuses too, 410). That is the server's word: while it says so, the company's chain, state and audit log
  aren't read here either, as with any company a server withholds. A company that **requires its SSO**, the
  connection's code made in a session not signed in through it, is listed as such: nothing is signed for it until a
  code from such a session. A company held here that the server doesn't list (removed from the server, or your
  account taken out of it) is told as such; what is held of it here is kept.

## What it keeps

In a folder only you can open: `$WMANAGER_SIGN_HOME`, or `~/.config/wmanager-sign`.

| File | What it is |
| --- | --- |
| `server` | the server connected last |
| `servers/<host>[_<port>]/token.json` | the connection's token, until it ends |
| `servers/<host>[_<port>]/keys.json` | the signing keys made here: their public keys and credential ids |
| `companies/<id>.json` | each company's fingerprint, the whole chain it checked, the name it had when it was taken, the id each server gives it, the newest state it checked, the newest it signed, one signed by an administrator removed since, the newest audit entry it saw from each server, and the files added here |

A company is kept under its own id (the hash of its first admin list), not under the id a server gives it: a
server that lists it again under a new id meets the chain held. Commands find a company by the name it had when it
was taken, and say so when the server now calls it otherwise.

The chains are what protects you against a server that lies about them: keep the folder in your backups. The
signing keys themselves never leave the security keys. They are discoverable (resident) credentials of the relying
party `wmanager-sign.invalid`, which no website can claim, so the same security key also signs from another
computer, where `wmanager-sign` finds which of its keys signed by the signature. Each key made takes one of the
security key's places for them.

Other commands: `wmanager-sign key list` lists the keys made here; `wmanager-sign disconnect` forgets the
connection here (the panel's "Disconnect wmanager-sign everywhere" ends it on the server too).

Options before the command: `-server https://...` for another server than the one connected last, and `-lang` for
the language (or `WMANAGER_LANG`, then the system's locale); see [Languages](languages.md).
