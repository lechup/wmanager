# The company's state: edited, signed, held

> Stage 4 of the [Implementation plan](implementation.md): what a company's computers have, edited in the panel,
> signed in `wmanager-sign`, checked and written by the agent, and read by the payload. The design behind it is
> [The company's state](architecture.md#the-companys-state), [People and their rights](architecture.md#people-and-their-rights)
> and [Signed statements](statements.md). Decided 2026-11-29: the content is edited in **editors of the panel** (not
> imported from a folder); the agent writes the verified copy in a **new JSON format**, which the PowerShell payload
> is changed to read; and the default groups are **two lists**, `default` and `default_new` (below).

## What a state holds

The state took the place of the serverless version's management source and the company's part of its
`provision.config.psd1` (both gone in stage 7): one signed JSON statement (`verify.State`, [Statements](statements.md#state)) and the files it names by their SHA-256:

| Before v1 (gone in stage 7) | In the state |
| --- | --- |
| `groups.psd1`: `Default` and `Computers` | `default`, `default_new` and `computers` (below) |
| `choco-reqs.txt` (common), `groups/<g>/choco-reqs.txt` | files of those paths, in the same line format |
| `groups/<g>/{scripts,jobs/hourly,jobs/daily,jobs/weekly,logon,startup,events}/*.ps1`, other files of a group | files of those paths, with the same comment lines (`wmanager-secrets`, `wmanager-run-as`, `wmanager-at`, `wmanager-event`, `wmanager-event-gap`) |
| `version.psd1`, its version per group | `version`, and a version per group (`version.groups`); stage 6 checks them against the signed releases |
| `provision.config.psd1`: `UpdateDays`, `UpdateTime`, `ChocolateyInstallUrl`, `ChocolateySources`, `SkipRunningPackages`, `RunningProcessMap`, `RerunDebloat`, `Debloat`, `Privacy`, `RemoveAppx`, `DefaultBrowser`, `AdminAccount`, `LogRetentionDays`, `Management.ScriptTimeoutMinutes` and `JobTimeoutMinutes` | `settings` (new): the same keys, as JSON. A Chocolatey source's password is the name of a secret, never a value |
| its `Secrets` | `secrets`: each name with the salted hash of its value; the values on the server ([Secrets](#secrets)) |
| its `Management` source, `ReqsSources`, Loki and Healthchecks keys, `PromptComputerName` | nothing: the server, enrollment and the logs replace them |
| — | `people` (requirement 24): each person who isn't an administrator, with their signing keys, units (groups, computers), rights and the secrets their jobs may use; empty until 4a-5 edits it |
| — | `actions` (requirement 18, stage 5b): the actions approved in advance, each a library item with the groups whose computers may run it, its parameters' bounds, its runs an hour and its time limit ([statements](statements.md#state)); edited on the panel's "Actions approved in advance" page |

`people` and the version per group are in the format from the first part on: the agent parses a state strictly, so
a member added later would make agents that don't know it refuse every state.

**A computer's groups** (decided 2026-11-29): a computer the state lists gets the common package list, then
`default`, then its own groups, each once, in that order, as the common list, `Default` and `Computers` did. A
computer the state doesn't list yet (just enrolled) gets the groups of `default_new` only, which is empty unless an
administrator fills it, and not the common list: a computer enrolled with a leaked token holds the signed statement
(as every computer of the company does: it has no secret in it) and gets nothing to run until a signed state lists
it. The panel says that whatever `default_new` holds, its secrets included, reaches every computer enrolled, by
anyone holding a token. The same Go code resolves the groups on the computer and, for what it serves, on the
server.

**Names and paths** follow the payload's rules, and `verify` checks them, so a server can't make two files of one path on
NTFS: paths of letters, digits, `.`, `_` and `-`, segments joined by `/`, no device name (`CON`, `NUL`, `COM1`...),
no segment ending in a dot, and unique regardless of case (`groups/Office/x.ps1` and `groups/office/x.ps1` are one
file on the computer); group names as the payload takes them (`^[A-Za-z0-9_-][A-Za-z0-9._-]*$`, at most 63 characters, not ending
in a dot), compared regardless of case; secret names as the scripts declare them
(`^[A-Za-z][A-Za-z0-9_]{0,63}$`), unique regardless of case, since each becomes the variable
`WMANAGER_SECRET_<NAME>`. Only the `.ps1` files directly in a group's folders run; the rest are its payload files.

`settings` is checked member by member (an unknown member refuses the state), so a hacked server can't slip in a
setting the computers would act on. Every key is written out (as every member of the state is,
[Statements](statements.md#state)), and a new company's draft starts with the default settings. `AdminAccount` names the account made at
provisioning; the computer keeps the name it was provisioned with (a later restore of a backup reads it).
`rustdesk_server` (in wmanager-server's settings only) is the company's RustDesk server, a host's
name or an address without a port, or "": what an isolated computer lets through besides the wmanager server
([Isolating a computer](agent.md#isolating-a-computer)), signed so a hacked server can't widen an isolation.

`maintenance` (v1.1, requirement 34, [its design](v1.1.md#34-maintenance-windows)) is the one member a state may
leave out: without it the computers do as v1.0's did (none restarts by itself). With it:

```json
"maintenance": {"restart": true, "notice_minutes": 15, "deadline_days": 3, "install_updates": true,
                "windows": {"office": {"days": ["Monday", "Friday"], "start": "18:00", "end": "22:00"}}}
```

`restart`: a computer that needs a restart restarts in its window, after a notice of `notice_minutes` (1 to 60) to
the signed-in user, who may postpone it for `deadline_days` (0 to 14). `install_updates`: the scheduled update
installs Windows' updates in the window (requirement 15: security, critical, rollups, definitions and plain
updates), `update_drivers` drivers too (never firmware), with them only; each is left out when false (so a state of
level 2, before
them, still reads), and a state naming them is level 3's (an agent of level 2 refuses it). `windows`: each group's, its days in the
week's order, from `start` to `end` (HH:mm, the computer's time; an end not after the start is the next day's). A
computer's window is that of the first of its groups that has one (its own before the default ones, as for the
version), else the company's: the scheduled update's days, from its time for two hours. An agent of v1.0 parses a
state strictly and refuses one with `maintenance`, so each agent tells the level of the format it takes
(`verify.MaintenanceLevel`, 3 for v1.1; in its poll, kept by the server), and the panel offers the member once every
computer of the company takes it; the next state then starts with it, the restart and Windows' updates on (decided
2026-12-02), for an administrator to change before signing. A computer of v1.0 enrolled after is warned of (on the page and where the
state is sent): it keeps its state until it runs v1.1; an agent put back to v1.0 says no level again and counts as
one. Signing it needs `wmanager-sign` v1.1: an older one reads drafts strictly too and refuses the member. A draft
saved before the newest state had the member keeps the newest's, so none is dropped unseen.

`audit_keep` (v1.3, requirement 26b, [its design](v1.3.md#26-retention-of-logs-and-output)) is the company's audit
log's period in days, 730 to 36600; left out, the log is kept whole. The agents don't act on it: it is signed so that
`wmanager-sign` knows what the server may cut off the log's start ([Retention](server.md#retention)), and judges a cut
by it. It is the format's level 4 (`verify.AuditKeepLevel`): an agent of v1.2 and before parses a state strictly and
refuses one with it, so, as for `maintenance`, the panel offers it once every computer of the company tells level 4
(`verify.StateLevel` is 4 since v1.3), and the state's page warns of a computer that doesn't. It is set on the
company's page "Retention", into the next state's draft.

**Level 5** (v1.4, [its design](v1.4.md#the-common-base-the-companys-networks); `verify.NetworksLevel`, and
`verify.StateLevel` is 5 since v1.4) adds three things, each left out of a state without it, so a state of level 4 is
written as before:

```json
"networks": [{"id": "3fba6824-e7fc-4543-a054-3f16f66d0167", "name": "Kraków, office", "site": "Kraków",
              "subnet": "192.168.10.0/24", "gateway_mac": "00:16:3e:77:00:01",
              "discovery": true, "monitoring": false, "wake": true, "snmp": ["SnmpPrinters"]}],
"computers": [{"id": "…", "name": "OFFICE-03", "groups": ["office"], "mac": "00:16:3e:77:01:02"}],
"actions": [{"name": "wake", "script": "", "groups": ["office"], "run_as": "system",
             "params": [{"name": "computer", "kind": "computer"}], "per_hour": 10, "limit": 60,
             "targets": ["office"]}]
```

- `networks`: the company's networks an administrator gave a site ([Networks](server.md#networks)), the only ones
  a computer does network work in. Each has the server's id of it (a UUID in lower case); a name ("" none) and its
  site's name (required), each as statements take names (at most 100 characters, no control, formatting or
  invisible character, no space around); its subnet (IPv4, a /8 to a /30, as its network's address); its router's
  MAC address (lower case with colons); the work turned on there; and the secrets SNMP's credentials may come from,
  each among the state's. Subnets behind one router don't overlap (a computer is in one network there); 200 networks
  at most; none is left out, not written as an empty list.
- `computers[].mac`: a computer's cable adapter's MAC address, which the wake action sends to.
- The action `wake`: the agent's own code, so no script; run as SYSTEM; its `groups` the computers that may send
  the magic packet, its `targets` the groups whose computers may be woken, its one parameter of the kind `computer`
  a computer's id, which the agent checks is the state's and in a target group (`State.MayTarget`). No other action
  has targets or a computer's parameter.

An agent of v1.3 and before parses a state strictly and refuses one with any of them, and a `wmanager-sign` of v1.3
a draft with them. As for `maintenance` and `audit_keep`, the panel offers them once every computer of the company
tells level 5. `wmanager-sign` shows each
network, a computer's MAC address and the wake action's groups and targets before signing, and their changes. Until
v1.4's later parts, an agent of level 5 takes such a state and does only the network work built so far; it sends
`wake` (part 17a, [agent](agent.md#actions-approved-in-advance)).

**Level 6** (`verify.InstallHashLevel`, and `verify.StateLevel` is 6 since) adds `settings.chocolatey_install_sha256`:
the SHA-256 of the install script at `chocolatey_install_url` (64 hexadecimal digits, either case), written only when
set, so a state without it is written as before. The payload runs Chocolatey's own install script
(`https://community.chocolatey.org/install.ps1`) only when it is validly signed (Authenticode) by "Chocolatey
Software, Inc.", and a mirror's (any other address) only with this SHA-256, checked; a mirror without it is refused
before anything is fetched. An agent of level 5 and before refuses a state with it, so the panel takes a new value
once every computer of the company tells level 6, and the state's page warns of a computer that doesn't while the
next state has one. `wmanager-sign` shows it added, changed and taken out as any other setting.

**Level 7** (v1.5, requirement 44, [its design](v1.5.md#the-notice-and-the-start-date); `verify.ActivityLevel`) adds
`activity`, the statistics of the computers' use, left out of a state without it:

```json
"activity": {"on": true, "announced": "2027-01-04", "start": "2027-01-18",
             "notice": [{"lang": "pl", "title": "Statystyki pracy", "text": "Od 18 stycznia…\n\nSzczegóły w regulaminie."},
                        {"lang": "en", "title": "Work statistics", "text": "From 18 January…"}],
             "left_out": ["laptops"]}
```

- `on`: whether the computers gather. `announced` is the day it was turned on (YYYY-MM-DD), which `wmanager-sign`
  sets by its own clock, its local date: today in the first state that turns it on after one with it off or missing,
  the state held's in the states after while it stays on; `""` while off. The draft's is not used.
- `start`: the first day gathered (YYYY-MM-DD, each computer's local date), at least 14 days after `announced` while
  on (`verify.ActivityNoticeDays`); while off `""` or a day the panel keeps.
- `notice`: the company's notice, one per language among wmanager's ten (`verify.ActivityLanguages`), each language
  once; a title (one line, at most 100 characters) and a text (at most 4000, lines split by `\n`), neither empty
  nor spaced around, with no control, formatting or invisible character. One at least while on. The computers show
  them one after another at Windows' sign-in, and the employee's page of the panel shows them.
- `left_out`: groups whose computers gather nothing: a computer in any of them, its own or a default group,
  regardless of case (`State.Gathers`).

`verify` refuses a start less than 14 days after the announced day, in `wmanager-sign` and on the computers;
`wmanager-sign` refuses an announced day moved while gathering stays on (`verify.CheckActivityAfter`), which its own
setting of the day never makes. A computer doesn't refuse one: it may have missed the states between (gathering
turned off and on again while it was away, so the announced day is new), and a refusal would leave it on its old
state for good. It takes the state and, as after a state with gathering off, gathers only 14 days after it shows
the new notice: it keeps which announced day's notice it showed and when ([agent](agent.md), part 44e-3). A state
held signed by an administrator removed since counts as none for `wmanager-sign`: the next state announces gathering
anew, and every computer shows the notice again and waits its 14 days.

`wmanager-sign` shows the member when anything of it changes, with what it was before: on or off with its days,
whether it turns on anew, the groups left out, each language's notice (whole when new or changed, its title when
unchanged or taken out; the letters of the ten languages shown as they are, `<` as `<U+003C>`); and, whenever
gathering is on before or after, the computers of either state that start or stop gathering by it (a group left out,
a computer's groups, the default ones, one taken off the list and so gathering by `default_new`'s groups), and
whether a computer just enrolled gathers.

Until part 44e-3b the agents tell level 6 (`verify.StateLevel`), so the server gives no state with the member; an
agent of part 44e-1 parses one with it but does nothing with it, and one of part 44e-3a acts on it
([The notice and the computer's 14 days](agent.md#the-notice-and-the-computers-14-days)).

## Editing in the panel

Each change is made in a **draft**: the panel keeps one draft of the next state per company, which an administrator
edits and `wmanager-sign sign` shows and signs (the draft's format is [Statements: a state's draft](statements.md#a-states-draft),
with `default`, `default_new`, `settings` and `people` added). Text files are kept on the server by their hash as they
are saved, in the same transaction as the edit naming them (`statements.EditNext`); files that aren't text come only
from `wmanager-sign add-file`. The editors:

- **Groups:** make, rename and remove a group; `default` and `default_new`; a group's files at a glance. A rename
  or a removal is kept with the next state: once a state signed from it is kept, the rights the panel gives by the
  group's name follow it, or go ([People's rights in the panel](server.md#peoples-rights-in-the-panel)).
- **Computers:** the enrolled ones, with their last contact; each one's groups. One added to the state is shown with
  the first 8 characters of its id; `wmanager-sign` asks for its whole fingerprint (the first 128 bits of the id),
  read from what its installer showed, not from the panel.
- **Package lists:** the common list and each group's, in a text box, checked as the payload parses them
  (`name[@version|@latest] [!noupdate] [!signer="CN"] [| choco arguments]`), with the merge's result shown per
  computer (a group's line replaces the common one; two groups differing: the first wins, with a warning). A
  catalog of packages wmanager suggests (v1.1, requirement 41) adds a package's line at the end of a list.
- **Versions and promoting** (v1.1, requirement 32): each package of the lists, what each line says and the versions
  the computers taking it have (their inventory's `packages`; the state's computers and those enrolled it doesn't
  list yet, with the groups for new computers; not one one of whose lists doesn't read, which takes none of its
  content); a computer takes its first group's line naming the package, else the common list's. "Promote" pins a group's version in the common list (its line's version changed,
  the rest of the line as it was; or, when the common list doesn't name the package, the group's line added with
  that version), in the next state, signed as always: the group's own version, or for a line without one the
  version most of its computers have (of as many, the newest), the version shown checked again when saved. The
  group's line stays (decided 2026-12-02).
- **Scripts, jobs and triggers:** a group's `.ps1` files in a text editor, their kind by their folder; the comment
  lines checked as the payload reads them, and shown as fields (run as, at, events, secrets).
- **Wi-Fi networks** (v1.1, requirement 39; a group's scripts page links it): a form per network that writes the
  group's copy of the library's `wifi`, its settings from the fields and its secrets
  line naming the secrets it uses (the password's, the `.pfx`'s for TLS, the login's two for PEAP with a login; none
  for PEAP with a sign-in), checked against the
  state: the secrets it names, the `.cer` and `.pfx` in the group's folder, a name the group hasn't for another
  network, 1 to 32 bytes without a double quote, the server's names host names; the names as the state spells them.
  Values are written as PowerShell literals with every kind of single quote doubled (an iPhone's "John’s iPhone"), no
  control character in any. Fields a kind of network doesn't use are written as fixed values. A copy changed by hand
  otherwise (or of another revision) is listed, edited in its script's editor; removing a network (its file's name
  typed, as a script's) removes its copy (`scripts/50-wifi-<name>.ps1`), and the computers its profile. The library page sends `wifi` there rather than
  copying it once.
- **VPN connections** (v1.1, requirement 40; a group's scripts page links it): a form per library item
  (`vpn-windows`, `vpn-wireguard`, `vpn-openvpn`) that writes the group's copy of it (`scripts/50-<item>-<name>.ps1`),
  its settings from the fields (each field's kind and form checked, the secrets and the group's files it names as the
  state spells them, the item's own rules: L2TP's key, IKEv2's authentication, no `/0` for WireGuard, OpenVPN's login
  for Mode auto only) and its secrets line (made at the end of the item's header when the item has none). WireGuard's
  form lists the group's computers (the state's and those enrolled that take the group as new ones) with the public
  key of the tunnel each one's inventory gives (as the server says it, the page says: the VPN server takes the keys
  from `wmanager-sign wireguard`, which checks each computer's signature), and an address for each (`NAME=address`, a row only for one of them
  or a name the list has). No network of length 0 however written (and `00` isn't 0, as on the computers); an
  OpenVPN `.ovpn` kept as text is checked as the computer checks it. The package an item needs (`wireguard`,
  `openvpn`) is added to the group's list when no list names it; a list that doesn't read here (from add-file, or
  with a mistake) stops the save with a word to add the package by hand. A copy changed by hand is listed, edited in its script's editor; removing one (its file's name typed)
  removes it from the computers.
- **The library:** the items of the release's `library/`, with their summary and revision; adding one to a group
  copies it in (UTF-8 with BOM, CRLF, a script with its `NN-` prefix), with
  its settings (the variables at its top) edited there. The server's copy of the library is only its word:
  `wmanager-sign`, which carries the library of its own release, shows a group's item as its changes from that
  library's revision (its settings, mostly), not as a new file.
- **Settings:** a form of `settings`, with the defaults shown.
- **Maintenance windows** (v1.1): the restart's rule (on or off, the notice's minutes, the deadline's days) and each
  group's window, once every computer takes them (above); shown by `wmanager-sign` as their changes.
- **The version and the release** (the full editor now, decided 2026-11-29, rather than in stage 6): the release
  certificate the computers accept, the server's own (`WMANAGER_AGENT_DIR`) in one click or another given by its
  certificate or its SHA-256, the page saying when it isn't the server's agent's; wmanager's version and the groups'
  own versions. A version names its release's files (the payload's ZIP and the
  agent, with their SHA-256) when the server keeps that release signed with the state's release certificate (stage
  6b, [Releases](server.md#releases)); none else, and its computers take none until a state names them. The page
  says which, and of a newer release. And **the secrets' names** (their values are typed in `wmanager-sign`).
- **People** (4a-5): who, their units and the rights the computers check (single jobs), their keys (registered from their own `wmanager-sign`, added by
  an administrator after typing the fingerprint, as for administrators), the secrets their jobs may use.
- **Networks** (v1.4, part 2d; from a network's page, [Server: networks](server.md#networks)): a network with a site
  put into the next state, as the server names it then, with its work (discovery, monitoring, waking computers) and
  the secrets SNMP may take there; or taken out (also from the state's page, for one the server no longer has).
  Offered once every computer takes [level 5](#what-a-state-holds); its site can't be taken away while the next
  state has it.
- **The wake action and the MAC addresses** (v1.4, part 17b; on the "Actions approved in advance" page): the groups
  whose computers may send it (the default groups at first) and those whose computers it may wake, both needed, and its
  runs an hour on a sender (its time limit 60 seconds); offered once every computer takes level 5. Each edit of the next
  state gives the computers it may wake their cable adapter's MAC address from their newest inventories (one with a
  default gateway first, a dock's in use, then the lowest), a computer whose newest has no cable adapter (on Wi-Fi)
  keeping the one it had; the others none, all none without the action (decided 2026-12-18). The state's page shows each
  computer's address, says how many differ from their inventories and has a button that takes them; the action page says
  how many it may wake and which have none (they can't be woken). A group renamed is so in its targets; removed, out of
  them (the action goes with its last). The changes made for employees' computers (31b: given, adopted, a leaver's) take
  no address from an inventory; they only take away that of a computer the action may no longer wake. The actions' page
  doesn't start it: a computer's page does (part 17c, [Waking a computer](server.md#networks): the server picks the
  senders); started otherwise (the API), the computer to wake is one the action may wake, not a sender, and the
  starter's as much as the senders are (a person's units, a token's: requirement 24).
- **Statistics of the computers' use** (v1.5, part 44e-2; `/c/{company}/state/activity`, linked from the state's
  page): on or off, the first day gathered, the notice in each of the ten languages (a title and a text, both or
  neither; the text's lines split by `\n` whatever the browser sends, without the spaces after them), and the groups
  left out, among the draft's (by their names there, whatever the case typed; a group renamed stays left out,
  removed it is no longer). Turned on only once every computer of the company takes level 7 (409 before); off then
  keeps the start, the notice and the groups for later, and while a computer doesn't take it off leaves the member
  out, so the state is one every computer takes (the state's page warns of a computer of v1.4 enrolled while the
  draft has it). On needs a notice and a start from the earliest the panel takes: 14 days after the newest state's
  announced day while gathering stays on there, else 14 days from today by the server's date; the page says to pick
  a later day when the state is signed later, as `wmanager-sign` checks the start against the day it signs. What is
  refused is shown again as typed. The announced day is `wmanager-sign`'s to set: the draft keeps the newest state's
  while gathering stays on (saved as it is, it is the newest state), none when turned on anew, and the next state
  settles once the state signed from it is kept whatever day that state was announced. A draft without the member
  keeps none when a state with it is kept: each state with the member comes from the next state, or from one
  `wmanager-sign` holds (signed again after a new admin list, or with a file or a job's values added), so the next state lacks it as an administrator took
  it out since, or as the server is behind the state `wmanager-sign` gives it (restored from a backup: the state's
  page says the next state is behind) (unlike `maintenance`, which the server adds as a default); `wmanager-sign` shows gathering
  turned off when it signs that. The page shows the newest signed state's member (on since when, off, or none).

The panel checks everything it can as it is typed; `wmanager-sign` checks it all again before it signs, and shows the
difference from the state it holds, each file whole or as its changed lines (as it does now). Go and PowerShell parse
the package lines and the comment lines with the same rules, from shared test cases (`tests/fixtures/`).

## What the server gives a computer

What a computer gets is worked out by the server from the company's newest state, the one the server offers the
computer (under the newest admin list, the agent's Go code resolving its groups in it):

- the files its groups name (the common list's too, for a computer the state lists);
- the values of the secrets its groups' scripts declare and, for a computer the state lists, those `settings` names
  (a Chocolatey source's password), each with its salt (4b-3); a signed job's secrets go to the computers the job
  targets (stage 5).

Asked for anything else, it answers "not found". A state the computer holds but hasn't applied when a newer one
replaces it may then lack files ("not found"): the computer takes the newer state at its next poll and applies
that. An honest server gives a computer enrolled with a leaked token only what `default_new` holds; a hacked server
can give out anything it has, which is why the values are checked against their hashes but can still be read.

## On the computer

The agent takes a state only as [The agent's protocol](agent.md#what-the-agent-keeps) says. The state it **holds**
(checked, kept in `held.json`) and the state it has **applied** (its files fetched, checked and written) are two
things: the agent fetches the files of a state held (`GET /api/agent/v1/files/<hash>`, signed like every request),
checks each against its hash, and only then writes the **verified copy** to `C:\ProgramData\wmanager\state\managed`
(SYSTEM's and the administrators'), staged in `managed.new` and swapped, and records it applied in its own
folder (`state\agent\applied.json`: the statement's hash and position), where putting an old copy of `managed` back
can't change the record. A server that withholds the files keeps the computer on the state it applied before, and
the agent asks again, also after a restart. Its poll says both positions (held and applied, a change of
[The agent's protocol](agent.md) in 4b-1's last part), so the panel can show a computer that holds a newer state than it runs;
`wmanager-sign`'s check of a newer state reported by the computers uses the held one.

```
state\managed\state.json     the signed state as the agent took it: the statement and its signature (the computer's
                             groups are not in it: they are worked out again from the statement and the identity)
state\managed\files\<path>   each file of the state the computer's groups name, by its path
```

The payload asks the agent: `wmanager-agent verify` checks
`state.json`'s statement under the admin list it names (as the agent checks a state held: a later list may drop its
signer), that it is the state applied (its hash, against `applied.json`), and prints **the computer's view** of it
as JSON: the statement's hash, the computer's groups in order (from the statement and the computer's identity), the
files it has with their hashes, and the settings. The payload acts on that view only, not on `state.json` read again
(which could be a newer state's by then), and checks each file's hash as it reads it, since the folder could change
after `verify`. A computer is the agent's when its program is in `C:\Program Files\wmanager`; without it the payload does
nothing (stage 7). The view is read under the lock the agent swaps its copy under; before the agent has applied a
state, nothing runs. The package lists are read checked, a group script is checked before it runs as SYSTEM, the
sign-in, startup and event scripts run from checked copies. The state's settings are the configuration the stages
read, by the keys `provision.config.psd1` had (`Use-WmAgentConfig`, in every run): the update's days and time (the task follows them), Chocolatey's sources (a source's password the value of
the secret it names, the state's; one the computer hasn't said), the running packages, debloat, privacy, the
apps removed, the default browser (set again at each update), the administrator account, the logs' days and the time
limits. While the agent's copy has no state to give (a swap under way, a copy it refuses), those of the state
applied last (`state\agent-settings.json`), so the computer doesn't go back and forth between the company's
settings and the defaults; before any state, the defaults, said so. The secrets' values are the
state's too, from the agent (`verify -secrets`,
[The agent's protocol](agent.md#fetching-the-secrets-values)): a script gets those
it declares, and one whose value the agent hasn't (withheld by the server, or none it could unseal, said)
doesn't run. They are SYSTEM's, for wmanager's scheduled runs: provisioning, run by an administrator, has none, and
leaves a package source whose password is one as it is, for the next scheduled update to set. What the payload does with the content (packages, scripts, jobs,
triggers, events, logon and startup scripts, and their state files: `scripts-done.txt`, `jobs-state.txt`, the
user-run scripts' state per person) is as it was before v1.

## Secrets

The values a computer's scripts declare are fetched with their salts, checked against their hashes in the state, and
kept for SYSTEM with DPAPI, as [The company's state](architecture.md#the-companys-state) says; a script gets only
those it declares, masked in its output. A Chocolatey source's password is such a secret, named in `settings`.

## The parts, one pull request or more each

1. **4a-1 the state's format:** `default`, `default_new`, `settings`, `people` (empty), the version per group, the
   stricter paths and names in `verify` (and in [Statements](statements.md)); the server's draft of the next state
   per company (made, edited, read), whose `release` and `version` start as those of the agent the server has
   (`WMANAGER_AGENT_DIR`: its certificate and version), so a state can be signed before their editor comes;
   `wmanager-sign` showing their changes; the shared test cases of the line formats.
2. **4a-2 groups, computers and package lists** in the panel, with the lists' parser in Go.
3. **4b-1 the agent's files and verified copy:** the files endpoint scoped by the computer's groups, held and
   applied, `state.json`, `wmanager-agent verify`; checked end to end on the test machine with a state made in the
   panel.
4. **4a-3 scripts, jobs and triggers** in the panel, with the comment lines' parser in Go.
5. **4a-4 the library, the settings, the version and the secrets' names** in the panel; the library in
   `wmanager-sign`.
6. **4b-2 the payload on the JSON copy** and the settings from the state; provisioning's reset of the folders'
   security (`Set-WmFolderAcl`, `icacls ... /reset /T`) leaves `state\agent` and the copy as the agent made them
   (SYSTEM's and the administrators' only), or the agent would refuse its folder (its first pull request).
7. **4b-3 secrets:** the values served by the computer's groups, kept with DPAPI, given to the scripts.
8. **4a-5 people and their rights:** their keys and rights in the panel and `wmanager-sign` (a person's new key signed
   only with its fingerprint typed), and the agent's check of a person's job or stop (stage 5 runs them:
   `verify.Chain.VerifyJobFor`, `VerifyStopFor` and `MayStop`).
9. **4b-4 the logs and the inventory:** the logs through the server (decided 2026-11-30), each company in its tenant
   in Loki (the company's id); the inventory built into the payload (decided 2026-11-30), kept with its changes,
   on each computer's page, and the company's list with filters.
