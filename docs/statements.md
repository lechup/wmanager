# Statements

> The JSON form of what a computer acts on, as `verify/` reads it (stage 2a of the
> [Implementation plan](implementation.md)). The design behind them is
> [Signed statements](architecture.md#signed-statements).

A statement travels as its exact bytes with one signature:

```json
{"statement": "<the bytes, base64>", "key": "<the signing key's id>",
 "authenticator_data": "<base64>", "client_data_json": "<base64>", "signature": "<base64>"}
```

The key signs its authenticator data followed by the SHA-256 of the client data, which holds the SHA-256 of the
statement's bytes as its challenge (relying party `wmanager-sign.invalid`, origin `wmanager-sign:v1`). Nothing is put
into a canonical form: the hash is of the bytes as they are.

Every statement is a JSON object with exactly the members of its type, each once, in its exact case and, at its top
level, none missing or null (the members marked so below may be left out; a list or map inside, such as a
computer's groups, may be empty); an unknown member, a missing one, a member twice, another case or
data after the object refuse it. Its size is checked before anything is read: an admin list up to 256 KiB, a state
up to 8 MiB, a job or a stop up to 1 MiB, a session up to 16 KiB. Except for the first admin list, which is checked
against the fingerprint first, the signature is checked before the statement is read. Every one has:

| Member | What it is |
| --- | --- |
| `format` | `1` |
| `type` | `admins`, `state`, `job`, `stop` or `session` |
| `signed_at` | when `wmanager-sign` signed it (RFC 3339) |
| `company` | the company's id (64 hex characters), in every statement but the first admin list |

Hashes are SHA-256 in lower-case hex. A key's id is the SHA-256 of its COSE public key, which names its algorithm
(ES256 on P-256, EdDSA on Ed25519, RS256 of 2048 to 4096 bits with exponent 65537). Names (of administrators,
computers, people) have 1 to 100 characters, with no control or formatting character (no bidirectional override)
and no space around them. Paths have letters, digits, `-`, `_`, `.` and `/`, are relative, and have no part `.` or
`..`.

## admins

```json
{"format": 1, "type": "admins", "signed_at": "2026-11-28T09:00:00Z",
 "nonce": "<128 random bits, the first version only>", "sequence": 1,
 "administrators": [{"name": "Anna", "keys": [{"id": "<key id>", "cose": "<COSE key, base64>"}]}]}
```

- The first version (`sequence` 1) has a `nonce` and no `company` or `previous` (the three may each be left out); it
  is signed by one of its own keys. Its hash is the company's id, and the first 128 bits of that, as
  `7F3A-91C2-...`, are the company's fingerprint.
- Each later version has the next `sequence`, the `company`, `previous` (the hash of the version before) and no
  `nonce`, and is signed by a key of the version before.
- A key appears once in the whole list; 1 to 100 administrators, 1 to 20 keys each; `sequence` at most 2^53.
- **A chain received later must start with the one held**, byte for byte: a computer, or `wmanager-sign`, refuses
  an older chain or one that leaves its own at any list, since either could bring back a key removed since.

## state

```json
{"format": 1, "type": "state", "signed_at": "...", "company": "...", "admins": 3, "serial": 42,
 "server": "https://wm.example.com", "release": "<hash of the release certificate (DER)>",
 "computers": [{"id": "<hash of its public key>", "name": "OFFICE-03", "groups": ["office"]}],
 "default": ["all"], "default_new": [],
 "files": {"groups/office/choco-reqs.txt": "<hash>"},
 "version": {"name": "v1.0.0", "files": {"Provision.ps1": "<hash>"},
             "groups": {"pilot": {"name": "v1.1.0", "files": {"Provision.ps1": "<hash>"}}}},
 "settings": {"update_days": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"], "update_time": "12:00",
              "chocolatey_install_url": "https://community.chocolatey.org/install.ps1",
              "chocolatey_sources": [{"name": "chocolatey", "url": "https://community.chocolatey.org/api/v2/",
                                      "priority": 0, "enabled": true, "user": "", "password_secret": ""}],
              "skip_running_packages": true, "running_process_map": {"googlechrome": ["chrome"]},
              "rerun_debloat": true, "debloat": {"remove_apps": true, "onedrive": true, "policies": true, "edge": true},
              "privacy": true, "remove_appx": ["MSTeams"],
              "default_browser": {"package": "googlechrome", "name": "Google Chrome", "prog_id": "ChromeHTML"},
              "admin_account": "", "log_retention_days": 90, "script_timeout_minutes": 15, "job_timeout_minutes": 10,
              "rustdesk_server": "rustdesk.example.com"},
 "secrets": {"WifiOffice": "<salted hash of the value>"},
 "people": [{"name": "Ewa", "keys": [{"id": "<key id>", "cose": "<COSE key, base64>"}], "groups": ["office"],
             "computers": ["<computer id>"], "rights": ["jobs"], "secrets": ["WifiOffice"]}],
 "actions": [{"name": "restart", "script": "actions/restart.ps1", "groups": ["office"], "run_as": "system",
              "params": [{"name": "delay", "min": 0, "max": 60}], "per_hour": 2, "limit": 120}]}
```

The members are those of [The company's state](state.md#what-a-state-holds). **Every member is written out**,
nested ones too, and none is null (`verify` compares the state with what it writes for it, as canonical JSON): what
a computer acts on is what `wmanager-sign` showed, never a default filled in for a member left out. The exceptions
are the members of the format's later levels, each left out of a state the older agents take: `maintenance` (v1.1),
`audit_keep` (v1.3), `networks`, a computer's `mac` and an action's `targets` and a parameter's `kind` (v1.4,
[level 5](state.md#what-a-state-holds)), and `activity` (v1.5, [level 7](state.md#what-a-state-holds)); when one is
there, all of it is written out too. A new company's draft starts
with the default settings (`verify.DefaultSettings`), the serverless version's example ones.

- `admins` is the sequence of the admin list it is signed under, and it is signed by a key of that list. A computer
  takes a state only under the newest list it holds, and only after the one it has: states are ordered by `admins`
  first, then by `serial` (decided 2026-11-28). So a state under a later list replaces any under an earlier one,
  whatever its serial: a key removed from the list, perhaps stolen, can't keep the computers by signing a state
  with a serial no other can pass. Serials count within each list (the first state under a list is 1), so such a
  key's serials don't use up those of the next list either. A state the computer holds is checked again under the
  list it names: only `admins` is read before its signature, to pick that list's keys (`Chain.CheckState`), as a
  mark's `type` is. `serial` is at most 2^53. The server sends a computer only a state under the newest list.
- `server` is `https://host[:port]`, written in lower case, with no user, path, query or fragment: a server can't
  move the computers. It is written exactly as `internal/serveraddr` writes a server's address, which the agents and
  `wmanager-sign` keep and compare with it as text: no default port (`:443`), a host name whose last label starts
  with a letter (not `10.1` or `0x7f.1`, which some resolvers read as addresses), an IPv4 address in its dotted form,
  or an IPv6 one in its short form (`[::1]`, not `[0:0:0:0:0:0:0:1]`; not an IPv4-mapped one, `[::ffff:...]`).
  Another spelling is refused. Since that check became `serveraddr.Normalize`'s (December 2026, before the first
  release) a `server` that an earlier build took is refused when it is an IPv6 address not in its short form, an
  IPv4-mapped one, an IPv4 address with leading zeros, or a host name whose last label starts with a digit: such a
  state no longer reads, and the next one is signed from a `wmanager-sign` connected with the address in its form.
- A computer has at most 100 groups, each once. `default` is the groups of every computer listed, before its own;
  `default_new` is the groups of a computer not listed, and nothing else (`verify.State.ViewOf`, decided
  2026-11-29). A computer takes the version of the first of its own groups that has one in `version.groups`, then of
  its default groups, then `version`'s.
- Group names are the payload's (a letter, digit, `_` or `-`, then up to 62 of letters, digits, `.`, `_` and `-`), not
  ending in a dot and not a device's name (`CON`, `NUL`, `COM1`...), each once regardless of case. Secret names are
  those scripts declare (a letter, then up to 63 of letters, digits and `_`), each once regardless of case: each is
  the variable `WMANAGER_SECRET_<NAME>`.
- File paths are the payload's: segments of letters, digits, `.`, `_` and `-` joined by `/`, none ending in a dot or a
  device's name, no two the same regardless of case (they are one file on the computer), and no file where another
  path has a folder. Versions are release tags, `vX.Y.Z` with an optional `-suffix` .
- `settings` are checked value by value as the payload takes them: `admin_account` as `Test-WmAccountName`; a
  Chocolatey source an address, a folder or a share; `chocolatey_install_sha256` (level 6, written only when set, so
  not in the example above) 64 hexadecimal digits; the default browser's name with nothing XML would read as
  markup (it is written into Windows' default associations); the packages of `running_process_map` once regardless
  of case. A Chocolatey source's password is the name of one of the state's secrets (`password_secret`), never a
  value.
- `people` (requirement 24): each name and key once (neither an administrator's name nor a key of the admin list), their
  computers and secrets the state's, their rights among `jobs` and a session's `screen`, `keyboard`, `files` and
  `privacy`. `wmanager-sign` takes a person's new key only with its fingerprint typed, as the person's own `wmanager-sign` shows it.
- `actions` (requirement 18, stage 5b): the actions approved in advance, the panel's to start without a key. Each named
  once (`[a-z][a-z0-9-]`, at most 40), at most 50; its `script` a path among the state's files (the library's item,
  `actions/<name>.ps1`; a computer gets it in its copy only when one of its groups may run it); its `groups` the
  state's (one at least); `run_as` `system` or `user`; `per_hour` 1 to 60, the runs a computer takes in an hour;
  `limit` 1 second to a day. Its `params` (at most 10, each named once, `[a-z][a-z0-9_]`): a whole number within
  `min` and `max` (both, within a billion), or one of `choices` (1 to 20, letters, digits and `_.-`): never free
  text. A run is asked with each of its parameters, nothing else (`verify.Action.CheckParams`). The one exception
  (v1.4, [level 5](state.md#what-a-state-holds)) is `wake`, the agent's own code: `script` `""`, run as `system`, its
  `targets` the groups whose computers it may wake, and one parameter `{"name": "computer", "kind": "computer"}`, a
  computer's id the agent checks is the state's and in a target group; no other action has `targets` or a `kind`.
- `computers[].mac` (v1.4, level 5): a computer's cable adapter's MAC address, lower case with colons, which `wake`
  sends to; `networks` (v1.4, level 5): the networks an administrator gave a site, with the work done there.
- `activity` (v1.5, level 7): the statistics of the computers' use, on or off, the day it was announced, the start,
  the notice in the company's languages and the groups left out ([level 7](state.md#what-a-state-holds)).

- A secret's hash is the SHA-256 of `wmanager secret v1`, a zero byte, then the company's id (hex), the name, the
  salt (128 random bits, made in `wmanager-sign` for each value) and the value, each with its length first as 4
  bytes, big-endian (`verify.SecretHash`). The salt is kept with the value on the server, not in the state.

### A state's draft

What the panel prepares (stage 4a) and `wmanager-sign sign` reads, strictly (an unknown member refuses it):

```json
{"computers": [{"id": "...", "name": "OFFICE-03", "groups": ["office"]}],
 "default": ["all"], "default_new": [],
 "files": {"groups/office/choco-reqs.txt": "<hash>"},
 "version": {"name": "v1.0.0", "files": {"Provision.ps1": "<hash>"}, "groups": {}},
 "release": "<hash of the release certificate (DER)>",
 "settings": {"update_days": ["Monday"], "...": "every setting, as in the state"},
 "secrets": ["WifiOffice"], "people": [], "actions": []}
```

With `"maintenance": {...}` too once the company's computers take it (as in the state), `"networks": [...]` (v1.4)
once they take level 5, and `"activity": {...}` (v1.5) once they take level 7, its `announced` day whatever
`wmanager-sign` sets (below); an older `wmanager-sign` refuses a draft with them. `wmanager-sign` sets the rest:
the format, type, time and company; the newest admin list's sequence; the serial, one
more than the highest it knows under that list
(the newest state it verified and the newest it signed; it signs nothing when the computers report a newer one); the
server, the one it is connected to; the activity member's announced day, by its own clock (its local date): the state
held's while gathering stays on, today when it turns on after a state with it off or missing (or after a state held
not here, whose computers' ids and secrets are typed too: so the first state after an administrator's removal,
when the newest was theirs, announces gathering anew and the computers show the notice again), none while off; and
each secret's hash, kept from the state it holds or made from a value typed now (again when the server lacks the
value). It shows every change from the newer of the state it verified
and the one it signed, and from any other state some computers may have: each new or
changed file fetched by its hash and checked (a file that isn't text can't be shown, so it comes only with
`add-file`), each new hash of wmanager's version, and the release certificate's. It asks for each new computer's
fingerprint (the first 128 bits of its id), as its installer showed it. Until stage 6 it doesn't check the release
and the version against the signed releases, and says so.

## job

```json
{"format": 1, "type": "job", "signed_at": "...", "company": "...", "id": "<128 random bits>",
 "computers": ["<computer id>"], "script": "<hash>", "run_as": "system", "secrets": [],
 "start_after": "...", "expires": "...", "limit": 600}
```

`run_as` is `system` or `user`; `expires` is after `start_after` and `signed_at`, and at most 7 days after
`signed_at`; `limit` is 1 second to a day; computers and secrets each once. When a job may run (the time floor, ids seen before) is stage 5.

A job of a library item with values (v1.3, requirement 31a; [Single jobs](architecture.md#single-jobs)) has two
members more, neither in a job without them (an agent of v1.2 refuses a job with them, as it should):

```json
{"item": "employee-join", "values": {"account": "jkowalski", "full_name": "Jan Kowalski"}}
```

`item` is a library item's name (`[a-z0-9][a-z0-9-]`, 63 characters at most), its job run as `system`; `values` only
with an item, at most 32, each named `[a-z][a-z0-9_]` (32 characters at most), each one line of printable UTF-8 of
1000 bytes at most without space around it (no control, formatting, invisible or line-separating character); neither
given empty. Whether
they are the ones the script takes, as its rules say, and whether the job lives no longer than the script allows, is
checked against the script (`CheckJobScript`), wherever the script is at hand. The draft has the same two members.

### A job's draft

```json
{"computers": ["<computer id>"], "groups": ["finance"], "script": "<hash>", "run_as": "system",
 "secrets": ["WifiOffice"], "start_after": "<optional>", "valid_for": 86400, "limit": 600}
```

`wmanager-sign` turns the groups into their computers from the state it verified, as everywhere a group counts
(`verify.State.ViewOf`): a computer is in a group through `default` or its own groups, the case of a group's name
ignored (the panel's job form shows the same computers). A computer added to a group later doesn't run the job. It
refuses a group no computer of that state is in, a computer or a secret that state doesn't have, makes the job's
random id, and counts `expires` from the time it signs (`valid_for` seconds, at most 7 days); `start_after` left out
is the time it signs. It shows the computers by their names in that state, who the job runs as, its secrets, its
times and the whole script, fetched by its hash.

## stop

```json
{"format": 1, "type": "stop", "signed_at": "...", "company": "...", "job": "<job id>", "computers": ["<computer id>"]}
```

A stop's draft is `{"job": "<job id>", "computers": ["<computer id>"]}`: `wmanager-sign` finds the job among the
company's signed jobs and refuses a computer the job doesn't run on. The server keeps a stop only for a job it has.

## session

```json
{"format": 1, "type": "session", "signed_at": "...", "company": "...", "id": "<128 random bits>",
 "computer": "<computer id>", "person": "Anna", "viewer_key": "<base64>",
 "may": ["screen", "keyboard", "files", "privacy"], "open_by": "...", "max_length": 3600}
```

`person` is the name the admin list gives the key that signed it (the black screen of privacy mode shows it);
`open_by` is within 15 minutes of `signed_at`; `max_length` is a minute to 12 hours. Remote support comes in v2.

## lost and found

```json
{"format": 1, "type": "lost", "signed_at": "...", "company": "...", "computer": "<computer id>", "admins": 3,
 "action": "lock", "message": "Lost laptop of ACME: please call +48 600 100 200"}
{"format": 1, "type": "found", "signed_at": "...", "company": "...", "computer": "<computer id>", "admins": 3}
```

v1.2, requirement 30 ([A lost computer](v1.2.md#30-a-lost-computer)). One computer, no expiry. `action` is `lock`
(BitLocker's recovery) or `wipe` (Windows reset); `message`, optional, is at most 300 characters of one line of
plain text (letters, marks, digits, punctuation, symbols and spaces; no control, formatting, invisible or unassigned
character, no space around it), shown on BitLocker's recovery screen. `admins` is the admin list it is signed under:
the signing key must be an administrator's of that list and of every one after it (`Chain.VerifyMark`), so an admin
list without that key ends the mark for good, even if a later list adds the key again; it is signed again under the
new list. Only the mark's type is read before its signature is checked (to pick its size limit and members). Of a
computer's marks, the newest by `signed_at` (whole seconds) stands, `lost` and `found` alike; when that one has ended,
none stands (an older mark doesn't come back) until one is signed again. The server refuses a mark signed more than 5
minutes past its own time (a fast clock would make the marks signed after it with a right clock older than it), and
one not signed after the newest it holds of the computer (an ended one too).
