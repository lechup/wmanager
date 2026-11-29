# The company's state: edited, signed, held

> Stage 4 of the [Implementation plan](implementation.md): what a company's computers have, edited in the panel,
> signed in `wmanager-sign`, checked and written by the agent, and read by the payload. The design behind it is
> [The company's state](architecture.md#the-company-s-state), [People and their rights](architecture.md#people-and-their-rights)
> and [Signed statements](statements.md). Decided 2026-11-29: the content is edited in **editors of the panel** (not
> imported from a folder), and the agent writes the verified copy in a **new JSON format**, which the PowerShell
> payload is changed to read.

## What a state holds

The state is today's management source and the company's part of `provision.config.psd1`, as one signed JSON
statement (`verify.State`, [Statements](statements.md#state)) and the files it names by their SHA-256:

| Today | In the state |
| --- | --- |
| `groups.psd1`: `Default` and `Computers` | `default`: the groups of a computer the state doesn't name (decided 2026-11-28: a new computer gets them); `computers`: each by its id, with its name and groups |
| `choco-reqs.txt` (common), `groups/<g>/choco-reqs.txt` | files of those paths, in today's line format |
| `groups/<g>/{scripts,jobs/hourly,jobs/daily,jobs/weekly,logon,startup,events}/*.ps1`, other files of a group | files of those paths, with today's comment lines (`wmanager-secrets`, `wmanager-run-as`, `wmanager-at`, `wmanager-event`, `wmanager-event-gap`) |
| `version.psd1` | `version` (stage 6 checks it against the signed releases) |
| `provision.config.psd1`: update days and time, Chocolatey's install address and sources, removed apps, debloat, privacy, the default browser, the administrator account's name, the logs' days, the scripts' and jobs' time limits | `settings` (new): the same keys, as JSON, checked strictly |
| its `Secrets` | `secrets`: each name with the salted hash of its value; the values on the server ([Secrets](architecture.md#the-company-s-state)) |
| its `Management`, `ReqsSources`, Loki and Healthchecks keys, `PromptComputerName` | nothing: the server, enrollment and the logs replace them |
| — | `people` (4a, requirement 24): each person who isn't an administrator, with their signing keys, units (groups, computers), rights and the secrets their jobs may use |

Paths follow today's rule (`Test-WmManagedPath`: letters, digits, `.`, `_`, `-`, segments joined by `/`, no device
name, no segment ending in a dot), and the same folders mean the same things. Only the files of a group's folders
that today's payload runs count; the rest of a group's files are its payload files, as today.

`settings` is checked by `verify.ParseState` member by member (unknown members refuse the state), so a hacked server
can't slip in a setting the computers would act on. A key left out takes today's default.

## Editing in the panel

Each change is made in a **draft**: the panel keeps one draft of the next state per company, which an administrator
edits and `wmanager-sign sign` shows and signs (the draft's format is [Statements: a state's draft](statements.md#a-states-draft),
with `default`, `settings` and `people` added). Text files are kept on the server by their hash as they are saved
(`statements.PutFile`); files that aren't text come only from `wmanager-sign add-file`. The editors:

- **Groups:** make, rename and remove a group; `default`; a group's files at a glance.
- **Computers:** the enrolled ones, with their last contact; each one's groups. A computer the state doesn't name yet
  gets the default groups; one added to the state is shown with the first 8 characters of its id, which
  `wmanager-sign` asks for again.
- **Package lists:** the common list and each group's, a line at a time, checked as the payload parses them
  (`name[@version|@latest] [!noupdate] [!signer="CN"] [| choco arguments]`), with the merge's result shown per
  computer (a group's line replaces the common one; two groups differing: the first wins, with a warning).
- **Scripts, jobs and triggers:** a group's `.ps1` files in a text editor, their kind by their folder; the comment
  lines checked as the payload reads them, and shown as fields (run as, at, events, secrets).
- **The library:** the items of the release's `library/` with their summary and revision; adding one to a group
  copies it in (UTF-8 with BOM, CRLF, a script with its `NN-` prefix), as `tools/groups.ps1 enable` does today,
  with its settings (the variables at its top) edited there; a group's copy older than the library's is shown.
- **Settings:** a form of `settings`, with today's defaults shown.
- **People** (4a's last part): who, their units and rights, their keys (registered from their own `wmanager-sign`,
  added by an administrator after typing the fingerprint, as for administrators), the secrets their jobs may use.

The panel checks everything it can as it is typed; `wmanager-sign` checks it all again before it signs, and shows the
difference from the state it holds, each file whole or as its changed lines (as it does now).

## On the computer

The agent takes a state only as [The agent's protocol](agent.md#what-the-agent-keeps) says, then fetches every file it
names (`GET /api/agent/v1/files/<hash>`, signed like every request), checks each against its hash, and writes the
**verified copy** to `C:\ProgramData\wmanager\state\managed` (SYSTEM's and the administrators'):

```
state\managed\state.json     the signed state as the agent took it: the statement, its signature, and the
                             computer's own part resolved (its groups, in order), JSON
state\managed\files\<path>   each file of the state, by its path
```

It is staged in `managed.new` and swapped, as today. The payload reads `state.json` (`ConvertFrom-Json`) instead of
`manifest.psd1` and `groups.psd1`, and asks the agent to check the copy before it acts on it
(`wmanager-agent verify`, the same code the agent used), instead of checking an Authenticode signature itself. What
the payload does with the content (packages, scripts, jobs, triggers, events, logon and startup scripts) stays as
today. Secrets (4b): the values a computer's scripts declare, fetched with their salts, checked against their
hashes, kept for SYSTEM with DPAPI.

## The parts, one pull request or more each

1. **4a-1 the state's new members:** `default` and `settings` in `verify.State` and the draft, the server's draft of
   the next state per company (made, edited, read), and `wmanager-sign` showing their changes.
2. **4a-2 groups, computers and package lists** in the panel, with the lists' parser in Go.
3. **4a-3 scripts, jobs and triggers** in the panel, with the comment lines' parser in Go.
4. **4a-4 the library and the settings** in the panel.
5. **4a-5 people and their rights:** `people` in the state, their keys and rights in the panel and `wmanager-sign`,
   and the agent's check of a person's job or stop (stage 5 runs them).
6. **4b-1 the agent's files and verified copy:** fetching and checking the files, `state.json`, `wmanager-agent
   verify`.
7. **4b-2 the payload on the JSON copy**, the settings from the state, secrets; then the logs and the inventory, as
   the plan says.
