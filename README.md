# wmanager

Management of Windows 11 (Home and Pro) office computers, by a server no one can turn against them: a hacked
server can't make an enrolled computer run anything its company's administrators didn't sign with their security
keys.

On each computer it:

- removes Microsoft bloatware and services (Teams, OneDrive, Copilot, Widgets, Xbox, Outlook (new) and more),
- turns off telemetry (down to the minimum the edition allows), ads, suggestions and Bing in search,
- installs Chocolatey and the packages of the company's lists,
- optionally gives the computer a hidden administrator account and makes the person signed in a standard user,
  with both passwords typed at the computer (see [Administrator account](docs/provisioning.md#administrator-account)),
- puts the computer into groups: extra packages, scripts, sign-in, startup and event scripts, and scheduled jobs per
  group (e.g. a daily system report), from a ready [library](library/) or the company's own,
- runs single jobs, and actions approved in advance (restart, a Defender scan, isolating the computer, a diagnostics
  bundle) started from the panel,
- keeps its packages, and wmanager itself, up to date, a version only once an administrator signs it.

It speaks English, German, French, Spanish, Italian, Polish, Dutch, Portuguese, Romanian and Czech (see
[Languages](docs/languages.md)). Microsoft Store, Edge, Defender and Windows Update stay.

## The parts

- **wmanager-server** ([docs/server.md](docs/server.md)): the panel, the companies and their accounts, the
  computers, the signed statements, the jobs' and actions' results, the inventory, the logs passed to Loki, and an
  API for other programs with the company's tokens ([docs/api.md](docs/api.md)). Run with the self-hosting kit
  (`examples/selfhosted`: the server, PostgreSQL, Loki, Grafana and Caddy, with Docker).
- **wmanager-sign** ([docs/sign.md](docs/sign.md)): the program each administrator signs with, with a security key
  (FIDO2) or Windows Hello: the company's admin list, its state (what its computers have), single jobs. It shows
  everything before it signs, as it will act.
- **wmanager-agent** ([docs/agent.md](docs/agent.md)): a Windows service on each computer, as SYSTEM. It takes the
  company's signed state from the server, checks it against the admin list it trusts, keeps a verified copy for the
  payload, runs the signed jobs and the actions, gives the server the logs and the inventory, and updates itself.
- **The payload**: the PowerShell code of this repository (`Provision.ps1`, `lib\`, `lang\`, `Invoke-*.ps1`), which
  provisions the computer and runs the state's groups, as the agent's verified copy names them.

```mermaid
flowchart LR
  subgraph admin["Administrator's computer"]
    browser["Browser: the panel"]
    sign["wmanager-sign<br/>with a security key"]
  end
  subgraph host["Server: the self-hosting kit"]
    server["wmanager-server<br/>with PostgreSQL"]
    loki[("Loki and Grafana")]
  end
  subgraph pc["Company computer: Windows"]
    agent["wmanager-agent<br/>checks every signature"]
    payload["The payload: PowerShell"]
  end
  release["GitHub release, signed"]
  browser -- "prepares drafts" --> server
  sign -- "signed statements" --> server
  agent -- "long poll, opened<br/>by the computer" --> server
  agent -- "runs what passed<br/>the checks" --> payload
  server -- "logs" --> loki
  release -- "checked by" --> server
  release -- "checked by" --> sign
```

The server keeps everything and hands it out, but a computer acts only on what its company's administrators, or
people they gave the right, signed (and on actions within the limits they signed), so the server alone can't make it
run anything. How the parts fit together and trust one another, with a map of the code:
[Architecture](docs/architecture.md).

## Quick start

1. **The server.** Set it up with the self-hosting kit ([docs/server.md](docs/server.md#running-it)) on a host with
   a domain name; Caddy gets its certificate. The kit fetches the release's signed agent for the installers.
2. **The company.** In the panel, the server's owner makes the company and its administrators' accounts. Each
   administrator installs `wmanager-sign` (from the release, checked as [Releases](docs/releases.md) says), connects
   with a code from the panel, and makes a signing key on a security key; the first signs the company's first admin
   list and writes down its fingerprint ([docs/sign.md](docs/sign.md#first-steps)).
3. **The state.** In the panel the administrators edit the next state: groups, package lists, the library's scripts
   and jobs, settings, secrets' names, the wmanager version; one of them signs it in `wmanager-sign`, which shows the
   changes first ([docs/state.md](docs/state.md)).
4. **The computers.** The company's page makes an installer (the release's signed agent, tagged with the server, a
   token and the company's chain). A person at the computer runs it as an administrator, types the company's
   fingerprint, and the computer is enrolled, its key in the TPM (one without a TPM isn't: Windows 11 needs it too);
   then it is provisioned in the same console, with
   the payload of the version the state names ([docs/agent.md](docs/agent.md#enrolling)). An administrator adds it to
   its groups by its id in the next state.

From then on the computer updates its packages every day at the state's time, runs its groups' scripts and jobs,
and takes each new state, job and action as soon as the server has it; its logs are in
`C:\ProgramData\wmanager\logs` and in Grafana.

## Documentation

- [Provisioning](docs/provisioning.md): what a run does, backup and restore, package lists, the scheduled update
- [Groups](docs/groups.md): what a group's files do: packages, scripts, jobs, sign-in, startup and event scripts, the
  library
- [wmanager-server](docs/server.md): running it, its settings, the releases it keeps, the audit log, backups
- [Signing in to the panel](docs/signin.md): passwords, second factors, passkeys, SSO and sessions, step by step,
  with UML diagrams
- [Employees' accounts](docs/employees.md): an employee's local account made, adopted, watched each hour, left (its
  profile copied to a share) and removed, with diagrams
- [wmanager-sign](docs/sign.md): connecting, signing keys, the admin lists, signing states and jobs, versions
- [The company's state](docs/state.md) and [Signed statements](docs/statements.md): what computers have, and its
  format
- [The agent](docs/agent.md): enrolling, the protocol, jobs, actions, isolation, updates
- [Logs and monitoring](docs/monitoring.md): the logs through the server to Loki, Grafana's dashboard and alerts
- [Releases](docs/releases.md): building, signing and publishing a version
- [Languages](docs/languages.md): the languages, how one is chosen, adding a message or a language
- [Tests](docs/testing.md): Go and Pester tests, CI, test virtual machines
- [Architecture](docs/architecture.md): the parts, the flows, the trust between them and a map of the code, kept
  current by each pull request; the [requirements](docs/requirements.md), the
  [implementation plan](docs/implementation.md), and the [design of v1](docs/design-v1.md) as written before it was
  built

## Files

| File | Role |
| --- | --- |
| `server/` | wmanager-server (Go) |
| `sign/` | wmanager-sign (Go) |
| `agent/` | wmanager-agent (Go) |
| `verify/` | The signed statements' formats and checks, shared by the three |
| `Provision.ps1` | Provisioning: the agent's installer runs it at the console |
| `Update-Packages.ps1` | Scheduled update, daily by default (`wmanager-Update` task), and retry at sign-in (`wmanager-Retry`) |
| `Invoke-Jobs.ps1` | The groups' scripts and jobs, every hour (`wmanager-Jobs`) |
| `Invoke-Logon.ps1` | The groups' sign-in scripts, as the user who signs in (`wmanager-Logon`) |
| `Invoke-Startup.ps1` | The groups' startup scripts, as SYSTEM at every start (`wmanager-Startup`); before them, a BIOS password removed for a BIOS update set |
| `Invoke-Event.ps1` | The groups' event scripts, as SYSTEM at their events (`wmanager-Event-*`) |
| `Notify-User.ps1` | Restart notification and a one-time prompt to set the default browser (`wmanager-Notify`) |
| `Restore-Backup.ps1` | Undoes the registry changes made by provisioning (see [Backup and restore](docs/provisioning.md#backup-and-restore)) |
| `lang\<code>\*.psd1` | Messages in each language (see [Languages](docs/languages.md)) |
| `lib\*.ps1` | Stages: shared functions, backup and undo journal, debloat, privacy, local accounts, Chocolatey, groups, isolation, inventory, wmanager's own updates, scheduled tasks |
| `library/` | Ready group scripts, jobs and actions, built into the server and wmanager-sign |
| `examples/selfhosted/` | The self-hosting kit: the server, PostgreSQL, Loki, Grafana and Caddy with Docker |
| `examples/grafana/` | A Grafana dashboard and Loki alert rules for the computers' lines |
| `examples/choco-reqs.txt` | An example package list, to paste into the panel |
| `tools/` | Building and signing releases (`build-release.sh`, `sign-release.sh`, see [Releases](docs/releases.md)) |
| `tests/` | Go and Pester tests, integration tests, CI scripts, test virtual machines (`tests/vm/`) |
| `.github/workflows/` | CI (see [Tests](docs/testing.md)) and the release's draft (see [Releases](docs/releases.md)) |

On the computer everything lands in `C:\ProgramData\wmanager` (the payload, its logs and state) and
`C:\Program Files\wmanager` (the agent): only Administrators and SYSTEM can write there.

## Limitations

- In Home and Pro, telemetry goes no lower than "Required" (1); level 0 works only in Enterprise/Education.
- Blocking the system from reinstalling apps works only in Enterprise/Education, so debloat repeats with every scheduled update.
- Windows 11 doesn't let a script set the default browser for existing users; they get the Settings page once.
- Requires Chocolatey 2.x (installed automatically).

## Security

Report a vulnerability privately, not in a public issue: see [SECURITY.md](.github/SECURITY.md).

## License

GPL v3 (see [LICENSE](LICENSE) and [Architecture](docs/architecture.md#license)).
