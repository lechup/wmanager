# wmanager-server

> The server of wmanager v1 ([Architecture](architecture.md)): the panel with its accounts and companies, the
> mandatory second factor and the audit log, the companies' computers, their signed statements, jobs and actions, the
> releases it keeps, and the computers' logs it passes to Loki.

## Running it

The self-hosting kit in `examples/selfhosted/` runs it with Docker, next to Loki and Grafana
([Hosting Grafana and Loki yourself](monitoring.md#hosting-grafana-and-loki-yourself)), behind Caddy, which gets
the certificates. Docker builds the server's image from the repository (`server/Dockerfile`), so keep the kit in its
place: in the release's `wmanager-server-<tag>.zip` (unpacked; the computers' payload ZIP has no `server/`) or a
checkout.

On a server with Docker, two names pointing to it (Grafana, the panel) and ports 80 and 443 open:

```bash
cd examples/selfhosted
./selfhosted.sh init                         # the names, an e-mail for the certificates; .env and secrets/
./selfhosted.sh agent v1.0.0                 # the release's signed agent, for installers (a release's kit: by itself)
docker compose up -d --build
./selfhosted.sh create-owner you@example.com # the owner of the server; asks for the password
```

`agent` fetches the release's signed `wmanager-agent.exe` (the version of the kit's `VERSION`, or the one given in a
checkout, which has none), checks it against the release's `SHA256SUMS`, checks it again each time it runs, and
says where it came from and its certificate's SHA-256, to compare with the release's page: the sums prove the files
whole, not who made them. `init` runs it too and goes on without it (a server without the internet). The panel
makes installers with it ([The agent's protocol](agent.md#enrolling)).

After updating the kit (`git pull`), run `./selfhosted.sh init` again before `docker compose up -d --build`: it adds
what a newer kit needs to `.env` and `secrets/` and keeps the rest. Without the panel's name in `.env`, compose stops
before changing anything. The kit names its images (Caddy, Loki, Grafana, PostgreSQL) by version and digest, so an
update of the kit is also how they get their security fixes: `docker compose up -d --build` pulls the ones it names
anew. The repository's Dependabot proposes their new versions as pull requests (`.github/dependabot.yml`), checked by
CI with the kit: keep the kit up to date, as the server. PostgreSQL's minor versions come as the other images; a new
major version needs its data moved, which `init` tells you to do ([A new major version of
PostgreSQL](#a-new-major-version-of-postgresql)). With Caddy on other ports than 443 (`CADDY_HTTPS_PORT`), set
`PANEL_PORT_SUFFIX` (e.g. `:8443`) so the links the panel gives out carry the port.

Then open `https://<the panel's name>`, sign in, and set up the second factor: scan the QR code with an
authenticator app and keep the ten recovery codes it shows once. Later, on the page "Account", add a passkey (a
security key, Windows Hello, a phone) to use instead of the code; the code and the recovery codes keep working. These
passkeys sign in to the panel only: signing what a computer acts on needs a key in `wmanager-sign`, under a relying
party id no web page can claim.

- **The owner** makes companies, invites accounts and puts them into companies. An invited person gets a one-time
  link (valid 7 days) from the owner and sets their own password and second factor; the owner never knows them. A
  lost or expired link is replaced with "New link".
- **A company's page** shows its people and its audit log (its newest 100 entries), checked link by link (from its
  anchor once it was cut, [Retention](#retention)): whole at the first view and then at most every 10 minutes, and
  at each view the entries added since, linked to where the check before ended, so a changed entry added since shows
  at once and an older one from the next whole check on (the page says when that was; `wmanager-server audit verify`
  checks whole at once). It has an export as JSON lines (to check the hashes; a log cut starts with a line of its
  anchor) or CSV, read 1000 entries at a time, each page in a transaction of its own and written after it (entries
  gone while it is read, by a cut, break the download off), and its administrators who sign, with the company's
  fingerprint.
- **[wmanager-sign](sign.md)** connects with a code from the page "Account", made within 10 minutes of the second factor. It
  works once, for 5 minutes, and nobody else should ever see it. Wrong codes are limited per address and, together,
  to 1000 a minute for the whole server. The token lasts 12 hours and reaches only the sign API. "Disconnect
  wmanager-sign everywhere" ends every token of the account and a code still waiting.
- **The next state** of each company is what its administrators edit in the panel ("The next state", from the
  company's page; [The company's state](state.md)): one draft, made from the newest state the server has, or for a
  company without one from the default settings and the release certificate and version of the agent in
  `WMANAGER_AGENT_DIR` (those two also for a draft saved without them; the version's page sets them). Each edit and the send
  name what the administrator saw (the hash of the draft as shown): when another administrator, a new state or
  another agent changed it meanwhile, nothing is done and the page says so. It is checked as its state will be, but
  for what only the admin list tells (a person's key or name an administrator's: the page says it of the newest list
  kept here, and `wmanager-sign` checks it); "Send to wmanager-sign" makes it a waiting draft (in the audit log as
  `state.sent`). A state kept that is the next one makes the next one again from it; one that isn't leaves it,
  and the page says it is behind. Its editors so far: **groups and computers** (make, rename, remove a group with
  its files; the default groups; each enrolled computer listed or not, with its groups in order) and **package
  lists** (the common one and each group's, refused as the payload refuses them, read by the same rules,
  `internal/pkglist`, with what each computer installs and which line wins where two lists name a package) and
  **scripts** (each group's files by folder, scripts, jobs, sign-in, startup and event scripts, with what their
  comment lines say read as the payload reads them, `internal/scriptlines`; saved as Windows PowerShell 5.1 reads a
  script, UTF-8 with a BOM and CRLF line ends), and the **library** (the items of this release's `library/`, built
  into the server, each copied into a group at its place; a group's copy of an older revision said so), and the
  **settings** (a form of the state's `settings`, with the defaults shown and a link that fills them in; checked as a state's are, `verify.CheckSettings`, a
  setting at fault said by its field with what was typed kept), and the **version and the release** (the release
  certificate the computers accept: the server's own in one click, or another by its certificate or its SHA-256,
  the page saying when it isn't the server's agent's; wmanager's version and the groups' own versions), and the
  **secrets' names** (each with the scripts that declare it and the package source whose password it is, if one; the
  names the scripts declare that the state hasn't, each added in one click; one a source's password is not removed;
  their values typed in `wmanager-sign`), and the **people** (those who aren't administrators: their rights, units
  and the secrets their jobs may use, and their keys, chosen among those the company's members registered from their
  own `wmanager-sign`; the server's word only, as `wmanager-sign` asks for each new key's fingerprint).
- **States** are signed in `wmanager-sign` from the drafts waiting, with the files they
  name kept by their hash and the secrets' values given with them; the server checks each against the company's
  chain and the newest state before it keeps it. The secrets' values are read only by the server's own work, never
  on behalf of a member. An administrator's `wmanager-sign` may ask which values the server has (their names and
  hashes, not the values or salts), to have a lacking one typed again. It needs `WMANAGER_PUBLIC_URL`: a state
  names the server, and one naming another is refused.
- **Files from an administrator's disk** (installers, drivers) come with `wmanager-sign add-file`, up to 4 GB each,
  checked against their hash and kept on disk in `WMANAGER_FILES_DIR`; small text files from the panel stay in the
  database. A company's files take at most 64 GB together, the disk keeps 2 GB free, at most 4 arrive at once (one a company), and
  an upload must bring 1 MB a minute (a slower one is ended). An upload cut short is removed when the server starts.
- **Jobs and stops** are signed the same way. The server keeps a job only with its script, under an id not used
  before, and a stop only for a job it has, on computers the job names; `wmanager-sign` fetches a job by its id to
  show it, whole, before stopping it. Computers fetch them from stage 5.
- **A lost computer's marks** (`lost`, `found`; v1.2) are signed the same way and given with
  `POST /api/sign/v1/companies/<id>/marks`; `GET` there gives every one kept, for `wmanager-sign` to check. The server keeps each one of a computer of the company signed after the
  newest it holds of that computer and at most 5 minutes past the server's time (otherwise 409), every one, and gives
  the newest to the computer at its poll while it still checks against the admin lists. Who signed it is in the
  company's audit log (`lost.signed`, `found.signed`). While a computer's newest mark is a `lost` (an ended one too:
  only a `found` ends it) the server **cuts it off**: it gives it no file of the state but the `isolate` action's
  script, no secret's value (an empty list), no job (waiting runs aren't handed, nor started), and of the actions
  approved in advance only `isolate` (the panel starts no other there, nor one for several computers with a lost one
  among them); it still gives it admin lists, states, marks, the release's files and the keys' endpoint. The isolation
  runs with the script the computer applied: one changed, or a group given it, after the mark isn't applied while the
  computer is cut off. A `lost` that wipes deletes the computer's recovery keys at once (in the audit entry:
  `keys_deleted`), and the server neither asks for nor takes any of it (409) while its newest mark is that wipe; a
  run of the library's `reset` does the same from its start (`computer.reset_started`, with `keys_deleted`) until the
  reset is found not to have happened (`computer.reset_failed`: the run refused, its script's error, or the computer
  asking again an hour after the run; [Employees' accounts](employees.md#reset)). The
  public address of each request of a computer marked lost is kept (`computer_addresses`: each change of address with
  its first and last time), seen by the company's administrators only, for the company's period after its `found` or
  its removal (90 days by default, [Retention](#retention)). The panel's computer page shows its marks (who signed them, an ended one
  said), and to the company's administrators the forms that prepare a `lost` (lock or wipe, with the recovery
  screen's message) or a `found` as a draft for `wmanager-sign` (a `found` also over a `found` that ended, to confirm
  it again: a `wmanager-sign` that first saw that found after its signer's key was dropped doesn't count it,
  [A lost computer](sign.md#a-lost-computer)), its addresses, and what it held, to change (the
  secrets its groups' scripts declare, its package sources' passwords, its groups' `.pfx` files, by the state it
  applied and the newest that names it; the secrets of the signed jobs that named it, which stay when their runs go; its WireGuard tunnels). It warns that it may still be with its employee, and says when its
  agent doesn't ask for marks yet (older than v1.2: the server notes the poll's `mark_after`), when it is Windows
  Home or its system drive has no BitLocker protection (a shutdown at each start instead of the lock), and that a
  locked computer's wipe is complete only once the server's older backups are gone (the kit's after
  `WMANAGER_BACKUP_KEEP_DAYS`, [Backup and restore](#backup-and-restore)). The company's list marks it,
  and the page shows the last step the computer told (`POST /api/agent/v1/mark-step`: locking, locked, shutdown,
  found, failed...; each in the audit log as `lost.step`, but the same step again within the hour; at most 16 such
  entries of a computer's an hour, each server counting its own: a report past them is still shown as the last step,
  with no entry and no event).
- **Computers** enroll with a token an administrator makes on the company's page (valid for 1 to 30 days, for 1 to
  1000 computers, shown once and ended there), and from then on sign every request with their own key
  ([The agent's protocol](agent.md)). The page lists them with their last contact; Grafana shows the computers
  that are off and alerts on them (below). A computer enrolled is in no group until a signed state lists it. Enrolling needs `WMANAGER_PUBLIC_URL`, which each proof names.
- **Signing keys** are registered from `wmanager-sign`, each with a proof signed by the key that its holder
  registers it for this account on this server (at most 20 an account; it needs `WMANAGER_PUBLIC_URL`). A key counts only once an administrator adds it to a
  signed admin list, after typing its fingerprint.

## What runs

| Container | What it is |
| --- | --- |
| `caddy` | HTTPS for Grafana and the panel. The only one with ports; at a fixed address in the network `front` |
| `roles` | the database roles a newer kit adds (Grafana's), at each start; then it ends |
| `migrate` | the migrations, as the owner of the tables, once at each start; then it ends |
| `wmanager` | `wmanager-server serve`, as an unprivileged user in a distroless image, without capabilities, read-only |
| `postgres` | PostgreSQL 19, with the server's database `wmanager` (its data in the volume `postgres-data`, in `19/docker`) |
| `loki`, `grafana` | the computers' logs, each company's in its tenant ([Logs and monitoring](monitoring.md)), and the heads of the server's audit log; Loki takes the server's deletions of a company's lines past its period but none of the heads, which it keeps for good ([Retention](#retention)), and isn't served outside; Grafana also reads the computers' last contact from PostgreSQL |

Networks keep them apart: only Caddy reaches the server (`front`), only the server and the migrations reach
PostgreSQL (`data`), Grafana reaches PostgreSQL alone (`monitor`), the server reaches Loki for the logs and the
heads (`heads`), and Caddy reaches Grafana, and Grafana Loki, on `logs`. `data`, `monitor` and `heads` have no way out. Caddy replaces any `X-Forwarded-For` a browser sends, and the server believes it from
Caddy's address only. Docker keeps each container's output (the server's has a line for each request) in files of
20 MB, 5 at most (`x-logging` of the compose file), so it can't fill the disk PostgreSQL and Loki write to: it is
for a look at what happened lately (`docker compose logs`), not a record, which the audit log is. Clients that
reach Docker over IPv6 come in through Docker's proxy, all from one address, and share the limits per address: use
an A record only, or give Docker's networks IPv6.

The server gives a request 30 seconds to arrive and 90 to be answered. The panel's large downloads (an installer, the
file a run left, the company's export, a company's audit log as JSON lines or CSV) and a file given in its forms by
someone signed in (a CSV file, a release certificate) take as long as they need over a slow link instead, at least
1 MB a minute: both times are extended as they go.

The database has these roles, the first two made at PostgreSQL's first start (`postgres/init.sh`):

- `wmanager_owner` owns the tables; the migrations run as it, in their own container. The server's container never
  gets its password.
- `wmanager`, in the group `wmanager_runtime`, is the server's own: it may only read and add audit entries (and cut a
  chain's entries older than 730 days, through the owner's function: [Retention](#retention)), and it can't turn
  row-level security off, nor create objects in the tables' schema. The server, and the migrations after they run,
  refuse a role that could. A request with an API token reads as the token ([API tokens](#api-tokens)).
- `wmanager_grafana`, in the group `wmanager_monitor`, is Grafana's (made at each start by `postgres/roles.sh`, so a
  kit set up before gets it too): it reads the computers' names, ids, when they enrolled and their last contact, and
  the companies' names; no key, address, account, statement, secret or audit entry. The migrations grant it that
  when the group is there, and nothing more: a column or a right granted by hand is taken back. It has 5
  connections at most and 256 MB of temporary files, which only a superuser can change. That is all PostgreSQL can
  limit: a Grafana taken over can still load the database with queries (as it could load the host it runs on), but
  it changes nothing and reads no other data (only the statistics every role sees, such as how many rows a table
  has). A migration waits a minute at most for a table that a session holds open, then ends with an error that
  says to stop Grafana and start again. Its password is set only when it doesn't sign in with it.

Only the server's database (`wmanager`) is open to these roles; `postgres` and `template1` are for the superuser
alone.

Their passwords are in `secrets/`, a folder only you can open, given to the containers as Docker secrets (files
readable by the containers' own users, which the folder keeps everyone else from); nothing secret is on a command
line or in the environment.

## Settings

The server reads them from the environment (the kit's `docker-compose.yml` sets them), never from its command line:

| Variable | What it is |
| --- | --- |
| `WMANAGER_DATABASE_URL` (or `_FILE`) | the server's role, in `wmanager_runtime` |
| `WMANAGER_MIGRATE_DATABASE_URL` (or `_FILE`) | the role that owns the tables; with it, `serve` migrates first |
| `WMANAGER_LISTEN` | the address it listens on, `127.0.0.1:8080` by default (`:8080` in the image) |
| `WMANAGER_PUBLIC_URL` | the panel's address, for the links it gives out (`https://host[:port]`) |
| `WMANAGER_TRUSTED_PROXIES` | the exact address of Caddy, whose `X-Forwarded-For` it believes; not a whole network |
| `WMANAGER_LOKI_KEEP` | how long that Loki keeps the lines (its `retention_period`, e.g. `90d`, the default): no company's period of logs is longer ([Retention](#retention)) |
| `WMANAGER_LOKI_URL`, `WMANAGER_LOKI_TENANT`, `WMANAGER_LOKI_HEAD_EVERY` | where the audit heads go (default tenant `wmanager-server`, every 5 minutes), and the computers' logs, each company's in its tenant, the company's id ([The agent's protocol](agent.md#the-payloads-logs)), unless the company has its own Loki ([Grafana Cloud instead](monitoring.md#grafana-cloud-instead)); without either, the computers keep their logs |
| `WMANAGER_ALERTS_EVERY` | how often the companies' alerts are evaluated and sent ([Alerts](#alerts)), 5 minutes by default, a minute or more |
| `WMANAGER_SMTP_HOST`, `_USER`, `_PASSWORD` (or `_FILE`), `_FROM`, `_TLS`, `_ENABLED` | the e-mail of the alerts: `host:port` (587 without a port), the login, the sender's address, and TLS: `starttls` (the default; a server without it is refused), `tls` (the default on port 465), or `none` for a relay on the server's own network (then without a login). Without the host or the sender (the log says so), or with `_ENABLED=false`, no e-mail. The server greets with the name of `WMANAGER_PUBLIC_URL`. The kit passes the SMTP lines of its `.env` (`SMTP_ENABLED=true` for e-mail, as for Grafana) |
| `WMANAGER_SELF_CHECK` | where the server connects each minute (TCP, nothing sent) to tell it has internet of its own, `host:port`, `1.1.1.1:443` by default; `off`: none, a network's outage then judged its link's only by other networks' polls from public addresses ([Networks](#networks), v1.4) |
| `WMANAGER_PRIVATE_TARGETS` | `allow` lets the addresses a company's administrators give (its alerts' webhooks, its own Loki) be private ones, on the server's own network; without it the server connects only to public addresses for them, each checked as it connects, and follows no redirect, so that a company's administrator can't make it reach into its network |
| `WMANAGER_FILES_DIR` | where the files added with `wmanager-sign add-file` are kept, by their hash (the kit's volume `files-data`); without it, add-file is refused |
| `WMANAGER_RELEASES` | where the server lists wmanager's releases to keep ([Releases](#releases)): GitHub's API by default (`https://api.github.com/repos/lechup/wmanager/releases`), another `https://` list like it, a folder of releases (`file:///path`: a folder each, named by its tag, with its files as `tools/sign-release.sh` writes them, for a server that can't reach GitHub; the stage 8 test gives its releases this way), or `off` |
| `WMANAGER_AGENT_DIR` | where the release's signed `wmanager-agent.exe` is, which the panel tags for a company's installer (the kit's `agent/`, fetched by `selfhosted.sh agent`); without it, no installer is made. Its `release-certificate.cer` and `VERSION` are what a company's first next state names, and the release the version's page sets in one click; a `release-certificate.cer` that isn't a certificate (DER, or one PEM block) is no release, which the server's log says at its start |

## Releases

Stage 6b. The server keeps the newest releases of wmanager (`WMANAGER_RELEASES`, every 6 hours and when it starts),
so that computers don't need to reach GitHub: each with its `SHA256SUMS`, `SHA256SUMS.sig` and release certificate,
checked against each other as the agent checks them (`verify.VerifyRelease`), and the files the computers take, the
payload's ZIP and the agent, checked against `SHA256SUMS`; one that doesn't check, a draft, or one without a
signature isn't kept (the log says why). The server trusts none of it: a company's computers take a release only
when its signed state names the release certificate (by its SHA-256) and the files' hashes, which the version's page
fills in from the release kept with that certificate, and `wmanager-sign` checks again before it signs (stage 6d).
An administrator's company page says when a release newer than the newest state's version is out, signed with its
release certificate (decided 2026-11-30: no version reaches the computers without an administrator's signature).
An enrolled computer gets a kept release's files with a signed request (`GET /api/agent/v1/releases/<tag>/<name>`:
the ZIP, the agent, `SHA256SUMS`, its signature, the certificate), as a file of the state, for as long as it keeps
coming (at least 1 MB a minute), in places of its own so that a rollout doesn't hold up the state's files: 2 a
computer at once and 128 on the whole server (429 past them; the agent asks again within minutes, spread). The three
small files take none. A file of either kind cut short is a warning in the server's log saying why: the computer
took no part within a minute, the file took longer than one of its size may, or the computer went away.

## People's rights in the panel

A company's administrators may do everything in it. A person (a member who isn't one) gets, from an administrator on
the company's page ("Rights in the panel", decided 2026-12-01, requirement 24), the rights only the server checks:

- **data**: seeing the computers of their units, their inventory, the jobs' and actions' runs on them, and their
  security events (v1.2);
- **actions**: starting the actions approved in advance on the computers of their units (the computers still check
  the action's own limits; the diagnostics bundle is downloaded by administrators only);
- **statistics** (v1.5, part 44c-3): seeing the days people spent on the computers of their units ([Statistics of the
  computers' use](#statistics-of-the-computers-use)); "data" doesn't give it, so no one sees them by a right given
  before. An SSO rule may give it too; an API token may not (the statistics go to no token).

Each right is given over its own units (decided 2026-12-31): the panel's form gives a person's rights all over the
units it names, and an SSO sign-in each right over the units of the person's rules that give it, so rules joined
never give a right over another rule's units (a rule giving "statistics" over one office and another giving "data"
over two give "statistics" over the one). `member_rights` keeps the units of them all (the form shows those) and, for
an SSO sign-in's, each right's groups (`right_groups`); a group's rename or removal follows both. A person's form
says each right's groups when a sign-in set them so, and that saving it gives every right ticked all its units (until
the next sign-in sets them again).

Their units are groups and single computers. A group's computers are those the company's newest state puts in it, its
default groups too; a computer the newest state doesn't list (one just enrolled) is in no one's units. The rights are
kept on the server (`member_rights`), not signed: a hacked server shows its data anyway. Each change is in the
company's audit log (`member.rights`). The company's audit log itself is every member's to read. The rights the
computers check, single jobs signed with the person's own key, are the signed state's ([The company's
state](state.md#editing-in-the-panel), People), with units of their own.

The rights given by a group's name follow the group (decided 2026-12-29, and the same day: they go only with a
removal made in the editor). They are a person's units here, an API token's and an SSO rule's (the company's
connection's, and the owner's rules for the company). "Rename" and "Remove" on the page "Groups" are kept with the
next state, in their order, and with each draft sent from it (at most 100 waiting: past them the page asks to sign
the state with them first). When a state signed from such a draft is kept, those of its renames and removals not
done yet are done to the rights' names, one after another:

- a group renamed takes its rights to its new name (`rights.group_renamed` in the audit log, with the people, tokens
  and connections whose rights moved), merged with those a name given ahead already had there;
- a group removed takes its rights with it (`rights.group_removed`, the same); an SSO rule for a person left with no
  units goes too (a person's rule needs one), named in the entry (`sso_rules_dropped`: its connection and group);
- so a name used again after its group was renamed or removed gets none of that group's rights;
- nothing else changes them: a name no state has (a group planned) or no longer has (its computers moved to other
  groups in the editor, or a state signed outside the panel) keeps its rights, given ahead, and they count once a
  state has the group. The page of a person's rights shows such a name checked and marked "not in the state" (saving
  the form again keeps it), and the company's SSO page says which of a rule's units the state doesn't have.

Each draft sent has the renames and removals waiting then; a draft kept does only those still waiting, so another
draft sent from the next state and kept after it doesn't do them again. So an older draft kept after a newer one (its
state undoing the newer one's changes) leaves the rights on the newer names, which its state may not have: like
names given ahead, they count once a state has them again, and the page of a person's rights, the company's SSO
page and the page "API tokens" mark them "not in the state".

## API tokens

v1.3, requirement 22. A company's administrators make tokens on its page "API tokens", for other programs to read its
data through the API, start the actions approved in advance and keep the hardware records: each with its rights (`data`, `actions`, `records`), its units (all, or groups and computers, as
a person's above), the actions it may start, an end at most a year away and optionally the IPv4 addresses it may come
from. A token is shown once; the server keeps its SHA-256; making and removing one is in the company's audit log
(`token.make`, `token.remove`), as each change it makes is (by `token:<id>`), and its requests are counted on the page. A request with a token reads the database as
the token: only the tables a token may read let it in, by its rights, and only its company's rows, so the secrets,
BitLocker's keys, the diagnostics, the statements, the settings, the accounts and their sign-in stay closed to it
whatever the server's code does. The
calls, their rights and their limits (600 requests a minute per token): [The API](api.md).

## Compliance report

v1.2, requirement 14 ([its design](v1.2.md#14-a-compliance-report-per-company), decided 2026-12-05). Each computer's
fixed checks, by the company's settings (`compliance_settings`, set by its administrators, in the audit log as
`compliance.set`), from what the computers reported as the server holds it: a hacked server can show false values,
as anything in the panel. Each check is ok, failed, or unknown (the computer hasn't reported what it needs, or the
setting it needs isn't set):

| Check | Ok when | Default |
| --- | --- | --- |
| BitLocker | the system drive's protection is on, and the server holds each of its recovery passwords | on |
| firewall | on in every profile (as in force: group policy and MDM too) | on |
| antivirus | Defender, when it is the antivirus, in real time with signatures at most 3 days old; else another antivirus Windows' Security Center reports on and up to date | on, 3 days |
| security updates | none waiting longer than 14 days (since when the server first saw one of the kind waiting, unbroken: [`update_waits`](v1.2.md#14-a-compliance-report-per-company)) | on, 14 days |
| Secure Boot | on | on |
| TPM | there | on |
| Windows | its build still has updates for its edition, by the support table shipped with the release (`server/internal/compliance/windows.json`, from Microsoft's release information, its date in the report): Home and Pro, Enterprise and Education, LTSC, IoT LTSC; Windows 10 22H2 until its extended security updates' end where the company says it has them; a Windows 10 build older than the table's had ended | on |
| local administrators | only those allowed: `DOMAIN\name` that account (a member's last two parts: Windows names some local accounts `WORKGROUP\PC\name`), a name alone that name on any computer or domain (the built-in `Administrator`); an Entra ID role is listed by its SID; unknown until the company lists them | on, none listed |
| contact | within 7 days (the server's own record) | on, 7 days |

The panel's "Compliance report" page (linked from the company's page) shows it now: each check's counts, and each
computer's results in words, of the computers a person may see the data of (the right "data"; an administrator:
all); the company's administrators set the checks, thresholds, the local administrators allowed and Windows 10's
extended updates there. It downloads as CSV (one row per computer and check: the result, its words, the computer's
newest inventory; UTF-8 with its byte order mark; a value a computer reported starting as a formula does is quoted)
and as a PDF the server makes (A4, landscape, in the panel's language: each check's counts, each computer's marks,
the words of those not ok), of the same computers.

**The monthly report** (14b), turned on per company in the same settings (in a session from SSO, with a passkey
checked: [SSO for the panel](#sso-for-the-panel); turning it on e-mailed to all its administrators): each month's
made once, in its first hour
(the server looks every hour; or when it is turned on), of all the company's computers, in the language of its
alerts' e-mail; its PDF and CSV kept the company's period (two years by default, [Retention](#retention)) as a history for audits
(`compliance_reports`), listed with their
files on the page for the company's administrators, and sent attached to its alerts' e-mail addresses (where the
server has SMTP; the panel's link in it where the server has its address). An e-mail that couldn't be sent is said
beside its report (what the administrators may see of it: the server's SMTP's own words go to its log), which is
kept all the same; it isn't sent again. One some addresses refused went to the others: sent, the refused named.

## Hardware records

v1.3, requirement 35 ([v1.3](v1.3.md#35-hardware-records-the-employees-and-the-sites)). The company's page links
"Hardware records": the server's own lists, not signed, as nothing there reaches the computers.

- **Sites** (an office, a warehouse): the company's own list, not wmanager's groups; a site an employee, a record or a
  network ([Networks](#networks), v1.4) names isn't removed. A site's name, and a network's, is one a signed state
  takes (no control, formatting or invisible character): a network's is signed with its site's (v1.4).
- **Employees**: not accounts of the panel. Each has a name, an e-mail, the local Windows account wmanager makes for
  them when they join (requirement 31: the rules of the state's `admin_account`, never a built-in account by its
  English name, nor the `admin_account` of the newest signed state or of the next one; one per employee who hasn't
  left; fixed once made), a site, dates joined and left (not in the future: set on the day), notes, and, for remote
  work (v2), a linked account of the panel. One who leaves gives back what they hold. The state's settings refuse an
  `admin_account` that an employee has (one who hasn't left, or whose account wmanager made), which provisioning
  would take over.
- **Records**: one per piece of equipment, an enrolled computer's or one by its serial number alone (not enrolled, or
  removed: removing a computer keeps its record). Every enrolled computer has one: its enrollment makes it (v1.4,
  decided 2026-12-19; a computer enrolled before got its own with the server's update to v1.4), so that its BIOS
  password is kept with it ([Each computer's own BIOS password](agent.md#each-computers-own-bios-password)). Its record
  removed, it gets an empty one in its place, with its BIOS password; the computer removed, its record goes with it when
  it is empty (nothing an administrator gave it, no holder, no BIOS password), else it stays, without the computer. A
  record without a computer that holds a BIOS password, the only copy, is removed only when the administrator ticks that
  the password goes with it, never through the API (409; decided 2026-12-19). The computer's page and the record's say
  which ones the server holds (their ids, since when, whether shown) and why the library's item can't set one, as its
  agent says (v1.4, part 33c-4: a Lenovo waiting for its first password by hand, a password wmanager doesn't hold, every
  one refused, not a Dell, Lenovo or HP), never a password; a company's administrator shows them, the current one and
  the pending one (its outcome not known: maybe the BIOS's), with a form, as a recovery key (a passkey checked in a
  session from SSO), each showing in the audit log (`bios_password.shown`, the ids only) and marked on each password
  (`bios_password_shown`, by its id, so the mark goes with it: kept when the pending one shown becomes the current one):
  one shown is to be changed (v1.4, part 33c-3): right after a showing the panel prepares the library's single job
  `bios-password-new` for the computer, as a recovery key's change (a draft an administrator signs in `wmanager-sign`,
  valid for a week, 15 minutes long; one waiting already isn't made again), none for equipment not enrolled nor a
  computer marked lost, or a computer no signed state names (said; one made before a computer is marked lost stays, its
  job not run while it is); the computer's page offers it again for a password
  shown (part 33c-4, decided 2026-12-19). Never through the API. Its serial number and model are the inventory's for an
  enrolled computer, kept so at each report (a maker's placeholder, such as "To be filled by O.E.M.", counts as none:
  the record keeps its own), typed for the others; then the employee it is assigned to, the site, an asset tag, the
  purchase date, the supplier, the invoice's number, the warranty's end, notes. Each record keeps who had it, from when
  to when; the employee's page lists what they had. The list and the computer's page say to an administrator when the
  inventory's last signed-in user isn't the employee's Windows account.
- **CSV** (35b): the records and the employees are downloaded as CSV in the panel's language, and taken in from a file
  whose first row names its columns as the download does, in any of the panel's languages (or by their keys: `serial`,
  `account`, `warranty`...), separated by commas or semicolons, 2 MB and 5000 rows at most. Records match by serial
  number (with the computer's name when two records have it, the one without a computer for a row without a name; by the
  name alone for a computer whose inventory gives none; still two: a row that changes neither is the same): the record
  known by it, else a new one, of the enrolled computer whose inventory gives that serial when it has no record.
  Employees match by e-mail address, else Windows account, else name (of an entry with neither), among those who left on
  the row's date, or those who haven't left. A match that isn't one entry, or an entry two rows match (one an earlier
  row of the file makes too), is the row's error. The columns a file has are set (an empty cell empties the field), the
  others left; a record's employee by their Windows account, else their name; a site the company hasn't is added. A
  whole file is taken, or nothing when a row can't be, each such row said; a file downloaded is taken back as it is. One
  audit entry per file (`records.import`, `employees.import`: the counts and the file's SHA-256).
- **A computer enrolled again** (a reset, a new installation: a new id) is offered, among the computers without a record
  or whose record is as its enrollment made it (nothing an administrator gave it nor a holder), the record without a
  computer known by the serial number its inventory gives (a record two such computers give the serial of is offered to
  none, as one may give another's); taking it removes the computer's own (the audit entry names it), whose BIOS
  passwords, sent before the administrator gave it the record, move to the record taken, the newer staying: its current
  one when its BIOS took it after the record's, with its pending one; else the record's, with the record's pending one
  (whose outcome isn't known), its own when the record has none; each with the computer that gave it, so the agent is
  told which are another computer's (`given_other`), which the library's item changes (part 33c-4). Why the item can't
  set one goes with the computer, a stale one said on the record before dropped. It is never given by itself: a computer
  giving another's serial number gets nothing without an administrator.

Only the company's administrators edit them, and read the employees and who had what; a person with "data" sees the
records of their units' computers, with the employee's name, never equipment not enrolled, the employees or the
sites. Each change is in the company's audit log (`site.set`, `site.remove` with the site's name; `employee.set`,
`employee.remove`, `record.set`, `record.remove` naming the fields that changed and employees by their id, never the
values; `company.leavers_share` with the share's path before and after, v1.3, 31b). An employee's leave is started
from their page ([Leaving, from the panel](employees.md#leaving-from-the-panel)).

## Networks

v1.4 ([the company's networks](v1.4.md#the-common-base-the-companys-networks)). The company's page links "Networks":
those its computers report with their daily inventory (the agent's `now.adapters`, [The
inventory](agent.md#the-inventory)), each an IPv4 subnet behind its gateway's MAC address, with the computers seen in
it, each with its link (a cable, or a Wi-Fi with the network's name), and when each was first and last seen. A computer
is seen in a network when an adapter of its has a gateway and its MAC address, and an address in a /8 to a /30 that the
gateway is in (not link-local); a cable over a Wi-Fi when it is in one network by both. A report whose adapters couldn't
be read changes nothing; a company keeps 5000 networks at most, and a computer is kept in 100 at most (a network new
past either isn't kept for it), so one reporting false adapters doesn't fill the company's alone.

- **An administrator names a network and gives it a site** ([Hardware records](#hardware-records)), the only way it
  becomes the company's: nothing is done in a network without a site (v1.4's later parts). A site a network has isn't
  removed. The list shows the sites' networks first, then the others by how many computers were seen in them, one
  seen by one computer only last, as most likely somebody's home; nothing is proposed.
- **A router replaced**: a site's network page tells its administrators of a network of its subnet behind another
  router, without a site, first seen after the site's network was last seen, where two of its computers (its only
  one, if it had one) were seen: for the administrator to give that one the site. An employee's home on the same
  subnet isn't told: one of the office's computers there isn't enough, and the office seen again ends it. Nothing is
  given a site but by an administrator.
- **In the signed state** (part 2d): an administrator puts a site's network into the next state from its page, with
  the work turned on there (discovery, monitoring, waking computers) and the secrets SNMP's credentials may come
  from there ([Level 5](state.md#what-a-state-holds)), named as the server names it then; or takes it out. Offered
  once every computer of the company takes networks (`verify.NetworksLevel`): until then the page says how many
  don't, and the state's page warns of a draft with networks while some don't. The page says whether the newest
  signed state has it and with what, and when the next state names it otherwise than the server does now (renamed,
  another site: saved again to follow). Its site can't be taken away while the next state has it (a network without
  a site is pruned, and the next state would keep a network the panel no longer shows); the state's page lists the
  next state's networks, each with a button taking it out. A name the state doesn't take (a site named before v1.4
  with an invisible character) is refused with a message to rename it. The list marks the networks signed and those
  in the next state. A secret removed from the next state is no longer SNMP's in any network; the secrets' page lists
  the networks using each. The computers' MAC addresses and the wake action go into the state with Wake-on-LAN (17),
  which uses them ("Waking a computer", below).
- **Computers in it now** (part 2e; a network with a site): the computers polling now (a last contact within 3
  minutes, `networks.InWithin`) whose last poll said they were in the network, as the signed state names it
  ([Waiting for news](agent.md#waiting-for-news)), through a cable or Wi-Fi only, on mains power or a battery; the
  same people see them as see the computers seen in it, with a count of those outside a person's rights. The work of
  16, 38 and 17 goes to one of them that the newest signed state lists: a poll is the computer's own claim, as its
  inventory is, so the server doesn't ask the inventory too; the computer checks the network against its own verified
  state and its adapters before doing anything (part 16b).
- **Discovery** (part 16b; a network the newest signed state has with discovery on): once a day, and when an
  administrator asks on the page ("Discover now": one at a time, and not within 10 minutes of the last one asked; in
  the audit log as `network.discover`), one computer of the state in the network now finds its devices
  ([A network's discovery](agent.md#a-networks-discovery)). The server (`work`) does it at the polls of the
  network's computers, without a loop of its own: a poll first reads, unlocked, whether anything is due in the
  networks it says it is in; only then it takes the network's lock (an advisory one, network by network in the order
  of their ids). The day's discovery is asked at a poll when none was asked in the last 24 hours; the best computer
  is picked: of the state, in the network now (a last contact within 3 minutes), not marked lost, its agent taking
  work (its poll says `work=`), with no other work, not handed a discovery in the last 10 minutes (the agent's own
  limit), not tried yet; on a cable, on mains power, seen there longest (the first sighting of its inventory). Its
  poll is woken and hands it. A computer that refuses (saying why), or doesn't take it within 2 minutes, or gives
  nothing back within 15, is tried, and the next one picked; one busy or too soon is only not picked for those 10
  minutes; work nobody did in a day expires. A failure there (a state that doesn't read) is logged and the poll goes
  on without work. The page shows the discovery being done (asked by the day or by whom, waiting, given to which
  computer, the refusals with their reasons), the last one done (when, by which computer, how many devices, how many
  random addresses) and one nobody did since, the computers' names only to those who may see them.
- **Devices** (part 16c-2; a network with a site): what each discovery done gives back is kept in the same
  transaction, a device by its MAC address in its network (`network_devices`): its addresses and ports as the last
  discovery saw them, its names, UPnP maker and model as the last that gave any, when it was first and last seen. The
  page lists them by their first address with filters and their counts: all, computers (a MAC address a company's
  computer's inventory gives an adapter now, or gave one in the last 90 days, `computer_macs`: a dock's, a dongle's
  not up now; one two computers gave is the one's that gave it last; its name links to its page), known and unknown.
  Each shows the maker of its MAC address's prefix (the IEEE's lists, read at the page, `server/internal/oui`) beside
  UPnP's, and a kind from its ports (9100 or 631 a printer, 3389 a computer, 445 a computer or a NAS, 80 or 443 a web
  page, 22 SSH). An administrator marks a device that isn't a computer known with a name (as a network's) and notes
  (at most 1000 characters, lines kept, no control or invisible character), or takes the mark off; each in the audit
  log (`network.device`, with the network, the MAC address, the name and notes). A person sees the devices of a
  network they see, a company's computer outside their rights counted, not listed; a known device's name and notes,
  and who marked it, too (decided 2026-12-18: the form says so). A network keeps 10000 devices at most (past them
  those seen longest ago go, the known ones last); the page lists 1000 at most, the rest counted, for a filter to
  narrow.
- **Random addresses** (part 16c-2): a device with a random MAC address isn't kept: the day's count (UTC) is the
  most one discovery of it saw (`network_random`; the addresses aren't kept, so two discoveries' can't be added). The
  page draws the last 90 days as bars (fewer with a shorter period of devices), each with its date and count.
- **Watched devices** (part 38a-2; a network with a site): an administrator watches a device with a name (as a
  network's), one found from its row of the list (not a company's computer: at its first address then, with its MAC
  address), or one by an address of the subnet (a host's, not the subnet's nor its broadcast address: its MAC address
  learned at its first check, unless another watched device of the network has it); 100 at most in a network
  (`networks.MaxWatched`), each address and MAC address watched once. Each is in the audit log (`network.watch`, with
  the network, the device's id, name, address and MAC address; `network.unwatch`, with its name and address, when an
  administrator stops watching it from its page, its checks deleted with it).
- **Their monitoring** (part 38a-2): when the newest signed state turns monitoring on in the network (the page says
  when it doesn't), the server asks one every 5 minutes (`work.MonitorEvery`) at the polls of the network's computers,
  as a discovery is asked, with watched devices or none (the link alone, part 38c-2a): the devices in their addresses'
  order kept with the work (`asked`), the computer picked as for a discovery, without a discovery's 10 minutes (the
  agent's own limit is a minute a network: [A network's monitoring](agent.md#a-networks-monitoring)). One that refuses
  it (busy or too soon too), doesn't take it within 2 minutes, or doesn't give its checks back within 3, is tried, and
  the next one picked; a monitoring not done within 5 minutes expires, and the next one is asked. A computer counts as
  busy with work only while that work is live (not expired, nor past the time to take or do it): one that left a
  network holding work there isn't kept out of the work of the network it is in now. Checks that aren't of the devices
  handed, in their order, are refused.
- **Each check is kept** (`device_checks`): the computer, the ping answered and its round trip, the MAC address at the
  device's address, and whether it was up: the MAC address there its own, or none told but the ping answered; for one
  whose MAC address isn't known yet, anything answering. That MAC address is then learned, unless another watched
  device of the network has it, it is a company computer's (whose agent tells of it), or it is a random one. A random
  MAC address isn't kept (as a discovery keeps none one by one, decision 5): the check only says one was there.
  Another MAC address there is shown as another device at its address; to a person, without the MAC address of a
  company computer outside their rights (as the devices' list counts one, not lists it). A discovery that finds a
  watched device's MAC address only at other addresses moves it to the first of them that a device may have and no
  other watched device keeps, all its moves at once (two devices whose addresses DHCP swapped too).
- **Their SNMP** (part 38b-2; only a watched device is read, decided 2026-12-18): on a device's page an administrator
  picks one of the network's SNMP secrets for it, of those the signed state or the next one lists there, or none
  (`network.watch.snmp` in the audit log, with the secret's name; none forgets its reads). A monitoring names the
  secret with the device (`snmp`) only while the newest signed state lists it for the network and the device's MAC
  address is known, every 15 minutes (`networks.SNMPEvery`), or at the next monitoring when the last that named it
  got no read back (expired, refused). The computer given that monitoring, and no other, gets the values of the
  secrets it names that the state under the newest admin list has for the network (`GET secrets?work=<id>`: 404 for
  work not given to it now, and for a lost computer; [Its SNMP](agent.md#its-snmp)). Each device keeps its newest
  try (when, and why nothing was read: `watched.snmpe.*` on its page) and its newest read (its uptime, interfaces,
  supplies and disks): what its page and its alerts need now, not their history. A read is taken only from the
  device's own MAC address (`WorkResult.Valid`).
- **Their pages**: the network's page lists them with their last checks; a device's page shows the share of its
  checks that found it up in the last 24 hours, 7 days and the period kept, its last 7 days hour by hour as bars (up,
  and above it in red not up), its last 50 checks, and its SNMP: the secret, the last try and read, a supply below
  10 % in bold. Seen by all who see the network; the computer that checked, only by those whose rights reach it.
- **Its internet link** (part 38c-2a): each monitoring's measurement is kept (`link_checks`): the computer, the target
  (the server, or the public address with the server in the site), the hop past the router that answered, the pings
  sent and answered with their median and longest round trip, the DNS lookup and the request to the server with their
  outcome and time ([Its internet link](agent.md#its-internet-link)). A monitoring's result with no devices needs its
  measurement, and one not valid (`agentproto.Link.Valid`) is refused. The address the result came from (the client's,
  through a trusted proxy as for the polls) is noted with the network (`network_addresses`) when it is public
  (`networks.Public`: not private, not the ISPs' shared space, an IPv6 address by its /64, which the site's computers
  share), the measurement's request to the server went through, and the computer's last poll told this network alone:
  the newest row's last time when it is the same, a new row when it changed. So none is noted with the server in the
  site, reached over a VPN, or behind a proxy not set as trusted. A computer with another route to the internet that
  isn't a signed network (a phone's) may still give its result through it: the server picks a cable's computer first.
  The network's page shows (to an administrator when monitoring is on, to all when anything was kept) the addresses
  (the newest 5, the current one first with its last time), the last 24 hours' pings lost and average round trip,
  those hours as bars (answered, and above it in red lost), and the last 20 measurements; seen by all who see the
  network, the computer that measured only by those whose rights reach it.
- **Its outages** (part 38c-2b): a computer tells the stretches it couldn't reach the server at all in signed networks
  once it reaches it again (`POST /api/agent/v1/outages`, 256 kB at most, 4 sends at once on the server,
  `agentproto.ValidOutages`, else 400; [Its internet link](agent.md#its-internet-link)): a row each of the company's
  networks an outage names (`network_outages`; another company's left out), put on the server's clock (the offset of
  the time its request was signed with taken off), each once (one overlapping another the computer told there left
  out), 100 rows of a computer told in a day at most; none that ends past the server's clock, began more than 31 days
  before it, or has failures more than 10 minutes apart (not one outage). Its end is estimated by the computer's next
  contact, 2 minutes after its last failure at most (in signed networks the agent asks again within a minute and a
  half), or by another computer of the network reaching the server sooner (decided 2026-12-18). What else reached the
  server is noted by the minute (`network_reached`, written once a minute and as the server stops, a span going on
  while its polls come within 3 minutes): the network a poll told alone (its computers reaching the server), and each
  network of a poll from a public address (the server reached over the internet); and the server itself, when its
  connection to a public address goes through (`server_reached`; `WMANAGER_SELF_CHECK`, `1.1.1.1:443` by default,
  nothing sent, a change logged; decided 2026-12-18). 15 minutes after its estimated end (`reach.JudgeWait`: the other
  networks' computers cut off too have told theirs) the server judges an outage, each in a few queries: `short` under
  10 minutes; `reached` when another computer of the network reached the server meanwhile (the computer's own
  trouble); `down`, the network's link, when in each 5 minutes of it the server had internet of its own (when it
  checks it: a server in a site is reached over its LAN, over IPv6 or a router's hairpin NAT from public addresses,
  even with its link down), and another network's computers (any company's, the site's other networks too) reached it
  over the internet, or none of them tried (none reached it so, nor told an outage then: the site's other networks,
  which share its link, and the computers that told one in this network too, aside); else `server` (other networks
  were cut off too, or the server wasn't running, or had no internet: not shown the link). Decided 2026-12-18: a
  site's networks one link, only a public address's polls showing the server reached over the internet, its own
  internet needed. With one network trying, a server unreached only on its way in (its proxy stopped, its name lapsed,
  an inbound firewall) while it has internet looks the same, and is judged `down`. The network's page lists the last
  20 with their verdicts, to all who see the network (the computer only to those whose rights reach it); a `down`
  is a `link` alert ([Alerts](#alerts)).
- **Who sees them** (decided 2026-12-17): the company's administrators all; a person with "data" over a computer
  whose record is at a network's site sees that network, and one without a site where a computer of theirs was seen,
  with the computers of theirs only (the others counted).
- **Kept**: a computer's sighting in a network until it hasn't been seen there for 90 days, a network without a site
  until it hasn't been seen for 90 days, a network's work 90 days after it was asked, its result only until a newer
  one of the network (retention, each day); a site's network stays. A computer's adapters' MAC addresses until its
  inventory hasn't given them for 90 days. A network's devices, known ones too, until they haven't been seen for the
  company's period of devices, and the random addresses' days as long ([Retention](#retention)); a network deleted
  takes its devices and counts with it. A monitoring's work a day after it was asked (`networks.MonitorKeep`; the
  retention runs once a day, so a day or two), the watched devices' checks, the links' measurements and the addresses
  a network was last seen from before the cut for the company's period of checks; the watched devices until an
  administrator stops watching them, or the network is deleted. Each naming is in the company's audit log
  (`network.set`, with the subnet, router, name, and the site's id and name).
- **Waking a computer** (part 17c; the computer's page, a network with waking on): for a person who sees the computer's
  page and has "actions" over it, when the newest signed state's wake action may wake it, the page has a "Wake-on-LAN"
  section: a button while the computer doesn't poll (no contact within 3 minutes), or why it can't be woken (no MAC
  address in the state). The server (`statements.StartWake`) takes the signed networks with waking on that the
  computer's last poll said it was in, and in each picks one sender: a computer of the state polling there now, of the
  action's groups, not marked lost, taking level 5 and under the action's runs an hour on it (its runs not refused or
  expired count), not the computer itself; one that refused or failed it in the last hour last (an isolated computer
  refuses it), then one on a cable, on mains power, heard from last. A computer in two of them sends it once. The
  computer's row and then the candidates' rows (by their ids) are locked, and the runs are counted after: two people
  asking at once wait for each other. The senders need not be the person's: the server picks them, and a magic packet
  only wakes. One run (one id) goes to them all, at once (their polls are woken; the agent sends it outside the jobs'
  slots), in the audit log as `action.started` with how many senders. Refused with a message: no wake action, a computer
  it may not wake, no MAC address, a computer polling now, one a run of the action still waits or runs for (asked once,
  not again until they end; no button meanwhile), one last in no signed network with waking on, and nobody who may send
  it there now. The page then shows the senders' runs of the last hour (status, output or why it refused; a sender the
  person doesn't see without its name and output, as "a computer of its network": requirement 24). While the computer
  hasn't polled since the last ask and a run of it may have sent the packet, it waits for its first poll (reloading
  every 10 seconds, for 20 minutes at most); when none did, it says so, with the button again; then it says when the
  computer polled. The actions' page names the computer woken in the run's parameters.

A watched device's monitoring, from an administrator watching it to its checks and the link's measurement kept:

```mermaid
sequenceDiagram
  participant P as An administrator (panel)
  participant S as wmanager-server
  participant A as wmanager-agent in the network
  participant D as A watched device
  participant R as The hop past the router
  P->>S: watch a device found, or an address
  S->>S: network.watch in the audit log
  P->>S: pick its SNMP secret, network.watch.snmp
  A->>S: poll: in the network now, takes work
  S->>S: monitoring on in the newest state, none asked in 5 minutes
  S-->>A: work monitor, the devices in their order (or none), a due one's SNMP secret named
  A->>D: ping, then ARP
  A->>S: GET secrets?work=id, only the computer given it
  S-->>A: the values the newest state lists for the network
  A->>D: SNMP, only at its own MAC address
  A->>R: the link: found by TTL 2, pinged ten times
  A->>S: GET /healthz, timed
  A->>S: the checks, one a device, in that order, with their reads, and the link's measurement
  S->>S: each kept: up, another device at its address, a MAC address learned, the newest read
  S->>S: the measurement kept, a public address the result came from noted with the network
```

A network's outage, from its computers cut off to its verdict:

```mermaid
sequenceDiagram
  participant A as wmanager-agent in the network
  participant O as Other networks' agents
  participant S as wmanager-server
  participant P as A public address
  O->>S: polls from public addresses, their networks noted by the minute
  S->>P: each minute, TCP connect (WMANAGER_SELF_CHECK)
  A-xS: polls with no answer, noted in outages.json
  A->>S: a poll answered, then POST outages
  S->>S: kept a row a network, on the server's clock, its end at the next contact
  S->>S: 15 minutes after its end, judged
  Note over S: short under 10 minutes, reached when the network's own polls came
  Note over S: down when in each 5 minutes the server had internet and others reached it, or none tried
  Note over S: a site's networks share one link, so they don't count as others cut off
  Note over S: else server, not shown the link
```

A computer woken from its page, from the button to its first poll:

```mermaid
sequenceDiagram
  participant P as A person with "actions" over it (panel)
  participant S as wmanager-server
  participant A as wmanager-agent in its network
  participant T as The computer asleep
  P->>S: Wake it (its page, while it doesn't poll)
  S->>S: the newest state's wake action may wake it, and gives its MAC address
  S->>S: its last poll's signed networks with waking on, one sender polling now in each
  S->>S: one run to each sender, action.started in the audit log
  S-->>A: the poll woken: the action wake, the computer to wake
  A->>A: checks it against its verified state: a target, a MAC address, a network with waking on
  A->>T: the magic packet to its adapter's broadcast address, UDP 9, three times
  A->>S: the run done (how many sent), or failed (why)
  P->>S: the page reloads, shows the senders' runs
  T->>S: its first poll after
  S-->>P: the page says when it polled
```

## Billing

v1.3, requirement 36 ([v1.3](v1.3.md#36-reports-for-billing)). Counted as it happens, not worked out from the runs,
which retention deletes, per company and month (UTC):

- **the computers** that reached the server at least once in the month (decided 2026-12-09), also one removed
  later: each at its first contact in the month, with its name then;
- **the single jobs signed**, and their runs by how they ended (succeeded; failed or refused; stopped);
- **the actions approved in advance that ran** (done or failed), by action.

A company's administrators see its months on its page "Billing", with the computers counted in each, and download a
month's computers as CSV. The owner of the server sees every company's counts of a month on the owner's page, and
downloads them as CSV (a line per company) and the computers of each (as the design says, docs/v1.3.md: their names
are the companies' data, which the owner sees here only, for invoices). A computer enrolled again (a new key, a new
id) counts again in that month. The counts are kept the owner's years (five by default, [Retention](#retention)) and
stay after a company's removal, with its name; the computers' names as long as the company keeps its runs, and they go
with the company. A run counts by how it ended: on the computer, or stopped on the server before
it started.

## Statistics of the computers' use

v1.5, requirement 44 ([On the server](v1.5.md#on-the-server)), part 44c-1. Each computer gives each person's day on
it, summed there, and its own day (its power), one a call (`POST /api/agent/v1/activity`, [The days to the
server](agent.md#the-days-to-the-server)); the server keeps, of each, the one the computer made last (`rev`):

- **Turned on:** in the signed state, never by the server ([Level 7](state.md#what-a-state-holds)): an administrator
  sets it in the next state's draft (part 44e-2, the page "Statistics of the computers' use" of [Editing in the
  panel](state.md#editing-in-the-panel)), and `wmanager-sign` sets its announced day when it signs.
- **Its tables:** `activity_days`, a person's day on a computer (the company, the computer's id, the employee, the
  day, the active time, its hours, the time not gathered, and the other sums in one JSON object: the programs in the
  foreground, the browsers' page titles, the programs started, the prints per printer, the network per program);
  `activity_power`, a computer's day (its sleeps, hibernations, time on the mains and on battery, its batteries).
  Each of a day's lists is kept the most first (its programs and page titles by time, the programs started by count,
  the prints by pages, the network by bytes), so a page may read each day's first ones only.
- **Whose:** a day of an employee not on the computer's company's list (or no longer, or another company's) is not
  kept; an employee deleted from the list takes their days along. The computer's id has no reference, as the
  security events': the days outlive its removal until their 90 days. The company is in the keys: a computer
  enrolled again in another company (its key the same) adds to that company's days, never moves the first one's.
- **A computer's bounds:** 300 days kept an hour (each new or in place of one; past them, 429: to give again later),
  200 people's a date; each day fitted to the limits ([The days to the server](agent.md#the-days-to-the-server)).
- **90 days:** deleted 90 days after their day, once a day for each company with its retention
  ([Retention](#retention)); a day older than that isn't taken (the days before a date go an hour after it turned, so
  a day taken a moment before is never deleted unkept). Before, in the same transaction, each unit's and site's sum
  of each such day of at least 5 people with active time is kept with no names (`activity_sums`, part 44c-4b-2,
  decided 2026-12-31): the day's as a unit's or a site's page sums it (each list's 20 most; no browser's page title),
  the ids of its computers as they are then, and how many people; for the company's period ([Retention](#retention):
  730 days by default; one of 90 days or less keeps none). A day kept stays as it was: a day older than 90 days isn't
  taken again. Keeping them failing is logged, and the days go at their time even so.
- **Read by the server only:** the tables have no member's policy; the panel's pages read them through the server's
  own role after its check of the right "statistics". Neither the API's tokens nor the event receivers get them.

The panel's pages (parts 44c-3, 44c-4a, 44c-4b and 44c-4c), linked from the company's page for those who may see them,
from an employee's form, and from a computer's page:

- **Statistics of use** (`/c/{company}/statistics`): the people with days kept, each with how many and the latest,
  and the computers listed now with days kept, each with how many people and the latest; no time of theirs (decided
  2026-12-31): that is a person's or a computer's page's, which the audit log has. Then the units and the sites to
  see the sums of, each with its computers' count.
- **A person's page** (`/c/{company}/statistics/{employee}`, the id as the agents give it or as the list has it): their
  days in a period (from and to, the week to today at first, at most 90 days within the 90 kept, by the computers'
  dates), on all the computers or one (an administrator's choice has the removed ones the person has days on too);
  the active time and the time not gathered, the active time by the hour of the day, each day by computer, and the
  period's sums: the programs in the foreground, the browsers' page titles, the programs started, the prints per
  printer, the network per program (each the most first, 100 at most, the rest summed as others). Each day's sums are
  added to the period's as it is read, 5,000 names of a kind told apart at most (past them a new one goes to the
  others at once): a computer giving days of new names each can't fill the server's memory with one page.
- **A person's export** (`/c/{company}/statistics/export/{employee}?from&to&computer`, part 44c-4c, decided
  2026-12-31): the period their page shows, as it shows it, a ZIP of CSV files (UTF-8 with its mark for
  spreadsheets, a value a spreadsheet would take for a formula quoted): `person.csv` (their name and id, the period,
  the computer chosen), `days.csv` (each day by computer: the active time and the time not gathered, in seconds),
  `hours.csv` (the period's active time by the hour of the day, as the page's bars), and the period's sums, each the
  most first and its others last (`row`: `listed` or `others`): `programs.csv`, `titles.csv`, `started.csv`,
  `prints.csv`, `network.csv`. Linked from the page when it has days; who may see the page may export it, the same
  checks first.
- **The employee's own** (`/c/{company}/statistics/me` and `/c/{company}/statistics/export/me`, part 44d-1, decided
  2026-12-31): an administrator invites an employee from their form, by the e-mail on the list: a link valid 7 days
  and once (only its hash kept; a newer one replacing it), sent by the server's e-mail when it has one, else shown
  once for the administrator to pass on. Its page, signed in as the account of that e-mail (an account the panel has
  already: a member's, of this company or another), takes it: the employee is bound to that account, in place of an
  account bound before; one account an employee in a company. Signed out, the page asks to sign in, and the home page
  leads back to it once signed in (a cookie of the link's token for an hour: the session's cookie isn't sent to a page
  opened from an e-mail). The account then sees, from its home page, the employee's own page and export: all their
  days on the company's computers, the removed ones' too, and nothing else of the company (its pages not found unless
  it is a member too). Lost on the employee's leaving date (decided 2026-12-31: the administrator exports for them
  then; the database removes the binding and an invitation waiting however the date is set, and the date cleared
  again a new invitation is needed), when they are removed from the list, or when the company closes; and with the
  account, when the server deletes it (an account left a member of no company when one is deleted; an account of
  SSO's is kept while bound). A company that requires SSO opens to the bound account as to a member, through its
  connection only ([SSO required](signin.md#what-a-session-opens-sso-required)). An e-mail with no account here, in a company
  with an SSO connection of its own (part 44d-3, decided 2027-01-01: its employees only so): the invitation's page,
  signed out, signs in through it, making an account of SSO's though the provider's groups give it no role, kept while
  bound ([An employee's account of SSO's](signin.md#an-employees-account-of-ssos)); an e-mail outside its approved
  domains is corrected on the list by the administrator, or its domain approved. Their form says which account sees them and an invitation waiting; the e-mail is in the language the
  administrator's panel is in. An e-mail with no account here, in a company with no SSO connection of its own (part
  44d-2): the invitation's page, signed out, makes an employee's account of a passkey alone, its passkey made there
  (resident, verifying the person) all it signs in with; never a member of a company, the server removes it within
  the hour of its last binding gone, the owner of the server at any time; its passkey lost, a new invitation of a
  company it is bound in makes another in place of all of them, ending its sessions and its bindings to other
  employees ([An employee's passkey alone](signin.md#an-employees-passkey-alone)).
- **The company's notice on the employee's own page** (part 44e-4): as the company's newest signed state has it,
  the state its computers take: on, the day it was announced and the start date (each computer gathering not before
  14 days after it showed the notice, [The notice and the computer's 14
  days](agent.md#the-notice-and-the-computers-14-days)), and the notice, in the language the panel is in first (the
  company's first when it hasn't that one) and its other languages folded below; off, or no state with the member, a
  line that the company doesn't gather now. Shown whatever the groups left out, whose computers show none: the
  company's notice, its line saying it is gathered only on the computers that show it (not those of the groups left
  out), the days telling which did. Read before the view's entry; a newest state this server can't read shows none
  (logged). Never the draft, which no computer has. An administrator's view of the person shows none: the state's
  page has it.
- **A computer's page** (`/c/{company}/computer/{computer}/statistics`, decided 2026-12-31): each person's time and
  programs on it in a period (the days, the active time, the time not gathered, the 5 programs most in the foreground
  and the rest of the active time as others), the most active first, 100 people at most (the rest counted, not
  shown). The database sums them from each day's first 10 programs (each day's lists are kept the most first), in 15
  seconds at most: a computer giving days of many programs makes its own page fail, never the server busy. A
  program's time shown is so at least its own (a day it was past the first 10 is in the others), the programs and
  the others together the active time; and its own days of power (sleeps, hibernations, the time asleep, on the mains and on battery) and its
  batteries as the newest day in the period gives them (their wear: the share of the design's capacity no longer
  held), which are no person's. A person's name leads to their page for that computer, a day's computer on a
  person's page to the computer's.
- **A unit's or a site's sums** (`/c/{company}/statistics/unit/{group}`, `/c/{company}/statistics/site/{site}`,
  decided 2026-12-31): the days people spent on its computers in a period, summed with no names: how many people,
  computers with days and days, the active time and its hours, the time not gathered, the 20 programs most in the
  foreground (the rest of the active time as others), the programs started, the prints, the network per program
  (by its name in any case), and the computers' power summed; no browser's page title (they often name a person).
  Its computers are as they are now (decided 2026-12-31): a unit's those of the newest signed state's group, a site's
  those its records name, of the computers listed now. Each list is summed by the database from each person's day's
  20 most (each day's lists are kept the most first), in 15 seconds at most, as a computer's page. Each view is one
  `activity.view` entry naming everyone in the sum by their ids (`employees`, the unit or the site named, `page`:
  `unit` or `site`; decided 2026-12-31): a sum of many people less another, of another period or place, may be one
  person's days, so no sum is no one's. Its period reaches back 366 dates at most (decided 2026-12-31), within the
  period the company keeps the sums (the days still kept whatever it is): its dates past the 90 days are read from
  the sums kept (each of at least 5 people, its computers as they were then), each only when every computer it was
  summed of is the viewer's now (an administrator's all; how many not, said; one of a computer removed since, so
  to administrators only), added to the days still kept (each list merged, the days still kept giving their 100 most
  and each date kept its own 20 most, then its 20 most), and said apart: how many dates, at most how many
  people a day, and the people's days. Whose they were isn't kept, so they are in no entry: a view of them alone is
  none. Two sums kept of places sharing computers, of one date, may still differ by fewer than 5 people: the
  threshold is a day's, as decided.
- **Who sees what:** the company's administrators all of it, the days on removed computers too; a person with
  "statistics" the days on the computers of their units as they are now (the newest signed state's), the people with
  no day there not found, a unit's or a site's sums only when each of its computers is theirs (decided 2026-12-31);
  anyone else (the right "data" alone too) nothing, the pages not found.
- **The audit log:** each opening of a person's page is an entry (`activity.view`: who, whose by their id, the period
  and the computer chosen), written in the transaction that reads the days: no day shown without it, none for a page
  refused; each export of it one so (`activity.export`). A computer's page is one such entry for each person it shows
  (the computer named, and `page`: `computer`, as it shows less than a person's), none for its power alone; a unit's
  or a site's sums one naming everyone in them, none for no one. The list of people and computers is none. The log
  being every member's to read, it shows who looked, never the statistics, nor the person's name. The employee's own
  page and export are such entries too, `own` true, the binding checked in the same transaction; an invitation is
  `employee.invite` (the employee, its expiry), its taking `employee.bind` (the account, as the entry's actor, and the
  one it replaced), by their ids: never the e-mail, the list being the administrators' only.

```mermaid
sequenceDiagram
  participant M as A member (browser)
  participant W as The panel
  participant D as PostgreSQL
  M->>W: GET /c/{company}/statistics/{employee}?from&to&computer
  W->>D: the member's scope (statements.ScopeOf): administrator, or the right "statistics" in units
  alt no right anywhere, a period out of its bounds, a computer not theirs
    W->>M: 404 or 400 (no entry)
  else
    W->>D: one transaction: the employee, their days on those computers, the entry activity.view
    alt a person's scope with no day of the employee there
      D->>W: none (rolled back: no entry)
      W->>M: 404
    else
      D->>W: the days (committed with the entry)
      W->>M: the page: the days and the period's sums
    end
  end
```

A person's export, the same checks first:

```mermaid
sequenceDiagram
  participant M as A member (browser)
  participant W as The panel
  participant D as PostgreSQL
  M->>W: GET /c/{company}/statistics/export/{employee}?from&to&computer
  W->>D: the member's scope, as for the person's page
  alt no right, a period out of its bounds, a computer not theirs, no such person
    W->>M: 404 or 400 (no entry)
  else
    W->>D: one transaction: their days on those computers, the entry activity.export
    D->>W: the days (committed with the entry)
    W->>M: a ZIP of CSV files: the person and period, the days, the period's sums
  end
```

The employee's own, from the invitation:

```mermaid
sequenceDiagram
  actor A as An administrator
  participant W as The panel
  participant D as PostgreSQL
  actor E as The employee (browser)
  A->>W: POST /c/{company}/employee/{id}/invite
  W->>D: the employee's e-mail on the list (none, or left: refused), the invitation's hash, 7 days, entry employee.invite
  alt the server has e-mail
    W->>E: the link, by e-mail to the list's address
  else
    W->>A: the link, shown once (passed on by the administrator)
  end
  E->>W: GET /invite/{token}
  alt signed out, an account of a password
    W->>E: sign in as that e-mail (the home page leads back)
  else signed out, no account, one of a passkey alone bound in the company or in none, no SSO connection of the company's
    E->>W: the passkey made at the page (signin.md, An employee's passkey alone)
    W->>D: one transaction: the account made, or its passkeys replaced, bound, entry employee.bind
    W->>E: signed in, their own page
  else signed out, no account, the company's own SSO connection signing the e-mail in
    E->>W: POST /invite/{token}/sso, signed in at the provider (signin.md, An employee's account of SSO's)
    W->>D: the account of SSO's made with no role, a session, the home page leading back to accept
  else signed out, no account, the company's own connection, the e-mail outside its domains
    W->>E: the administrator corrects the e-mail on the list, or has its domain approved (no passkey alone)
  else signed in as another e-mail
    W->>E: refused: sign out first
  else signed in as that e-mail
    E->>W: POST /invite/{token} (accept)
    W->>D: one transaction: the invitation good (the list's e-mail unchanged, not left), bound in place of any, entry employee.bind
    W->>E: their own page
  end
  E->>W: GET /c/{company}/statistics/me
  W->>D: one transaction: still bound and not left, their days on all the company's computers, entry activity.view, own
  W->>D: the newest signed state's statistics member
  W->>E: their days, and the company's notice (on: its days and texts, the panel's language first, or off)
```

A computer's page, the same scope checked first:

```mermaid
sequenceDiagram
  participant M as A member (browser)
  participant W as The panel
  participant D as PostgreSQL
  M->>W: GET /c/{company}/computer/{computer}/statistics?from&to
  W->>D: the member's scope: the computer's statistics theirs?
  alt not theirs, or a period out of its bounds
    W->>M: 404 or 400 (no entry)
  else
    W->>D: one transaction: each person's sums on it (100 most active, 5 programs each), its power days
    W->>D: an entry activity.view for each person shown (whose, the period, the computer)
    D->>W: committed together
    W->>M: the page: the people's time and programs, the power and batteries
  end
```

A unit's or a site's sums:

```mermaid
sequenceDiagram
  participant M as A member (browser)
  participant W as The panel
  participant D as PostgreSQL
  M->>W: GET /c/{company}/statistics/unit/{group} (or site/{site})?from&to
  W->>D: the member's scope, the newest state's groups, the records' sites, the sums' retention
  alt a computer of it not theirs, a period out of its bounds
    W->>M: 404 or 400 (no entry)
  else
    W->>D: one transaction: its people, the sums of each day's 20 most, the power
    W->>D: its sums kept of the period's dates past the 90 days whose every computer is theirs, added
    opt anyone in the days still kept
      W->>D: one entry activity.view naming them all (the unit or site named)
    end
    D->>W: committed together
    W->>M: the page: the sums with no names
  end
```

A day's sums kept, once a day for each company before its days past the 90 go:

```mermaid
sequenceDiagram
  participant K as The retention
  participant D as PostgreSQL
  K->>D: one transaction: its periods (the sums' longer than 90 days?)
  opt the sums kept, and days past the 90
    K->>D: a savepoint: the company's newest state (its groups), the records' sites, the computers listed
    loop each unit and site, each day past the 90 of at least 5 people with active time on its computers
      K->>D: its sums of the day (as a page sums them), kept with how many people and its computers (activity_sums)
    end
    Note over K,D: failing: back to the savepoint, logged
  end
  K->>D: the sums kept past the company's period deleted
  K->>D: the days past the 90 deleted (activity_days, activity_power)
  D->>K: committed together
```

## Retention

v1.3, requirements 26a and 26b ([v1.3](v1.3.md#26-retention-of-logs-and-output), decided 2026-12-09). Each kind of a company's
data is kept for a period its administrators choose on its page "Retention", within the least and the most the owner
of the server sets on the owner's page; a period outside the owner's limits is kept at the nearest, one left at its
default follows the default. In days:

| Data | Default | The owner's least and most by default |
| --- | --- | --- |
| job and action runs, with their output and files | 365 | 30, 1825 |
| the computers' logs in the kit's Loki | Loki's own (`WMANAGER_LOKI_KEEP`: 90) | 7, Loki's own |
| security events, their drops and gaps | 365 | 90, 1825 |
| the inventory's history | 730 | 90, 1825 |
| ended alerts | 90 | 30, 730 |
| a lost computer's addresses, after its `found` or its removal | 90 | 30, 365 |
| monthly compliance reports | 730 | 365, 3650 |
| diagnostics bundles, from when they began | 14 | 1, 30 |
| employees who left, after leaving, once no account of theirs is made on a computer (with their lines in a record's "Who had it") | 365 | 30, 3650 |
| a network's devices, after they were last seen, and its days' counts of random addresses (v1.4) | 90 | 30, 730 |
| the checks of a network's watched devices, its link's measurements, the addresses it was seen from, the minutes its computers reached the server (31 days at most) and the outages they told (v1.4) | 30 | 7, 365 |
| a unit's and a site's statistics sums kept past the 90 days of the people's days (v1.5, part 44c-4b-2) | 730 | 90, 1825 |

Not a company's choice: the statistics of the computers' use (v1.5), the people's days and the computers' own,
are deleted 90 days after their day ([Statistics of the computers' use](#statistics-of-the-computers-use)); a period of
90 days for the sums kept keeps none.

Once a day for each company (the server looks every hour; a company is done by one server at a time), the server
deletes what is older; the company's page says when it last did, and what Loki answered. The billing's counts go after
the owner's years (5 by default; a setting of the owner's page), the computers' names in them with the company's runs.
Hardware records, sites, the employees still there, the company's files and its statements aren't logs or output:
they stay until removed (a record's "Who had it" loses the lines of a leaver deleted). A change of a company's periods is in its audit log (`retention.set`), of the owner's limits
in the server's (`retention.limits`). The backups keep what was deleted until they are themselves deleted: the kit's
after `WMANAGER_BACKUP_KEEP_DAYS`, 30 days by default, and copies kept elsewhere by their own limit
([Backup and restore](#backup-and-restore)). Each hour the same run first deletes the companies closed 168 hours ago,
whole ([Removing a company](#removing-a-company)).

**The audit logs** (v1.3, 26b) are kept whole, unless a period is set: a company's in its signed state (`audit_keep`,
[The company's state](state.md#what-a-state-holds), set on its page "Retention" into the next state's draft, once
every computer's agent takes it), the server's own on the owner's page; 730 days or more either way. Once a day the
server cuts the entries older than the period off the chain's start, never the newest, and adds an entry `audit.cut`
naming the last one cut (its number and hash), the chain's anchor, which the chain is checked from from then on
(the company's page shows it). The database holds the limits, for the server's role: each entry's time is set by a
trigger to the database's own clock, and only a function of the tables' owner deletes for it, the oldest entries of
one chain, none added less than 730 days ago nor the newest stored, keeping the anchor and the period it cut by in a
table only the owner writes; the append-only trigger lets no other delete through. A company's whole chain goes only
with the company, through another such function, 168 hours after its closing ([Removing a
company](#removing-a-company)). The functions find the built-in
ones first, and the server refuses a role that may create objects in the tables' schema. Someone with the database's
owner (who can set the function's mark, or drop the trigger) or a superuser deletes what they like: the heads off the
server's host catch that ([The audit log off the server](#the-audit-log-off-the-server)).
[`wmanager-sign`](sign.md#the-audit-log) judges a cut by the period it signed and the heads it saw, each with its own
time.

**Loki.** With the kit's Loki (`WMANAGER_LOKI_URL`), a company whose period of logs is shorter than Loki's own
(`WMANAGER_LOKI_KEEP`, Loki's `retention_period`: the kit sets both from `.env`) gets a request each day to delete its
lines older than its period (`POST /loki/api/v1/delete` in its tenant, `{computer=~".+"}`, from Loki's own period on);
Loki carries it out after its cancel period (24 hours). The kit's `loki.yaml` takes deletions
(`deletion_mode: filter-and-delete`), but not in the audit heads' tenant, which `loki-overrides.yaml` keeps whole and
for good (`deletion_mode: disabled`, `retention_period: 0s`; a server with another `WMANAGER_LOKI_TENANT` names it
there). A period longer than Loki's needs `WMANAGER_LOKI_KEEP` raised in `.env`, which changes both. A company with a
Loki of its own ([Grafana Cloud instead](monitoring.md#grafana-cloud-instead)) has its lines kept as that Loki's
settings say; its page says so.

## Removing a company

v1.3, requirement 26c ([its design](v1.3.md#26-retention-of-logs-and-output)): the announcement with the export, the
closing, and the deleting 7 days later.

```mermaid
stateDiagram-v2
    [*] --> Active
    Active --> Announced: the owner announces it, with a closing date
    Announced --> Announced: the owner changes the date
    Announced --> Active: the owner withdraws it
    Announced --> Closed: the owner closes it, from the date on, its name typed
    Closed --> Active: the owner opens it again
    Closed --> [*]: deleted 168 hours later, by the server
```

- **Announced** by the owner of the server, on the owner's page, with the closing date planned: 7 to 365 days on (UTC),
  decided 2026-12-16. The company's administrators get an e-mail (in the language of its alerts, as its other notices
  to them), its receivers a `company` event `announced` ([The company's events](#the-companys-events)), the server's
  chain and the company's an entry `company.removal_announced` with the date. The company's page and the list of
  companies say it to its members, and its page tells its administrators to take wmanager off the computers that keep
  running, with the library's `uninstall` ([the library](groups.md#library-of-ready-scripts-and-jobs); what it removes: [The program on
  Windows](agent.md#the-program-on-windows)). The date is what they are told, a plan: the owner closes the company by
  hand. Another date is told again the same way, the entries naming the one before (`was`); the same date again
  changes nothing. The row of the company is locked as the other changes of a company lock it (`FOR NO KEY UPDATE`).
- **Withdrawn** by the owner before it is closed (decided 2026-12-16): an e-mail, a `company` event `withdrawn`, entries
  `company.removal_withdrawn`; the company stays as it was, the export gone with it. A withdrawal sent twice changes
  nothing.
- **The export**, the company's page "Export before the removal" (`/c/<company>/export`), for its administrators only
  and only while its removal is announced: so it is no standing way to take every key at once. The owner sees no
  company's data, so the export is the administrators'.
  - **The data**, one ZIP (a form's button, `POST export.zip`), the export written to the audit log first
    (`company.exported`), so the file's chain ends with it:
    - `audit.jsonl`: the company's audit log as its own export has it (JSON Lines, each entry exactly as hashed, with
      its hash and the anchor of a cut chain): checkable;
    - `inventory.json`: each computer, enrolled and its last call, and its newest inventory as it reported it;
      `inventory.csv`: a line a computer, its inventory's values by their dotted paths (`system.edition`,
      `bitlocker.C:.protection`), a list of values joined with `; `; the sections keyed by the names a computer gives
      (`programs`, `user_programs`, `certificates`, `packages`, `local_accounts`, `defender.antivirus`, a drive's
      `bitlocker.<drive>.protectors` by id, `physical_disks`) and lists of objects only in the JSON; at most 1000 columns of values, those most computers have, and a spreadsheet cell's
      length a value; `inventory-changes.jsonl`: each change the server keeps, a line each, a computer after another;
    - `records.csv`, `employees.csv`: the hardware records and the employees as their own CSV, which the panel imports
      back; `sites.csv`; and `records.json` (with each record's holders), `employees.json`, `sites.json` as the API
      gives them; `networks.json`: the company's networks ([Networks](#networks), v1.4), each with the computers
      seen in it, its devices as kept (with an administrator's name and notes of a known one), its days' counts
      of random addresses, its watched devices with their SNMP secret, newest try and newest read, and the
      addresses it was seen from (`seen_from`); `device-checks.jsonl`: their checks kept, a line each (written a
      page at a time, as the inventory's changes are); `link-checks.jsonl`: the networks' link measurements kept,
      a line each, a network after another (the same way); `link-outages.jsonl`: the outages their computers told,
      with their verdicts (the same way).

    What fits in memory (the records, the networks) is read before the answer begins, so its failure is still a page;
    the audit log, which grows without bound, is read and sent a page at a time, each page read in a transaction of
    its own (none of it held, nor a transaction while it is sent), up to its newest entry when the answer began; the
    computers and their changes are read and sent a page at a time too, the times to read and write extended as it
    goes (the server's own 30 and 90 seconds are for its pages); a failure after the answer began breaks the
    connection off, so the browser doesn't keep a ZIP cut short as whole.
  - **The recovery keys**, a separate file after a passkey checked (a session from SSO; one with a password and its
    second factor goes on, as for showing one key): a CSV (the computer, its id, the drive, the key's id, the recovery
    password, since when the server holds it) in a ZIP encrypted with AES-256 (WinZip's AE-2, which 7-Zip, WinRAR and
    Keka open; Windows' Explorer doesn't), its password made by the server (128 random bits as 26 letters and digits)
    and shown once on the page with the archive, kept nowhere (decided 2026-12-16): the page carries the archive itself
    (a `data:` address), not a link to a copy on the server. Each key exported counts as shown, in the transaction that
    reads them, before they go out: `shown_at` (the computer's page says it is to be changed) and an entry
    `bitlocker.key_shown` with `export` in the audit log. The keys are locked in their primary key's order, as a
    computer's keys taken are upserted; one deleted at that very moment (a rotation, a lost computer's, a reset) is
    locked in another order, and PostgreSQL ends one side of such a deadlock (the export is asked again, the agent sends
    its keys again). The equipment's BIOS passwords (v1.4, part 33c-3; decided 2026-12-19) come in the same archive, a
    CSV of their own (the serial number, the model, the computer and its id when enrolled, which one: current or
    pending, the password's id, the password, since when: the BIOS took the current one by the computer's clock, the
    server got the pending one), each counting as shown in the same way (marked, and `bios_password.shown` with
    `export`). Both are read in one transaction, the keys first, all or nothing; the passwords' rows are locked in their
    records' order, as a record taken by a computer enrolled again locks them, and an agent's sending waits for them. A
    browser takes a `data:` address of about 2 MB: some 15,000 keys.
- **Closed** by the owner, on the owner's page, from the closing date planned on (the database's day, UTC; decided
  2026-12-16), after the company's name is typed (spaces around it dropped, its case as it is). Before the date the
  page says from when, and a form sent anyway is refused (409). The time of closing (`closed_at`) is the database's
  own: a trigger sets it to the transaction's `now()` whatever the server sends, and refuses a closing before the
  date. (The announcement's 7 days are counted on the server's clock: one off shortens the notice by as much.) Both
  chains get an entry `company.closed` (`deleted_after`, the time of closing and 168 hours), its administrators an
  e-mail with that time (one with a Loki of its own is told the server doesn't delete its lines there:
  `removal.closedloki`), and its receivers, after the company chain's entry, a `company` event `closed`. From then
  on:
  - **its members** see it on their list of companies as closed, with the time it is deleted, without a link; each of
    its pages (and a form's, a script's: `{"error":"closed"}`) answers 410 "closed" (`auth.Opens`, which every page
    of a company passes); one not a member gets 404, as before;
  - **its computers** are refused, told so: a request signed by one of its computers answers 403 "the computer's
    company is closed" (its signature checked first); the agent, on that answer (another 403, a proxy's, is a
    failure like any), keeps its last signed state and asks again every 5 minutes, and works as before once the
    company is opened again. Its enrollment tokens enroll nothing (401, as a token not valid);
  - **its API tokens** are refused (403), and **a sign-in through its SSO connection** (one started, or under way:
    its connection read again at the end) is refused; an owner's connection whose rules name it changes none of its
    memberships; **wmanager-sign** can't sign for it (410), and lists it as closed, with when it is deleted (`me`:
    `closed_at`, `deleted_after`; it tells a company it holds that the server no longer lists as gone: [What it
    refuses](sign.md#what-it-refuses));
  - **its receivers** get its events up to its event `closed`, the last, then nothing more (none while that isn't
    numbered yet; read with the events, in one snapshot); **its alerts** are no longer evaluated nor sent, and **its
    monthly compliance report** isn't made; its administrators' e-mails (the closing's) still go;
  - **the owner** sets no member of it, nor vouches for one's passkey (409, 410): open it again first.

  A closed company changes only when it is opened again: the same trigger refuses any other change of its row (no SSO
  setting, no date), and the announcement, its withdrawal and the export refuse a closed company. The server's
  database role has lost `DELETE` on the companies, and `UPDATE` but on the columns it changes (`sso_required`,
  `removal_announced_at`, `removal_close_on`, `closed_at`): no company is renamed by the server's role, and only
  deleted through `wm_company_delete` (below).
- **Opened again** by the owner before it is deleted (decided 2026-12-16): it works as before, its removal no longer
  announced (all three columns empty; the owner may announce it again); its administrators get an e-mail, its
  receivers a `company` event `reopened`, both chains `company.reopened`. The trigger keeps the time
  (`reopened_at`, the database's): a computer's "off" alert counts from then if its last contact is older, as its
  computers come back within minutes. A form sent twice changes nothing.
- **Deleted** by the server itself, 168 hours after its closing by the database's clock (decided 2026-12-16: no
  click; the owner may open it again until then). The retention's hourly run ([Retention](#retention)) takes each
  company closed that long ago:
  1. **the kit's Loki** (when the server has one, whether or not the company has a Loki of its own: it may have sent
     lines to the kit's before) is asked to delete all the company's lines in its tenant (`{computer=~".+"}`, from a
     day before the company was made); Loki carries it out after its cancel period. While Loki refuses or can't be
     reached, the company is kept and asked for again each hour, until a day past its time (by the database's clock);
     then it is deleted all the same, Loki's answer in the audit entry (its lines then go with the kit's retention).
     The owner may still open it again in that day, its lines in the kit's Loki then possibly deleted. **A Loki of
     the company's own** isn't touched (decided 2026-12-16): its lines are the company's, and the closing's e-mail
     says so;
  2. **the database**, in one transaction: the company's row read and locked, and with it who is told; then
     `wm_company_delete`, a function of the tables' owner (`SECURITY DEFINER`, its `search_path` fixed, executed by
     the server's role only in its own work), checks again that it was closed 168 hours ago by the database's clock
     (a company opened again in between is left: `companies_delete_after`), and deletes its audit chain with its
     anchor and head (the append-only trigger lets that through only for the tables' owner with the cut's mark set
     to that chain), the company (every table of it goes by its foreign keys; a computer's removal makes no event
     when its company goes), and **the accounts it leaves in no company**: its members' and those of its SSO
     connection, never the owner of the server's nor one still in another company (decided 2026-12-16), with their
     sessions, passkeys and `wmanager-sign` codes and tokens. Those accounts are locked before they are judged, so a
     membership of another company added meanwhile is either seen, the account kept, or refused once it is gone. The
     server's chain gets `company.deleted` (`company`, `name`, `closed_at`, `accounts_deleted`, the deleted chain's
     last head `seq` and `hash`, which the heads kept off the server's host match, and `loki`: `requested`, `none`
     without a kit's Loki, or its answer), and an e-mail "the company is deleted" goes to its administrators and the
     owner of the server (decided 2026-12-16: a notice of no company, the name, the addresses and the language kept
     in it; it says the kit's Loki deletes the computers' logs only when Loki took the request);
  3. **its files** (`WMANAGER_FILES_DIR/<company>`) are removed after the commit; a folder left by a stop in between
     is removed at a later run, for the companies in a `company.deleted` entry of the last 30 days (only those: a
     database restored from an older dump, or a new one, lacks the companies made after it, whose folders stay).

  The billing's counts stay, kept by month without the company ([Billing](#billing)); the server's backups keep the
  company until they are themselves deleted (the kit's after `WMANAGER_BACKUP_KEEP_DAYS`, 30 days by default:
  [Backup and restore](#backup-and-restore)); the audit heads the server
  sent to its own Loki tenant (a chain's number and hash, no content) stay, kept for good. The company's own
  receivers got its events up to `closed`; their copies are theirs. The kit's Grafana keeps the company's data source
  and alert rules (`selfhosted.sh add-company`, its line in `companies`) until they are removed by hand: with no
  lines, they show nothing and raise no alert.

```mermaid
sequenceDiagram
    participant K as Retention (hourly)
    participant L as The kit's Loki
    participant D as Database
    participant F as Files
    participant M as Mail
    K->>D: the companies closed 168 hours ago (the database's clock)
    K->>L: delete the company's lines (its tenant)
    L-->>K: 204 (or refused: tried again each hour, for a day)
    K->>D: locked, its administrators' and the owner's addresses read
    D->>D: wm_company_delete: checked again, its audit chain, the company, its lone accounts
    K->>D: company.deleted on the server's chain, the notice of no company
    K->>F: its folder of files removed
    K-->>M: "the company is deleted" (the notices' loop), to its administrators and the owner
```

```mermaid
sequenceDiagram
    participant O as Owner
    participant P as Panel
    participant D as Database
    participant A as Agent
    O->>P: POST /admin/company/close, the name typed
    P->>D: the company locked: announced, the name, its date come (the database's day)
    D->>D: an entry on both chains, the e-mail, then closed_at = now() (a trigger) and the event closed, the last
    A->>P: a signed request
    P-->>A: 403 the computer's company is closed
    A->>A: the last signed state kept, asked again in 5 minutes
    O->>P: POST /admin/company/reopen
    P->>D: all three columns emptied, the event reopened
    A->>P: a signed request
    P-->>A: answered as before
```

```mermaid
sequenceDiagram
    participant A as Administrator
    participant P as Panel
    participant D as Database
    A->>P: POST export/keys (CSRF)
    P->>P: a session from SSO: a passkey checked within 5 minutes
    P->>D: one transaction: an administrator, the removal announced
    D->>D: the keys locked, shown_at set, an entry bitlocker.key_shown each
    D-->>P: the recovery passwords (committed)
    P->>P: CSV, AES-256 ZIP under a password made now
    P-->>A: the page: the archive (data: address) and its password, once
    Note over P,D: neither the password nor the archive is kept
```

## Alerts

v1.1, requirement 13 ([its design](v1.1.md#13-alerts), decided 2026-12-02: the server evaluates them). Every 5
minutes (`WMANAGER_ALERTS_EVERY`) the server looks at each company's computers, from what it keeps, by the company's
settings:

| Alert | When | Default |
| --- | --- | --- |
| a computer not seen | its last contact (or its enrollment) is that old | 3 days |
| low disk space | a drive with less free than both thresholds, in the newest inventory | 10 %, 15 GB |
| a restart pending | the inventory says a restart is pending, and has said so that long (since that value last changed, or the first report, or the computer's last start when later) | 7 days |
| Defender's signatures | older than that, when Defender is the antivirus (its mode normal, not passive) | 3 days |
| hardware health | each issue of the health the panel shows ([37](v1.1.md#37-hardware-health): a disk not healthy or worn, a battery under 50 %, Windows not activated, a certificate expiring within 30 days or expired) | on |
| the hardware's warranty | the end of the warranty the computer's record names ([Hardware records](#hardware-records)) is 30 days away or less, until that day (v1.3; decided 2026-12-09: off unless turned on) | off |
| an employee's account without a password | an employee's local account (made by `employee-join` or adopted by `employee-adopt`, [v1.3](v1.3.md#31-an-employee-joining-and-leaving)) enabled and without a password of their own ("password not required") 24 hours after the inventory first told it so (or after it was enabled again): anyone at the console can take it until the employee's first sign-in. The hourly run reads the inventory again after an employee's account changed. At most 20 a computer, then one saying how many more; a report of too many changes to keep each doesn't start the 24 hours again (v1.3) | on |
| a single job, an action | a run that failed or was refused since the company's alerts are evaluated (not one that expired or was stopped) | on |
| a change of the local Administrators | each one the computer gave ([Security events](agent.md#security-events), v1.2 requirement 29) | on |
| failed sign-ins | more than 10 within 10 minutes on one computer, by the events' own times (a laptop's tried while off the network count when they come): one alert for each hour of theirs, with how many that hour has | on |
| an event log cleared | each one (Security 1102, System 104; decided 2026-12-07) | on |
| a refused signature | each signed statement an agent refused that has no run of its own: a state, an admin list, a job's stop, a lost computer's mark, a statement handed as a job that isn't one (v1.3; decided 2026-12-12: a refused job keeps its own alert, the event recorded either way) | on |
| a Defender detection | each threat Defender found (its 1116 and 1117 of one detection one alert, by their detection's id; an event without one an alert of its own; v1.3, decided 2026-12-09) | on |
| a new service, a USB drive plugged in | each one the computer gave | off |
| a new program | each program the inventory found added, the computer's or a user's (with the user's profile; a user's first sign-in since the agent came lists theirs; a report with more changes than kept each lists none) | off |
| a watched device not answering | a [watched device](#networks) whose checks since it was last up span 15 minutes up to the newest (itself at most 15 minutes old), each within 15 minutes of the one before: an office's computers off for the night don't make the night a time down (v1.4, part 38d; decided 2026-12-17: the networks' alerts off unless turned on) | off |
| a network's internet link | down: the outages its computers told that were judged `down` ([Networks](#networks)), those that overlap one alert from the first's start to the last's end (the computers back), when judged (15 minutes after), as a run's alert (one judged later over it none), 10 of a network a day at most (a hacked computer can tell outages of any network of its company); losing pings: its newest 3 link checks within 20 minutes losing over 5 % of their pings past the router together, 3 pings at least, while that hop answered any within the last day (one that never answers pings isn't a link losing them); ended when they lose 2 % or less (decided 2026-12-18: judged together, with a gap between opening and ending, as a hop's pings lose a few anyway), or with no answer, or no check, for a day (v1.4, part 38d) | off |
| a new device | each unknown device a discovery found, not at its network's first discovery (its time kept: its devices all gone since, one found is new all the same), not one marked known, nor a company's computer (by its adapters' MAC addresses); a random address is never kept, so never one. Its name the one it gave, else its maker's; its detail its MAC address and address. At most 20 of a network at a time, then one alert of how many more (those never alerted after) (v1.4) | off |
| a printer's supply | a supply of a watched device's newest SNMP read below 10 % of its most (one whose level or most the printer doesn't tell: not known; opened only from a read at most 30 minutes old: an SNMP read failing keeps the newest); ended when 10 % or more, gone from a read, or the device's SNMP secret taken away (v1.4) | off |

An alert opens once, with its value then (the free space, the date, the days, the exit code or the reason), and ends
when what it is about is right again, its kind is turned off, or its computer is removed (kept under its name) or
marked as being reset (none while the mark stands: reset, it comes back as a new one; v1.3, 31); a run
that failed is an alert that starts and ends at once. A report that doesn't tell (a part the computer couldn't read)
leaves an alert open, and a certificate's alert stays the one alert past the certificate's expiry (it ends when the
certificate is renewed or removed, or 30 days after its expiry, as a leftover). Each start and end is an event, for the sending.

The networks' alerts (v1.4, part 38d) are about a network or a device of it, not a computer: kept with the
network (and its name and the device's then), seen in the panel by those who see the network ([Networks](#networks)),
ended when the device is no longer watched or the network removed (kept under its name, as a removed computer's);
not known (no new check, no read) leaves one open: a network whose monitoring is turned off in the signed state, or
whose site is taken away, keeps its devices' open until they are unwatched. The link down and a new device start
and end at once, as a run's: those of the last 24 hours come when their kind is turned on. They go wherever the
others go, with the network and device added and the computer's fields empty, so a receiver of before reads them; an
API token sees them with all the units only. With a kind off (each is, by default) the server reads nothing for it.

The security events' alerts (v1.2) start and end at once, as a run's: each when its event was (at most when the
server took it), ended when the server took it, each event once, of the computers still there; those of the last 24
hours come when their kind is turned on. A change of the Administrators, a log cleared, a Defender detection or a
refusal that wasn't kept (over the
computer's 600 events an hour, after a flood of failed sign-ins, an attacker's way to hide one; or unreadable) is an
alert of its kind for each hour with some, with how many. An hour's count in the panel follows the hour's as it
grows (no new alert: the e-mail says the count then). An event's fields are the computer's words: a field missing is
empty and an action of the Administrators not known a change, so they never stop the company's evaluation. The
companies that saved their settings before get the three on by default (migration 00032).

A report is the computer's own words, so what its alerts can be is bounded: of a computer's drives with low space
the first 26 by name are an alert each, of its disks not healthy and of its disks worn the first 64 each, of its
certificates expiring or expired the first 50 by subject; past them one alert of the kind says how many more (the
panel's health of the computer too). What an alert is of, from a report (a drive's or a disk's name, a certificate's
subject), and a disk's health are cut to 200 bytes, a cut one ending with `…` and 8 hex digits of the whole one's
SHA-256, so two cut alike stay two alerts. Each computer's alerts are written in a savepoint of their own: one the
database refuses is left out of that turn (the server's log names the computer), not the company's others.
Ended alerts are kept the company's period (90 days by default, [Retention](#retention)). The company's page says how many are open, its "Alerts" page lists them and those
ended in the last 30 days, a computer's page its own; a person sees those of the computers they may see the data of
([People's rights](#peoples-rights-in-the-panel)). The company's administrators set which alerts and their
thresholds on that page (`alert_settings`, in the audit log as `alerts.set`); they count from the next evaluation.
The alerts are the server's own work, from its database: a hacked server can hide them, as it can any of its pages.

**Sending** (13b, decided 2026-12-02: e-mail and webhooks, on an alert's start and end only). After each evaluation
the server sends each company's new events, together, to:

- **its e-mail addresses** (at most 20, in the company's settings, with a language of the panel's; each with a domain
  name, not an IP address such as `name@[10.0.0.5]` or a resolver's numeric form such as `name@127.1`, which would
  make the server's relay deliver to a host of its own network; one kept from before that rule is left out, the
  others still get the e-mail. Best effort only: a name may still resolve to an inside host, so a relay that must not
  deliver inside is set so itself): one e-mail of what started and what ended, with the link to the alerts' page, through the server's
  SMTP (`WMANAGER_SMTP_*`);
- **its webhooks** (at most 5, `https://` addresses): a POST of JSON, `{"type":"wmanager.alerts","company":{"id",
  "name"},"panel":...,"events":[{"seq","event":"started"|"ended","at","alert":{"id","computer":{"id","name"},"kind",
  "subject","detail","text","started_at","ended_at"}}]}` (a run that failed starts with its `ended_at` set; `seq`
  grows: a receiver may drop one it had). A network's alert (v1.4) has `"network":{"id","name","device"}` too, its
  computer's `id` and `name` empty. It is signed: `X-Wmanager-Timestamp` is the time in seconds,
  `X-Wmanager-Signature` is `sha256=` and the hex HMAC-SHA256, with the webhook's secret, of the timestamp, a dot and
  the body. A receiver computes the same and compares (in constant time), and refuses a timestamp more than a few
  minutes old. The secret is the server's (`whsec_` and 64 hex digits), shown once when the webhook is added.

Each place keeps the last event it got, and reads from there: what follows goes at the next turn, at most 100 events
at a time, so a place far behind holds up no other; four companies are sent to at a time, and a webhook gets 10
seconds. A place that fails is tried at each turn, and an event not sent within a day is given up by e-mail (e-mail the
server sends only from some day on doesn't send what came before), within 7 days by a webhook (since v1.3: as long as
the company's events are kept for the [event receivers](#event-receivers), which list these webhooks too). An address the e-mail server refuses (a mailbox gone)
doesn't stop the e-mail to the others. The page shows the last error as a message (the e-mail server's own words,
and the addresses names resolve to, only in the server's log); the timestamp of a webhook's signature is when it is
sent.
E-mail addresses given where there were none, and a webhook added, get the events from then on. In a session from SSO,
other addresses (one added or taken away), as a webhook, want a passkey checked ([SSO for the
panel](#sso-for-the-panel)); either is e-mailed to all the company's administrators ([the administrators'
e-mails](#sso-for-the-panel)). The page sends a test
to either (no event; one a minute per company, whether it went through or not), and the audit log has the settings (`alerts.set`, with the addresses) and each webhook added or
removed (`alerts.webhook.add`, `alerts.webhook.remove`; never its secret). The secrets are kept in the server's
database, as the company's own Loki token is: a hacked server could sign with them.

## The company's events

v1.3, requirement 21a ([its design](v1.3.md#21-export-to-a-siem-the-event-receivers)). What the event receivers send
(a SIEM, webhooks; to come in its next parts): each company's events, each with its type, kind and data, numbered from
1:

| Type | Kinds | Data |
| --- | --- | --- |
| `alert` | `started`, `ended` | the alert: `alert`, `computer`, `computer_name`, `network`, `network_name`, `device_name` (a network's, v1.4: its computer's fields empty), `kind`, `subject`, `detail`, `started_at`, `ended_at` |
| `audit` | the entry's action (e.g. `token.make`) | `seq`, `entry` (exactly as hashed), `hash`: a receiver off the server's host holds the chain's heads, and the entries |
| `security` | the event's kind (e.g. `usb`) | `computer`, `computer_name`, `at`, `log`, `event_id`, `record`, `fields`, `received_at` |
| `computer` | `enrolled`, `removed`, `lost_step` | `computer`, `name`; `enrolled_at`; a lost computer's `mark`, `step`, `detail`, `at` (as the audit log has its steps: not each report of the same step within an hour) |
| `run` | `job`, `action` | a run that ended: `seq`, `job` or `id` and `action`, `computer`, `status`, `exit_code`, `took_ms`, `reason`, `started_at`, `ended_at` (never its output) |
| `report` | `made` | a monthly compliance report's `month`, `made_at` |
| `company` | `announced`, `withdrawn`, `closed`, `reopened` | `name`; when announced, `announced_at` and `close_on`, the closing date planned (`YYYY-MM-DD`); when closed, `closed_at` and `deleted_after`, the last event its receivers get: [Removing a company](#removing-a-company) |

Triggers of the database write each event in the transaction that makes it (decided 2026-12-12: a part rolled back
takes its events along, and no path of the code forgets one); the server gives the company's numbers after the commit,
every few seconds, in the order it sees them committed, under the company's row of `company_event_heads`. So a reader
going on from the last number it got never skips an event committed later. The events are kept 7 days (the daily
deleting of [Retention](#retention)), the oldest numbers first, so one further behind learns what it missed. An audit
entry is passed on as it is: what the audit log keeps of a webhook is its host and its address's SHA-256 (since v1.3),
not the address, whose path many receivers (Slack's, Teams') take as a secret.

## Event receivers

v1.3, requirements 21b and 21c. A company's administrators add, on its page "Event receivers", the places its events
([The company's events](#the-companys-events)) go to: webhooks, syslog over TLS and OpenTelemetry, each with a name,
its address (public unless `WMANAGER_PRIVATE_TARGETS=allow`, as the alerts'), and the types it picks. A syslog
receiver gets each event as an RFC 5424 message over TLS, the event's JSON or a CEF line; an OpenTelemetry receiver
gets them as OTLP logs over HTTPS, with the headers it wants (an API key, its value never shown again); both are
checked against the system's roots or their own CA, with a client certificate the server makes when the SIEM wants
one ([The events in a SIEM](siem.md)). A webhook, an https:// address, gets a POST of JSON, at most 100 events, signed as the alerts' webhooks are (`X-Wmanager-Timestamp`,
`X-Wmanager-Signature`: `sha256=` and the HMAC-SHA256, with its secret shown once when it is added, of the timestamp, a
dot and the body):

```json
{"type": "wmanager.events", "company": {"id": "...", "name": "Acme"},
 "events": [{"seq": 41, "at": "2026-12-12T09:00:00Z", "type": "alert", "kind": "started", "data": {...}},
            {"type": "gap", "at": "2026-12-12T09:00:10Z", "from": 42, "to": 57}]}
```

Each receiver keeps the last event it got: the next turn (every 10 seconds, four receivers at a time, so one slow or
unreachable holds up no other) sends what follows of its types, at most 100 events and about 1 MB, the others passed
over; it starts with the events numbered after its adding. One that fails is tried again a minute on, its error shown
on the page (the detail in the server's log); one further behind than the events kept (7 days) first gets a `gap`
naming the numbers it missed. An event goes at least once: one sent again (a POST timed out after the receiver took
it, two servers side by side) has the same `seq`, by which a receiver tells it. A test sends one event of the type
`test` (a webhook's body with `"test": true`), once a minute (and 10 of a company's a minute, receivers removed and
added again counted). Adding and removing one is in the audit log (`receiver.add`,
`receiver.remove`; a new client certificate `receiver.cert`; an OpenTelemetry receiver's new headers
`receiver.headers`), by its host and its address's SHA-256, not the address, and an OpenTelemetry receiver's headers
by their names. A company has 10 at most, the alerts'
webhooks ([Alerts](#alerts)) counted: these keep their own body (`wmanager.alerts`) and are listed on the page with
the receivers.

## SSO for the panel

v1.3, requirement 20 ([its design](v1.3.md#20-sso-for-the-panel); step by step, with diagrams, in
[Signing in to the panel](signin.md)): the connections and the sign-in through them
(20a), the passkeys checked in a session from SSO, SSO required and ending sessions (linking an account comes
next). A company's
administrators set its connection on its page "SSO", the server's owner
theirs (for their own team, in several companies) on "SSO" of the server's page; each an OIDC provider (Entra ID,
Keycloak, Authentik) or a SAML 2.0 identity provider (20b: Keycloak, Authentik, Google Workspace):

- **The provider:** its issuer (an https:// address, its discovery at `/.well-known/openid-configuration` read when
  the connection is saved, through the client the webhooks use: public addresses only, unless
  `WMANAGER_PRIVATE_TARGETS=allow`; its answer read to 1 MB at most, its endpoints https://, an error saying no
  more than its status), its client's id and secret (written, never shown; the form's empty field keeps it, unless
  the issuer or the client changes: then it is given again, so a kept secret never goes to a provider it wasn't given
  for), and the address to register there as its redirect URI, `WMANAGER_PUBLIC_URL` and `/signin/sso/callback`
  (SSO needs the server's public address).
- **A SAML provider** instead ([trial 40](trials.md#trial-40-saml-from-keycloak-and-authentik-v13-before-20b)): its
  metadata pasted (1 MB at most), or its https:// address, read when the connection is saved through the webhooks'
  client and again only when the address changes or its administrators ask ("Read the metadata again"), so a provider's
  keys never change unseen. The metadata names one identity provider: its `entityID` (the connection's issuer), a
  single sign-on service with the HTTP-Redirect binding at an https:// address, and a signing certificate not past its
  time. The provider is given the panel's metadata of the connection, public at
  `/signin/saml/<connection's id>/metadata` (that address also the panel's entity ID): its assertion consumer service,
  `/signin/saml/acs` (HTTP-POST), and the connection's own key (RSA, 2048 bits, a self-signed certificate of 10 years),
  made at its first save as SAML's and kept in the database like a client's secret (removed when it becomes OIDC's),
  which signs the panel's requests (RSA-SHA256) and decrypts the assertions encrypted to it. The attribute of the
  groups (its `Name` or `FriendlyName`), of the e-mail (the `NameID` when left empty), and the `AuthnContextClassRef`
  values that prove the provider's second factor (Authentik's
  `urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract` after TOTP; Keycloak and Google prove none). The
  audit log's `sso.connection.set` names the kind, the metadata's address and SHA-256, never the metadata. A save
  judged by an address another administrator's save has just replaced is refused (save again). Another kind, as
  another issuer, is another provider even with the same issuer (Keycloak's SAML entity ID is its realm's OIDC
  issuer): a company's domains go back to the owner's approval, the old one's sessions end, its identities and the
  owner's consents to link go, and its accounts are linked again by their e-mail at their next sign-in.
- **The claim of the groups** (`groups` by default; Entra ID's application roles, `roles`, don't overflow as its groups
  do), and **what proves the provider's second factor**: `amr` values (`mfa` by default; Keycloak's `otp`, once its
  flow names it, [trial 39](trials.md#trial-39-the-claims-of-keycloak-and-authentik-v13-before-20a)) or `acr` values;
  a sign-in proving none is followed by the panel's own second factor. The provider's `auth_time` must be in the ID
  token, or its sessions are never fresh (no wmanager-sign code, no new passkey, no link): Entra ID gives it only as
  an optional claim (the app's "Token configuration", "Add optional claim", ID, `auth_time`).
- **The mapping:** each group to a role, an administrator or a person with rights (`data`, `actions`) in units (the
  state's groups, at least one, with at least one right), 50 rules at most; the owner's each naming a company too,
  each company seeing the owner's rules for it on its page and in its audit log (`sso.owner.mapping`). A person's
  rules are joined, each right over the units of the rules that give it ([People's rights in the
  panel](#peoples-rights-in-the-panel)). A rule's units follow the state's groups as a person's do ([People's rights in the panel](#peoples-rights-in-the-panel)): a rule
  whose units all went gives its people no unit until an administrator names others.
- **The e-mail domains** it signs in: each domain one connection's only; a company's domain waits until the owner
  approves it (`sso.domain.approve`, in the server's audit log and the company's), the owner's own approved as asked;
  the owner refuses or removes any (`sso.domain.refuse`); another issuer sends a company's domains back to the owner's
  approval.

**The sign-in** ([OIDC's code flow](https://openid.net/specs/openid-connect-core-1_0.html) with PKCE and a nonce):

- The sign-in page takes the e-mail without a password: a domain the owner approved for a connection goes to its
  provider (`login_hint` the e-mail), any other asks for the password; each connection that signs some domain in has
  its own link too, `/signin/sso/<connection's id>`. The sign-in under way is the server's (10 minutes, one-shot), bound to the browser
  by a cookie of its own (`__Host-wmanager-sso`, SameSite=Lax: the panel's own is Strict); the way to the provider and
  back into the panel is a page of the panel's own that goes on (its CSP refuses a form's redirect to another site).
- The provider's answer: the code exchanged with its verifier, the ID token checked (issuer, audience, time, nonce,
  the provider's keys), every fetch through the webhooks' client, each answer read to 1 MB at most. The e-mail is one
  of a domain approved for this connection (refused when the provider says it isn't verified: Authentik says it is
  of any address, so the approved domain is what counts, trial 39); the groups' claim must be there, and Entra ID's
  overage (`_claim_names`: too many groups left out) refuses the sign-in rather than take the roles away.
- **The account** is the connection's, found by the issuer and the provider's subject (never the e-mail alone): made
  at its first sign-in, without a password (no setup link makes one), only when the mapping gives it a role, never
  one of an e-mail an account has already unless linked (below; else the refusal in the audit log, `sso.refused`); an account of SSO's of the
  e-mail is linked again when its connection was made again or its issuer changed (its domain approved again by the
  owner, either way). Another subject of the same provider with that e-mail takes no account the provider knows by
  its own subject (an address given to someone else, or one its people may edit, as Keycloak lets them): refused
  (`sso.refused`, `another_subject`), unless the server's owner allows it ("Let another account at … take it", 7 days:
  the person's account at the provider made again), when the old subject goes and the account's sessions and
  wmanager-sign codes and tokens end (`sso.signin`, `relink_allowed_by`). A disabled account is refused, not changed. An account of a company's connection is that
  company's only (the owner can't add it to another). **Its roles are set again at each sign-in** in the companies the
  connection covers and those it gave roles in before (given, changed, taken away; a person's units and rights with
  them): a company dropped from the owner's rules loses the team's roles at their next sign-in. A membership set by
  hand (the owner's page sets it so), or by another connection, stays as it is; an account of SSO's left with no
  membership is removed.
- **The session** names its connection and the provider's time of the sign-in, and lasts 12 hours at most; it ends
  with its connection, when its issuer changes, or when its e-mail's domain is refused (the accounts' wmanager-sign
  codes and tokens with it). It is as fresh as the provider's sign-in, not the panel's session: a wmanager-sign code or a new
  passkey, within 10 minutes of a sign-in, wants one the provider made afresh (`prompt=login`, `max_age=0`, its
  `auth_time` checked: the account page's link signs in again); a token without `auth_time` gives a session never
  fresh (its `iat` is also given from a provider's session left in the browser). When the token's `amr` or `acr` holds one of the connection's values, it is full at once;
  else the panel's own second factor follows (a TOTP code, set up at the first sign-in, or a passkey).
- Each sign-in is in the server's audit log (`sso.signin`: the connection, the subject, the e-mail, the roles given
  and taken, whether the account was made, linked again or removed, whether the provider proved its second factor)
  and in each company it opens or closes, with that company's part only; each sign-in refused is in the server's log.

**A SAML connection's sign-in** (20b, [trial 40](trials.md#trial-40-saml-from-keycloak-and-authentik-v13-before-20b);
step by step in [Signing in to the panel](signin.md#the-sign-in-through-saml)) is the same from the account on:

- The request goes to the provider's single sign-on service by the HTTP-Redirect binding, signed with the
  connection's key (RSA-SHA256), its RelayState the sign-in's state; the NameID's format is left to the provider
  (named "unspecified": Keycloak wants it named); a fresh sign-in asks for `ForceAuthn`. The sign-in under way is
  bound to the browser by a cookie of its own, `__Host-wmanager-saml`, SameSite=None, as the provider's answer is a
  form posted from its site (a SameSite=Lax cookie wouldn't come with it).
- The answer is posted to `/signin/saml/acs` (the cross-origin protection passed by: the signature and the browser's
  sign-in under way check it instead), 1 MB at most, and checked by [crewjam/saml](https://github.com/crewjam/saml):
  signed (the response or its assertion) by a certificate of the metadata kept, never with SHA-1; an encrypted
  assertion decrypted with the connection's key, an AES-CBC one only inside a signed response; answering the request
  of the browser's sign-in under way; for the panel (its audience, destination and recipient); in its time. Its
  artifacts and IdP-initiated sign-ins are refused. Each assertion is taken once: its ID kept until it is past its
  time.
- The NameID is the provider's subject (as it is: one with spaces at its ends is refused); a transient one (another
  each sign-in) is refused, saying so. Best a persistent one, or an e-mail its people can't edit themselves (an address
  given again to someone else is refused, above, but only while the old subject is the account's). The e-mail is
  the attribute named (refused unless it has one value), or the NameID; the groups every value of every attribute of
  the name given (its `Name` or `FriendlyName`), refused when there is none, or when Entra ID's
  `http://schemas.microsoft.com/claims/groups.link` says it left them out. The name, when given, is the
  `displayName`, `http://schemas.microsoft.com/identity/claims/displayname` or `cn` attribute.
- The provider's second factor is proven by its `AuthnContextClassRef`; the time of its sign-in is the
  `AuthnInstant`, so a fresh sign-in wants one after the request. Keycloak's is the time of the sign-in. Authentik's
  is its assertion's `NotBefore` and it ignores `ForceAuthn` (trial 40): 5 minutes back by default, never fresh;
  "now" with its "Assertion valid not before" at 0, but from an old session as well, so a fresh sign-in through it
  proves nothing. Connect Authentik by OIDC.

Each change is in the company's audit log, or the server's for the owner's connection (`sso.connection.set`, its
fields without the secret; `sso.connection.remove`; `sso.domain.ask`, `sso.domain.remove`). The tables are closed to
the API's tokens; a company's administrators read their connection, the server writes.

**A passkey checked in the session.** A provider taken over signs anyone in; what would outlast it (once it is fixed) or
show a secret wants, in a session from SSO, a passkey of the panel checked in that very session within the last 5
minutes, one the company vouched for: enrollment tokens and installers, the company's Loki, receivers, API tokens, alert
webhooks, the alerts' e-mail addresses when they change (one added or taken away; the alerts' other settings need
none), the monthly compliance report turned on (its other settings, and turning it off, need none; decided
2026-12-29), the SSO connection, its domains, a person's rights, vouching for another's passkey, showing or changing a
BitLocker recovery key, showing a BIOS password, and a diagnostics bundle's download. Without one the panel shows a page
that checks it (the user's verification required) and goes back to the page of the form, or the download's address; a
session with a password and the panel's second factor needs none.

**Vouching for a passkey.** A passkey of an account from SSO counts in a company only once that company vouched for
it. Its code is 8 hexadecimal digits the server drew at random when it was added (from the passkey's id, which its
authenticator chooses, a provider taken over could grind one matching the person's code); the account's page shows
the code of the passkey checked in that session only ("Show my passkey's code" checks one, the user's verification
required), so a passkey a provider's taker added on the account shows its own code, not the person's. An
administrator of the company (their own passkey checked, when signed in through SSO), or the server's owner, opens
"Passkeys to vouch for", compares the code on the person's screen, side by side or on a call (never a link sent: a
provider taken over holding the company's mail could read it first), and types it. One vouched for in a company
counts in no other. The passkeys of the owner's own team (the owner's connection) are the owner's to vouch for, on
"Passkeys to vouch for" of the server's page, each counting in every company of the team; a company's
administrators, who don't know the owner's people, aren't offered them. The same pages withdraw a vouching (a key
lost, a person gone). In a session from SSO a passkey vouched for is removed only with a passkey vouched for checked
within 5 minutes, so a provider taken over can't remove the administrators' passkeys; one vouched for nowhere goes
freely. Each vouching and withdrawal is in the company's audit log, or the server's for the owner's
(`passkey.vouch`: the e-mail and the code; `passkey.withdraw`).

**SSO required.** A company's administrators may require SSO on its page "SSO" (their passkey checked, when signed
in through SSO): its members then open it, in the panel and in `wmanager-sign` (a token opens it as the session its
code came from; one that doesn't still lists it, `sso_required`, for `wmanager-sign` to say so), only after a sign-in through a connection that covers it, its own or the owner's whose rules name
it, with a domain approved. The company's API tokens are the company's, not a member's, and keep working. Without a
connection that covers it SSO can't be required; while it is required, no change of the company's leaves it without
one (its connection removed, its issuer changed, its last domain removed: refused), and one of the owner's that does
(their connection, their rules, a domain refused) goes, the company told (`sso.uncovered` in its audit log, an e-mail
to its administrators). The server's owner still opens it with a password and the second factor. At most two
members with a password are named for a provider that is down: they open it with their password and a passkey (not
a TOTP code nor a recovery code). The first opening of the company in each such session, and with each such token of
`wmanager-sign`, is in its audit log (`sso.breakglass.open`) and e-mailed to all its administrators, whenever the
session began; a passkey such an account adds is too (`sso.breakglass.passkey`), since one holding its password and
TOTP code could add one. The panel refuses a setting that would lock the session making it out (a password's session
not named, or named but signed in with a code). Others see a page saying how to sign in. The company's member list
says how each member signs in. Each change is in the audit log (`sso.required`: on or off, the accounts named) and
e-mailed to the administrators.

**Linking an account.** An account of the panel's own (a password and a second factor, e.g. from an invitation) of
an e-mail in a domain approved for a connection is linked to it, and from then on signs in only through the
provider: its password, TOTP, recovery codes and setup links are removed, its sessions and `wmanager-sign` codes and
tokens end; its passkeys stay (an SSO session's checks), its memberships too (set by hand: the mapping leaves them
as they are). Either the account itself links it, signed in, from its page ("Link to …"), its second factor given
within the last 10 minutes (as for a new passkey: a session stolen later would link the account and set up its
new TOTP): a sign-in through the connection made afresh at the provider (`prompt=login`, `max_age=0`, its
`auth_time` checked: a provider's session left in the browser links nothing), whose e-mail must be the account's and
whose provider's account no other account has. Or the server's owner allows it on the server's page ("Allow linking
to …"; for an account of SSO's, "Let another account at … take it", above), for 7 days, at the account's next
sign-in through that connection (given again, from then; "Withdraw the consent" takes it back): only through the
provider the connection had then (its issuer changed since, the consent links nothing), while the one who gave it is
still the server's owner. The owner's SSO page gives it at once ("Linking accounts at once", 20c) to every account of
the panel's own an approved domain has, or among a company's members, that could be linked then, each as if given one
at a time (one added later needs its own; an account of SSO's never gets one at once), and takes back at once a
domain's or a company's consents of the accounts of the panel's own (an account of SSO's, one at a time). A
consent locks the connection before the account, as a sign-in does. A provider's e-mail with a character other
than ASCII that folds into ASCII (the Kelvin sign into "k") is refused, so it can't pass for an account's. Neither
the server's owner (a password and a second factor always open the server), nor an account a company keeps for a
provider that is down, nor a disabled one is linked; nor, to a company's connection, an account that is a member of
another company (an account of a company's connection is that company's only; a membership added at the same time
waits for the link and is refused), nor one the link would leave with no membership. The consent and its withdrawal
are in the server's audit log (`sso.link.allow`, `sso.link.withdraw`; `at_once` the domain or the company), the link
in the server's and each of the account's companies' (`sso.link`: the connection, the subject, the e-mail, `by` the
account or the owner's consent, with who gave it and when), a link refused (another e-mail, a provider's account
another's) as a sign-in refused (`sso.refused`).

**End sessions.** An account's sessions and `wmanager-sign` codes and tokens end at once: the account's own (its
page, "End all my sessions", this session too), a member's by an administrator of its company (the company's member
list, their passkey checked when signed in through SSO), anyone's by the server's owner (the server's page). In the
server's audit log, and the company's when ended from it (`account.sessions.end`).

**The administrators' e-mails.** What a company's administrators must know of is written with the change itself and
e-mailed after, within a minute, to the address of each administrator of the company (its accounts, not the alerts'
addresses), in the alerts' language; a sender takes each for 5 minutes (two servers side by side send it once); one
the server's SMTP refuses is tried again 5 minutes on, a day on given up (refused for some addresses only, it went
to the others, and isn't sent again); a server without SMTP sends none. The same change is in the company's audit log, which its receivers get: against a provider
that also holds the company's mail, the e-mails can be deleted before they are read, and only a receiver off that
provider (a SIEM) is sure to see them. Besides SSO required, its accounts' openings and their passkeys, and a
company left without a connection, each entry of the company's audit log of these is e-mailed (its action and who
made it): an enrollment token or an installer made (`enrollment-token.made`, `installer.made`), the company's Loki
(`loki.set`, `loki.cleared`), receivers (`receiver.add`, `.remove`, `.cert`, `.headers`), API tokens (`token.make`,
`token.remove`), alert webhooks (`alerts.webhook.add`, `.remove`), the SSO connection, its domains and the owner's
rules for the company (`sso.connection.set`, `.remove`, `sso.domain.ask`, `.approve`, `.refuse`, `.remove`,
`sso.owner.mapping`), memberships and a person's rights (`member.set`, `member.rights`), vouching (`passkey.vouch`,
`.withdraw`) and another's sessions ended (`account.sessions.end`). So are, in words of their own, the alerts' e-mail
addresses changed (`alerts.set` with one added or taken away, compared with those kept, their order and case aside)
and the monthly compliance report turned on (`compliance.set` from off to on); their other settings, and the report
turned off, aren't (decided 2026-12-29).

## Computers that are off

Grafana's dashboard "wmanager-server: computers" (folder wmanager) lists every company's computers, the longest
silent first, and counts those not heard of for 3 days; the alert rule "wmanager-server: computers not seen for 3
days" fires for each company that has some, to Grafana's contact points (the SMTP lines of `.env` for e-mail). A
computer enrolled and never heard of counts from its enrollment. The agent asks the server every minute, so 3 days
means a computer off, or an agent that can't reach the server; remove the computers that are gone on the company's
page. Outside the kit: make a login in `wmanager_monitor` (first a `NOLOGIN` role of that name, before the
migrations), and give Grafana a PostgreSQL data source with the uid `pg-wmanager-server`, then
`examples/grafana/wmanager-server-dashboard.json` and `wmanager-server-alerts.yaml`. The server's own alert of a
computer not seen ([Alerts](#alerts)) is each company's, with its threshold, in the panel.

## The audit log off the server

Every few minutes the server writes each chain's newest head to Loki, in the tenant `wmanager-server` (Grafana's
data source "Loki wmanager-server", `{job="audit-head"}`). Check a chain against a head seen there:

```bash
docker compose exec wmanager /usr/local/bin/wmanager-server audit verify company:<id> <seq>:<hash> [<time>]
```

A chain cut ([Retention](#retention)) is checked from its anchor: a head seen after it must still be on the chain, one
at it must be its anchor, and one before it is judged by its time in Loki (RFC 3339, e.g. `2026-12-10T08:00:00Z`): a
cut that passes a head seen less than the chain's period before the cut (with a day's leeway for the clocks) took
entries the period kept, and the chain is broken; so is a cut made while the chain was kept whole. The period is the
one in force when the chain was cut: a company's, as the newest state the server had taken then signs it (a cut and
a state's keeping take the company's row one after the other, so that a state kept meanwhile is either read by the
cut or newer than it); the server's, as the anchor keeps it.

A head in the kit's Loki is on the same host, so it counts against a database changed by mistake or by someone
who reached only the database; against a hack of the whole host, only a copy elsewhere counts (a Loki of its own,
the SIEM export later, and [`wmanager-sign`](sign.md#the-audit-log), which remembers the newest entry it saw of
each company's log and checks that the history still leads to it).

## Backup and restore

```bash
./selfhosted.sh backup               # backups/wmanager-<time>.dump and .files.tar, readable by you only
./selfhosted.sh restore <file>       # restores the dump aside, then swaps it in, and puts the files back
```

The `.files.tar` next to each dump holds the files added with `wmanager-sign add-file` (the volume `files-data`).
They are kept by their hash, so a restore puts those of the backup back next to any added since.

**How long backups are kept.** After writing its two files, `backup` deletes the dumps and `.files.tar` in `backups/`
older than `WMANAGER_BACKUP_KEEP_DAYS` days (from the environment, else from `.env`; 30 by default, `0` keeps them
all), never the two it just wrote, and a `.partial` left by a backup cut short after a day. A file's age is its
modification time, not the time in its name: a dump copied back into `backups/` with its time kept (`cp -p`, `rsync
-t`) and older than the limit goes at the next backup, so copy one you mean to restore elsewhere or restore it first.
A kit's first backup with this rule (kits before 2026-12-29 kept every backup) deletes those already older than the
limit; to keep them, set `WMANAGER_BACKUP_KEEP_DAYS=0` in `.env` before it, or move them away. What the server deletes
stays in the backups until then: a company removed, logs and output past their periods, a wiped computer's recovery
keys and the secrets' values. Copies taken off the server need the same limit; a longer one keeps all that longer.

`restore` restores the dump into a database of its own, as the owner of the tables and in one transaction. Only when
that works does it stop the server and Grafana, end the sessions still connected (a `psql` of yours, a backend of a
client just stopped), swap the two databases in one transaction, and start the two again; the one before stays as
`wmanager_old` until the next restore, whose swap must work before it is dropped. A dump that doesn't restore leaves
everything as it was; so does a swap that fails, the server and Grafana started again either way. A restore and a
backup never run at once (`backups/.lock`, with `flock`): a restore refuses while a backup runs, and a backup (cron's)
waits up to an hour for a restore to end.

The dump holds the values of the secrets the server keeps, BitLocker's recovery keys (v1.2) and the computers' BIOS
passwords (v1.4): store a copy off the server, safely. An older dump ends before the newest audit heads in Loki, so a
check against those heads then says the chain doesn't lead to them: that is the restore, not a tampering, and the heads
from before the dump's time still match.

## A new major version of PostgreSQL

A kit that names a new major version of PostgreSQL (19, after 17 until 2026-12-30) can't open the older one's data.
Its image refuses to start beside that data, so the kit doesn't start, and `./selfhosted.sh init` stops with what to
run:

```bash
./selfhosted.sh upgrade-postgres            # a backup, then the data moved to the new major and checked
./selfhosted.sh upgrade-postgres back       # back to the older major's files, a dump of the new one first
./selfhosted.sh upgrade-postgres forget     # the older major's files removed, once the server is checked
```

`upgrade-postgres` stops the kit and starts the older major on its data, with its image pinned in `selfhosted.sh`. It
counts each table's rows and makes a backup (`backups/wmanager-<time>-pg17.dump` and its `.files.tar`). Then it starts
the new major in a folder of the volume compose doesn't use (`19/new`), with the roles from `secrets/`, and restores
the dump there. Once each table's rows are the same in both, before any migration, that folder becomes the new
major's own (`19/docker`) by a single rename. Only then does the kit start, with the migrations a pull brought. A move
that fails, or is cut short, before the rename leaves the older files as they were and the kit stopped. The new
major's image refuses to start until the rename, so the kit never starts on an empty database. Run the command
again, or go back to the previous kit. The command first checks that there is room: in `backups/` for the dump, and
in Docker's filesystem for a second copy of the database. It needs Compose 2.24.4 or later. Only the database
`wmanager` moves, so another database in the volume (a `wmanager_old` from a restore) stays behind; the command names
any it finds.

The older files stay in the volume beside the new major's until `forget` removes them, and `init` reminds you while
they are kept. `back` makes a dump of the new major, which restores on that major or later only. It then sets its
database aside as `19/undone` and names the previous kit's commit (the last whose compose file names the older
major). Check that commit out and start it. Whatever the server wrote on the new major is in that dump only. The
audit heads in Loki from those days are newer than the older major's audit log, as after a restore of an older dump.
A new `upgrade-postgres` refuses while `19/undone` is kept, until `forget` removes it. After a `back`, `forget`
removes only `19/undone`, as the older files are in use again. The design, its trial and its decisions are in
[The kit's PostgreSQL to a new major version](postgres-major.md).

## Other commands

Run inside the container, e.g. `docker compose exec wmanager /usr/local/bin/wmanager-server <command>`:

| Command | What it does |
| --- | --- |
| `create-owner <e-mail>` | makes the owner (`./selfhosted.sh create-owner` runs it) |
| `unlock <e-mail>` | ends a lockout after wrong second-factor codes |
| `audit verify <chain> [<seq>:<hash> [<time>]]` | checks a chain, and that it leads to a head seen elsewhere (one before the chain's cut, by when it was seen) |
| `audit export <chain> json\|csv` | writes a chain |
| `migrate` | migrates the database as the owner of the tables |
| `healthcheck` | Docker's health check |
