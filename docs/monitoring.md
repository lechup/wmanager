# Logs and monitoring

- **Locally:** `C:\ProgramData\wmanager\logs\<provision|update|retry>-YYYY-MM-DD_HHMM.log`, and daily files for the
  hourly run, sign-ins, starts and events (`jobs-`, `logon-`, `startup-`, `events-YYYY-MM-DD.log`), deleted after the
  state's `log_retention_days` (90 days). The full Chocolatey output is only in the local log (and in
  `C:\ProgramData\chocolatey\logs`).
- **Loki, through the server:** at the end of a run the payload writes its lines as Loki's push batch into
  `logs\outbox`; wmanager-agent gives the outbox to wmanager-server, which passes each batch to the company's tenant
  in Loki, the company's id ([The payload's logs](agent.md#the-payloads-logs)), or to the company's own Loki
  ([Grafana Cloud instead](#grafana-cloud-instead)). The computers hold no Loki login.
  Labels: `service_name="wmanager"`, `host` (the computer's name, set by the server), `computer` (its id), `job`
  (`provision`, `update`, `retry`, `jobs`, `logon`, `startup`, `events`), `level`, and `task` (`<group>/<name>`) for
  the output of group jobs. Without Loki, or with it down, the computers keep their lines and give them later; what is
  older than 30 days goes. Example query: `{service_name="wmanager", level="error"}`.
- **The run record:** the last entry of each provisioning and update is a JSON line,
  `{"wmanager_run":"v1.0.0","job":"update","warnings":0,"errors":0}`: the version that finished the run (after a
  self-update that failed, the old one). It goes to Loki only, not to the screen or the log file.
- **Computers that are off:** the agent asks the server every minute, and the server keeps each computer's last
  contact; Grafana reads it from the server's database ([Computers that are off](server.md#computers-that-are-off)).

The log file and Loki are in English; the console and the user's notifications in the chosen language (see
[Languages](languages.md)).

## Grafana dashboard and alerts

`examples/grafana/` has a dashboard and alert rules for the lines wmanager sends (they are English on every computer,
so the same patterns read all of them):

- `wmanager-dashboard.json`: Dashboards > New > Import, upload the file; the Loki selector at the top picks the data
  source of a company's tenant. Computers that reported and those with errors in the last 24 hours, silent computers
  (lines in the last 14 days, none in the last 3), the last run of each computer (the wmanager version that finished
  it, when, warnings, errors), the versions in use (each computer once, by its last run), error lines over time,
  failed group jobs and errors of the hourly run, and the errors and warnings themselves; a Computer filter at the
  top.
- `wmanager-alerts.yaml`: alert rules in the Loki ruler format, evaluated every 15 minutes: errors of an update,
  provisioning or the hourly run's group scripts; a failed group job (by name); a silent computer; a copy of the
  company's state that wmanager-agent refused; a wmanager version that didn't switch. Load them into a Loki ruler
  (`lokitool rules load wmanager-alerts.yaml`), or make a Grafana alert rule from each `expr` (Alerts & IRM > Alert
  rules > New alert rule, the Loki data source) and set "Alert state if no data" to Normal: a healthy result is
  empty. The self-hosting kit provisions them for each company.
- `wmanager-server-dashboard.json` and `wmanager-server-alerts.yaml`: every company's computers by their last contact
  with the server, and a rule for those not seen for 3 days.

"Silent" means no line for 3 days. A computer that updates once a week and runs no daily job (the library's daily
system report is one) looks silent between its updates: use `8d` in the rule and the panel for it. A computer silent
longer than the logs are kept drops out of both; the server's last contact keeps it.

CI checks both against a real Loki and Grafana (`tests/ci/check-grafana.sh`): lines like the computers send, built
from the English messages in `lang/en` (a reworded message that a rule reads fails there) and the run record's fields;
every query runs, each rule fires for the computers it should and no other, the panels count the right computers and
show the last run, the ruler loads the rules, Grafana imports the dashboard.

## Grafana Cloud instead

A company may send its computers' logs to a Loki of its own instead of the server's: Grafana Cloud's, say (decided
2026-12-01, requirement 19). On the company's page in the panel (Logs), an administrator gives:

1. Loki's address and user: in Grafana Cloud, Connections > Loki (the URL, e.g. `https://logs-prod-012.grafana.net`,
   and the numeric User);
2. a token of a Cloud access policy with the `logs:write` scope only (Administration > Cloud access policies).

The server sends a test line first (`{job="check", host="wmanager-server"}`) and keeps them only when Loki takes
it; the panel never shows the token again, and the audit log names the address and the user (`loki.set`), not the
token. From then on the server passes that company's batches there, with that login and no tenant header; "Back to
this server's Loki" undoes it (`loki.cleared`). In that Grafana, import `wmanager-dashboard.json` and make the alert
rules of `wmanager-alerts.yaml` (above). The computers' last contact (`wmanager-server-dashboard.json` and its rule)
needs the server's database, so it stays with the kit's Grafana. The token is kept in the server's database, as the
secrets' values are: a hacked server could read it, and send lines to that Loki under it. The address must be a public
one: the server doesn't connect to its own network for a company (`WMANAGER_PRIVATE_TARGETS`, [Settings](server.md#settings)).

## Hosting Grafana and Loki yourself

`examples/selfhosted/` runs wmanager-server with its PostgreSQL ([wmanager-server](server.md)), Loki, Grafana and
Caddy with Docker on a server of your own, for any number of companies. Caddy gets the certificates (Let's Encrypt)
and serves Grafana and the panel; Loki isn't served outside: the server writes to it inside Docker's networks and
Grafana reads it there. Loki keeps each company apart (a tenant each) and the logs 90 days (`retention_period` in
`loki.yaml`, from `WMANAGER_LOKI_KEEP` in `.env`; a company may keep its own shorter, [Retention](server.md#retention)); Grafana gets a data source and the alert rules of each company and the dashboards, ready. A small
server (2 GB of memory) is enough for dozens of computers; the logs are a few MB a day per computer.

On the server, with Docker, the `examples` folder of the release's `wmanager-server-<tag>.zip` and two names pointing
to it:

```bash
cd examples/selfhosted
./selfhosted.sh init                       # the names (grafana.example.com, wm.example.com), the e-mail for the certificates
docker compose up -d
./selfhosted.sh create-owner owner@example.com
./selfhosted.sh add-company acme <id>      # for each company made in the panel, its id from its page (Logs)
docker compose restart grafana
```

- **A company** in Grafana: `add-company <name> <id>` makes its data source (the tenant of its id, where the server
  passes its computers' logs) and its alert rules (named `<name>: ...`); `list` shows them. A name has 35 characters
  at most: Grafana (12 and later) refuses a longer data source uid, `loki-<name>`, and doesn't start. A kit before
  2026-12-29 took 40; `init` and `list` name such a company and how to rename it (its line and two files removed, then
  `add-company` with a shorter name and the same id: the tenant, so its logs, kept), and `init` stops until then.
- **Grafana** is at `https://<grafana name>`, user `admin`, the password in `.env`. The alert rules go to its contact
  points: fill in the SMTP lines of `.env` for e-mail (`SMTP_ENABLED=true` for Grafana; wmanager-server sends the
  companies' own alerts with the same lines, [Alerts](server.md#alerts)), or add another contact point (Alerting >
  Contact points). It
  also reads the computers' last contact from wmanager-server's database, with a role of its own
  ([Computers that are off](server.md#computers-that-are-off)).
- **Back up** the server's database and the files added with `wmanager-sign add-file` (`./selfhosted.sh backup`,
  which keeps them 30 days, `WMANAGER_BACKUP_KEEP_DAYS`: [Backup and restore](server.md#backup-and-restore)), and
  the Docker volumes `loki-data` and `grafana-data` and the folder (`.env`, `secrets/`, `companies`) if the logs
  matter.
- **A kit set up before:** `./selfhosted.sh init` again keeps `.env` and adds what a newer kit needs (a secret, a data
  source, a dashboard); a list of companies an older kit kept in `caddy/` is taken over.

CI runs the kit end to end (`tests/ci/check-selfhosted.sh`): init, two companies of the server, `docker compose up`
with Caddy's own certificates, each company's lines in the tenant of its id and apart from the other's in Grafana,
the dashboards and alert rules, what Grafana's role on wmanager-server's database may read (the computers' last
contact, no key and no account), and the server behind Caddy: the owner, a sign-in, its headers, the audit heads in
Loki, a backup and a restore.
