# The API

v1.3, requirement 22 ([its design](v1.3.md#22-api-and-webhooks)). Other programs (a SIEM, an inventory, a script)
read a company's data through JSON calls under `/api/v1/`, start the actions approved in advance and keep the
hardware records, each call with a token the company's administrators made on its page "API tokens".

## Tokens

An administrator makes a token with:

- **a name**, unique in the company;
- **its rights**: `data`, `actions`, `records` (below);
- **its units**: all of the company's computers, or groups and single computers, as a person's
  ([People's rights in the panel](server.md#peoples-rights-in-the-panel)): a group's computers are those the
  company's newest state puts in it, its default groups too, so they follow the state, and a group renamed or
  removed in the panel's editor takes the token's unit with it once the state signed from it is kept;
- **the actions** approved in advance it may start (with the right `actions`; never `isolate` or `release`, which
  only people start);
- **an end**, at most a year away;
- optionally **the addresses** it may come from: IPv4 addresses or ranges (clients over IPv6 reach the server through
  Docker's proxy from one address).

The token (`wmapi_` and 43 characters) is shown once; the server keeps its SHA-256. Making and removing one is in the
company's audit log (`token.make`, `token.remove`, by the administrator); its requests are counted, with the last
one's time shown on the page, not logged one by one. A token removed or past its end gets 401.

| Right | Reads, does |
| --- | --- |
| `data` | reads the computers of its units, their inventory and its changes, their job and action runs with their output, alerts and security events; with all units also the audit log and the billing months |
| `actions` | lists the actions it may start, with the computers of its units that run each, and starts them there |
| `records` | reads and changes the hardware records of its units' computers; with all units every record (equipment not enrolled too), the employees and the sites |

Each change a token makes is in the company's audit log as the panel's are, by the token (`token:<id>`, with its
name and who made it): `action.started`, `record.set`, `record.remove`, `employee.set`, `employee.remove`,
`site.set`, `site.remove`. An action's runs started by a token name it.

A token never reads the secrets, BitLocker's recovery keys or passwords, the diagnostics bundles, the statements and
drafts, the admin lists, the settings, the accounts and their sign-in (passkeys, sessions, setup links, wmanager-sign's
codes, tokens and keys) or another company's anything. That holds in the database itself: a request with a token reads
as the token (row-level security, `wm_token_may`), and only the tables above let it in, each by the right it needs (and
all units, where the table above says so); the server keeps it to its units' computers.

## Requests

```bash
curl -H "Authorization: Bearer $WMANAGER_TOKEN" https://wmanager.example.com/api/v1/computers
```

- **At most 600 requests a minute** for each token (each server of several counts its own), refused before the token
  is even looked up once it is past them; past that, 429 with `Retry-After`. Each request it makes is counted on the
  page "API tokens". A client address (an IPv6 address's /64) that gives 30 tokens the server doesn't know in a minute
  gets 429 for every request until the minute ends, before the database is asked. A token the server knows but
  doesn't take is counted as its own, not as the address's, so a stale client behind a NAT holds back no other token
  there: one ended or of a closed company gets 429 from anywhere after 30 requests in a minute, one from an address it
  may not come from gets 429 from that address (its client at the right one goes on). A string without a token's form
  (`wmapi_` and 43 characters) is answered 401 at once.
- **Lists** come in pages, oldest first (computers, records, employees and sites by their id): `{"items": [...],
  "next": "..."}`. `?limit=` takes 1 to 1000 (100 by default); `?cursor=` takes a page's `next` for the page after; no
  `next` is the last page. The runs, alerts and events take `?computer=<id>` too.
- **Following a list** with its cursor gives each row once: the inventory's changes, the actions' runs, the alerts and
  the events are listed 10 seconds after they were added, so that one added in a transaction that ends a little later
  isn't passed by unseen. A row listed may change after (a run's status and output, an alert's end): a page read again
  from an earlier cursor shows them as they are now.
- **Errors** are `{"error": "..."}`: 400 a bad page, body or value, 401 no token or not a working one, 403 a right the
  token hasn't (or not with all units), an action it doesn't name, a computer outside its units (or one removed from the
  server since the newest state was signed), an address it may not come from, or a token of a company closed ([Removing
  a company](server.md#removing-a-company)), 404 a call that isn't one, or an item outside its units, 409 a name taken,
  an item in use, or an action on a computer marked lost (which runs isolation only), 429 too many requests (or an
  action's runs this hour on a computer).
- **Bodies** are JSON objects with exactly the members a call takes; dates are `YYYY-MM-DD` (or "" for none); an
  `employee` or `site` named is one of the company's (400 otherwise). A `PUT` sets every member (one left out is
  emptied), but a record's `computer`, which it keeps while that computer is enrolled.
- Times are RFC 3339, in UTC; a computer's id is the 64 hex characters of its key.

## Calls

| Call | Right | Gives |
| --- | --- | --- |
| `GET /api/v1/token` | | the token: its name, company, rights, units, actions, end |
| `GET /api/v1/computers` | `data` | a page of computers: `id`, `name`, `groups` (the newest state's), `enrolled_at`, `last_contact`, `lost` (`lock` or `wipe` while marked lost) |
| `GET /api/v1/computers/{id}` | `data` | one computer |
| `GET /api/v1/computers/{id}/inventory` | `data` | its newest inventory: `inventory`, `now` (what changes at each report), `errors`, `first_at`, `reported_at` |
| `GET /api/v1/computers/{id}/changes` | `data` | a page of its inventory's changes: `id`, `at`, `path`, `kind` (`added`, `changed`, `removed`, `many`), `old`, `new` |
| `GET /api/v1/job-runs` | `data` | a page of single jobs' runs: `seq`, `job`, `computer`, `status`, `expires`, `started_at`, `ended_at`, `exit_code`, `took_ms`, `reason`, `output`, `output_cut` |
| `GET /api/v1/action-runs` | `data` | a page of actions' runs: as the jobs', with `id`, `action`, `params`, `requested_at` |
| `GET /api/v1/alerts` | `data` | a page of alerts: `id`, `computer`, `computer_name`, `kind`, `subject`, `detail`, `started_at`, `ended_at` (none while open); a network's (v1.4, with all units only, as a removed computer's) has `network`, `network_name`, `device_name` and its computer's fields empty |
| `GET /api/v1/events` | `data` | a page of security events: `seq`, `computer`, `computer_name`, `kind`, `at`, `log`, `event_id`, `record`, `fields`, `received_at` |
| `GET /api/v1/audit` | `data`, all units | a page of the company's audit log: each `entry` exactly as hashed, with its `hash`; the `head` the server keeps, and the `anchor` of a log cut at its start |
| `GET /api/v1/billing/{YYYY-MM}` | `data`, all units | a month's counts by kind, and the computers seen |
| `GET /api/v1/records` | `records` | a page of hardware records: `id`, `computer`, `serial`, `model`, `employee`, `site`, `asset_tag`, `purchased_on`, `supplier`, `invoice`, `warranty_until`, `notes`, `set_at` |
| `GET /api/v1/employees` | `records`, all units | a page of employees: `id`, `name`, `email`, `account`, `site`, `joined_on`, `left_on`, `notes` |
| `GET /api/v1/sites` | `records`, all units | a page of sites: `id`, `name`, `notes` |
| `GET /api/v1/actions` | `actions` | the actions the token may start that the newest state has: `name`, `params`, `per_hour`, `limit`, `computers` |
| `POST /api/v1/actions/{name}/start` | `actions` | starts the action on `computers` (ids of its units that run it) with `params` (each a string, within the state's limits): 201, `{"id": ...}`, the runs' id in `/action-runs`; as from the panel, a computer runs it at most `per_hour` times an hour, and a computer marked lost runs isolation only |
| `POST /api/v1/records`, `PUT /api/v1/records/{id}`, `DELETE /api/v1/records/{id}` | `records` | a record: `computer` (of its units; "" only with all units), `serial`, `model`, `employee`, `site`, `asset_tag`, `purchased_on`, `supplier`, `invoice`, `warranty_until`, `notes`; 201 or 200 `{"id": ...}`, 204 when removed. An enrolled computer's serial and model are its inventory's; every enrolled computer has a record from its enrollment (v1.4): `GET` finds it and `PUT` sets it (a `POST` of a computer's: 409), and one removed gets an empty one in its place, with its BIOS password; equipment not enrolled that holds a BIOS password, the only copy, isn't removed (409: only in the panel) |
| `POST /api/v1/employees`, `PUT /api/v1/employees/{id}`, `DELETE /api/v1/employees/{id}` | `records`, all units | an employee: `name`, `email`, `account` (their Windows account, fixed once made), `site`, `joined_on`, `left_on` (who leaves gives the equipment back; fixed once their leave's jobs are drafted or ran, 409 then), `notes`; a link to a panel's account stays as it is |
| `POST /api/v1/sites`, `PUT /api/v1/sites/{id}`, `DELETE /api/v1/sites/{id}` | `records`, all units | a site: `name`, `notes`; one in use isn't removed |

The audit log through the API checks as its export does: each entry's hash is the SHA-256 of the hash before (32
zero bytes before the first entry, or the anchor's) and the entry's bytes; the last one is the head
([The audit log off the server](server.md#the-audit-log-off-the-server)).
