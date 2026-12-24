# Implementation plan of v1

> How v1 is built: the releases, the stages of v1.0 with their pull requests, the tools and the tests. The design was
> [Design of v1](design-v1.md), the architecture as built is [Architecture](architecture.md), and the requirements
> are [Requirements of v1](requirements.md).

## Releases

The list of requirements for v1 is closed (2026-11-27): a new idea goes to a later release. Each release after v1.0 is
designed when its turn comes, so its details are decided with what the releases before it taught.

| Release | Requirements | What it brings |
| --- | --- | --- |
| v1.0 | 1-11, 12, 18, 19, 24, 25, 28 | the core: the server, the agent, the signatures, the company's state, single jobs, the actions approved in advance, updates, the rights of people; today's features on the new base |
| v1.1 | 13, 15, 32, 34, 37, 39, 40, 41 | everyday administration: alerts, Windows Update, staged rollouts, maintenance windows, hardware health, Wi-Fi and VPN profiles, the ready list of packages ([its design](v1.1.md)) |
| v1.2 | 14, 27, 29, 30 | security: the compliance report, BitLocker with key escrow, security events, a lost laptop ([its design](v1.2.md)) |
| v1.3 | 20, 21, 22, 26, 31, 35, 36 | larger companies: SSO, the SIEM export, the API and webhooks, retention, joining and leaving, hardware records, reports for billing ([its design](v1.3.md)) |
| v1.4 | 16, 17, 33, 38 | the network: discovery, Wake-on-LAN, drivers and BIOS, network devices ([its design](v1.4.md)) |
| v1.5 | 44, 45 | people's work: statistics of the computers' active use, and a second factor at Windows' sign-in that works without the internet (added 2026-12-16, placed after v1.4 2026-12-17) |
| v2 | 23, 42, 43 | remote support (our fork of RustDesk), remote work of employees on the same parts, and computers with Linux ([its design](v2.md)) |

The first release signed with the release key is v2.0 (decided 2026-12-09; before, it was to be v1.2, decided
2026-12-06): v1.1 to v1.5 aren't released on their own, their features going out with v2.0 ([The first release signed
for good](releases.md#the-first-release-signed-for-good)).

Remote support waits for v2 because it is the largest part: a fork in Rust and Flutter, kept up with RustDesk's
releases for good.

The serverless version got bug fixes only until stage 7 removed it (2026-12-01). "Today" in the stages below means
it, as it was when they were planned.

## Outside the releases

- **A logo of wmanager**: an icon (the programs' icon, the panel's, the installer's) and a logotype (the README, the
  panel's header). Added to the list on 2026-12-09, at the maintainer's request; not started.
- **Identity**: a Windows domain, SSO to web applications and smart cards ([its design](identity.md)), its trials run
  and its decisions taken on 2026-12-24: 2.1, after the 2.0 release, with v1.5's second factor for domain accounts and
  its sealing keys before 2.0.

## How we work

- Each stage, or each part of a large one, is a pull request from a branch of its own off `main`, opened when the
  maintainer agrees to it.
- Before the merge: an independent review, and the tests in CI. A pull request is merged when it is ready and tested.
- A test on a virtual machine runs only when the host has the memory for it, and the machine is stopped right after.
- Commit messages say why, not only what.
- Everything in the repository is in English. The panel and the programs speak the ten languages of today.

## Layout and tools

One Go module (Go 1.27) at the top of the repository:

| Folder | What it holds |
| --- | --- |
| `verify/` | the formats of the statements, their strict schemas and the six checks, shared by the server, the agent and the signer, so that all three read a statement the same way |
| `server/` | `wmanager-server`: the panel, the API, the database, the installers |
| `agent/` | `wmanager-agent`: the installer and the service |
| `sign/` | `wmanager-sign` |
| `internal/` | code shared by them that isn't a statement: the installer's tag (`certtag`), the computer's key in the TPM (`tpmkey`) |
| `trials/` | the trials of stage 0, until the stages take their code over |
| as today | the payload: `Provision.ps1`, `lib\`, `lang\`, `Invoke-*.ps1`, `library/` |

The libraries, all with licenses that fit GPL v3 (requirement 9):

| For | Library | License |
| --- | --- | --- |
| the web server and the panel's HTML | Go's own `net/http` and `html/template` | BSD-3-Clause |
| PostgreSQL | pgx | MIT |
| migrations of the database, built into the program | goose | MIT |
| passkeys to sign in to the panel | go-webauthn | BSD-3-Clause |
| reading a network's watched devices over SNMP (v1.4) | gosnmp | BSD-2-Clause and BSD-3-Clause (its two notices) |
| TOTP codes | our own, about 40 lines checked against the test values of RFC 6238 | GPL-3.0 |
| reading a password at the terminal | `golang.org/x/term` | BSD-3-Clause |
| passwords (argon2id), the Windows service, Windows' APIs | `golang.org/x/crypto`, `golang.org/x/sys` | BSD-3-Clause |
| the computer's key in the TPM | go-attestation or go-tpm, after trial 3 | Apache-2.0 |
| security keys on Linux | libfido2 through cgo, with a thin binding of our own (go-libfido2 is hardly maintained) | BSD-2-Clause |
| Windows Hello | `webauthn.dll`, called through `golang.org/x/sys/windows` | Windows' own |
| the installer's tag | `certificate_tag.go` from Omaha, taken over with its tests (its repository is archived) | Apache-2.0 |

CI:

- **Linux:** `go vet`, `go test` against a real PostgreSQL, `govulncheck`, and `go-licenses`, which fails when a
  dependency's license doesn't fit GPL v3.
- **Windows:** the agent's tests and today's Pester tests.

## Stage 0: trials

Short trials of what could overturn the design, each on a branch of its own. Their results go into
`docs/trials.md`, and code that works is kept for the stages.

1. **FIDO2 signatures from Go:** registering a key with the relying party id `wmanager-sign.invalid`, signing a
   statement and checking it. There is no real key yet, so the trial runs against a software authenticator that
   follows the FIDO2 format. The same trial with a real key comes when there is one, before `wmanager-sign` is used
   on real computers.
2. **The tag in a signed exe:** a Go exe signed with Authenticode, tagged in the "superfluous certificate" mode, on
   Windows 11 with `EnableCertPaddingCheck` on: does Windows still accept the signature, does Defender let it run, and
   what does SmartScreen say about it when it comes from the internet (with the mark of the web)?
3. **The computer's key in the TPM:** making a key that can't leave the TPM, signing with it, and reading its public
   key, from Go, on a Windows 11 virtual machine with a virtual TPM; and what the agent does when there is no TPM.
4. **Defender and Go exe files:** an unsigned and a signed Go exe on a clean Windows 11, which feeds the open
   question of the release certificate.

## Stages of v1.0

### Stage 1: the server's frame

- **1a, data and accounts** (no web yet):
  - the settings from environment variables and files, never from the command line;
  - PostgreSQL with migrations built into the program, run as the role that owns the tables. The server runs as
    another role, in the group `wmanager_runtime`, which may only read and add audit entries, and it refuses a role
    that is a superuser, bypasses row-level security or owns the tables;
  - companies, accounts and the roles in a company (admin, person). The server's first owner is made by a command
    that asks for the password in the terminal;
  - sign-in with argon2id, a mandatory TOTP code (each code works once) and recovery codes;
  - sessions kept as hashes of their tokens, and a new token after the second factor;
  - limits on guessing: per address; wrong passwords slow down only that address, so no one can lock another
    person out, and past a cap per account only addresses that signed in before may try; wrong codes, which need
    the right password, lock the account, each time twice as long, while a recovery code still works
    (`wmanager-server unlock` ends a lockout too). Failed passwords go to the server's log, not the audit log,
    which a flood of guesses mustn't fill;
  - the audit log, each entry holding the hash of the one before, checked against a head seen elsewhere, and its
    export as CSV and JSON (requirement 25);
  - row-level security in PostgreSQL as a second barrier against a query that forgets its company: a company's
    chain of the audit log is read only by its members. Entries are never changed or removed: the server's role has
    no right to, and triggers stop even the owner of the tables.
- **1b, the panel:**
  - the panel's frame in ten languages, with a test that every language has every message and its placeholders;
  - sessions in cookies (`__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`), a CSRF token in every form of a
    session, forms from another site refused (`Sec-Fetch-Site`, `Origin`), and a strict Content Security Policy
    with no script at all;
  - the second factor set up with a QR code drawn on the server (SVG), and the recovery codes shown once;
  - a one-time link for a new account to set its password and second factor, instead of a password made for it;
  - the owner's page (companies, accounts, invitations, members, unlocking, the server's audit log) and a
    company's page (its people and its audit log, with the check of the chain and the export);
  - every query limited to the signed-in account's companies: another company is "not found".
- **1c, the image and the kit:**
  - the Docker image (distroless, an unprivileged user, a health check);
  - `examples/selfhosted/` with PostgreSQL and its two roles, the server behind Caddy at a fixed address it trusts,
    the passwords as Docker secrets, and `selfhosted.sh` with `create-owner`, `backup` and `restore`;
  - the audit log's newest heads sent to Loki every few minutes;
  - `docs/server.md`.
- **1d, the passkey:** a passkey as the other second factor, with the panel's one small JavaScript file.
- **Tests:** unit tests, and integration tests against PostgreSQL, including tests that one company sees nothing of
  another.

### Stage 2: signatures

- **2a, `verify/`:**
  - the formats and their strict schemas, decoded with `encoding/json/v2` and unknown members rejected. It also
    refuses a name that appears twice and matches names exactly. The old `encoding/json` keeps the last of two equal
    names and binds `"SERIAL"` to `serial`, even with `DisallowUnknownFields` (checked with Go 1.27.4);
  - the six checks;
  - a software authenticator for the tests, with a test for every refusal: a synced key, another company, a wrong
    origin, an old serial, a wrong algorithm.
- **2b, the server's side** (done first): a short code made in the panel, typed into `wmanager-sign`, becomes a
  token of the sign API for 12 hours; the API hands out each company's chain and takes the next admin list, checked
  with `verify` (the computers check it again themselves); people register their signing keys there, each with a
  proof signed by the key (`verify.KeyProof`); the panel shows a company's fingerprint and administrators.
- **2b, `wmanager-sign` on Linux:**
  - first (done, [wmanager-sign](sign.md)): connecting with the code, signing keys made on the security key
    (discoverable, under `wmanager-sign.invalid`, through libfido2 with the build tag `fido2`) and registered with
    their proof, the first admin list and the company's fingerprint, then the changes of the list, with a new key's
    full fingerprint typed by the administrator; the whole chain kept per company, refusing an older or forked one,
    and giving a server that is behind the lists it lacks; names shown with control characters made visible; the
    clock check against the server. Its tests run the whole server (`server/servertest`) with a software key;
  - then (done) states: the server keeps drafts, files by their hash, signed states and the secrets' values
    (read only by its own work), and checks each state against the chain; `wmanager-sign sign` shows a draft as
    the difference from the last state it verified (text files line by line, Myers' diff), asks for the start of
    each new computer's id and the values of new secrets, and makes the serial; states signed by others are
    checked and shown as they arrive. The difference is from the newer of the state verified and the one signed
    here, and a computer's report of a newer state stops signing (the review found that a server hiding a newer
    state could otherwise have it undone unseen); a file that isn't text comes only with `add-file`;
  - then (done) jobs and stops: the server keeps each with its script, a job's id once, a stop only for a job it
    has; `wmanager-sign` turns a job's groups into their computers from the state it verified, shows the job with
    its script whole, and makes its id and expiry; and `wmanager-sign secret set` for a secret's new value;
  - (done) the head of each company's audit log it saw last, per server: the whole history linked again each time,
    and `audit accept` after a move or restore;
  - (done) `add-file`: a file from the administrator's disk, hashed there, kept on the server's disk by its hash
    (`WMANAGER_FILES_DIR`, the kit's volume `files-data`, up to 4 GB, in `selfhosted.sh backup`), and signed in the
    next state; a file that isn't text is signed only by the `wmanager-sign` that added it;
  - (done) its messages in the ten languages, checked like the panel's;
  - a test by hand with a real security key, once there is one.
  - How each person's rights change moves to 4a, with the people in the state.
- **2c:** Windows Hello in `wmanager-sign` (done in code): Windows' own WebAuthn API (`webauthn.dll`) without cgo,
  with any relying party id and the client data `wmanager-sign` builds; the security key's interface takes the
  client data, which Windows hashes itself. Tried on a real Windows Hello (2026-12-02: a virtual machine, the PIN
  typed on its screen, [Trial 1](trials.md#trial-1-fido2-signatures-from-go)); the one with a real security key
  waits for a key.

### Stage 3: the agent and the installer

- **3a, the service and enrollment** (first the server's side, done: [The agent's protocol](agent.md), enrollment
  tokens on the company's page, the computers and their last contact, every request signed with the computer's key,
  and the long poll woken by each statement kept; then the agent's core, done: what a token enrolls in checked
  against the fingerprint before enrolling, and the long poll keeping only what checks against the chain,
  `agent/internal`):
  - the `wmanager` service as SYSTEM;
  - the computer's key in the TPM and its id;
  - enrollment with a token, the fingerprint typed at the computer, and the first 8 characters of the id shown;
  - long polling and the time of last contact, with Grafana's panel of computers that are off and its alert, read
    from PostgreSQL (done: [Computers that are off](server.md#computers-that-are-off)).
- **3b, the installer:** the installer from the panel, tagged with the company's whole admin chain (the tag's 2.25
  OID checked on Windows, trial 2), `wmanager-sign check-installer`, and the list of computers. Done so far: the
  release's signed agent and the kit fetching it ([Releases](releases.md)), the installer from the company's page
  and the agent reading its tag ([The agent's protocol](agent.md#enrolling)).

### Stage 4: the company's state

Its design, the parts and their order: [The company's state: edited, signed, held](state.md) (decided 2026-11-29:
editors in the panel, and a new JSON copy on the computer, which the payload reads).

- **4a, edited, signed and checked:**
  - editing in the panel: groups, files, package lists, scripts, jobs, triggers, settings, the library;
  - signing in `wmanager-sign`, and the agent's check;
  - the rights of people (requirement 24), with the secrets granted to each person and the `stop` of their own
    jobs; and (decided 2026-12-01, after stage 8) the rights only the server checks, seeing the data and starting
    the actions approved in advance in a person's units, set in the panel ([People's rights in the
    panel](server.md#peoples-rights-in-the-panel)).
- **4b, the payload, secrets and logs:**
  - the agent writes the verified copy as JSON (decided 2026-11-29: `state.json` and the files, [On the
    computer](state.md#on-the-computer)), and `wmanager-agent verify` lets the payload check that copy;
  - the settings of today's `provision.config.psd1` taken from the state;
  - secrets checked against their hashes and kept for SYSTEM;
  - logs (requirement 19), the way the open question decides (the proposal: through the server); and (decided
    2026-12-01) a company's own Loki, Grafana Cloud's, as the option the requirement names
    ([Grafana Cloud instead](monitoring.md#grafana-cloud-instead));
  - the inventory (requirement 12) from today's daily system report, which the payload runs, and its search in the
    panel.

### Stage 5: jobs and actions

- **5a, single jobs:** the targets, the checks of time and ids, the output as it comes, and the signed `stop`.
- **5b, the actions approved in advance** (requirement 18), with their limits, and isolating a computer
  (requirement 28).

### Stage 6: updates

- the release: a reproducible build (`-trimpath`, a fixed date), the signed `SHA256SUMS` and exe files, and the
  self-hosting kit's ZIP with the server's sources (no published image; decided 2026-12-18); the exe files signed
  with whichever the one who builds it has: a signing service (e.g. Azure Trusted Signing), a bought OV or EV
  certificate on its token, or a self-signed certificate;
- the agent updating itself and the payload, the check on the computer, and going back;
- `wmanager-sign` updating itself, and a new release key, named by a release signed with the old one;
- `wmanager-sign` checking a state's release certificate and wmanager's version against the signed releases (until
  then it shows their hashes and says they aren't checked).

### Stage 7: without the serverless mode

Done (2026-12-01; decided before it: the installer installs the payload of the state's version only, then provisions
in the same console; CI's integration tests run the payload on a fake agent):

- **7a:** the installer installs the payload and provisions the computer ([Provisioning](agent.md#provisioning)).
- **7b:** removed `run.cmd`, `install.ps1`, the wizard and `tools/wm.ps1`; the management source with its tools,
  signing certificates and the payload's source mode; Healthchecks; the payload's own configuration file (the
  settings are the state's, and without the agent nothing runs); Loki straight from the computers; the self-hosting
  kit's Loki logins and sources. The documentation and the messages in the ten languages.

### Stage 8: a full test on a virtual machine

The server in Docker on the host. A clean Windows 11 goes through the installer, provisioning, a change of state, a
single job, an update and going back. Decided 2026-12-01: the server is the self-hosting kit; the test signs with a
key in memory; two test releases are built and signed as the maintainer does, with a throwaway release certificate,
and given to the server as a folder ([Tests](testing.md#test-virtual-machines)).

- **8a:** the server takes releases from a folder too (`WMANAGER_RELEASES=file:///path`, [Settings](server.md#settings)).
- **8b:** `servertest.Connect` on the kit's database, and the test (`TestFullOnWindowsVM`).

## Decisions during the work

Each is asked before its stage, with the [open questions](design-v1.md#open-questions) of the design. The first
option is the proposal.

| Decision | Before | Options |
| --- | --- | --- |
| How `wmanager-sign` signs in to the server | 2b | decided: a code from the panel typed into `wmanager-sign` (it also works over SSH on another machine) |
| How the agent proves itself to the server | 3a | decided (2026-11-28): every request signed with the computer's key in the TPM; Caddy stays as it is |
| The TPM library | 3a | decided by trial 3: NCrypt's Platform Crypto Provider (`internal/tpmkey`), which works as SYSTEM |
| The installer tag's OID | 3b | decided (2026-11-28): `2.25.158821274951320701755001128286401276726`, from a UUID, which needs no registration; the tag certificate is written by hand, since Go's `crypto/x509` can't hold its 128-bit arc |
| What the payload reads | 4b | decided (2026-11-29): a new JSON format (`state.json` and the files), with the PowerShell code changed to read it ([On the computer](state.md#on-the-computer)) |
| How the state is edited | 4a | decided (2026-11-29): editors in the panel, not an import of a folder ([Editing in the panel](state.md#editing-in-the-panel)) |
