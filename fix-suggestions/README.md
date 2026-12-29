# Fix suggestions from a code review (2026-12-29)

A review of `main` at a34ed3f, by six reviewers on another model (Fable), one per area, each reading its area's
code and writing one file per defect: what is wrong, how it fails, how to fix it and how to test the fix. Nothing in
the code was changed. "Confirmed" means confirmed by reading the code and its callers; few were run (none against a
database, none on Windows). Each area's `README.md` says what it covered and what it did not reach.

60 suggestions: 1 critical, 15 important, 44 minor.

Checked again by the coordinating session before this list was written (the code read, `node --check` run):
`server-web/01` (passkey.js does not parse), `server-web/02` (go.js not served), `payload/01` (the Chocolatey
installer in SYSTEM's TEMP), `agent/01` (the locks opened by name, whoever made them).

| Severity | Confidence | Suggestion | Title |
|---|---|---|---|
| critical | confirmed | [server-web/01-passkey-js-syntax-error.md](server-web/01-passkey-js-syntax-error.md) | passkey.js does not parse: no passkey can be added, used to sign in, or checked in a browser |
| important | confirmed | [agent/01-named-mutex-squatting.md](agent/01-named-mutex-squatting.md) | Any local user can hold the agent's `Global\wmanager-*` mutexes and stop states from being applied and restarts from happening |
| important | confirmed | [agent/02-events-send-refused-blocks-forever.md](agent/02-events-send-refused-blocks-forever.md) | A security-events send the server refuses for good (400/413) is given again for ever, and no event is read meanwhile |
| important | confirmed | [agent/03-self-update-orphans-running-jobs.md](agent/03-self-update-orphans-running-jobs.md) | The agent's own update ends the agent without ending the jobs running: they go on unwatched and are told "cut short" |
| important | plausible | [agent/04-system-jobs-run-in-temp-folder.md](agent/04-system-jobs-run-in-temp-folder.md) | A SYSTEM job's PowerShell runs with its working folder in the system's temp folder, which users can write to on older Windows |
| important | confirmed | [payload/01-choco-installer-in-shared-temp.md](payload/01-choco-installer-in-shared-temp.md) | Chocolatey's installer is saved under a fixed name in SYSTEM's user-writable TEMP and run as SYSTEM unchecked |
| important | confirmed | [payload/02-user-scripts-start-in-users-temp.md](payload/02-user-scripts-start-in-users-temp.md) | Scripts run in a person's session start in the folder the person's own TEMP variable names |
| important | plausible | [payload/03-system-scripts-run-in-windows-temp.md](payload/03-system-scripts-run-in-windows-temp.md) | Group scripts and jobs run as SYSTEM with a working folder every user can write to |
| important | confirmed | [server-core/01-agent-upload-slots-before-signature.md](server-core/01-agent-upload-slots-before-signature.md) | Agent API: server-wide upload slots are taken, and the body read, before the request's signature is checked |
| important | confirmed | [server-web/02-go-js-not-served.md](server-web/02-go-js-not-served.md) | /static/go.js is never served: the SSO sign-in's pages do not go on by themselves |
| important | plausible | [server-web/03-audit-chain-read-whole-on-every-page-view.md](server-web/03-audit-chain-read-whole-on-every-page-view.md) | The company's page and the owner's page read (and re-hash) the whole audit chain on every view |
| important | confirmed | [sign-verify-internal/01-new-computer-id-confirmed-by-32-bits.md](sign-verify-internal/01-new-computer-id-confirmed-by-32-bits.md) | A new computer is confirmed by only 32 bits of its id, which a hacked server can match with a key of its own |
| important | confirmed | [sign-verify-internal/02-update-accepts-older-release.md](sign-verify-internal/02-update-accepts-older-release.md) | `wmanager-sign update` takes any release signed with the trusted certificate, an older one too, under any tag |
| important | confirmed | [tests-tools-ci/01-sign-release-publishes-unverified-draft-assets.md](tests-tools-ci/01-sign-release-publishes-unverified-draft-assets.md) | sign-release.sh publishes draft assets it compared earlier but never re-uploads, and any extra asset in the draft |
| important | confirmed | [tests-tools-ci/02-kit-pins-two-year-old-public-images.md](tests-tools-ci/02-kit-pins-two-year-old-public-images.md) | The self-hosting kit serves a Grafana, Loki and Caddy of 2024 to the internet, and nothing ever moves the pins |
| important | confirmed | [tests-tools-ci/03-restore-swap-failure-leaves-server-down.md](tests-tools-ci/03-restore-swap-failure-leaves-server-down.md) | selfhosted.sh restore: a failure while swapping the databases leaves the server and Grafana stopped, with the fallback already dropped |
| minor | confirmed | [agent/05-lenovo-install-command-endless-loop.md](agent/05-lenovo-install-command-endless-loop.md) | A Lenovo descriptor's install command with letters that shrink in upper case makes `bios-update fetch` loop for ever, growing a string |
| minor | plausible | [agent/06-update-rollback-counts-time-off.md](agent/06-update-rollback-counts-time-off.md) | The agent's update is rolled back, and its version never tried again, when the computer was off or asleep over the 10-minute deadline |
| minor | confirmed | [agent/07-job-script-read-into-memory-up-to-4gib.md](agent/07-job-script-read-into-memory-up-to-4gib.md) | A signed job's script is read into memory with the 4 GiB limit of a state's files |
| minor | confirmed | [agent/08-bios-file-download-cut-at-ten-minutes.md](agent/08-bios-file-download-cut-at-ten-minutes.md) | The 10-minute client timeout made for the makers' catalogs also ends the download of a BIOS file of up to 512 MB |
| minor | confirmed | [agent/09-catalog-texts-unbounded-in-bios-update.md](agent/09-catalog-texts-unbounded-in-bios-update.md) | A maker's catalog's texts go unclipped into the BIOS update's record, the log and the installer's command line |
| minor | confirmed | [payload/04-script-output-lost-when-child-keeps-pipe.md](payload/04-script-output-lost-when-child-keeps-pipe.md) | A script that leaves a program running loses all of its output (and costs 20 seconds) |
| minor | confirmed | [payload/05-checked-copy-name-collision.md](payload/05-checked-copy-name-collision.md) | Two scripts of different groups can get the same checked copy's name: one runs twice, the other never |
| minor | confirmed | [payload/06-inventory-last-install-time-shifted.md](payload/06-inventory-last-install-time-shifted.md) | The inventory's last_install is off by the computer's UTC offset |
| minor | confirmed | [payload/07-choco-source-password-with-quote.md](payload/07-choco-source-password-with-quote.md) | A Chocolatey source's password holding a double quote is passed to choco mangled (Windows PowerShell 5.1) |
| minor | plausible | [payload/08-user-process-inherits-all-handles.md](payload/08-user-process-inherits-all-handles.md) | The process started in a person's session inherits every inheritable handle of the SYSTEM process |
| minor | confirmed | [payload/09-bios-state-times-change-under-pwsh7.md](payload/09-bios-state-times-change-under-pwsh7.md) | Under PowerShell 7 the BIOS password items' "wrong tries since this start" counter resets on every run |
| minor | plausible | [payload/10-journal-number-parse-by-culture.md](payload/10-journal-number-parse-by-culture.md) | Restoring a journaled DWord/QWord parses its text with the computer's culture |
| minor | confirmed | [server-core/02-lost-step-audit-flood.md](server-core/02-lost-step-audit-flood.md) | A computer can append to its company's audit log without limit by alternating two steps of a mark |
| minor | confirmed | [server-core/03-group-rights-by-name.md](server-core/03-group-rights-by-name.md) | Rights given by group name are not followed through a group's rename or removal: a name used again hands them to another group's computers |
| minor | confirmed | [server-core/04-webhook-address-in-log.md](server-core/04-webhook-address-in-log.md) | A receiver's or alert webhook's full address, whose path is a secret, is written to the server's log when a send fails |
| minor | confirmed | [server-core/05-api-rate-limit-before-auth.md](server-core/05-api-rate-limit-before-auth.md) | API v1: the per-token rate limiter runs before the token is known, and scans its whole map on every request under a flood |
| minor | confirmed | [server-core/06-inventory-restore-growth.md](server-core/06-inventory-restore-growth.md) | A stored inventory can grow far past the report's size limit through the parts a report says it couldn't read |
| minor | confirmed | [server-core/07-audit-page-reads-whole-chain.md](server-core/07-audit-page-reads-whole-chain.md) | The company's audit page reads, parses and re-hashes the whole chain into memory on every view |
| minor | confirmed | [server-core/08-action-start-removed-computer.md](server-core/08-action-start-removed-computer.md) | Starting an action on a computer removed from the server succeeds and starts nothing |
| minor | confirmed | [server-core/09-events-resend-double-drop.md](server-core/09-events-resend-double-drop.md) | Security events dropped over the hourly limit are counted again each time the same send is repeated |
| minor | confirmed | [server-core/10-import-two-rows-new-entry.md](server-core/10-import-two-rows-new-entry.md) | CSV import: two rows for the same new record or employee aren't refused; the second silently overwrites the first |
| minor | plausible | [server-core/11-audit-cut-keep-race.md](server-core/11-audit-cut-keep-race.md) | An audit cut can be judged by another period than the one it was made with (a state taken at the same moment): a lasting false "broken" |
| minor | confirmed | [server-core/12-receiver-test-limiter.md](server-core/12-receiver-test-limiter.md) | The receivers' "test" limit is kept per receiver id and never pruned: removing and adding a receiver lifts it, and the map grows for good |
| minor | confirmed | [server-core/13-compliance-rows-err.md](server-core/13-compliance-rows-err.md) | The compliance report drops the read error of the BitLocker keys' query: a cut-short read reads as "no key held" |
| minor | confirmed | [server-web/04-large-downloads-cut-by-write-timeout.md](server-web/04-large-downloads-cut-by-write-timeout.md) | Installer and diagnostics downloads are cut off after 90 seconds (server-wide WriteTimeout) |
| minor | confirmed | [server-web/05-version-files-read-inside-edit-transaction.md](server-web/05-version-files-read-inside-edit-transaction.md) | The version editor reads the releases on a second connection inside the edit's transaction, and treats a failed read as "no files" |
| minor | plausible | [server-web/06-alert-recipients-changed-without-passkey-check.md](server-web/06-alert-recipients-changed-without-passkey-check.md) | In an SSO session the alerts' e-mail recipients can be changed without the passkey check that webhooks need |
| minor | confirmed | [server-web/07-setsnmp-reads-postform-without-parsing.md](server-web/07-setsnmp-reads-postform-without-parsing.md) | setSNMP reads r.PostForm without parsing the form: it works only because the CSRF check parsed it |
| minor | confirmed | [server-web/08-server-release-hash-of-a-file-that-is-no-certificate.md](server-web/08-server-release-hash-of-a-file-that-is-no-certificate.md) | serverRelease gives the hash of release-certificate.cer even when the file is not a certificate |
| minor | confirmed | [sign-verify-internal/03-ended-found-mark-of-removed-key-ends-a-lost.md](sign-verify-internal/03-ended-found-mark-of-removed-key-ends-a-lost.md) | A found mark first seen after its signer's key was removed (it can be backdated) ends a lost computer's mark in `wireguard` and `remark` |
| minor | confirmed | [sign-verify-internal/04-update-trusts-next-certificate-before-installing.md](sign-verify-internal/04-update-trusts-next-certificate-before-installing.md) | `wmanager-sign update` switches to the next release certificate before the release that names it is installed |
| minor | confirmed | [sign-verify-internal/05-state-server-address-has-several-spellings.md](sign-verify-internal/05-state-server-address-has-several-spellings.md) | `verify.checkServer` takes several spellings of one server's address, unlike `serveraddr.Normalize` |
| minor | confirmed | [sign-verify-internal/06-state-parsed-before-its-signature.md](sign-verify-internal/06-state-parsed-before-its-signature.md) | `Chain.CheckState` (and wmanager-sign before it) reads a whole state before checking its signature |
| minor | confirmed | [sign-verify-internal/07-job-groups-resolved-unlike-the-state.md](sign-verify-internal/07-job-groups-resolved-unlike-the-state.md) | `signJob` turns a draft's groups into computers by exact case and own groups only, unlike every other place |
| minor | confirmed | [tests-tools-ci/04-full-test-leaves-vm-and-containers-running.md](tests-tools-ci/04-full-test-leaves-vm-and-containers-running.md) | The stage-8 full test can leave its 4 GB virtual machine and its containers running: the stop is registered after the start, and a timeout or Ctrl-C runs no cleanup |
| minor | confirmed | [tests-tools-ci/05-workflow-actions-by-tag-and-write-token-in-build.md](tests-tools-ci/05-workflow-actions-by-tag-and-write-token-in-build.md) | The workflows name their actions by a movable tag, and the release job holds a write token through its build |
| minor | confirmed | [tests-tools-ci/06-sign-release-trusts-origins-tag.md](tests-tools-ci/06-sign-release-trusts-origins-tag.md) | sign-release.sh signs whatever commit origin says the tag is; the "tag must be on main" check exists only in the workflow the tag itself supplies |
| minor | plausible | [tests-tools-ci/07-release-build-installs-unpinned-apt-packages.md](tests-tools-ci/07-release-build-installs-unpinned-apt-packages.md) | The "same bytes everywhere" build installs libfido2-dev from the live Debian mirrors at build time |
| minor | confirmed | [tests-tools-ci/08-authenticode-signatures-without-timestamp.md](tests-tools-ci/08-authenticode-signatures-without-timestamp.md) | sign-release.sh signs the programs without a timestamp: every released exe becomes invalid for Windows the day the certificate expires |
| minor | confirmed | [tests-tools-ci/09-restore-test-passes-when-restore-does-nothing.md](tests-tools-ci/09-restore-test-passes-when-restore-does-nothing.md) | CI's restore check can't fail when `selfhosted.sh restore` restores nothing |
| minor | confirmed | [tests-tools-ci/10-check-release-http-refusal-cannot-fail.md](tests-tools-ci/10-check-release-http-refusal-cannot-fail.md) | check-release.sh: "a release over http is refused" passes for any failure, so it doesn't test the refusal |
| minor | confirmed | [tests-tools-ci/11-vm-sh-stale-pid-file.md](tests-tools-ci/11-vm-sh-stale-pid-file.md) | vm.sh takes any live process with the pid of a stale qemu.pid for the machine, and can kill it |
| minor | confirmed | [tests-tools-ci/12-kit-backups-never-pruned.md](tests-tools-ci/12-kit-backups-never-pruned.md) | The kit's backups pile up for good, while the server's promises about deletion count on them being replaced |
| minor | plausible | [tests-tools-ci/13-kit-containers-log-without-limit.md](tests-tools-ci/13-kit-containers-log-without-limit.md) | The kit's containers log to Docker's json-file without a size limit; the server writes a line for every request |

## Areas

- [server-web](server-web/README.md): `server/internal/web`, `server/cmd`, `config`, `mail`, `feed`.
- [server-core](server-core/README.md): the rest of `server/`.
- [agent](agent/README.md): `agent/`.
- [sign-verify-internal](sign-verify-internal/README.md): `sign/`, `verify/`, `internal/`.
- [payload](payload/README.md): `lib/`, `library/`, the root scripts.
- [tests-tools-ci](tests-tools-ci/README.md): `tests/`, `tools/`, `examples/`, `.github/workflows/`, the self-hosting kit.

## Noted, not filed

- The agent accepts jobs signed by a person with the "jobs" right (`VerifyJobFor`), but neither the server
  (`server/internal/statements/jobs.go:91`) nor `wmanager-sign` can make or stop one: an agent path nothing exercises
  (from the sign-verify-internal reviewer, outside its area).
