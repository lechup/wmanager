# server-web: review findings

Area: `server/internal/web`, `server/cmd`, `server/internal/config`, `server/internal/mail`, `server/internal/feed`
(branch `fable/fix-suggestions`, at main a34ed3f).

| File | Severity | Confidence | Title |
| --- | --- | --- | --- |
| [01-passkey-js-syntax-error.md](01-passkey-js-syntax-error.md) | critical | confirmed | passkey.js does not parse: no passkey can be added, used to sign in, or checked in a browser |
| [02-go-js-not-served.md](02-go-js-not-served.md) | important | confirmed | /static/go.js is never served: the SSO sign-in's pages do not go on by themselves |
| [03-audit-chain-read-whole-on-every-page-view.md](03-audit-chain-read-whole-on-every-page-view.md) | important | plausible | The company's page and the owner's page read (and re-hash) the whole audit chain on every view |
| [04-large-downloads-cut-by-write-timeout.md](04-large-downloads-cut-by-write-timeout.md) | minor | confirmed | Installer and diagnostics downloads are cut off after 90 seconds (server-wide WriteTimeout) |
| [05-version-files-read-inside-edit-transaction.md](05-version-files-read-inside-edit-transaction.md) | minor | confirmed | The version editor reads the releases on a second connection inside the edit's transaction, and treats a failed read as "no files" |
| [06-alert-recipients-changed-without-passkey-check.md](06-alert-recipients-changed-without-passkey-check.md) | minor | plausible | In an SSO session the alerts' e-mail recipients can be changed without the passkey check that webhooks need |
| [07-setsnmp-reads-postform-without-parsing.md](07-setsnmp-reads-postform-without-parsing.md) | minor | confirmed | setSNMP reads r.PostForm without parsing the form: it works only because the CSRF check parsed it |
| [08-server-release-hash-of-a-file-that-is-no-certificate.md](08-server-release-hash-of-a-file-that-is-no-certificate.md) | minor | confirmed | serverRelease gives the hash of release-certificate.cer even when the file is not a certificate |

Covered: the routes and middleware in `web.go` (sessions, cookies, CSRF, cross-origin protection, body limits,
logging, client address), sign-in/TOTP/passkey/SSO/SAML handlers and the step-up, every handler's role check (each
`/c/{company}` handler was checked for an administrator or unit-scope check, in the handler or its package call),
the person-scoped pages (company, computer, inventory, jobs, actions, events, alerts, compliance, records, networks),
tokens, receivers, retention, billing, export, records/CSV import, scripts, lists, groups, secrets, maintenance,
version, Wi-Fi save, templates for unescaped output/inline script/CSRF fields, the static files, `cmd/wmanager-server`,
`config`, `mail` and `feed` (no defect found in the last three); `go vet` is clean. Not read line by line: the bodies of
`actions.go`, `people.go`, `settings.go`, `vpn.go`, `rollouts.go`, `library.go`, `leaver.go`, the first half of
`give.go`/`leave.go`, `compliancefiles.go` (the PDF), and the language files; the packages the handlers call
(`statements`, `records`, `auth`, `sso`, ...) were opened only to confirm a specific point.
