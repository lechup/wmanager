# In an SSO session the alerts' e-mail recipients can be changed without the passkey check that webhooks need

- Severity: minor
- Confidence: plausible (the code is confirmed; whether leaving e-mail out of the list was meant is not stated in the docs)
- Where: server/internal/web/web.go:301 (`POST /c/{company}/alerts/settings`) vs :302-303 (webhook add/remove under `stepUp`); server/internal/web/alerts.go:194 (saveAlerts); also web.go:238 (`/compliance/settings`, which turns the monthly report on)

## What is wrong
docs/signin.md ("A passkey checked in an SSO session") says that in a session from SSO, what would outlast a provider
taken over wants a passkey checked, and lists the alert webhooks among them. The routes follow that for webhooks:

```go
mux.HandleFunc("POST /c/{company}/alerts/settings", s.full(s.saveAlerts))
mux.HandleFunc("POST /c/{company}/alerts/webhook", s.full(s.stepUp(s.addWebhook)))
mux.HandleFunc("POST /c/{company}/alerts/webhook/remove", s.full(s.stepUp(s.removeWebhook)))
```

but `saveAlerts` sets `alerts.Settings.Emails`, the other place the same alerts are sent to, and it has no `stepUp`.
The monthly compliance report (PDF and CSV of every computer's checks) is mailed to these same addresses
(`compliance.Monthly`, cmd/wmanager-server/main.go), and `/compliance/settings` switches it on, also without `stepUp`.

## How it fails
An identity provider of a company is taken over. The attacker signs in as one of its administrators through SSO. They
cannot add a webhook (the passkey check stops them), but they add their own address to the alerts' e-mails and tick
"monthly report". After the provider is fixed and every session is ended, the company's alerts (failed sign-ins,
threats found, computers lost, administrators added, with computer and account names) and each month's compliance
report keep arriving at the attacker's mailbox until somebody reads the list of addresses. This is exactly what the
check on webhooks is there to prevent.

## How to fix
Wrap both forms: `s.full(s.stepUp(s.saveAlerts))` and `s.full(s.stepUp(s.saveCompliance))` (`sectionOf` already sends
`alerts` back to its page; add `"compliance"` to its list). If asking for a passkey on every change of a threshold is
too much, split the check: in `saveAlerts`, call the step-up only when `set.Emails` differs from the kept ones, and in
`saveCompliance` only when `Monthly` goes from off to on. Add "the alerts' e-mail addresses" to the lists in
docs/signin.md and docs/server.md.

## How to test
In `sso_test.go`, next to the existing step-up tests: with a full SSO session and no passkey checked,
`POST /c/{company}/alerts/settings` with a new address answers 403 with the step-up page and
`alerts.SettingsOf` still has the old addresses; after `FinishPasskeyCheck` with a vouched passkey the same POST
saves. A password session saves without a check, as before.
