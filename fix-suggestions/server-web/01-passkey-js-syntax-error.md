# passkey.js does not parse: no passkey can be added, used to sign in, or checked in a browser

- Severity: critical
- Confidence: confirmed
- Where: server/internal/web/static/passkey.js:10-21 (used by templates/account.html, code.html, stepup.html)

## What is wrong
`post()` declares `body` twice in the same scope: as a parameter and as a `const`.

```js
async function post(url, csrf, body) {
  const r = await fetch(url, { ... body: JSON.stringify(body ?? {}) });
  if (r.status === 401) { ... }
  const body = await r.json().catch(() => ({}));   // line 18
  if (!r.ok) throw new Error(body.error ?? String(r.status));
  return body;
}
```

A `const` that redeclares a parameter is an early `SyntaxError`, so the browser rejects the whole file and none of it
runs. `node --check server/internal/web/static/passkey.js` reports
`SyntaxError: Identifier 'body' has already been declared` at line 18. The line came with commit 99dca67 ("Passkeys:
fixes after the review") and has been there since.

The Go tests do not notice: `web_test.go` only checks that the file is served and that pages reference it, and the
passkey flows are driven by a software authenticator that posts JSON straight to the endpoints.

## How it fails
Every `[data-passkey]` button is dead (no click handler is ever attached):

- `/account`: "Add a passkey" does nothing, so no passkey can be registered in the panel.
- `/signin/code`: signing in with a passkey as the second factor does nothing.
- The step-up page (`stepup.html`): in a session from SSO the passkey check can never be passed, so everything behind
  `stepUp` is unreachable for SSO administrators: enrollment tokens, installers, the company's Loki, receivers, API
  tokens, alert webhooks, the SSO connection, a person's rights, BitLocker keys, BIOS passwords, diagnostics bundles,
  the closing export's keys. A company that requires SSO is locked out of all of these, and its break-glass accounts
  (password + passkey) cannot sign in with their passkey either.

## How to fix
Rename the response variable in `post()`:

```js
const answer = await r.json().catch(() => ({}));
if (!r.ok) throw new Error(answer.error ?? String(r.status));
return answer;
```

## How to test
- Add a test that parses every file in `static/*.js` as JavaScript and fails on a syntax error. With no JS toolchain in
  the repo, the cheapest is a CI step `node --check server/internal/web/static/*.js` (node is on the GitHub runners);
  or a Go test that runs `node --check` when `node` is on PATH and is skipped otherwise.
- Once, by hand or with a headless browser and a virtual authenticator (Chrome DevTools Protocol `WebAuthn.enable`):
  add a passkey on `/account`, sign in with it on `/signin/code`, pass the step-up page.
