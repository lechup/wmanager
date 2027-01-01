# Signing in to the panel

> How a person signs in to the panel of [wmanager-server](server.md): with a password and the panel's own second
> factor (a TOTP code, a passkey or a recovery code), or through a company's SSO provider (v1.3, requirement 20); what
> passkeys do in each; how a session lives, grows stale and ends; and how `wmanager-sign` connects. The rules are
> those of [wmanager-server](server.md#sso-for-the-panel) and [v1.3](v1.3.md#20-sso-for-the-panel); this page puts
> them in the order they happen, with UML diagrams (sequence, state and activity diagrams, in Mermaid). The code is
> in `server/internal/auth` (accounts' sign-in, sessions, second factors, passkeys), `server/internal/sso`
> (connections, the provider's answer, roles, linking) and `server/internal/web` (pages, cookies, CSRF).

## The parts

```mermaid
flowchart LR
  person(["Person"])
  subgraph device["The person's computer"]
    browser["Browser: the panel"]
    authn(["Authenticator app (TOTP)<br/>or a passkey"])
    sign["wmanager-sign"]
  end
  subgraph server["wmanager-server"]
    web["web: pages, cookies, CSRF"]
    auth["auth: passwords, second factors,<br/>passkeys, sessions, rate limits"]
    sso["sso: connections, flows,<br/>ID tokens, SAML assertions,<br/>roles, linking"]
    signapi["sign API"]
    db[("PostgreSQL: accounts, sessions,<br/>passkeys, sso_flows, sso_identities,<br/>audit log")]
  end
  idp["The company's OIDC or SAML provider<br/>(Entra ID, Keycloak, Authentik,<br/>Google Workspace)"]

  person --> browser
  person --> authn
  browser -- "HTTPS, cookie __Host-wmanager" --> web
  web --> auth
  web --> sso
  sso -- "OIDC: discovery, code exchange,<br/>ID token keys. SAML: its metadata<br/>(when saved, or asked)" --> idp
  browser -- "sign-in at the provider" --> idp
  sign -- "code once, then a token" --> signapi
  signapi --> auth
  auth --> db
  sso --> db
```

A sign-in ends in a **session**: a random token of 256 bits in the cookie `__Host-wmanager` (Secure, HttpOnly,
SameSite=Strict, this host only), the server keeping only its SHA-256. A session is at one of two stages:

| Session | How it is made | Lives |
|---|---|---|
| **At the password step** | a right password; a setup link used; an SSO sign-in whose provider proved no second factor | 10 minutes (`PasswordStage`); it opens only the pages of the second factor |
| **Full** | the panel's second factor given at the password step (a new token replaces the old one); an SSO sign-in whose provider proved its second factor | ended after 8 hours unused (`SessionIdle`); 7 days at most (`SessionMax`), 12 hours from SSO (`SSOSessionMax`) |

Other secrets of the sign-in, kept as hashes, except the TOTP secret and a flow's nonce and verifier, which the
server needs as they are:

| Secret | Lives | Used for |
|---|---|---|
| A setup link | 7 days, once | a new account's password, then its second factor |
| The TOTP secret | until the account is linked to SSO | 6-digit codes, 30-second steps, one step either way, a step never used twice |
| 10 recovery codes | once each | the second factor instead of a code, also when the account is locked; shown once |
| An SSO sign-in under way (`sso_flows`) | 10 minutes, once | the state (also in the cookie `__Host-wmanager-sso`, SameSite=Lax; SAML's `__Host-wmanager-saml`, SameSite=None), OIDC's nonce and PKCE verifier, or SAML's request's ID |
| A SAML assertion taken (`sso_saml_assertions`) | until it is past its time | its ID's hash: each assertion once |
| A `wmanager-sign` code | 5 minutes, once | made in a fresh session, exchanged for a token |
| A `wmanager-sign` token | 12 hours | the sign API only |

## A session's life

```mermaid
stateDiagram-v2
  direction LR
  [*] --> PasswordStep: password right (SignIn)<br/>or setup link used (CompleteSetup)<br/>or SSO without the provider's second factor
  [*] --> Full: SSO, the provider's second factor proven
  PasswordStep --> Full: TOTP code, recovery code or passkey<br/>(or the first TOTP code when set up)<br/>a new token
  PasswordStep --> [*]: 10 minutes
  state Full {
    direction LR
    [*] --> Fresh
    [*] --> Settled: SSO, the provider's sign-in<br/>10 minutes old, or its time not known
    Fresh --> Settled: 10 minutes after the second factor<br/>(SSO: after the provider's auth_time)
  }
  Full --> [*]: signed out, 8 hours unused,<br/>7 days (SSO 12 hours),<br/>End sessions, account disabled<br/>or linked to SSO, its connection<br/>removed or its issuer changed<br/>or its domain refused
```

- **Fresh** (`auth.FreshFor`, 10 minutes): only a fresh session adds a passkey, makes a `wmanager-sign` code, or links
  the account to SSO, so a session stolen later can't make itself a lasting way in. A session from SSO is as fresh as
  the provider's sign-in (the ID token's `auth_time`), not as the panel's session: one made from a provider's session
  left in the browser proves nobody is there. A token without `auth_time` gives a session that is never fresh (its
  `iat` is when the token was made, from a provider's session too; Entra ID gives `auth_time` only as an optional
  claim, to be added to its app's ID token). A settled session gets fresh only by signing in
  again; from SSO through the link `/signin/sso/<connection>?fresh=1`, which asks the provider for a new sign-in
  (`prompt=login`, `max_age=0`) and refuses one whose `auth_time` is older than the request: the account page gives
  it with the message that a `wmanager-sign` code wants a fresh sign-in.
- **A passkey checked** (SSO sessions only, `auth.PasskeyCheckFor`, 5 minutes): see [Passkeys](#passkeys).

## A new account: the setup link

The owner of the server is made on the command line (`./selfhosted.sh create-owner <e-mail>` asks for the password);
every other account of the panel's own is invited by the owner, who never learns its password or second factor.

```mermaid
sequenceDiagram
  autonumber
  actor Owner
  actor Person
  participant B as Browser
  participant W as web
  participant A as auth
  participant DB as PostgreSQL
  Owner->>W: invite (e-mail), in the panel
  W->>DB: account without a password, setup link's hash (7 days),<br/>account.invite in the audit log
  W-->>Owner: the link, shown once
  Owner-->>Person: the link, by a way of their own
  Person->>B: opens /setup/<token>
  B->>W: GET /setup/<token>
  W->>A: SetupEmail
  A->>DB: link known, not expired, account without a password, not SSO's, not disabled
  W-->>B: the page with the e-mail
  B->>W: POST /setup/<token> (password twice)
  W->>A: CompleteSetup
  A->>A: 20 attempts a minute per address, 12 characters at least,<br/>1024 bytes at most, argon2id
  A->>DB: password hash, link used up, account.setup in the audit log,<br/>session at the password step
  W-->>B: cookie, 303 /signin/totp
  B->>W: GET /signin/totp
  W->>A: BeginTOTP
  A->>DB: a 160-bit secret kept on the session (the same one on reload)
  W-->>B: QR code and the secret
  Person->>Person: scans it into an authenticator app
  B->>W: POST /signin/totp (first code)
  W->>A: ConfirmTOTP
  A->>DB: secret kept, 10 recovery codes' hashes, totp.set in the audit log
  A->>DB: the session made full under a new token, signin in the audit log
  W-->>B: new cookie, the recovery codes (shown once)
```

A lost or expired link is replaced by the owner ("New link", `account.newlink`). An account from SSO has no setup
link and no password: its provider signs it in.

## A password and the panel's second factor

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  participant B as Browser
  participant W as web
  participant A as auth
  participant DB as PostgreSQL
  P->>B: e-mail and password
  B->>W: POST /signin
  W->>A: SignIn
  break more than 20 attempts a minute from the address (IPv6: its /64)
    W-->>B: 429
  end
  A->>DB: the account of the e-mail
  A->>A: slowed down per account and address after 5 wrong passwords<br/>(1 s, doubling, 15 min at most), 50 wrong in an hour<br/>from all addresses: new addresses wait
  A->>A: argon2id (a dummy hash when there is no account<br/>or it is slowed down: the same work)
  break wrong password, no account, no password yet, slowed down, disabled
    A-->>W: ErrSignIn, the same answer for each (why in the server's log)
    W-->>B: 401, the sign-in page again
  end
  A->>DB: session at the password step (10 minutes)
  W-->>B: cookie, 303 /signin/code (/signin/totp without TOTP yet)
  P->>B: code from the app, or a recovery code
  B->>W: POST /signin/code
  W->>A: SecondFactor (20 attempts a minute per address)
  A->>DB: a TOTP code (not while locked): this or a neighbouring step,<br/>newer than the last one used, or a recovery code: marked used<br/>(also while locked)
  break wrong (or locked)
    A->>DB: counted, signin.failed in the audit log, 5 in a row:<br/>locked 15 min, doubling to 24 h, signin.locked
    W-->>B: 401 (403 locked), the code page again
  end
  A->>DB: the session at the password step deleted,<br/>a full one under a new token, the account's failures reset,<br/>signin in the audit log (with the second factor)
  W-->>B: new cookie, 303 /
```

A locked account still gets the password step: a recovery code or a passkey still works there, and the owner (or
`wmanager-server unlock <e-mail>`) ends the lockout (`account.unlock`).

## Passkeys

A passkey of the panel (a security key, Windows Hello, a phone; WebAuthn under the panel's own host name,
`WMANAGER_PUBLIC_URL`) has four uses. Keys that sign what computers act on are another thing: they live in
`wmanager-sign`, under a relying party id no web page can claim ([wmanager-sign](sign.md)).

| Use | When | The user's verification |
|---|---|---|
| **The second factor at sign-in**, instead of the TOTP code | at the password step, also while the account is locked; one the server doesn't accept counts as a wrong code (unless locked already) | preferred |
| **Added** on the page "Account" | in a fresh session only (10 minutes) | preferred |
| **Checked in an SSO session** before a guarded change | valid for 5 minutes, and only a passkey the company vouched for | required |
| **Alone**, an employee's account of a passkey alone (v1.5, part 44d-2) | made at an invitation's page; signs in with no e-mail typed; only such an account (a member's passkey is its second factor, after the password) | required, and resident (found by the browser) |

### The second factor with a passkey

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  participant B as Browser
  participant W as web
  participant A as auth
  participant DB as PostgreSQL
  Note over B,W: a session at the password step (a password, or SSO without the provider's second factor)
  B->>W: POST /signin/passkey/begin
  W->>A: BeginPasskeySignIn
  A->>DB: the account's passkeys, a challenge kept with the session<br/>(5 minutes, answered once)
  W-->>B: options for navigator.credentials.get
  B->>P: touch the key, PIN or biometrics
  B->>W: POST /signin/passkey/finish (the assertion)
  W->>A: FinishPasskeySignIn
  A->>A: challenge, origin, signature, the counter not gone back
  break refused
    A->>DB: counted as a wrong code, signin.failed (not while locked)
    W-->>B: an error, the code page again
  end
  A->>DB: a full session under a new token, signin with second_factor passkey
  W-->>B: new cookie
```

### Adding a passkey

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  participant B as Browser
  participant W as web
  participant A as auth
  participant DB as PostgreSQL
  B->>W: POST /account/passkey/begin (full session, CSRF)
  W->>A: BeginPasskeyRegistration
  A->>DB: freshSession: full, the second factor within 10 minutes<br/>(SSO: the provider's auth_time within 10 minutes)
  break stale
    W-->>B: "sign in again"
  end
  W-->>B: options for navigator.credentials.create
  B->>P: create the passkey
  B->>W: POST /account/passkey/finish (name, attestation)
  W->>A: FinishPasskeyRegistration (fresh again)
  A->>DB: the passkey with a code of 8 hexadecimal digits drawn at random<br/>(what a company vouches for, for an account from SSO),<br/>passkey.add in the audit log (with synced or not)
  opt an account a company keeps for a provider that is down
    A->>DB: sso.breakglass.passkey, e-mailed to the company's administrators
  end
```

### A passkey checked in an SSO session

A provider taken over signs anyone in. In a session from SSO, what would outlast that (once it is fixed) or show a
secret wants a passkey of the panel checked in that very session within the last 5 minutes, one the company vouched
for: enrollment tokens and installers, the company's Loki, receivers, API tokens, alert webhooks, the alerts' e-mail
addresses when they change (one added or taken away, compared with those kept; the alerts' other settings need none),
the monthly compliance report turned on (its other settings, and turning it off, need none; decided 2026-12-29), the
SSO connection and its domains, SSO required, a person's rights, vouching for another's passkey or withdrawing it,
ending a member's sessions, BitLocker recovery keys, diagnostics bundles; and removing one's own passkey that a company
vouched for. A session with a password and the panel's second factor needs none.

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  participant B as Browser
  participant W as web
  participant A as auth
  participant DB as PostgreSQL
  B->>W: a guarded page or form (full SSO session)
  W->>A: PasskeyChecked(session, company)
  A->>DB: passkey_at within 5 minutes, and that passkey vouched<br/>for by this company, or by the server's owner (in every company)
  alt checked
    W-->>B: the page, or the change done
  else not checked
    W-->>B: 403, the page "Check your passkey" (and back to where it was)
    B->>W: POST /account/passkey/check/begin
    W->>A: BeginPasskeyCheck (the user's verification required)
    W-->>B: options for navigator.credentials.get
    B->>P: touch the key, PIN or biometrics
    B->>W: POST /account/passkey/check/finish
    W->>A: FinishPasskeyCheck
    A->>DB: the session's passkey_at and passkey_id
    W-->>B: back to the page (a form is sent again by the person)
  end
```

**Vouching.** A passkey of an account from SSO counts in a company only once that company vouched for it. The person
shows its code (the account page shows the code of the passkey checked in that session only), an administrator of the
company (their own passkey checked, when signed in through SSO) or the server's owner compares it on the person's
screen, side by side or on a call, and types it ("Passkeys to vouch for"; `passkey.vouch`, `passkey.withdraw`). The
passkeys of the owner's own team are the owner's to vouch for; the owner's vouching counts in every company.

### An employee's passkey alone

An employee invited to see their own statistics ([Statistics of the computers' use](server.md#statistics-of-the-computers-use)),
whose e-mail has no account here, in a company with no SSO connection of its own, makes their account at the
invitation's page (part 44d-2, decided 2026-12-31): its passkey made there is all it signs in with, no password and
no TOTP. The passkey is resident (the browser finds it with no e-mail typed) and verifies the person (a PIN, a
fingerprint, the phone's lock); a security key answering with the touch alone is refused. Such an account:

- signs in at the sign-in page's "Sign in with a passkey", the passkey alone; the two requests count against the
  address as a password's and code's do (20 a minute), and the ceremony is a cookie's, 5 minutes, answered once;
- is never a member of a company, nor the owner, nor an SSO account: the owner's form leaves it out, the database
  refuses its membership, its password, its TOTP and a provider's sign-in or a link taking it; no setup link, no
  `wmanager-sign` code;
- adds a second passkey on its page in a fresh session (10 minutes), resident and verifying too, and never removes its
  only one; a passkey lost, a new invitation of a company it is bound in makes another at its page in place of all its
  passkeys (`passkey.replace`), ending its sessions and removing its bindings to other employees (of other companies
  too, each company's log saying `employee.unbind`): whoever holds the link sees no other company's statistics of the
  person's. Another company's invitation replaces nothing (decided 2027-01-01: an administrator shown its link
  unbinds no one): its page says to sign in with the passkey and accept, or to ask a company already showing the
  statistics for a new invitation;
- left with no binding (the employee left or removed, their company deleted, or the employee bound to another
  account), is removed by the server within the hour, with `account.remove` in the server's log (its retention's
  hourly run: each account locked, then judged, so a binding made meanwhile keeps it);
- is removed by the owner of the server at any time ("Remove the employee's account" on the owner's page, its e-mail
  typed; decided 2027-01-01: an e-mail a company's administrator took for one, with a link shown and none sent, is
  freed for an account of its own): its bindings go, each company's log saying `employee.unbind`, the server's
  `account.remove`;
- bound in no company and invited again before the server removes it, is taken for none: the invitation's page makes
  a new account, the old one removed when its passkey is begun (`account.remove`), or the person signs in with its
  passkey and accepts.

The invitation's page says which passkey it makes, and its request says so too: a page shown for a new account once
the e-mail has one (another company's invitation used first), or shown for the e-mail's account once that account is
gone, is refused, and opened again it says what its passkey does; a passkey never replaces an account's unwarned.

A member's passkey offered alone is refused with "sign in with your password first".

```mermaid
sequenceDiagram
  autonumber
  actor P as Employee
  participant B as Browser
  participant W as web
  participant R as records
  participant A as auth
  participant DB as PostgreSQL
  B->>W: GET /invite/{token} (signed out)
  W->>DB: the invitation good, the e-mail's account: none, or one of a passkey alone bound in the company (or in none),<br/>the company with no SSO of its own
  W-->>B: "Make the passkey" (or "a new passkey", replacing)
  B->>W: POST /invite/{token}/passkey/begin?for=new (or replace)
  W->>R: BeginPasskeyInvitation
  R->>DB: the employee then the invitation locked, the e-mail's account still the page's and bound there<br/>(else refused: open it again), the ceremony kept with it (5 minutes, the account's id: a new one's or its, and which)
  W-->>B: options: resident, the person verified
  B->>P: make the passkey, PIN or biometrics
  B->>W: POST /invite/{token}/passkey/finish?name= (attestation)
  W->>R: TakePasskeyInvitation
  R->>DB: one transaction: the ceremony used up, the e-mail's account still its, checked (refused: committed, answered once)
  alt no account of the e-mail
    R->>DB: the account, passkey_only (account.create), its passkey (passkey.add)
  else an account of a passkey alone
    R->>DB: its passkeys, sessions and wmanager-sign codes go, the new passkey (passkey.replace),<br/>its other bindings go (employee.unbind in their companies)
  end
  R->>DB: bound (employee.bind, passkey new or replaced), the invitation gone, a full session (signin)
  W-->>B: cookie, their own page
  Note over B,W: later, signed out
  B->>W: POST /signin/passkey-alone/begin
  W->>A: BeginPasskeyAlone (counted against the address)
  A->>DB: the ceremony, under a cookie's token
  W-->>B: options: no passkeys listed, the person verified
  B->>P: choose the passkey, PIN or biometrics
  B->>W: POST /signin/passkey-alone/finish (assertion with the account's id)
  W->>A: FinishPasskeyAlone
  A->>DB: the ceremony used up, the account: of a passkey alone, not disabled, challenge, origin, signature, counter
  break a member's passkey, or refused
    W-->>B: "sign in with your password first", or "try again"
  end
  A->>DB: a full session (signin, second_factor passkey)
  W-->>B: cookie, the home page
```

## SSO

A company's administrators (or the server's owner, for their own team) set an OIDC connection: the provider's issuer,
its client, the claim of the groups, what proves the provider's second factor (`amr` or `acr` values), the groups'
mapping to roles, and the e-mail domains it signs in (each approved by the owner). Or a SAML connection: the
provider's metadata, the attributes of the groups and of the e-mail (or the NameID), and the `AuthnContextClassRef`
values that prove its second factor. The details are in [wmanager-server](server.md#sso-for-the-panel).

### The sign-in

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  participant B as Browser
  participant W as web
  participant S as sso
  participant A as auth
  participant DB as PostgreSQL
  participant IdP as OIDC provider
  P->>B: e-mail, no password
  B->>W: POST /signin (or GET /signin/sso/<connection>)
  W->>A: Allow (20 a minute per address)
  W->>S: Start
  S->>DB: the connection whose approved domain the e-mail is in
  S->>IdP: discovery (/.well-known/openid-configuration)
  S->>DB: sso_flows: state's hash, nonce, PKCE verifier, fresh or not, 10 minutes
  W-->>B: cookie __Host-wmanager-sso = state (SameSite=Lax),<br/>a page of the panel's own that goes on
  B->>IdP: authorization request (code, PKCE S256, nonce, login_hint,<br/>prompt=login and max_age=0 when fresh)
  IdP->>P: the provider's sign-in and its second factor (or its session)
  IdP-->>B: 302 /signin/sso/callback?code&state
  B->>W: GET /signin/sso/callback (the cookie with it)
  W->>W: the cookie's state is the address's state, else refused,<br/>the cookie removed either way
  break the provider answered with an error
    W->>S: Cancel (the flow deleted)
    W-->>B: 403 the sign-in page
  end
  W->>A: Allow (20 a minute per address)
  W->>S: Finish
  S->>DB: DELETE the flow by the state's hash (once, expired: refused)
  S->>IdP: the code exchanged with the verifier (15 s, answers read to 1 MB)
  S->>S: ID token: signature (the provider's keys), issuer, audience, time, nonce
  S->>S: auth_time (none: the time not known, never fresh,<br/>ahead of the panel's clock: now, when fresh: there,<br/>not before the start, a minute's skew)
  S->>S: e-mail valid, ASCII only where it folds into ASCII,<br/>not marked unverified, the groups' claim there (no overage)
  S->>DB: the connection locked, its issuer unchanged
  S->>S: proven = an amr or the acr among the connection's values
  S->>DB: the e-mail's domain approved for this connection
  S->>DB: the account (see the activity below), its roles set again,<br/>sso.signin in the audit logs
  break refused (each in the server's log)
    W-->>B: the sign-in page, why
  end
  S-->>W: account, connection, auth_time, proven
  W->>A: SignInSSO
  alt proven
    A->>DB: a full session (12 hours at most), second factor "the provider"
    W-->>B: cookie, a page of the panel's own that goes to /
  else not proven
    A->>DB: a session at the password step with the connection and auth_time
    W-->>B: cookie, a page that goes to /signin/code (or /signin/totp)
    Note over B,A: the panel's second factor, as with a password:<br/>a TOTP code (set up at the first sign-in), a recovery code or a passkey
  end
```

The panel's session cookie is SameSite=Strict, so it wouldn't come back with the provider's redirect: the sign-in
under way is the server's, bound to the browser by its own Lax cookie, and the new session's cookie is set on a page
of the panel's own, which then goes on (a redirect from the provider's site would leave the Strict cookie out of the
next request). The panel's CSP (`form-action 'self'`) refuses a form's redirect to another site, so the way to the
provider is a page that goes there too.

### The sign-in through SAML

The same, but the provider's answer comes back as a form posted from its own site:

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  participant B as Browser
  participant W as web
  participant S as sso
  participant DB as PostgreSQL
  participant IdP as SAML provider
  P->>B: e-mail, no password
  B->>W: POST /signin (or GET /signin/sso/<connection>)
  W->>S: Start
  S->>DB: the connection, its metadata kept, its key
  S->>S: AuthnRequest: its ID, the NameID's format unspecified,<br/>ForceAuthn when fresh, signed (RSA-SHA256, the connection's key)
  S->>DB: sso_flows: state's hash, the request's ID, fresh or not, 10 minutes
  W-->>B: cookie __Host-wmanager-saml = state (SameSite=None),<br/>a page of the panel's own that goes on
  B->>IdP: GET the single sign-on service (HTTP-Redirect: SAMLRequest, RelayState = state, the signature)
  IdP->>P: the provider's sign-in and its second factor (or its session)
  IdP-->>B: a form that posts itself
  B->>W: POST /signin/saml/acs: SAMLResponse, RelayState (from the provider's site: the cookie comes, being SameSite=None)
  W->>W: the cross-origin protection passed by, no CSRF token,<br/>the cookie's state is the RelayState, else refused, the cookie removed
  W->>S: FinishSAML
  S->>DB: DELETE the flow by the state's hash (once, expired: refused)
  S->>S: the response (crewjam/saml): signed by the metadata's certificates (not SHA-1),<br/>the assertion decrypted with the connection's key (CBC only in a signed response),<br/>InResponseTo the flow's request, for the panel (audience, destination, recipient), in its time
  S->>DB: sso_saml_assertions: its ID, once
  S->>S: the NameID not transient, AuthnInstant (when fresh: not before the start, a minute's skew),<br/>the e-mail (the attribute, or the NameID), the groups (every value of the attribute)
  S->>S: proven = the AuthnContextClassRef among the connection's values
  S->>DB: as OIDC's: the account by the connection, the issuer (the entity ID)<br/>and the NameID, its roles, sso.signin in the audit logs
  W-->>B: the session's cookie, a page of the panel's own that goes on
```

A cross-site POST carries only a SameSite=None cookie, so a SAML sign-in under way has one of its own, holding no more
than the state: a response is taken only for the request of the browser's own sign-in under way, and only once.

### The account of a sign-in

```mermaid
flowchart TD
  start(["The provider's answer checked"]) --> ident{"An account of this connection,<br/>issuer and subject?"}
  ident -- "yes, in a link flow" --> taken["Refused: the provider's account<br/>is another account's (ErrLinkTaken)"]
  ident -- "yes" --> dis1{"Disabled?"}
  dis1 -- "yes" --> refdis["Refused, unchanged<br/>(ErrDisabled)"]
  dis1 -- "no" --> roles
  ident -- "no" --> flow{"A link flow?"}
  flow -- "yes" --> same{"The e-mail's account<br/>the one linking?"}
  same -- "no (none, or another)" --> wrongmail["Refused: another e-mail<br/>(ErrLinkEmail)"]
  same -- "yes" --> linkable
  flow -- "no" --> email{"An account of the e-mail?"}
  email -- "no" --> role{"Does the mapping give it a role,<br/>or is it an invitation's sign-in?"}
  role -- "no" --> norole["Refused (ErrNoRole)"]
  role -- "yes" --> made["Made: an account of SSO's,<br/>no password"]
  email -- "yes" --> consent{"The owner's consent: this connection,<br/>the same issuer, not expired, its giver<br/>still the owner, the account of the<br/>panel's own and not disabled?"}
  consent -- "yes" --> linkable{"Linkable still? Not the owner, nor SSO's,<br/>disabled or kept for a provider that is<br/>down, and to a company's connection<br/>a member of no other company"}
  linkable -- "no" --> notlinkable["Refused, nothing changed<br/>(ErrLinkAccount, ErrLinkOther)"]
  linkable -- "yes" --> link["Linked: password, TOTP, recovery codes,<br/>setup links, sessions, wmanager-sign<br/>codes and tokens removed, passkeys<br/>and memberships kept, the identity kept"]
  consent -- "no" --> ssoacc{"An account of SSO's of this<br/>connection or of one removed?"}
  ssoacc -- "no" --> exists["Refused: an account of the e-mail<br/>(ErrAccountExists, sso.refused)"]
  ssoacc -- "yes" --> dis2{"Disabled?"}
  dis2 -- "yes" --> refdis
  dis2 -- "no" --> known{"Known by the provider under<br/>another subject (this issuer)?"}
  known -- "no" --> relinked["Linked again (its connection<br/>made again, or its issuer changed)"]
  known -- "yes" --> consent2{"The owner's consent to let<br/>another account take it?"}
  consent2 -- "no" --> another["Refused: another person of the e-mail<br/>(ErrAccountExists, sso.refused)"]
  consent2 -- "yes" --> takenby["Taken by this subject: the old one removed,<br/>sessions, wmanager-sign codes and tokens ended"]
  made --> identity["The identity kept:<br/>connection, issuer, subject"]
  relinked --> identity
  takenby --> identity
  identity --> roles["Roles set again in the companies the connection<br/>covers and those it gave roles in before"]
  link --> roles
  roles --> left{"Any membership left, an employee bound<br/>to the account, or an invitation's sign-in?"}
  left -- "yes" --> session(["A session (SignInSSO)"])
  left -- "no, a link" --> rollback["Refused, nothing changed"]
  left -- "no" --> removed["The account of SSO's removed,<br/>the sign-in refused"]
```

A provider claiming an e-mail takes no account over: an account is found by its connection, the provider's issuer and
subject. The e-mail finds one in two cases only: an account of the panel's own being linked (by itself, or with the
owner's consent), and an account of SSO's whose connection is this one with another issuer, or was removed and made
again; either way the owner approved the e-mail's domain for the connection again. Another subject of the same
provider with an account of SSO's e-mail (an address given to someone else, or edited at a provider that lets its
people edit it) is refused while the provider knows the account by its own subject; the owner's consent lets it take
the account (the person's account at the provider made again). Each refusal worth a company's
notice is in the audit log (`sso.refused`: another account's e-mail or provider's account, a link refused, a disabled
account).

### An employee's account of SSO's

An employee invited to see their own statistics (v1.5, part 44d), whose e-mail has no account here, in a company
with an SSO connection of its own, gets their account through it (part 44d-3, decided 2027-01-01: in such a company
only so). The invitation's page, signed out, starts a sign-in through the company's own connection (its "Sign in
with"), the flow keeping the invitation's employee; its end, the invitation still good (of this connection's company,
not taken, not past its time, the employee on the list and not left, the company not closed) and the provider's
e-mail the invitation's, makes the account of SSO's though the provider's groups give it no role. Signed in (the
provider's second factor, or the panel's own next, as any sign-in through SSO), the home page leads back to the
invitation, accepted as any is. The account is kept with no membership while an employee is bound to it; left with no
binding, its next sign-in removes it, as an account of SSO's left with no role is. A sign-in through the company's
own connection not started at the page counts as the invitation's too while a good invitation of the provider's
e-mail waits there: the account made, not accepted yet (its TOTP not set up, its session gone, another device), signs
in again to accept it. A company requiring SSO opens to it through its connection, as to a member. An e-mail outside
the connection's approved domains signs in at no provider: the page says the administrator corrects the e-mail on
the list or has its domain approved, and no passkey alone is offered. Refused at the end: another e-mail
(`ErrInvitationEmail`, in the server's log), the invitation gone (`ErrInvitation`; the employee and the invitation
locked while it is checked and the account made); nothing made.

A company's log is every member's and names its employees by id alone, a leaver's and a replaced account's too. So
an entry in it about an account that is no member of the company (an employee's, an invitation's, a leaver's, a
passkey alone's, a member of another company) leaves out its e-mail and subject and says `non_member`: `sso.signin`,
unless the sign-in gives or takes a role there, and `sso.refused` for any account it names (one disabled, another
subject, a passkey alone's, a link taken). The server's log has them. A role this sign-in gives or takes in the
company keeps v1.3's entry with the e-mail.

A company requiring SSO opens to an employee's account only through a connection covering it: no passkey alone is
made for its employees (the page says to ask the administrator), and an invitation is taken only by a sign-in that,
the account bound, opens the company; another (a password's, a passkey alone's) is refused and nothing changes.

```mermaid
sequenceDiagram
  autonumber
  actor P as Employee
  participant B as Browser
  participant W as web
  participant S as sso
  participant I as Company's provider
  participant DB as PostgreSQL
  B->>W: GET /invite/{token} (signed out)
  W->>DB: the invitation good, no account of the e-mail,<br/>the company's own connection signing its domain in
  W-->>B: "Sign in with" the connection (the invitation's cookie, 1 hour)
  B->>W: POST /invite/{token}/sso
  W->>S: StartInvitation (the company's own connection, the e-mail's domain approved)
  S->>DB: the flow, its employee kept (sso_flows.invitation)
  W-->>B: on to the provider (login_hint the e-mail)
  B->>I: sign in
  P->>I: their company account
  I-->>B: back to the callback
  B->>W: GET /signin/sso/callback
  W->>S: Finish
  S->>DB: the invitation still good, the provider's e-mail its,<br/>the account of SSO's made with no role (sso.signin naming the employee)
  W-->>B: a session (the provider's second factor, or the panel's own next)
  B->>W: GET / then the invitation, accepted (employee.bind)
  W-->>B: their own page
```

### What a session opens: SSO required

A company's administrators may require SSO. Its members then open it, in the panel and in `wmanager-sign` (a token
opens it as the session its code came from), only after a sign-in through a connection that covers it; so does an
account an employee of it is bound to, for their own statistics (v1.5, part 44d), and a closed company opens to
neither:

```mermaid
flowchart TD
  req(["A page of company C"]) --> required{"Does C require SSO?"}
  required -- "no" --> open["Opens (the page's own rights apply)"]
  required -- "yes" --> owner{"The server's owner?"}
  owner -- "yes" --> open
  owner -- "no" --> member{"A member of C, or an employee<br/>of C bound to the account?"}
  member -- "no" --> open
  member -- "yes" --> conn{"Signed in through a connection<br/>covering C (C's own, or the owner's<br/>whose rules name C)?"}
  conn -- "yes" --> open
  conn -- "no" --> bg{"A password and a passkey as the second<br/>factor, and one of C's two accounts<br/>for a provider that is down?"}
  bg -- "yes" --> bgopen["Opens, its first opening in the session<br/>in C's audit log (sso.breakglass.open)<br/>and e-mailed to C's administrators"]
  bg -- "no" --> how["A page saying how to sign in"]
```

### Linking an account of the panel's own to SSO

An account with a password and a second factor, of an e-mail in a domain approved for a connection, is linked to it
and from then on signs in only through the provider. Either the account itself links it, or the server's owner allows
it for the account's next sign-in through that connection (7 days).

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  actor O as Owner
  participant B as Browser
  participant W as web
  participant S as sso
  participant A as auth
  participant DB as PostgreSQL
  participant IdP as OIDC provider
  alt the account links itself
    B->>W: POST /account/sso/link (full session, CSRF)
    W->>A: Fresh (the second factor within 10 minutes, else 403 on the account page)
    W->>S: StartLink
    S->>DB: linkable (not the owner, not SSO's, not disabled,<br/>not kept for a provider that is down), the connection of its domain
    S->>DB: sso_flows with link_account, fresh
    W-->>B: cookie, a page that goes to the provider
    B->>IdP: prompt=login, max_age=0
  else the owner allows it
    O->>W: POST /admin/sso/link-allow (account)
    W->>S: Allow
    S->>DB: sso_link_consents: connection, issuer, 7 days,<br/>sso.link.allow in the audit log
    P->>B: signs in with the e-mail, no password
    B->>IdP: an ordinary SSO sign-in
  else the owner allows them at once (20c)
    O->>W: POST /admin/sso/link-allow-all (domain or company)
    W->>S: AllowAll
    S->>DB: the domain's accounts, or the company's members, linkable now:<br/>each its sso_link_consents and sso.link.allow (at_once)
    P->>B: signs in with the e-mail, no password
    B->>IdP: an ordinary SSO sign-in
  end
  IdP-->>B: 302 /signin/sso/callback
  B->>W: GET /signin/sso/callback
  W->>S: Finish
  S->>S: a link flow: auth_time fresh, the e-mail the account's,<br/>the provider's subject no other account's
  S->>S: a consent: the same issuer, not expired,<br/>given by the owner still
  S->>DB: the SSO coverage's lock, linkable again,<br/>sso=true, password, TOTP, recovery codes, setup links,<br/>sessions, wmanager-sign codes and tokens removed,<br/>the identity kept
  S->>DB: roles set again (no membership left: refused, nothing changed),<br/>sso.link and sso.signin in the audit logs
  W->>A: SignInSSO
  W-->>B: a new session from SSO
  opt the provider proved no second factor
    Note over B,A: the TOTP secret went with the link:<br/>a new one set up at /signin/totp (or a passkey at /signin/code)
  end
```

The server's owner is never linked (a password and a second factor always open the server), nor an account a company
keeps for a provider that is down, nor a disabled one; nor, to a company's connection, a member of another company.

## wmanager-sign connects

`wmanager-sign` signs what computers act on with its own FIDO2 key ([wmanager-sign](sign.md)); to fetch drafts and
send statements it needs a token of the sign API, which it gets with a code from the panel.

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  participant B as Browser
  participant W as web
  participant A as auth
  participant DB as PostgreSQL
  participant WS as wmanager-sign
  participant API as sign API
  B->>W: POST /account/sign-code (full session, CSRF)
  W->>A: CreateSignCode
  A->>DB: freshSession (10 minutes, SSO: the provider's auth_time)
  break stale
    W-->>B: sign in again (SSO: the link with fresh=1)
  end
  A->>DB: a code of 10 characters (about 50 bits), its hash, 5 minutes,<br/>the account's earlier code replaced, with the session's<br/>connection and second factor
  W-->>B: the code, shown once
  P->>WS: types the code
  WS->>API: POST /api/sign/v1/login {code}
  API->>A: ExchangeSignCode
  A->>A: per address, and 1000 wrong codes a minute for the whole server
  A->>DB: DELETE the code (once, not expired, account not disabled)
  A->>DB: a token's hash, 12 hours, with the code's connection and second factor,<br/>sign.connected in the audit log
  API-->>WS: token
  WS->>API: Authorization: Bearer token (SSO required opens as the session the code came from)
```

"Disconnect wmanager-sign everywhere" on the page "Account" ends every token of the account and a code still waiting
(`sign.revoked`).

## Ending sessions

| What ends | When |
|---|---|
| This session | "Sign out"; 8 hours unused; 7 days (12 hours from SSO); 10 minutes at the password step |
| All the account's sessions, `wmanager-sign` codes and tokens | "End all my sessions"; an administrator of its company or the server's owner ends them (`account.sessions.end`, the administrator's passkey checked when signed in through SSO); the account linked to SSO |
| A disabled account's sessions | at once: every lookup checks the account (`accounts.disabled`: nothing in the panel sets it yet) |
| An account with everything of it (sessions, passkeys, `wmanager-sign` codes and tokens) | its last company deleted, 168 hours after its closing, when it is in no other company and isn't the owner's; an SSO connection's account too ([Removing a company](server.md#removing-a-company)) |
| An employee's account of a passkey alone, with everything of it | within the hour of its last binding gone: the employee left or removed, or their company deleted; or by the owner at once ([An employee's passkey alone](#an-employees-passkey-alone)) |
| An account of a passkey alone's sessions and `wmanager-sign` codes | a new invitation's passkey replacing its passkeys |
| The sessions of an SSO connection's accounts | the connection removed, its issuer changed, or the e-mail's domain refused (with the accounts' `wmanager-sign` codes and tokens) |

## The audit log of signing in

| Action | Written |
|---|---|
| `signin` | a full session made, with its second factor (`totp`, `passkey`, `recovery code`, `recovery code while locked`, `the provider`) |
| `signin.failed`, `signin.locked` | a wrong second-factor code (also a passkey refused, or a wrong first code while setting TOTP up); the lockout it started |
| `account.create`, `account.invite` | the owner made on the command line (or an employee's account of a passkey alone, made at an invitation: `passkey_only`); an account invited |
| `account.setup`, `account.newlink`, `account.unlock` | a setup link used; a new one made; a lockout ended |
| `totp.set` | the TOTP secret kept |
| `passkey.add`, `passkey.remove` | a passkey added or removed (`alone`: an employee's of a passkey alone, made at an invitation) |
| `passkey.replace` | an employee's account of a passkey alone: a new invitation's passkey in place of its passkeys (how many went) |
| `account.remove` | an employee's account of a passkey alone removed: left with no binding, by the server (`system`), or by the owner |
| `passkey.vouch`, `passkey.withdraw` | a company vouched for a passkey, or withdrew it |
| `sso.signin` | a sign-in through SSO: connection, subject, e-mail, roles given and taken, made, linked again or removed, proven; an invitation's, its employee (the server's log); a non-member's entry in the company's log without its e-mail and subject (`non_member`, as in `sso.refused`) |
| `sso.refused` | an SSO sign-in refused worth the company's notice (an e-mail of another account, another subject of an account's e-mail, a link refused, disabled) |
| `sso.link`, `sso.link.allow`, `sso.link.withdraw` | an account linked; the owner's consent (`at_once`: given at once for a domain or a company); its withdrawal |
| `sso.breakglass.open`, `sso.breakglass.passkey` | an account kept for a provider that is down opened its company, or added a passkey (e-mailed) |
| `account.sessions.end` | an account's sessions ended |
| `sign.connected`, `sign.revoked` | a `wmanager-sign` code exchanged for a token; the account's tokens ended |

Wrong passwords are in the server's log (not the audit log): the address, the account when there is one, and why.
