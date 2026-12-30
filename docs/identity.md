# Design of wmanager's identity: a domain, SSO and smart cards

> **Status: decided and accepted (2026-12-24), for 2.1, after the 2.0 release ([D12](#the-decisions-to-take)).** Asked
> for on 2026-12-22, when the project's owner chose "a document after v1.4": what wmanager can do with a Windows domain
> and the identity of the employees. Its scope: a Samba AD domain controller, computers joined by a signed job, domain
> accounts made from the company's list of employees; Keycloak reading the domain for SSO to web applications with a
> second factor; smart card (PIV) sign-in to Windows through PKINIT, later; and v1.5's offline second factor covering
> local and domain accounts alike. Its trials ran on 2026-12-24 (44 to 52, [Trials](trials.md)), and the owner then
> answered [D1 to D12](#the-decisions-to-take), several of them against the draft's proposals (D2 to D7): this text
> follows the answers, and says what they cost ([What a hacked server can
> do](#what-a-hacked-server-can-do-with-these-parts)). The rule of v1 stays: everything a computer, or the DC's own part
> of wmanager, acts on is signed in `wmanager-sign`. New is a second root of trust: a domain controller can make every
> computer joined to it run anything, and it runs on the server's host (D2), so for a company with a domain that host is
> worth as much as the administrators' signing keys.

One fact told on 2026-12-22 needs a correction: Samba 4.24 (March 2026) did add sign-ins of Windows Hello for Business
by key trust. What still holds is that Windows enrolls such a key only through Entra ID or AD FS (a role of Windows
Server), which Samba doesn't replace ([What a domain gives, and what it
doesn't](#what-a-domain-gives-and-what-it-doesnt)).

## What there is already

- **The employees** (v1.3, requirement 35, [Hardware records](server.md#hardware-records)): each company's list, with
  a name, an e-mail, a site and the Windows account the employee gets, its name of up to 20 ASCII letters, digits,
  `.`, `-` and `_`. That is the length a domain's logon name (`sAMAccountName`) takes too
  ([Microsoft](https://learn.microsoft.com/windows/win32/adschema/a-samaccountname)).
- **Local accounts only** (v1.3, requirement 31, [Employees' accounts](employees.md)): signed library jobs with values
  make an employee's local standard account (`employee-join`), adopt an older one (`employee-adopt`), disable it and
  copy its profile to a share (`employee-leave`) and remove it (`employee-remove`), or reset the computer (`reset`).
  An employee's account carries a mark, `wmanager:e:` and the employee's id. Decided then: accounts of Entra ID or
  Microsoft are left to the company; `employee-adopt` takes only a local account.
- **The first password is the employee's own**, typed at the computer: `employee-join` makes the account without a
  password, with a change asked at the first sign-in; Windows refuses an empty password of a local account over the
  network, so the console is the only way in, and the job lives 2 hours at most
  ([employee-join](employees.md#employee-join)).
- **Provisioning's administrator account** (`admin_account`, [Administrator
  account](provisioning.md#administrator-account)): a hidden local administrator, its password typed at the console
  and kept nowhere. Provisioning changes no domain account's password and warns of administrators through a domain
  group.
- **The inventory** ([The inventory](agent.md#the-inventory)) has `system.domain`, the domain's name when the computer
  is joined, the local accounts, the users' profiles and the last signed-in user.
- **SSO for the panel** (v1.3, requirement 20, [SSO](signin.md#sso)): each company's own OIDC or SAML provider, roles
  from its groups, its second factor proven by `amr`, `acr` or `AuthnContextClassRef`, a passkey of the panel checked
  for what would outlast a provider taken over. Keycloak and Authentik were tried in containers ([trial
  39](trials.md#trial-39-the-claims-of-keycloak-and-authentik-v13-before-20a), [trial
  40](trials.md#trial-40-saml-from-keycloak-and-authentik-v13-before-20b)): Keycloak names its factors in `amr` only
  once its flow is given references; Authentik's SAML ignores `ForceAuthn`, so OIDC is the way for it.
- **Signed jobs with values and secrets** ([Single jobs](architecture.md#single-jobs), [Secrets](state.md#secrets)): a
  value reaches a script only as an environment variable, checked against the script's rule; a secret's value is typed
  in `wmanager-sign`, its salted hash signed in the state, the value kept by the server, which can read it.
- **Keys a computer signs** ([WireGuard keys](agent.md#wireguard-keys)): each computer signs its tunnels' public keys
  with its own key, the server only passes them on, and `wmanager-sign` checks them against the computer's id in the
  state it verified. The same pattern would carry a key that others seal secrets to (below).
- **The self-hosting kit** (`examples/selfhosted`, [Running it](server.md#running-it)): one host on the internet with
  Caddy, the server, PostgreSQL, Loki and Grafana, serving many companies; `selfhosted.sh backup` dumps the database.
- **BitLocker** (v1.2, [27](v1.2.md#27-bitlocker-with-key-escrow)) keeps its recovery keys on the server for the
  administrators; a lost computer's lock ([30](v1.2.md#30-a-lost-computer)) needs no domain.
- **The VPN items** (v1.1, [39 and 40](v1.1.md#39-wi-fi-and-40-vpn-profiles)): `vpn-wireguard` runs the tunnel as
  WireGuard's own service from the computer's start, with DNS servers through it; `wifi` has WPA2/3 Enterprise with
  PEAP and the computer's or the user's sign-in.
- **The networks** (v1.4, [The common base](v1.4.md#the-common-base-the-companys-networks)): an office's networks
  signed in the state, so a computer knows it is in one.
- **Planned:** v1.5's second factor at Windows' sign-in that works without the internet (requirement 45 names local
  accounts; decided 2026-12-22: domain accounts too), and v2's [remote work](v2.md#43-remote-work), in the person's
  own Windows account that the state names.

## What a domain gives, and what it doesn't

A domain gives:

- **One account on every joined computer:** a password, a lock and a disable in one place; a sign-in at any of the
  company's joined computers.
- **Kerberos to the office's services:** shares, printers and applications that take Windows' sign-in, without a
  password typed again.
- **LDAP for devices:** a NAS joins or reads the domain; a RADIUS server for 802.1X Wi-Fi or a VPN checks sign-ins
  against it (FreeRADIUS through Samba's `ntlm_auth`,
  [Samba](https://wiki.samba.org/index.php/Authenticating_Freeradius_against_Active_Directory)).
- **Sign-ins without a domain controller:** Windows caches the last 10 sign-ins by default, and the cache doesn't
  expire ([Microsoft](https://support.microsoft.com/help/172931)).

It doesn't:

- **Join Windows Home:** "Windows Home editions cannot join a domain"
  ([Microsoft](https://techcommunity.microsoft.com/blog/askds/domain-join-and-basic-troubleshooting/4405860)).
- **Work away from the office without a way to the DCs:** a first sign-in on a computer, a password change and a new
  account need a domain controller, found by DNS (`_ldap._tcp.dc._msdcs.<domain>`) and reached on Kerberos, LDAP, SMB
  and RPC's ports (the same article).
- **Give SSO to web applications and SaaS:** they speak OIDC or SAML, so an identity provider stands in front of the
  domain (below).
- **Give Windows Hello for Business or FIDO2 sign-in to Windows on its own:** a FIDO2 key signs in only on computers
  joined to Entra ID or hybrid; "AD DS domain-joined (on-premises only devices)" isn't supported ([Microsoft][fido]).
  Windows Hello for Business registers its key with Entra ID, or on premises with AD FS
  ([Microsoft](https://learn.microsoft.com/windows/security/identity-protection/hello-for-business/deploy/)). Samba
  4.24 checks a key-trust sign-in whose public key an administrator put on the account with `samba-tool user keytrust`
  ([Samba 4.24](https://wiki.samba.org/index.php/Samba_4.24_Features_added/changed)), but has no AD FS to take
  Windows' own enrollment. Whether a key given by hand makes Windows offer the sign-in is not known, and not planned
  for a trial.
- **Cover what a password does outside the sign-in screen:** a Credential Provider's second factor (v1.5) guards
  sign-ins through Windows' sign-in and credential screens; a password typed for a share, `runas` or another network
  sign-in still works alone. Only a smart card with "smart card required" on the account takes the password away
  ([Smart cards](#smart-cards-piv-and-pkinit)).

The DC is the company's most valuable machine: whoever holds it holds every account and every joined computer. Here
it runs on the wmanager server's host, as the owner chose for one host to run (D2); so that host is kept as the DC
is, and the domain's backups leave it.

## The domain controllers

### Where they run, and how

Samba as an AD domain controller
([Samba](https://wiki.samba.org/index.php/Setting_up_Samba_as_an_Active_Directory_Domain_Controller)), on Linux,
version 4.24 or later: there `kdc default domain supported enctypes` defaults to AES at a domain functional level of
2008 or higher (CVE-2026-20833), with the password policy hints that Keycloak's writes need, and certificate mappings
checked as Microsoft's KB5014754 asks ([Samba
4.24](https://wiki.samba.org/index.php/Samba_4.24_Features_added/changed)). Debian 13 gives 4.25 in its backports
([Debian](https://tracker.debian.org/pkg/samba)), with the embedded Heimdal KDC that PKINIT and key trust need.

Decided ([D2](#the-decisions-to-take), and its follow-ups the same day):

- **Containers of the self-hosting kit, next to the server.** `examples/selfhosted` gains, for each company that wants a
  domain, one DC container (Samba, its WireGuard endpoint and wmanager's part on the DC, below), and one Keycloak for
  the kit, a realm per company (decided the same day). The host is on the internet and serves many companies, so whoever
  takes it takes the domain of each company with a DC there, and every computer joined to it.
- **One DC per company,** and its backups off the host (below): a second DC on the same host would guard against a
  broken container, not against the host lost. A restore at the same address brings the computers back after an `nltest
  /sc_reset` (trial 50). Patching the DC means a stop: meanwhile the computers sign in from their caches, and Keycloak's
  password checks fail.
- **The DC reached only through WireGuard, from every joined computer,** never from the internet: the `vpn-wireguard`
  item (v1.1) on each joined computer runs a tunnel to its company's DC container from Windows' start, before anyone
  signs in, in the office as away, with the DC as its DNS; trial 48 ran a join, a first sign-in and a password change
  through such a tunnel. Kerberos, LDAP, SMB, DNS and NTP stay inside the tunnel; only the tunnel's UDP port is open,
  one per company. The DC's WireGuard peers are its company's computers, their tunnel keys signed by each computer
  (v1.1's [WireGuard keys](agent.md#wireguard-keys)) and checked by wmanager's part on the DC against the state, and the
  office's devices that want the domain (a NAS, a RADIUS server), each added by an administrator with its public key
  signed in the state in `wmanager-sign` (decided the same day), so the server can't add a peer.
- **Each DC container on a network of its own,** away from the other companies' DCs and from the server's PostgreSQL;
  the server reaches none of them. The one Keycloak is on each of those networks, reaching each company's DC by LDAPS:
  it bridges them, which the owner accepted for one Keycloak to run (the same day; [What a hacked server can
  do](#what-a-hacked-server-can-do-with-these-parts)).
- **One domain per company**, its DNS name a subdomain of one the company owns (`ad.example.com`), its NetBIOS name
  short. The DC serves the domain's DNS to the computers through the tunnel.
- **Samba in a container** needs `CAP_SYS_ADMIN` for its NT ACLs in Linux's `security.` extended attributes; trial 44
  found that the least it takes: `SYS_ADMIN` only, not privileged, on a network of its own, not the host's
  ([Trials](trials.md#trial-44-a-domain-and-a-join-identity-i1); the trials' image is `tests/trials/identity/dc`).
  WireGuard in it adds `NET_ADMIN`.
- **Time:** Kerberos allows 5 minutes between clocks; the DC serves signed NTP to the computers (chrony with
  `ntp_signd`) ([Samba](https://wiki.samba.org/index.php/Time_Synchronisation)), as trial 44's did.
- **An old password lives on for an hour:** after a reset (trial 47; after a user's own change too, by Samba's
  documentation) Samba still takes the old one for its `old password allowed period`, up to 60 minutes by default: on an
  LDAP simple bind in trial 47, an identity provider's check of a password. The kit sets it to 0, so a first password
  replaced or a leaver's reset takes at once; a leaver's account is disabled all the same, which takes at once.
- **No Group Policy beyond Samba's defaults.** The computers keep taking their configuration from the signed state; a
  GPO's startup script runs as SYSTEM on every computer it applies to
  ([Microsoft](https://technet.microsoft.com/en-us/library/dn789196%28v=ws.11%29.aspx)), so a new GPO is something the
  inventory reports and an alert tells ([Joining a computer](#joining-a-computer)).
- **The domain's password policy:** the domain's account policy "becomes the default local account policy of any
  device that is a member of the domain"
  ([Microsoft](https://technet.microsoft.com/itpro/windows/keep-secure/account-policies)), over the minimum length
  `employee-join` sets on the computers (12 by default, 14 at most, [employee-join](employees.md#employee-join)). So
  the kit sets the domain's to the same (`samba-tool domain passwordsettings`), passwords that never expire as the
  hourly run keeps local ones; trial 44 saw the joined computer's local accounts keep their own policy.

```mermaid
flowchart LR
  subgraph kit["The wmanager server's host: the self-hosting kit"]
    server["wmanager-server"]
    kc["Keycloak<br/>a realm per company"]
    subgraph dcbox["Company A's DC container, a network of its own"]
      dc["Samba AD DC"]
      dcpart["wmanager's part on the DC<br/>signed statements only"]
      wg["WireGuard endpoint<br/>the company's computers as peers"]
    end
  end
  pcs["Company A's computers, joined<br/>in the office and away"]
  apps["Web applications,<br/>the panel"]
  offsite["The backups, encrypted,<br/>off the host"]
  pcs -- "poll, signed jobs (HTTPS)" --> server
  dcpart -- "poll, signed statements" --> server
  pcs -- "WireGuard from Windows' start" --> wg
  wg -- "Kerberos, LDAP, SMB, DNS, NTP" --> dc
  dcpart -- "samba-tool, local" --> dc
  kc -- "LDAPS, the kit's network" --> dc
  apps -- "OIDC or SAML" --> kc
  dc -- "daily backup, age" --> offsite
```

### The backups

- **Backups:** `samba-tool domain backup online` copies the domain from the running DC into one file that holds "all the
  sensitive/secret information for your entire domain"; a restore makes a new DC
  ([Samba](https://wiki.samba.org/index.php/Back_up_and_Restoring_a_Samba_AD_DC)), as trial 46 did. wmanager's part on
  the DC takes one every day, encrypts it on the host to the public keys of two of the company's administrators (`age`,
  whose private keys stay with them), and sends it off the host (where the company says: its own storage, an S3 bucket),
  so a copy anywhere opens nothing without them. A restore at the first DC's address took one `nltest /sc_reset` on a
  computer whose password changed once after the backup, Netlogon keeping the previous one
  ([Microsoft](https://techcommunity.microsoft.com/blog/askds/machine-account-password-process/396027)) ([trial
  50](trials.md#trial-50-a-computer-against-a-restored-dc-identity-i6); a restart alone not tried). What changed after
  the backup goes back to it: accounts made after it are gone, deleted ones come back, computers joined after it are
  joined again. A backup every day stays well inside a computer's 30 days between its password's changes.
- **Who holds what:**
  - the built-in `Administrator`'s password: two of the company's administrators, written down off any computer, for
    the setup and for a disaster;
  - `krbtgt` and every account's keys: the DC, and the backups encrypted to the administrators;
  - the join account's password: a secret of the state, which the server holds, and every joined computer's SYSTEM until
    its join's job ends, the account itself enabled only in a signed join's window ([Joining a
    computer](#joining-a-computer));
  - a new employee's first password, until they change it: the server, which shows it once to an administrator and
    deletes it then (a hacked one keeps a copy) ([The employees' accounts](#the-employees-accounts-in-the-domain));
  - Keycloak's two for each realm, all in the one Keycloak: its LDAP account, which only reads, and the keytab of its
    `HTTP/` service for Kerberos from joined computers
    ([Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html#_kerberos)). A keytab is the account's
    long-term key, so whoever holds it gets tickets as that account, a domain user like any other: the directory to
    read, and what is open to Domain Users. So both accounts are in no group but Domain Users, each with a "log on to"
    list: the keytab's account, which never signs in itself, naming no real computer (which limits its sign-ins, not its
    tickets: trial 45's `kinit` at the DC, with no client's name, wasn't held by a list); the LDAP account naming only
    the DC, as Samba since 4.15 checks that list on an LDAP simple bind too and refuses one from a workstation not on it
    ([samba-technical](https://lists.samba.org/archive/samba-technical/2022-May/137389.html)); trial 45 saw it: a bind
    over LDAPS refused (49, `data 531`) when the list lacks the DC's name, taken when it names it. The shares are given
    to the employees' groups, never to Domain Users, and the keytab's account has a long random password, AES only, as
    any domain user can get a ticket for its service and try that password offline;
  - the CA's key, if smart cards come: two administrators' security keys ([Smart cards](#smart-cards-piv-and-pkinit)).

## Joining a computer

Decided ([D3](#the-decisions-to-take) and [D4](#the-decisions-to-take)):

- **wmanager's part on the DC** (D3): a Linux build of the agent in the DC's container, enrolled in the state as a
  computer of a kind of its own (`dc`), with a key of its own, a file in the container (no TPM there). It polls the
  server as the agent does and acts only on statements signed in `wmanager-sign`: the library's `domain-…` jobs, run
  against `samba-tool` and the DC's own database, never one the server made up. That brings requirement 23 (computers
  with Linux) forward for this one kind. It also keeps the DC's WireGuard peers from the signed state, makes the daily
  backup, and checks the units (below). It runs as root in the container, as the DC does: whoever takes it holds the
  domain, as whoever takes the host.
- **The join account** (D4): `wm-join`, a domain user made at the setup, in no group but Domain Users, given only the
  creating and deleting of computers in `OU=Computers,OU=wmanager` (`samba-tool dsacl set`). Its password is a secret of
  the state, typed in `wmanager-sign` (its salted hash signed, [Secrets](state.md#secrets)), so the server reads it: and
  the agent keeps a job's secrets for SYSTEM with DPAPI ([Secrets](state.md#secrets)), so every computer it joined would
  too. So the account is enabled only in a join's window: `domain-join-window`, a statement to the DC's part signed in
  the same batch as the `domain-join` jobs, enables it with an expiry (`accountExpires`) 2 hours ahead, which the DC
  enforces (trial 45), and the DC's part disables it again when the window closes; and the agent drops a single job's
  kept secrets when that job ends or expires (a change to the agent: it keeps them now). `ms-DS-MachineAccountQuota` is
  set to 0 all the same; Samba doesn't implement that quota, so a plain user can't make a computer's account there at
  all ([bug 8868](https://bugzilla.samba.org/show_bug.cgi?id=8868)), not tried yet.
- **The join:** `domain-join`, a single job with the join secret, signed in the same batch as the computer's
  `vpn-wireguard` item for its company's DC if it hasn't got it. Once the tunnel is up, the job pins the DC: the DC's
  name, signed in the state, through the tunnel, its address the tunnel's; it reads the domain's SID there over LDAP as
  `wm-join` and compares it with the state's (a check that guards only because the DC is pinned to the tunnel's signed
  peer: a DC of someone else's holding the join password could give any SID), and only then runs `Add-Computer
  -DomainName <domain> -Server <the DC> -OUPath <OU=Computers,OU=wmanager,…> -Credential <wm-join>` and restarts.
  Windows makes the computer's password itself, so the join account never knows it, unlike an offline blob. The computer
  reaches the DC only through the tunnel, whose peer key is signed, so a server can't steer it to another DC; after the
  restart the computer account's own domain SID is checked again as a tripwire (by then a wrong domain's Domain Admins
  and GPOs would have acted, so the check before is the one that guards).
- **The creator's rights on what it creates.** A new object takes, besides what its unit passes down, its class's
  `defaultSecurityDescriptor`, and the computer class's gives the creator (CREATOR OWNER) all extended rights, Reset
  Password among them, and the write of the User-Account-Restrictions property set
  ([Microsoft](https://learn.microsoft.com/archive/blogs/laps/laps-and-permission-to-join-computer-to-domain)), which
  holds `msDS-AllowedToActOnBehalfOfOtherIdentity`; the creator is also the owner, who may rewrite its permissions
  ([Dirk-jan
  Mollema](https://dirkjanm.io/abusing-forgotten-permissions-on-precreated-computer-objects-in-active-directory/)).
  With those, the join account could later reset a joined computer's password, and whoever sets it can give that
  computer service tickets in anyone's name, an administrator's too. So:
  - the kit edits the computer class's `defaultSecurityDescriptor` in Samba's schema so CREATOR OWNER gets nothing
    (trial 45 took all 8 entries away and `djoin /provision` still worked; `Add-Computer`, which sets the password after
    making the account, is not tried with it, and may need the entries back: then CREATOR OWNER's entries come back,
    stripped at the DC part's next poll, never a Reset Password for `wm-join` over the whole unit, as the server holds
    its password);
  - whatever the schema, wmanager's part on the DC, at each of its polls, gives every object in wmanager's units to
    Domain Admins, takes off any explicit entry naming `wm-join`, empties any `msDS-AllowedToActOnBehalfOfOtherIdentity`
    or `msDS-KeyCredentialLink` there (trial 45: Samba refused that attribute's write to a creator, "can only be
    modified as system"), and alerts when it had to change anything;
  - an inherited entry for OWNER RIGHTS (`S-1-3-4`) on wmanager's units leaves the owner reading only
    ([Microsoft](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers));
  - the groups that make an administrator of the domain, and those that give roles in the panel, stay outside
    wmanager's units, and the built-in `Administrator` is marked "sensitive and cannot be delegated".
- **What changes on a joined computer:**
  - Domain Admins is in its local Administrators by default
    ([Microsoft](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups)): the
    security event of the local Administrators' change (Security 4732, v1.2, [Security
    events](agent.md#security-events)) comes once for the join (trial 44), which the panel names as expected after a
    `domain-join` run.
  - `admin_account` stays: a local administrator for when no DC answers.
  - The inventory adds the secure channel's state (`Test-ComputerSecureChannel`), the GPOs applied and the local
    Administrators' members; an alert of a new GPO or an administrator added, and of a computer in
    `OU=Computers,OU=wmanager` with no record in wmanager. At a start the secure channel came up 5 to 20 s after the
    tunnel (trial 48, two starts), and a laptop's Wi-Fi at home may come later still: a "broken" read is reported only
    when the next one is broken too.
  - Isolation (v1.0, [Isolating a computer](agent.md#isolating-a-computer)) keeps the DC out: an isolated computer
    signs in from its cache only.
  - Its computer account changes its own password every 30 days, and the domain doesn't expire it: a laptop away for
    months still joins in when it comes back
    ([Microsoft](https://techcommunity.microsoft.com/blog/askds/machine-account-password-process/396027)).
  - BitLocker's keys stay with wmanager (v1.2), not in the domain.
- **Leaving the domain:** `domain-unjoin`, signed, before a computer is removed or uninstalled (`uninstall`), and
  `domain-computer-remove` on the DC's part deleting its account.

```mermaid
sequenceDiagram
  actor A as Administrator
  participant W as wmanager-sign
  participant S as wmanager-server
  participant C as The computer
  participant DC as The company's DC container
  A->>S: panel: join OFFICE-07 to the domain
  W->>S: fetches the drafts
  W->>A: shows vpn-wireguard and domain-join with their values
  A->>W: touch and PIN
  W->>S: the signed batch
  C->>S: poll
  S-->>C: the tunnel's item, domain-join with the join secret
  C->>DC: WireGuard from Windows' start, the DC as DNS
  C->>DC: Add-Computer as wm-join, into OU=Computers
  DC-->>C: the computer's account, its password set by the computer
  C->>C: a restart, the domain's SID checked against the state
  DC->>DC: wmanager's part: the creator's entries taken off
  C->>S: the run's output, the inventory's domain
```

## The employees' accounts in the domain

Decided ([D5](#the-decisions-to-take), [D6](#the-decisions-to-take) and [D7](#the-decisions-to-take)):

- **Domain accounts for new employees and new computers only** (D7): an employee from before keeps their local account
  on their computer, as now, and gets a domain account with a computer given after the domain's start; their files are
  theirs to copy then (`employee-leave`'s copy to a share works for it). No profile is moved: trial 51 moved one by USMT
  (files and settings in place, saved passwords left behind), which wasn't taken. An existing computer may join; its
  local accounts stay as they are.
- **The library's jobs on wmanager's part on the DC,** with values as v1.3's: `domain-employee-join` (made or enabled in
  `OU=Employees,OU=wmanager`, its full name, the employee's id in `employeeID` as the mark these jobs alone write, the
  groups of the employee's site, its "log on to" list; its output the first password and the account's SID, the SID
  signed by the DC's part with its key over `DomainAccountDigest`: the employee's id, the account's name and its SID),
  `domain-employee-give` and `-take` (a computer added to or taken off the list), `domain-employee-leave` (disabled,
  the date in its description) and `domain-employee-remove` (deleted, only once disabled, as `employee-remove` takes
  only a disabled account). An account of that name without the mark is left alone and the job fails, as on the
  computers.
- **The first password** (D5): `domain-employee-join` sets a random one with "change at the next sign-in"; the DC's part
  sends it to the server apart from the job's output, so it is never in the run's stored output nor in Loki, and the
  panel shows it once to an administrator, who hands it to the employee; the server deletes it then. At the first
  sign-in Windows asks for the employee's own (trial 48 changed one so at the sign-in screen, through the tunnel). Its
  limits: the server, and whoever reads its database or its dump ([Running it](server.md#running-it)), knows it until it
  is shown, and a hacked one keeps a copy until the employee changes it; and anyone with it may change it first from a
  computer on the account's list that reaches the DC, the employee then unable to sign in, and telling. An LDAP bind
  with a password marked for a change is refused by Windows' AD (`data 773`), so Keycloak wouldn't sign anyone in with
  it: not tried on Samba, and if Samba takes such a bind, a hacked server signs in to SSO as the new employee.
- **Where an employee signs in** (D6): only on the computers given to them, the account's `userWorkstations` ("log on
  to") kept by the jobs from the computers' records: a computer given adds its name, taken back takes it off. Each
  list also names the DC, as Keycloak's check of the employee's password is a bind as the employee, refused from a
  workstation the list lacks (trial 45, and trial 47 for the bind account). Samba enforced the list on a network
  sign-in and on LDAP binds in trial 45; a console sign-in at a computer off the list is not tried. What it means for
  v1.5's second factor: [below](#v15s-offline-second-factor).
- **The computer's side:** nothing to make. `employee-leave` and `employee-remove` work on the domain account's
  profile as on a local one (signed out, copied to the share, removed); the account itself can't be disabled on a
  computer, so `employee-leave` denies it the sign-in there instead (below).
- **Leaving takes effect at once for new sign-ins at the DC,** with two limits: Kerberos tickets given before stay
  valid until they expire (hours), and a laptop away still has its cached sign-in, which needs no DC. wmanager closes
  the second itself: the agent reaches the server over the internet, so `employee-leave` on each computer with the
  leaver's profile also denies the leaver's account the sign-in there, at the console and through Remote Desktop
  ("Deny log on locally" and its Remote Desktop pair, which outweigh the allowing rights and need no DC,
  [Microsoft](https://technet.microsoft.com/itpro/windows/keep-secure/deny-log-on-locally)). A name can't be turned
  into a SID without a DC, and a domain profile carries no `wmanager:e:` mark, so the SID comes from the DC's part:
  `wmanager-sign` checks its `DomainAccountDigest` signature against the state's DC part before it signs
  `employee-leave` or `employee-remove` with that SID as a value, and the computer checks it again, with the SID's
  domain part against the state's domain SID, before it finds the profile by it in Windows' profile list. So a server
  that swapped the SID can't make the jobs copy, deny or remove another person's profile. A laptop that no longer polls
  is marked lost (v1.2, [A computer marked lost](agent.md#a-computer-marked-lost)), which needs no DC either.
- **Remote work** (v2): the state names a domain account (`DOMAIN\name`) as it names a local one.

```mermaid
sequenceDiagram
  actor A as Administrator
  participant S as wmanager-server
  participant D as wmanager's part on the DC
  participant DC as Samba DC
  participant C as The employee's computer
  actor E as Employee
  A->>S: Give a computer: jkowalski, OFFICE-07
  Note over A,S: signed together: domain-employee-join, the state
  S-->>D: domain-employee-join with its values
  D->>DC: the account in OU=Employees, its mark, groups,<br/>log on to OFFICE-07 and the DC, a random password to change
  D->>S: the first password, the SID signed by the DC's part
  A->>S: the panel shows the first password once
  S->>S: the password deleted
  A->>E: hands it over
  E->>C: signs in with it, through the tunnel
  C->>DC: Kerberos: the password must be changed
  E->>C: types a password of their own
  C->>DC: the new password
```

```mermaid
sequenceDiagram
  actor A as Administrator
  participant S as wmanager-server
  participant D as wmanager's part on the DC
  participant DC as Samba DC
  participant C as Each computer with their profile
  A->>S: Leaves: jkowalski, the date
  Note over A,S: signed together: domain-employee-leave<br/>and employee-leave on each computer
  S-->>D: domain-employee-leave
  D->>DC: disables the account
  Note over DC: new sign-ins refused at once,<br/>tickets given before last until they expire
  S-->>C: employee-leave, over the internet if away
  C->>C: denies the leaver's SID the sign-in there,<br/>the cached one too
  C->>C: signs the employee out,<br/>copies the profile to the share
  C->>S: the size copied, the files it couldn't
  Note over C: a laptop that no longer polls:<br/>marked lost
  A->>S: later: employee-remove and domain-employee-remove
```

## Kerberos and LDAP for the rest of the office

What the company connects to the domain is its own; wmanager's part is to document it in the kit, let the office's
devices reach the DC, and set the computers' side by signed items where Windows needs it:

- **The office's devices on the DC's WireGuard** (decided the same day as D2): a NAS that joins the domain, a RADIUS
  server, anything else the company wants on it, each a peer of the DC that an administrator adds with its public key
  signed in the state in `wmanager-sign`, and that holds its tunnel itself; the DC's part takes those keys, signed by an
  administrator in the state, beside the computers' own, which each computer signs.
- **Shares and printers** on a Samba member, a NAS that joins the domain, or a Windows server: Kerberos from the
  signed-in session. The `network-drive` sign-in item ([Network drives](groups.md#network-drives)) maps them without a
  login from secrets.
- **802.1X Wi-Fi:** the `wifi` item's PEAP with the user's or the computer's sign-in, which comes before the computer's
  tunnel, against a RADIUS server in the office that checks it with the domain through its own tunnel; EAP-TLS with
  computers' certificates once there is a CA ([Smart cards](#smart-cards-piv-and-pkinit)).
- **The company's VPN** with a RADIUS or LDAP check; WireGuard has none, its peers being signed keys.
- **The DC's LDAP only over TLS:** Samba allows simple binds only over TLS by default (`ldap server require strong auth
  = yes`, [smb.conf](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html)) and makes a self-signed
  certificate at its first start ([Samba](https://wiki.samba.org/index.php/Setup_LDAPS_on_a_DC)), which Keycloak took by
  the DC's name in trial 52, and which the company's CA's replaces when there is one.

## SSO for web applications: the identity provider

The panel already signs in through a company's provider (v1.3). Here the provider reads the domain and gives the
company's other web applications and SaaS one sign-in with a second factor. Decided ( [D8](#the-decisions-to-take) and
[D9](#the-decisions-to-take)):

- **Keycloak** (Apache-2.0), one for the kit, on the server's host behind its Caddy (D2, [Where they
  run](#where-they-run-and-how)): a realm per company, each federated to its company's DC over the kit's network.
  Whoever takes it signs anyone in to every company's applications behind it ([What a hacked server can
  do](#what-a-hacked-server-can-do-with-these-parts)). Several realms' Kerberos in one Keycloak, each with its domain's
  keytab, is not tried.
- **Its LDAP federation, read-only:** Keycloak never imports a password, "Password validation always occurs on the
  LDAP server", and in its read-only mode "Password updates are not supported"; its MSAD account mapper disables a
  user whose account the domain disabled
  ([Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html#_ldap)). Its LDAP account reads only. So
  the domain is the one place a password is set: at Windows (Ctrl+Alt+Del), or by `domain-employee-join` for a first
  one.
- **Its second factor:** TOTP and passkeys, Keycloak's passkeys supported since 26.4 ([Keycloak
  26.4](https://www.keycloak.org/2025/09/keycloak-2640-released)); the flow's executions given their references
  (`pwd`, `otp`, `hwk`) so `amr` names them, as the panel's connection needs (trial 39).
- **Kerberos from a joined computer:** the browser offers the session's ticket to Keycloak (SPNEGO) in place of the
  password; the second factor still asked only with a browser flow of the kit's own, Kerberos or the password first, the
  conditional OTP after it, as Keycloak's default flow lets Kerberos skip it ([trial
  52](trials.md#trial-52-kerberos-from-a-joined-computer-to-keycloak-identity-i4)); Keycloak needs its `HTTP/` service's
  keytab for it ([Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html#_kerberos)), a domain
  credential on the kit's host ([Who holds what](#the-backups)); the browsers' policy for Keycloak's address set by a
  signed item (Edge's `AuthServerAllowlist`: without it Edge asked no ticket).
- **The panel** signs in through the same Keycloak as any company's provider (v1.3), its roles from domain groups kept
  outside wmanager's units (changed by hand only), as wmanager's part on the DC can change the members of the groups in
  its units; signing stays in `wmanager-sign`.

Authentik is the other choice: MIT outside its enterprise directory
([license](https://github.com/goauthentik/authentik/blob/main/LICENSE)), PostgreSQL alone since 2025.10
([Authentik](https://docs.goauthentik.io/releases/2025.10/)), 2 CPU cores and 2 GB of memory
([Authentik](https://docs.goauthentik.io/install-config/install/docker-compose/)). It honours `prompt=login` (trial
39), which the panel's connection uses with `auth_time`, so its ignoring `max_age` decides nothing; it has a Kerberos
source with SPNEGO, in preview ([Authentik](https://docs.goauthentik.io/users-sources/sources/protocols/kerberos/)).
Its LDAP source checks a password by a bind as the user, and can keep a hash of it or write a change back
([Authentik](https://docs.goauthentik.io/users-sources/sources/protocols/ldap/)). Against it: its SAML ignores
`ForceAuthn` (trial 40). Keycloak's own guide sizes a node at 1250 MB with 10,000 sessions
([Keycloak](https://www.keycloak.org/high-availability/multi-cluster/concepts-memory-and-cpu-sizing)). Trials 39 and
40 ran Keycloak 26.0.7 and Authentik 2024.12.3; I4 runs the versions current then.

```mermaid
sequenceDiagram
  actor E as Employee
  participant B as Browser
  participant App as Web application
  participant K as Keycloak
  participant DC as Samba DC
  participant Key as Security key
  E->>B: opens the application
  B->>App: no session
  App-->>B: to Keycloak, OIDC or SAML
  B->>K: the sign-in page
  alt on a joined computer
    B->>K: the session's Kerberos ticket, SPNEGO
    K->>K: checked with its HTTP service's keytab
  else elsewhere
    E->>K: account and password
    K->>DC: LDAP bind as the employee, over TLS
    DC-->>K: valid, the account enabled
  end
  K->>B: the second factor: a passkey or a TOTP code
  E->>Key: touch and PIN
  Key-->>B: the assertion
  B->>K: the assertion
  K-->>B: back to the application with a code
  B->>App: the code
  App->>K: the tokens, amr naming the factors
  App-->>B: a session
```

## Smart cards: PIV and PKINIT

A smart card is the one way to take the password out of a domain account, and the strongest sign-in Windows offers
without Entra ID. Decided: after the domain and Keycloak ([D10](#the-decisions-to-take)), the CA's key as below
([D11](#the-decisions-to-take)):

- **The cards:** a YubiKey's PIV applet, which Windows' own smart card driver reads once it holds a certificate
  ([Yubico](https://docs.yubico.com/software/yubikey/tools/minidriver/md_introduction.html)); an employee's key made
  on the card. A TPM virtual smart card works for the trial, but Microsoft asks new installations to choose Windows
  Hello for Business or FIDO2 instead ([Microsoft][vsc]).
- **The company's CA:** a root whose key is made on an offline computer (a live system with no network), imported into
  the PIV slots of two administrators' security keys (`ykman piv keys import`,
  [Yubico](https://docs.yubico.com/software/yubikey/tools/ykman/PIV_Commands.html)) and the file then destroyed, as a
  key made on a card can't be copied out of it; it signs the DC's KDC certificate, the employees' certificates and a
  CRL.
- **The DC's side** ([Samba](https://wiki.samba.org/index.php/Samba_AD_Smart_Card_Login)): PKINIT turned on in the KDC;
  the DC's certificate with the `pkInitKDC` EKU, its DNS name and its `msADGUID`; a user's with `msSmartcardLogin` and
  the user's UPN; the CA's root in the computers' trusted roots and in the domain's NTAuth store (`certutil
  -dspublish`); a CRL reachable at the first smart card sign-in, as "Microsoft requires that smart card certificates
  pass a revocation check". Samba takes only strong mappings by default: the certificate's SID extension or the
  account's `altSecurityIdentities` (trial 49: both gave a ticket, the SID extension also through Windows' own smart
  card sign-in; issuer and subject didn't)
  ([smb.conf](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html), as
  [KB5014754](https://support.microsoft.com/help/5014754) describes).
- **Revocation at the KDC:** the wiki's setup checks none. Heimdal's KDC reads CRLs only from `pkinit_revoke` and checks
  none without it ([Heimdal](https://github.com/heimdal/heimdal/blob/master/lib/krb5/krb5.conf.5)), and before Samba
  4.19 a revoked card still signed in ([bug 9612](https://bugzilla.samba.org/show_bug.cgi?id=9612)). So the kit sets
  `pkinit_revoke` to a CRL the DC fetches fresh: Samba 4.25 refused a revoked certificate at the next sign-in, its file
  replaced with no restart (trial 49). Until a CRL is out, a lost card is stopped by disabling its account.
- **The computers' side by a signed item,** not a GPO: `domain-ca` puts the root and NTAuth's copy on each joined
  computer from the state's files, so a hacked server can't add a root.
- **Smart card required on the account, not on the computer:** `samba-tool user create --smartcard-required`
  ([Samba](https://wiki.samba.org/index.php/Adding_users_with_samba_tool)) for the accounts chosen, first the domain's
  administrators, then whoever the company chooses. Not Windows' "Interactive logon: Require Windows Hello for
  Business or smart card": it holds for all users of the computer
  ([Microsoft](https://technet.microsoft.com/itpro/windows/keep-secure/interactive-logon-require-smart-card)), so
  `admin_account`, the local accounts and v1.5's provider would be locked out.
- **The NT hash stays:** an account that needs a smart card still has one, which pass-the-hash uses wherever NTLM is
  taken; domains at Windows Server 2016's level roll it
  ([Microsoft](https://learn.microsoft.com/windows-server/get-started/whats-new-in-windows-server-2016)). The kit gives
  such accounts a new random password on a timer (`samba-tool user setpassword --random-password`), and setting the flag
  replaced it at once on Samba 4.25: the hash changed and the old password was refused over NTLM (trial 49).
- **A CRL's life:** the administrators sign a new one before the old one's next update; wmanager's server reads its
  date and alerts 30 days before, as it does for a warranty's end.

```mermaid
sequenceDiagram
  actor E as Employee
  participant Card as PIV card or security key
  participant W as Windows at the sign-in screen
  participant KDC as Samba DC's KDC
  participant CRL as The CA's CRL
  E->>W: inserts the card, types its PIN
  W->>Card: signs the PKINIT request with the card's key
  W->>KDC: AS-REQ with the employee's certificate
  KDC->>KDC: the chain to the company's CA, the CRL in pkinit_revoke,<br/>a strong mapping to the account
  KDC-->>W: AS-REP with a TGT, signed with the KDC's certificate
  W->>CRL: the KDC certificate's revocation
  W->>W: the KDC's chain, the CA in NTAuth, its KDC EKU
  W-->>E: the desktop, the sign-in cached for later
```

## v1.5's offline second factor

v1.5's Credential Provider (requirement 45) is designed for local and domain accounts from its start (decided
2026-12-22). What the domain changes for it:

- **Where it guards:** the sign-in and unlock (`CPUS_LOGON`, `CPUS_UNLOCK_WORKSTATION`), a password's change and
  Windows' credential prompts, the UAC's among them (`CPUS_CREDUI`)
  ([Microsoft](https://learn.microsoft.com/windows/win32/api/credentialprovider/)), and Remote Desktop's sign-in. Not
  a network sign-in with the password (a share, `runas`): that is the smart card's.
- **A domain account signs in only on the computers given to it** (D6), so its factor can live on those:
  - TOTP: its secret sealed to each given computer's TPM key, as [trial
    20](trials.md#trial-20-a-totp-secret-sealed-by-the-tpm-v2-trial-4)'s was; the TPM keeps it from a copied disk, not
    from that computer's administrators, so one hacked computer gives the secrets of the employees given that computer
    alone. A computer given later gets it sealed again, by v1.5's own design;
  - FIDO2: the key's public key per employee in the signed state, nothing secret on any computer. It means a hardware
    security key (USB or NFC) for each such employee: a Windows Hello passkey stays on the computer it was made on, and
    a phone's needs Bluetooth and the internet on both sides at the sign-in screen
    ([Microsoft](https://learn.microsoft.com/windows/security/identity-protection/passkeys)).
- **Offline:** the provider checks the factor on the computer and gives the password to Windows, which signs in from
  its cache when no DC answers.
- **Accounts with a smart card** use Windows' own smart card sign-in; the provider leaves them alone, its filter keeping
  Windows' smart card provider for them from 2.1 (v1.5's keeps none, [v1.5](v1.5.md#left-for-21)).
- **Its trials** run on a test machine joined to the trials' Samba (below), with a local and a domain account.

## Windows Home and people away from the office

- **Windows Home** stays with local accounts, as now: the panel shows its computers as unable to join (the inventory's
  edition). The same employee may have a domain account for the office's computers and a local one on a Home computer;
  SSO to web applications works on both, the provider being on the web. An employee with no joined computer at all
  can't set or change a domain password under [D9](#the-decisions-to-take)'s (a).
- **Away from the office** nothing differs: the `vpn-wireguard` item's tunnel to the DC runs from the computer's start
  everywhere, before anyone signs in, with the DC as its DNS, so a first sign-in, a password change and the computer
  account's own change work at home as in the office (trial 48). Without the internet, only the cached sign-in works. A
  start logged a Netlogon 5719 or two that are no fault (trial 48): no DC yet, Netlogon starting before the tunnel's
  service, and its Kerberos attempt at the secure channel failing before the usual setup; no alert takes a 5719 alone
  as one.
- **The first sign-in of a new employee** at home needs the tunnel; it can't be from the cache.

## What a hacked server can do with these parts

To be added to [What a hacked server can and can't do](architecture.md#what-a-hacked-server-can-and-cant-do) once
built. Two cases differ here: the server's program or its database taken, and the host it runs on taken.

The server's program or its database taken **can**:

- withhold or delay the signed jobs: a computer's join, an employee's account, a leaver's disable and
  `employee-leave`'s denial on the computers, so the leaver keeps the domain (shares, the applications behind
  Keycloak) until an administrator disables the account with the domain's own tools, and a laptop away keeps its
  cached sign-in; show any of them as done;
- read the join account's password (D4): no use to the server's program alone, which reaches no DC, but to whoever also
  holds a company computer's tunnel, Keycloak or the host it is the making of computer accounts in
  `OU=Computers,OU=wmanager`, and of machines of their own joined there, while a signed join's window is open (the
  account is disabled outside it): each such computer reads most of the directory and gets tickets for any service's
  account to crack offline. wmanager's part on the DC takes the creator's rights off them, so the join account can't
  take over the computers it made; a computer there with no record in wmanager is an alert;
- read a new employee's first password (D5), and keep a copy until the employee changes it: with it, and a way to the
  DC, sign in as them on a computer on their list, or change it first; and, if Samba takes a bind with a password marked
  for a change (not tried), sign in to SSO as them through Keycloak;
- read the employees' list, the accounts' names and the jobs' output;
- sign anyone in to the panel, as before (v1.3).

It **can't**:

- make, enable, reset, move or put into a group a domain account, or change the DC: wmanager's part on the DC acts
  only on statements signed in `wmanager-sign`;
- add a WireGuard peer to a DC, or steer a computer to another DC: the peers' keys are signed by their computers and
  checked against the state, and the DC's own key is signed in the state;
- make a computer stay in another domain: the domain's SID is signed in the state and checked after the join;
- give `employee-leave` or `employee-remove` another person's SID (signed by the DC's part, checked in `wmanager-sign`
  and on the computer).

**Keycloak** taken, its program or its database, not the host: it signs anyone in to the applications behind it, of
every company it serves, and to the panel with the roles its groups give (never a signature, nor what needs a passkey of
the panel, v1.3); and it holds each realm's LDAP account and keytab and sits on every DC's network, so it reads every
company's directory and gets tickets as those accounts, domain users in no group. The owner chose one Keycloak for the
kit (the same day as D2).

The **host** taken, its root or a container's escape, is far more:

- **the domain of every company with a DC on that host:** every account's keys and `krbtgt` (tickets for anyone), and
  Group Policy, whose startup scripts run as SYSTEM on every joined computer and can rewrite even the agent's chain; so
  every joined computer of those companies, whatever their signed state. The owner chose it so (D2): one host to run.
  The domain is then a second root of trust as strong as the administrators' signing keys, and on the internet;
- **Keycloak** and all it holds, as above, for every company.

What remains, whatever the server:

- **The backups opened:** the whole domain; they are encrypted to two administrators' keys, which leave the host.
- **Domain Admins** is in every joined computer's Administrators: keep the built-in `Administrator` its only member,
  with a smart card required once there is one.
- **A joined computer**, its SYSTEM or an administrator there: the cached sign-ins of everyone who signed in there
  (verifiers to crack offline), the directory to read (its computer account reads most of it), and a ticket for any
  service's account to crack offline, Keycloak's `HTTP/` ones among them (why their passwords are long and random).
- **The CA's key:** a certificate for anyone, an administrator too, and so every computer: offline, on security keys.
- **Tickets after a disable** last until they expire (hours); cached sign-ins until `employee-leave` denies them, or
  on a laptop that no longer polls. The inventory's GPOs and administrators tell of a change, they don't stop it.

## The trials planned

On the existing test machine (`tests/vm/vm.sh`, Windows 11 Pro, [Test virtual
machines](testing.md#test-virtual-machines)) started with 4096 MB (`vm.sh start pro 4096`: its default is 6144, and it
starts only with the machine's memory and 1024 MB more available), one at a time, each started only with the memory
free for it and stopped right after. The containers are named `wmanager-e2e-…` and labelled as the project's
(`com.docker.compose.project.working_dir`, the repository's folder), as the full test's are. The DC's ports (53, 88,
389, 445) never go on the host's own network, which other projects share: the DC containers run only on trial 43's own
network, where the machine reaches them (`WM_VM_LAN`, its router `tests/trials/v14-lan`, [trial
43](trials.md#trial-43-discovery-snmp-wake-on-lan-and-the-makers-catalogs-v14)). They get their numbers in
[Trials](trials.md) when run.

- **I1, the domain and a join** (machine and containers: about 6 GB available, the machine's 4 GB, vm.sh's 1 GB, the
  DC's container about 0.5 GB). A Samba 4.25 DC in a container, its DNS for that network; the least privilege it runs
  with. The machine joined by an offline blob from `net offlinejoin provision`; a domain user's first sign-in; a sign-in
  from the cache with the DC stopped; Domain Admins in its Administrators and v1.2's event; the computer account's
  password changed after the join; signed NTP; the account policy the joined computer's local accounts get (D7's
  leftovers, their minimum length); a local account's profile moved to a domain account by USMT (D7), with what it
  leaves behind (the browser's saved passwords, Credential Manager); wmanager's provisioning and payload on a joined
  computer (debloat, privacy, the groups). Run as [trial 44](trials.md#trial-44-a-domain-and-a-join-identity-i1) on
  2026-12-24: the join, the sign-ins, the 4732 once at the join, the computer's password changed and the signed time
  (chrony beside Samba, which serves none) as this design has them; the local accounts' policy untouched by the domain.
  USMT run as [trial 51](trials.md#trial-51-a-local-profile-moved-to-a-domain-account-identity-i1): files and settings
  moved in place, Credential Manager's entries and what DPAPI protects (by it, Edge's and Chrome's saved passwords; no
  browser tried) left behind; the job limited to the user's own components so that `/c` hides nothing that matters.
  wmanager's payload on a joined computer waits for stage 8's full test with a domain.
- **I2, a directory computer** (the same session). The computer class's `defaultSecurityDescriptor` edited and OWNER
  RIGHTS on the units; the joined machine's computer account given wmanager's units attribute by attribute (`samba-tool
  dsacl`); `djoin /provision` into the unit without a right to reset computers' passwords, the attributes it writes
  recorded, its blob loaded after the machine is reverted; on a computer it made itself, the delegation attribute, a new
  password and a permission refused; as SYSTEM through ADSI: a user made, enabled, disabled, moved, put in a group,
  given a random password with a change asked, deleted; an expiry (`accountExpires`) refused by the KDC once past; the
  "log on to" list (`userWorkstations`) enforced or not at a sign-in, and an LDAP simple bind with a list that names the
  DCs and with one that doesn't (D6's (b), and the identity provider's accounts); the schema edit with `djoin
  /provision` still working, or its fallback; each refused write refused: `msDS-AllowedToActOnBehalfOfOtherIdentity`,
  `msDS-KeyCredentialLink`, `servicePrincipalName`, `altSecurityIdentities`, a permission, an owner; a group of the
  domain's administrators refused; a plain user's computer account refused; the ActiveDirectory module refused, as the
  wiki says. Run as [trial 45](trials.md#trial-45-a-directory-computer-identity-i2) on 2026-12-24: the delegation
  attribute by attribute and OWNER RIGHTS held on Samba 4.25 for what was tried, the schema's edit keeps `djoin
  /provision` working and leaves the creator nothing, its blob joins a clean machine, Samba refused the delegation
  attribute to the directory computer, the lists hold for binds (the DC's name in them) and network sign-ins; ADSI needs
  a fresh binding after a refused `SetInfo`. Not tried yet: `msDS-KeyCredentialLink`, an owner changed, a move, a plain
  user's computer account, the ActiveDirectory module, the attributes `djoin` writes.
- **I3, away from the office** (the same, with a WireGuard container in front of the DC: little more). The
  `vpn-wireguard` item's tunnel up before any sign-in, its DNS the DC: a new user's first sign-in and a password change
  at the sign-in screen through it. Run as [trial
  48](trials.md#trial-48-away-from-the-office-through-wireguard-identity-i3) on 2026-12-24: the machine on QEMU's user
  network only, the DC behind a WireGuard endpoint, the tunnel made by hand as the item makes it; an offline join, the
  secure channel up before any sign-in, a new employee's first sign-in and a password change at the sign-in screen
  through the tunnel. Netlogon logged 5719 once or twice at each start: no DC yet (it starts before the tunnel), and its
  Kerberos attempt at the secure channel failing before the usual setup succeeded (maybe on the office's network too).
- **I4, the identity provider** (containers only: the DC and Keycloak about 1.5 GB, then the DC and Authentik with its
  PostgreSQL about 2.5 GB, one after the other; the Kerberos part with the machine about 7 GB available for Keycloak,
  about 8 GB for Authentik). The versions current then, each against the DC over LDAPS: users and groups read, a
  password checked by a bind, a disabled user refused, TOTP and a passkey (Chromium's virtual authenticator: no security
  key is at hand), `amr` and `auth_time` for the panel as in trial 39, a password changed in the writable mode with
  Samba's policy hints; binds by the provider's account and by an employee with "log on to" lists set; Kerberos from the
  joined machine's Edge to Keycloak with its keytab, and to Authentik's Kerberos source. Run as [trial
  47](trials.md#trial-47-an-identity-provider-against-the-domain-identity-i4) on 2026-12-24, containers only, with the
  versions at hand (Keycloak 26.0.7, Authentik 2024.12.3): both read the users and groups over LDAPS and check passwords
  by a bind, refuse a disabled account at once and an account whose list lacks the DC's name; Keycloak refuses a reset
  in its read-only mode; Samba keeps an old password usable for binds for up to an hour after a reset unless its `old
  password allowed period` is 0. The machine's part as [trial
  52](trials.md#trial-52-kerberos-from-a-joined-computer-to-keycloak-identity-i4): Kerberos from Edge with its policy,
  `amr` naming Kerberos, the password and TOTP once the steps have reference values, and the second factor skipped after
  Kerberos in Keycloak's default flow, asked in one of the kit's own. Waiting: the TOTP code entered after Kerberos
  (`amr` `["kerberos", "otp"]` not seen), passkeys, Chrome and Firefox, HTTPS in front of Keycloak, Authentik's Kerberos
  source, a password changed in the writable mode with Samba's policy hints, Authentik with the bind account's list
  lacking the DC's name.
- **I5, a smart card** (the machine, the DC and a small web server for the CRL: about 6 GB available). A CA of the
  trial's (OpenSSL, its key in a file), PKINIT in the DC with `pkinit_revoke`, the root and NTAuth on the machine, a TPM
  virtual smart card in the machine's own TPM (swtpm) with a user's certificate mapped strongly; a sign-in at the
  console with the PIN (`vm.sh keys`, a screen shot); a revoked certificate refused by the KDC; then "smart card
  required": whether the old password is replaced, a network sign-in with it refused, a share on the DC reached; a
  sign-in from the cache with the DC stopped. Run as [trial
  49](trials.md#trial-49-a-smart-card-through-pkinit-identity-i5) on 2026-12-24 with a TPM virtual smart card: a sign-in
  with the card and its PIN, a strong mapping (the SID extension, or `altSecurityIdentities` by the subject key
  identifier; issuer and subject refused), a revoked certificate refused by the KDC's `pkinit_revoke` with no restart
  (and on that computer offline after it, for a reason not known), "smart card required" replacing the NT hash and the
  old password refused over NTLM, a share on the DC by its name, a sign-in from the cache with the DC stopped. Waiting:
  a YubiKey, the domain's NTAuth store, an expired CRL, a revoked card on a computer away that never saw the refusal (a
  lost laptop), the timer's random password, the share by the DC's address (not settled).
- **I6, two DCs and a restore** (containers about 1.5 GB; with I1's machine signing in against the restored DC, about 6
  GB available): a second DC joined, replication checked (`samba-tool drs showrepl`), SYSVOL copied one way, an online
  backup encrypted with `age`, restored into a new container with the others stopped. Run as [trial
  46](trials.md#trial-46-two-dcs-and-a-restore-identity-i6) on 2026-12-24, containers only: replication to the second DC
  on its own and back by hand (`samba-tool drs kcc` and `drs replicate`; back on its own not seen), SYSVOL copied with
  its ACLs, the backup encrypted with `age` and restored, the restored DC holding every role and giving tickets; a
  computer against it in [trial 50](trials.md#trial-50-a-computer-against-a-restored-dc-identity-i6): the restored DC at
  the first one's address, the secure channel after an `nltest /sc_reset` and a fresh sign-in through it, the computer's
  password one change ahead of the backup.
- **Not planned:** Windows Hello for Business on Samba (Windows enrolls its key only through Entra ID or AD FS); a
  real YubiKey, a real NAS and a RADIUS server (left to their parts, as v1.4's hardware was); v1.5's provider, whose
  trials use I1's machine.

## The decisions to take

Each was a question to the owner, with its options; the one the draft proposed is marked, with its reasons. The owner
answered them on 2026-12-24, after the trials; each answer is marked **Decided**, and the text above follows it.

- **D1. Does wmanager take on a domain at all?**
  - **Decided: (a), 2026-12-24.**
  - (a) Samba AD as an optional part, per company: the recipe, joining by signed jobs, domain accounts from the
    employees' list. **Proposed:** the companies that want shared computers, shares and one password get them, and
    those that don't keep today's local accounts untouched.
  - (b) No domain: local accounts stay, and only an identity provider is added for web SSO, its users kept by its own
    administrators.
  - (c) The domain only documented: the companies set it up by hand, wmanager unchanged.
  - To weigh with it:
    - companies already on Windows Server AD or Entra ID keep theirs; the join and employee jobs speak LDAP, so they
      could serve a Windows Server domain too, Entra ID not;
    - who patches and watches the Linux DCs and the identity host: wmanager has no Linux agent before requirement 23,
      so the company does, by hand or by its own means;
    - the cost: two or three more hosts, a hardware security key for each employee with a domain account if v1.5's
      second factor is FIDO2 (D6), and smart cards if they come;
    - every computer to join needs Windows Pro or better;
    - whether any company has asked for it.
- **D2. Where do the domain controllers and the identity provider run?**
  - **Decided: (b), 2026-12-24, with two follow-ups: the computers reach the DC only through WireGuard from each of
    them; one DC per company, its backups off the host.**
  - (a) **Proposed:** on hosts that only the company runs, never the wmanager server's: the first DC in the office,
    the second on another host of the company's own, the identity provider on a machine of its own, the DCs reached
    only from the company's networks and WireGuard. The server's host is on the internet and serves many companies; a
    DC there gives whoever takes it every joined computer.
  - (b) Containers of the self-hosting kit, next to the server: one host for everything, a hacked host is every joined
    computer.
  - (c) The first DC in the office, the second in the kit: the kit's host then holds the whole domain all the same.
  - (d) As (a), but the identity provider on the second DC's host: one host fewer, but a provider taken from the
    internet is then the domain.
- **D3. How does wmanager change the directory?**
  - **Decided: (b), 2026-12-24.**
  - (a) **Proposed:** signed library jobs on one directory computer (a small joined Windows computer of its own), its
    computer account given wmanager's units attribute by attribute: no new program, no domain password anywhere in
    wmanager. A hacked one is close to every joined computer, so it is kept as a signing key is. The schema edit kept
    provisioning working on Samba 4.25 (trial 45); where it breaks, the DCs' timer strips the creator's rights right
    after each one, or (b) is taken.
  - (b) A wmanager part on the DC itself, taking signed statements (a Linux agent, requirement 23 brought forward):
    always on, but a new program on Linux, and on the DC.
  - (c) By hand only, with the domain's tools; wmanager reads what there is.
- **D4. How does a computer join?**
  - **Decided: (c), 2026-12-24.**
  - (a) **Proposed:** an offline blob made by the directory computer, sealed to the computer's own key and signed, the
    computer account's password changed at once after: the server passes it on and can read nothing. Its rights on the
    new account come off by the schema edit, or by the DCs' timer right after (D3).
  - (b) The same blob unsealed, as a run's file: simpler, but the server holds the new computer's password until it
    changes.
  - (c) `Add-Computer` with a join account's password as a secret: Windows' usual way, but the server reads a password
    that makes computers in the domain.
  - (d) By hand, a person at each computer typing a join account's password.
- **D5. Who sets an employee's first domain password?**
  - **Decided: (b), 2026-12-24.**
  - (a) **Proposed:** a random one made by the directory computer, the account enabled only for the job's 2 hours (an
    expiry the DC enforces), sealed to the given computer and shown on its sign-in screen; the expiry taken off only
    on that computer's signed word that the employee signed in there and changed it, else a new random password and
    the account disabled: the server never sees it. The risk left: a local user of that computer reads the notice and
    changes the password over the network first, from the office or the WireGuard, and then must also sign in at that
    computer to keep it; the employee, locked out, tells.
  - (b) A random one in the job's output, shown once to the administrator in the panel: the server sees it until the
    employee changes it.
  - (c) An administrator sets it by hand in the domain's tools at the handover.
- **D6. Where may an employee sign in?**
  - **Decided: (b), 2026-12-24.**
  - (a) **Proposed:** on every joined computer of the company, as a standard user: what a domain is for. v1.5's second
    factor for these accounts is then FIDO2 only, as a TOTP secret would have to be on every computer: a hardware
    security key for each employee, as a Windows Hello passkey stays on one computer and a phone's needs Bluetooth and
    the internet at the sign-in screen.
  - (b) Only on the computers given to them (the account's "log on to" list, kept by the jobs; Samba enforced it on a
    network sign-in and on LDAP binds in trial 45): TOTP possible, sealed to those computers alone. Each list also names
    the DCs, or the identity provider's check of the employee's password, a bind as the employee, is refused.
  - (c) By site: a domain group per site, allowed to sign in only on that site's computers by a signed item.
- **D7. What happens to the employees' local accounts from before the domain?**
  - **Decided: (c), 2026-12-24.**
  - (a) **Proposed:** a new domain account each, the local profile moved to it in place by USMT (`ScanState`, then
    `LoadState /mu:<computer>\<local account>:<DOMAIN>\<name>` with a hard-link store, `/hardlink /nocompress`,
    [Microsoft](https://learn.microsoft.com/windows/deployment/usmt/usmt-loadstate-syntax)), the local account disabled
    and removed later. USMT is a feature of Windows' ADK, under Microsoft's terms, so the job installs it from Microsoft
    (`adksetup /quiet /features OptionId.UserStateMigrationTool`,
    [Microsoft](https://technet.microsoft.com/en-us/library/dn621910)) rather than wmanager shipping it. Only what its
    rules cover moves: files and the settings its lists name, never passwords
    ([Microsoft](https://learn.microsoft.com/windows/deployment/usmt/usmt-what-does-usmt-migrate)); in [trial
    51](trials.md#trial-51-a-local-profile-moved-to-a-domain-account-identity-i1) files and settings moved, but not
    Credential Manager's entries nor what DPAPI protects (by it, Edge's and Chrome's saved passwords; Firefox's
    untried), so the employee is told to export them first.
  - (b) The profile's files copied into the new account's profile by a signed job, as `employee-leave`'s copy:
    simplest, the programs' settings lost.
  - (c) None moved: domain accounts only for new employees and new computers.
- **D8. Which identity provider, and where?**
  - **Decided: (a), 2026-12-24.**
  - (a) **Proposed:** Keycloak on a machine of its own: Apache-2.0 whole, its LDAP federation read-only with every
    password checked by the domain, SAML's `ForceAuthn` honoured (trial 40), passkeys, Kerberos from joined computers.
  - (b) Authentik there: `prompt=login` honoured as the panel needs, a Kerberos source in preview, a friendlier
    interface; but SAML's `ForceAuthn` ignored, and parts under an enterprise license.
  - (c) None: web SSO left to the company.
- **D9. Who sets and changes passwords?**
  - **Decided: (a), 2026-12-24.**
  - (a) **Proposed:** only the domain: the provider reads it (its account read-only), a password changed at Windows or
    by the first password's job; a provider taken over can't change one. Under it, an employee with no joined computer
    (only Windows Home, or only web applications) can never set or change a domain password: an administrator sets it
    by hand, or such employees keep local accounts only.
  - (b) The domain, and the provider writing changes back over LDAPS: a page to change one's password from anywhere,
    but the provider's account can then reset every employee's.
  - (c) The provider's own passwords, apart from the domain's: two passwords for each employee.
- **D10. Are smart cards in scope?**
  - **Decided: (b), 2026-12-24.**
  - (a) Yes, with the domain: the CA, PKINIT, the cards, "smart card required" for the administrators first.
  - (b) **Proposed:** after the domain and the provider, its trial (I5) now: the CA and the cards are work and
    hardware of their own, and the domain gives much without them.
  - (c) No: v1.5's Credential Provider is the second factor.
- **D11. Where is the CA's key?**
  - **Decided: (a), 2026-12-24.**
  - (a) **Proposed:** made on an offline computer, imported into the PIV slots of two administrators' security keys,
    the file destroyed: offline as the signing keys, and one key left if the other is lost.
  - (b) Two CAs, each key made on its own security key, cross-signed: no file ever, but two CRLs to keep.
  - (c) A file on the first DC: always at hand for CRLs, but the DC's host then mints sign-ins.
  - (d) A CA service on the identity host (such as step-ca), its key on a host that faces the internet.
- **D12. Before or after the 2.0 release?**
  - **Decided: (b), 2026-12-24.**
  - (a) Before, as v1.6 after v1.5: the first signed release later still.
  - (b) **Proposed:** after, as 2.1, with only the trials, v1.5's work for domain accounts and part A before (the
    sealing keys, which v1.5's TOTP secrets need, ship with v1.5): 2.0 is the first signed release and already the
    largest; the domain is optional for the companies and mostly outside wmanager's code; nothing else in 2.0 waits
    for it.
  - (c) Split: the join and the domain accounts before 2.0, the provider and the smart cards after.

## The order, a pull request or more each

- **The trials** I1 to I6: run as trials 44 to 52 ([Trials](trials.md)), what each left waiting named in its item
  above.
- **Before 2.0, with v1.5** ([D12](#the-decisions-to-take)): v1.5's second factor designed for domain accounts too,
  and **part A, the sealing keys**, which its TOTP secrets need (D6): each computer's sealing key (RSA-2048 in the
  TPM, usable by SYSTEM alone), given as its WireGuard keys are, signed by the computer's key over `SealKeyDigest`
  (its own prefix, the computer's id, the key and the time) and checked by whoever seals against the computer's id in
  the state it verified; sealing (a random AES-256-GCM key, wrapped by RSA-OAEP with SHA-256, the ciphertext signed
  with the sealer's key over `SealedDigest`: the sealer, the receiver, the purpose, the job's hash and the whole blob)
  and opening in the agent, with its `seal` and `open` commands for scripts; both digests in `internal/agentproto`
  beside `WireGuardDigest`; with tests.
- **2.1, part B, the DC's part of wmanager:** the agent built for Linux, the state's `dc` kind (`verify`,
  `wmanager-sign`, the panel), its enrollment, polls and signed statements, the DC's WireGuard peers kept from the
  computers' signed keys and the office devices' keys signed in the state, the daily encrypted backup sent off the host
  and its alert, the units' check; with tests (requirement 23's first piece).
- **Part C, the kit's DC:** `examples/selfhosted` gains a DC container per company (Samba, WireGuard, the DC's part)
  on a network of its own, the schema's edit, OWNER RIGHTS on wmanager's units, the password settings, `old password
  allowed period` at 0, signed NTP, its document, and its check in CI as `check-selfhosted.sh` checks the kit.
- **Part D, joining:** the state's `domain` member (the domain's name, NetBIOS name and SID, the DC's name the jobs pin,
  the DC's part, wmanager's units) at the format's next level; `wm-join` and its secret, `domain-join-window`,
  `domain-join` (the DC pinned, the domain's SID read before the join, first tried with the schema's edit),
  `domain-unjoin` and `domain-computer-remove`; the inventory's secure channel, GPOs and administrators, their alerts;
  the agent dropping a single job's kept secrets when it ends or expires, with its tests.
- **Part E, the employees:** `domain-employee-join`, `-give`, `-take`, `-leave` and `-remove`, the first password
  shown once in the panel, the account's kind for new employees, `employee-leave`'s denial of the sign-in and
  `employee-remove` on a domain profile with the SID signed by the DC's part (`DomainAccountDigest` in
  `internal/agentproto`), `wmanager-sign` refusing a SID whose signature doesn't check (with tests); the flows in
  [Employees' accounts](employees.md).
- **Part F, Keycloak:** in the kit, a realm per company federated read-only to its DC, its keytab, a browser flow of
  its own (Kerberos or the password, then the second factor, [trial
  52](trials.md#trial-52-kerberos-from-a-joined-computer-to-keycloak-identity-i4)), the steps' `amr` references, the
  browsers' `AuthServerAllowlist` item, and the panel's connection to it documented.
- **Part G, smart cards** (D10: after the domain and Keycloak): the CA's tool, `domain-ca`, PKINIT on the DC with
  `pkinit_revoke`, the cards' enrollment, the NT hashes' timer, the CRL's alert.
- **The full test** of stage 8 with a domain: a DC container on the test machine's own network, the machine joined, an
  employee given and leaving.

What these parts change in the other documents goes with them: the hacked-server list and the parts
([Architecture](architecture.md)), the state's members ([The company's state](state.md), [Statements](statements.md)),
the inventory ([The agent](agent.md)), the alerts ([wmanager-server](server.md)).

[fido]: https://learn.microsoft.com/entra/identity/authentication/howto-authentication-passwordless-security-key-windows
[vsc]: https://learn.microsoft.com/windows/security/identity-protection/virtual-smart-cards/virtual-smart-card-overview
