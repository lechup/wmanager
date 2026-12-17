# Employees' accounts

What wmanager does with the employees' local Windows accounts (v1.3, requirement 31): made for an employee,
adopted from before wmanager, watched each hour, disabled with its profile copied when they leave, and removed
after, or the computer reset for someone new. The decisions and their reasons are in
[v1.3](v1.3.md#31-an-employee-joining-and-leaving); this document shows how the parts work together. The code:
the library's single jobs `library/once/employee-*.ps1` and `reset.ps1`, `lib/Employees.ps1` (the payload), the inventory's
`local_accounts` ([The inventory](agent.md#the-inventory)) and the alert of an account without a password
([Alerts](server.md#alerts)).

An employee's account is a local standard account whose description is the employee's mark, `wmanager:e:` and the
employee's id in 32 hex digits. Only these jobs write it: `employee-adopt` puts it on an account from before
wmanager; the others touch only an account that has it.

## An account's life

```mermaid
stateDiagram-v2
    state "No password of their own" as NoPassword
    state "Their own password" as OwnPassword
    state "Disabled" as Disabled
    [*] --> NoPassword: employee-join makes it
    [*] --> NoPassword: employee-adopt, an account without a password
    [*] --> OwnPassword: employee-adopt, an account with one
    [*] --> Disabled: employee-adopt, a disabled account
    NoPassword --> OwnPassword: the employee's first sign-in at the computer
    NoPassword --> NoPassword: 24 hours on, the alert
    OwnPassword --> OwnPassword: each hour, "password required" and "never expires"
    OwnPassword --> Disabled: employee-leave
    NoPassword --> Disabled: employee-leave
    Disabled --> OwnPassword: employee-join again, its password kept, a change asked
    Disabled --> NoPassword: employee-join again, an account that never had one
    Disabled --> [*]: employee-remove, the account and its profile
```

- **No password of their own:** an account `employee-join` made, or one `employee-adopt` found without a password.
  It has "password not required" and "change the password at the next sign-in"; the computer's minimum password
  length (12 to 14) keeps the new password from staying empty. Anyone at the console can take it until the
  employee's first sign-in, so `employee-join` lives 2 hours at most (`employee-adopt` 24: it makes no account), and
  the panel alerts 24 hours after the inventory first told it so.
- **Their own password:** the payload's hourly run sees it (no longer expired, one set) and sets "password required"
  and "the password never expires" (decided 2026-12-13).
- **Disabled:** `employee-leave` disables the account at once and signs the employee out, then copies the profile
  when the company gave a share. Only a disabled account can be removed (decided 2026-12-14).
  `employee-join` for the same employee enables it again: a password it had is kept, with a change asked at the
  next sign-in.

## A job, from the panel to the computer

Each of these jobs is a single job of the library with values: the script's head names each value with its rule,
and every side checks the values against the script it holds ([Single jobs](architecture.md#single-jobs)).

```mermaid
sequenceDiagram
    actor Admin as Administrator
    participant Panel
    participant Sign as wmanager-sign
    participant Server
    participant Agent as wmanager-agent
    participant Job as The job's script (SYSTEM)
    Admin->>Panel: employee-join for a computer (employee, account, full name, length)
    Panel->>Panel: values checked against the script's rules
    Panel->>Server: the job's draft
    Admin->>Sign: reads the job (item, values, life) and signs it with a passkey
    Sign->>Sign: values checked against the script's rules
    Sign->>Server: the signed job
    Agent->>Server: poll
    Server-->>Agent: the job
    Agent->>Agent: signature, the script by its hash, the values, the life
    Agent->>Job: run, each value as WMANAGER_PARAM_NAME
    Job-->>Agent: output and exit code
    Agent->>Server: the run's output
    Server-->>Panel: the run, for the administrator
```

A value never becomes code: it reaches the script only as an environment variable, and the functions in
`lib\Employees.ps1` check it again. A job's secrets (`employee-leave`'s share login) are named in the job and
signed with it: the agent fetches them for that job only, checks each against the state's hash and masks them in the
output.

## employee-join

```mermaid
flowchart TD
    A[Values, LimitBlankPasswordUse on,<br>not the administrator account] --> B{An account<br>of that name?}
    B -- no --> C[Made disabled, without a password,<br>with the employee's mark]
    B -- "yes, the employee's mark" --> D[Its full name set again]
    B -- "yes, without it" --> X[Refused: left as it is]
    C --> E[In Users, not in Administrators]
    D --> E
    E --> F[Password required set,<br>stays off where Windows refuses it]
    F --> G[Never expires off,<br>change at the next sign-in]
    G --> H[Minimum length raised to 12-14,<br>read back]
    H --> I[Enabled last]
    I --> J[Done: the employee signs in<br>and sets their own password]
    H -- "a policy keeps it lower" --> K[Failed: a new account stays disabled]
```

The account is made disabled and enabled last, so a job stopped on the way leaves none open. Windows refuses to
enable an account whose empty password is "required" once the length is above 0, so a new account starts with
"password not required", the length alone keeping its new password from staying empty, and the hourly run sets
"required" once the employee has their own.

### Giving a computer, from the panel

v1.3, requirement 31b. An administrator gives an employee a computer from the employee's page, in the "Give a
computer" part. It is offered to an employee who hasn't left, once their Windows account's name is one
`employee-join` takes. Decided 2026-12-14:

- **Choose the computer** of the newest state. The list says who holds each one by its record, and where the
  employee has an account already. The page then shows the state's groups, the computer's own checked.
- **The groups checked are the computer's groups as they will be.** The default groups, which every computer has,
  show checked and can't be changed here. When the groups differ from the computer's in the next state, the panel
  drafts the next state with them. It is made from the newest state as signed, with none of the editor's defaults
  (a maintenance the administrator didn't see). It goes first in the batch, and is sent from the next state, as the
  editor's "send" does. It is refused while the next state has changes of its own not signed yet (edited, or sent
  and waiting): those are sent or undone first, so nothing unseen goes with the handover. The one exception: a next
  state sent and waiting that gives the computer these groups already (every waiting state draft does), as it will
  once signed; then no state is drafted. The form checks the groups as the next state has them. One company's state
  drafts are made one at a time (its row locked first, as a state's keeping does).
- **"The employee holds the equipment"** names them as the holder in the computer's record (a record made when it
  has none). The box is checked when the computer is free, unchecked when another employee holds it. Several
  employees' accounts may be on one computer, but the record has one holder: the administrator chooses each time.
- **`employee-join`** is drafted for the computer with the employee's id, account, full name and a minimum password
  length of 12. It lives 2 hours, so it is signed at the handover. One such draft waits at a time for an employee and
  a computer (its key, as a leave's).
- **An employee who leaves, or is removed,** takes their waiting `employee-join` and `employee-adopt` drafts with
  them; a state drafted with a join stays, as the computer's groups. Such jobs signed already whose runs no computer
  took yet end refused ("the employee left"); one a computer fetched already may still run, and the leave's job
  disables its account again. The server also refuses either job signed for an employee of the list who left (the
  employee locked, so a leave meanwhile waits for the signature and then ends its runs).

The drafts, the next state and the record change in one transaction: all of it, or none.

```mermaid
sequenceDiagram
    actor Admin as Administrator
    participant Panel
    participant Server
    participant Sign as wmanager-sign
    participant Agent as wmanager-agent
    Admin->>Panel: the employee's page: Give a computer, the computer chosen
    Panel->>Server: the newest state's groups, the computer's record
    Admin->>Panel: the groups, the holder's box
    Panel->>Panel: employee-join's values checked, the agent new enough
    Panel->>Server: in one transaction: the record's holder, the next state with the groups (when changed), employee-join
    Admin->>Sign: sign Acme at the handover: the state, then the job
    Sign->>Server: the signed state and job
    Agent->>Server: poll: the state (its groups), the job
    Agent->>Agent: the account made, the groups' scripts run
```

## employee-adopt

For the staff from before v1.3: the employee's mark on an account they already have, so that leaving works on it.

```mermaid
flowchart TD
    A[Values, LimitBlankPasswordUse on] --> B{Not the administrator account by SID,<br>not one Windows makes, local,<br>no other wmanager description?}
    B -- no --> X[Refused: nothing changed]
    B -- yes --> C{An administrator?}
    C -- "yes, and the state's administrator<br>account doesn't work" --> X
    C -- "no, or it works" --> D[Minimum length raised to 12-14, read back]
    D --> E[Password not required set,<br>then taken off]
    E -- "Windows refuses:<br>the password is empty" --> F[Never expires and can't change off,<br>change at the next sign-in,<br>automatic sign-in off]
    E -- "taken: it has a password" --> G[Its password as it was]
    F --> H[The employee's mark, in Users]
    G --> H
    H --> J{An administrator?}
    J -- yes --> I[Out of Administrators,<br>noted for Restore-Backup.ps1 first]
    J -- no --> K[Done]
    I --> K
```

The password is told without a sign-in (which would log a failed one and count a bad password): with the length
above 0, Windows refuses "password required" only to an empty password. The checks, the length and the password
come first, the mark and the demotion last, so a job that fails on the way leaves no account marked whose empty
password the hourly run would take for the employee's own.

### Adopting an account, from the panel

v1.3, requirement 31b. The employee's page lists, in "Adopt an account", the local accounts the computers'
inventories report that `employee-adopt` may take:

- local ones, not one Windows makes;
- not marked as anyone's;
- not the state's administrator account;
- on a computer of the newest state.

Those named as the employee's account (case aside) come first and are checked. The administrator checks the
employee's, and the panel drafts `employee-adopt` for each account checked, together, with a minimum password length
of 12. The job checks the rest itself. The records stay as they are, decided 2026-12-14: they come from the hardware
list. One draft waits at a time for an employee, a computer and an account.

```mermaid
sequenceDiagram
    actor Admin as Administrator
    participant Panel
    participant Server
    participant Sign as wmanager-sign
    participant Agent as wmanager-agent (each computer)
    Admin->>Panel: the employee's page: Adopt an account
    Panel->>Server: the inventories' local accounts, the drafts waiting
    Admin->>Panel: the accounts checked
    Panel->>Server: employee-adopt for each, together
    Admin->>Sign: sign Acme: the batch
    Agent->>Server: poll: the job
    Agent->>Agent: the mark on the account, a standard user
    Agent->>Server: the inventory: the account now the employee's
```

## The hourly run

The payload's hourly run (`Invoke-Jobs.ps1`, as SYSTEM) looks after the employees' accounts and tells the server
when one changed.

```mermaid
flowchart TD
    A[Each local account with an employee's mark] --> B{Not expired,<br>a password set?}
    B -- yes --> C[Password required,<br>never expires]
    B -- no --> D[Left as it is]
    C --> E{Any account changed since the state kept?<br>made, gone, enabled, disabled,<br>its first password}
    D --> E
    E -- yes --> F[The inventory read again now]
    E -- no --> G[The inventory once a day]
    F --> H[The state kept once<br>the inventory is written]
    H --> I[wmanager-agent gives the report]
    G --> I
    I --> J{The server keeps it?<br>one an hour}
    J -- yes --> K[The panel: the employee's accounts,<br>the alert after 24 hours]
    J -- "no, too soon" --> L[Given again 61 minutes later]
    L --> J
```

The alert is of an enabled employee's local account with "password not required": Windows keeps an enabled account
with an empty password from "password required" once the length is above 0, and the hourly run sets it within the
hour of the employee's own password. At most 20 a computer, then one alert saying how many more.

## employee-leave

```mermaid
flowchart TD
    A[Values: the share's path or none, the leave date;<br>the account with this employee's mark,<br>local, not the administrator account] --> B{Enabled?}
    B -- yes --> C[Disabled at once]
    B -- "no: a copy cut short" --> D[Said: disabled already]
    C --> E[Its sessions signed out, told by its SID;<br>its other processes ended;<br>automatic sign-in as it off]
    D --> E
    E --> F{A share named?}
    F -- no --> N[Done: the profile stays on the computer]
    F -- yes --> G{A profile?}
    G -- no --> N2[Done: nothing to copy]
    G -- yes --> H[Waited for it to be unloaded,<br>2 minutes at most]
    H -- "still in use" --> Y[Failed: not copied,<br>the job can run again]
    H --> I[Read first, with the backup privilege: EFS files,<br>OneDrive's kept only in the cloud, offline,<br>sockets and WSL's links; junctions passed by]
    I --> J{The job's secrets?}
    J -- yes --> K[robocopy /B into share\account-date\computer,<br>in a logon session of its own:<br>the share's login on the network only]
    J -- no --> K2[robocopy /B as the computer itself]
    K --> M{Every file copied?<br>exit code below 8}
    K2 --> M
    M -- yes --> O[Done: the size, the files left out listed]
    M -- no --> P[Failed: the files listed,<br>the next job goes on]
```

```mermaid
sequenceDiagram
    participant Job as employee-leave (SYSTEM)
    participant Win as Windows
    participant Share as The company's share
    Job->>Win: Disable-LocalUser (by its SID)
    Job->>Win: WTS: its sessions, by the SID of their token, signed out
    Job->>Win: WTS: its other processes, in any session, ended
    Job->>Win: Win32_UserProfile: unloaded?
    Job->>Win: FindFirstFileEx over the profile (backup privilege): EFS, cloud-only, special, links
    Job->>Win: LogonUser NEW_CREDENTIALS with LeaversShareUser and LeaversSharePassword
    Win-->>Job: a token: SYSTEM here, the share's login on the network
    Job->>Share: robocopy /B /XJ /XA:EO with that token, the aliases, Temp, OneDrive's program and the scan's left out
    Share-->>Job: the copy, a file already there of the same size and time passed by
    Note over Job,Share: the logon session, and the share's login, end with robocopy
    Job->>Job: below exit code 8 complete, else the log read: the files it couldn't copy, in any language
```

The copy goes into `<share>\<account>-<leave date>\<computer>` (decided 2026-12-14): one folder for each leaver,
one inside it for each of their computers, whatever day it runs, so the next job goes on with the same copy. Files
encrypted by EFS aren't copied (a raw copy to a share came out empty, trial 30): they stay in the profile on the
computer, listed in the job's output. OneDrive's files kept only in the cloud stay in the company's Microsoft 365:
SYSTEM can't fetch them. Junctions and symbolic links are passed by (`/XJ`): a profile's old junctions would loop, and
a link the employee made could lead out of the profile. The account's processes outside its sessions (a scheduled
task of its own, `runas` from another's session) are ended too: they would keep the profile loaded, or change it
during the copy. The share's login is robocopy's alone, on the network only, in a logon session of its own
(`LogonUser` with `LOGON32_LOGON_NEW_CREDENTIALS`): nothing of it stays in SYSTEM's own session, which every service
shares, two jobs don't meet, and it ends with robocopy, a job killed at its time limit too. The account and its
profile stay; `employee-remove` takes them once the copy is done.

The share's login on the network was tried by stage 8's full test (passed 2026-12-17): the copy went to a Samba
share on another computer with the share's own login over NTLM, 519 files of the profile there
([The full test](testing.md)). CI can't show it: it copies to the runner's own share, and NTLM takes a call to the
computer's own share with the caller's token (a `NEW_CREDENTIALS` login isn't used on loopback, as `runas /netonly`
isn't), so there `robocopy` reaches the share as SYSTEM.

Not tried yet:

- **OneDrive's folders and `/XJ`** (trial 30 had no Microsoft account): whether `/XJ` passes by OneDrive's folders
  themselves, whose reparse points aren't junctions. If it does, the files OneDrive keeps on the computer aren't
  copied either; they are in the company's Microsoft 365 as the others.

### Leaving, from the panel

v1.3, requirement 31b. An administrator starts an employee's leave from the employee's page, in the "Leaving" part.

- **The share** for the leavers' profiles is set once, on the employees page, as `\\server\share` with up to 7
  folders. The panel checks it as a leave's job is checked, and the change goes in the company's audit log
  (`company.leavers_share`). It is kept in its own table, which only the company's administrators read and only the
  server writes (`company_leavers`). The path itself isn't secret: the audit log and the leave's jobs and runs name
  it. Its login is the state's two secrets `LeaversShareUser` and `LeaversSharePassword`:
  - with both, each leave's job names them;
  - with neither, the copy connects as the computer itself;
  - with one only, the page says so, and the copy also connects as the computer itself.

  Empty, the profiles aren't copied.
- **"Prepare the leave"** takes the leave date. The date runs from the joining to today: the job disables the account
  at once, so someone leaving later is marked on the day. The panel then:
  - drafts `employee-leave` for each computer and account whose inventory has the employee's mark. Each gets its own
    job, because an adopted account's name may differ between computers, and a computer may hold two;
  - keeps the drafts together, for `wmanager-sign sign <company>` to sign together
    ([Drafts made together](sign.md#drafts-made-together));
  - marks the employee as left on the date, in the same transaction as the drafts, under the employee's lock. Only
    that field changes. A second leave meanwhile with another date is refused.

  Each value is checked against the item's rules, as `wmanager-sign` and the computers check it. An agent too old
  for values refuses the whole leave, and no draft is made then. With no computer and account to draft for, the
  employee is only marked as left.
- **A leave's draft waits once.** Each draft carries a key: the item, the employee, the computer and the account
  (`drafts.once_key`, unique while the draft waits). A second click, or a second administrator, drafts nothing more,
  and the page shows those computers as "drafted, waiting for wmanager-sign". Signing the draft frees the key: its run
  shows from then on.
- **The page shows how the leave stands** on each computer and account: the newest `employee-leave` run there,
  linked to its job. The server knows a run's employee by its value `employee` and keeps the job's values with the run
  (`job_runs.employee`, `job_runs.job_values`), so it tells the accounts apart by the value `account`. A run is
  finished only when it is done with exit code 0.
- **Where a run didn't finish** (failed, expired, refused, stopped, or a copy cut short), the button drafts the leave
  again on those computers and accounts only. The new jobs keep the leave's date, so a copy goes on in the same
  folder. They name the company's share as it is now, as the page shows it and as the state's login is for: a share
  changed meanwhile gets the copy anew. Once a leave's job is drafted or ran, the date stays: saving the employee
  with another date, or none, is refused, from the panel and the API alike (checked under the employee's lock). An
  employee whose leave ran as a job of its own, not marked as left, takes its runs' date.

```mermaid
sequenceDiagram
    actor Admin as Administrator
    participant Panel
    participant Server
    participant Sign as wmanager-sign
    participant Agent as wmanager-agent (each computer)
    Admin->>Panel: the employee's page: Leaving, the date
    Panel->>Server: their accounts by the inventories, the newest leave run on each, the drafts waiting
    Panel->>Panel: employee-leave on each computer and account not finished nor drafted: values checked, agents new enough
    Panel->>Server: in one transaction: the employee marked as left, the drafts together, one per key
    Admin->>Sign: sign Acme: the batch, each job shown and signed
    Sign->>Server: the signed jobs, their drafts gone
    Agent->>Server: poll: the job, its run told (job_runs.employee, job_values)
    Agent->>Server: the run's end (done, exit code)
    Admin->>Panel: the employee's page: finished, or drafted again where it isn't
```

## employee-remove

```mermaid
flowchart TD
    A[The account with this employee's mark,<br>local, not the administrator account] --> B{Disabled?}
    B -- "no: enabled" --> X[Refused: employee-leave first]
    B -- yes --> C[Its sessions signed out, told by its SID;<br>its other processes ended;<br>automatic sign-in as it off]
    C --> D{A profile?}
    D -- yes --> E[Waited for it to be unloaded,<br>2 minutes at most]
    E -- "still in use" --> Y[Failed: the account stays,<br>the job can run again]
    E --> R1{Still disabled,<br>still the employee's?}
    R1 -- yes --> F[The profile removed as Windows does it]
    R1 -- no --> Z[Failed: left as it is]
    D -- no --> R2{Still disabled,<br>still the employee's?}
    F --> R2
    R2 -- yes --> G[The account removed]
    R2 -- no --> Z
```

The account is read again by its SID before the profile and before the account go, since another job of the same
computer (the agent runs a few at once) may enable it meanwhile. Its SID may stay on the list of demoted
administrators (`state\accounts-demoted.txt`, which other jobs write at the same time): `Restore-Backup.ps1` skips
an account of this computer that is gone. Removing can't be undone: the panel prepares it once the leave's copy is
done, or when the administrator confirms the profile is to go ([A leaver's computer](#a-leavers-computer-from-the-panel)).

### A leaver's computer, from the panel

v1.3, requirement 31b. Once an employee has left, their page has the part "This employee's computers": each computer
where the inventory still shows one of their accounts. Each computer goes to someone new, in one of two ways.

- **"Prepare a reset"** drafts [`reset`](#reset) for the computer. Every account and file on it goes, and the
  computer comes back as a new one, enrolled by a person at its console.
- **"Give to"** an employee who stays opens that employee's page at "Give a computer", with the computer chosen and
  the leaver named (`?give=<computer>&from=<leaver>`). The give then shows "Remove their accounts here, with their
  profiles". When that box is checked, `employee-remove` is drafted for each of the leaver's accounts there, before
  the new employee's `employee-join`. Both are drafted together, to be signed together, and the removals come first,
  so a name of the leaver's is free for the join. Without the box, the join is drafted alone and the leaver's
  disabled accounts stay.

Decided 2026-12-14:
- **The profile.** Both a reset and a removal destroy the leaver's profile on the computer. So the panel prepares
  either only once the leave finished there on every account of theirs, with the profile copied to the company's
  share (a run that succeeded and named a share). Otherwise, for example when the copy keeps failing or no share
  was set, the administrator confirms that the profile goes without a copy. The removal's box is checked by default
  only after a copy. Neither is prepared while the leave still runs there or waits to be signed.
- **Others' accounts.** A reset is refused while an employee who stays has an account on the computer: the reset
  would remove theirs too. The page lists those employees and still offers "Give to". Others who left with an
  account there lose their profiles to a reset as well, so the same rules hold for them: no reset while their leave
  runs or waits there, and without each copy only with the administrator's word.
- **Accounts on their way.** A reset is also refused while an `employee-join` or `employee-adopt` for the computer
  waits, because it would remove the account that job makes or marks. That covers a join or an adoption drafted from
  the panel, one signed with a run not ended (one waiting past its expiry aside), and one done since the computer's
  newest inventory, which shows the account only from the next one, about an hour later. A successful one counts for
  a day at most until an inventory shows the account with its mark, since a report kept after the run may be older
  than it.
- **A reset pending.** While a reset of the computer is pending (drafted, or signed with a run not ended), neither a
  second reset nor any give or adoption on the computer is prepared: the reset would remove the account made or
  marked. A computer reset (marked as being reset, none pending) comes back as a new one, so it takes none either,
  and the page says to remove it from the panel once the new one is enrolled.
- **Waiting once.** A reset's draft waits once per computer (`reset:<computer>`). An `employee-remove` draft waits
  once per employee, computer and account. A second click drafts nothing more.
- **Not in the state.** A computer not in the newest state is listed but takes no job.
- **What it doesn't see.**
  - The checks run as the page asks, before the drafts are kept, so two administrators' different actions at the
    same instant (one's give, the other's reset of the same computer) can both be drafted.
  - A job drafted on the jobs page carries no key, so only its run is seen, once it is signed.
  - Each job is still shown whole in `wmanager-sign` before it is signed.

```mermaid
sequenceDiagram
    participant Admin as Administrator
    participant Panel
    participant Sign as wmanager-sign
    participant PC as The computer
    Note over Admin,Panel: the leaver's page,<br>the leave ended there
    alt Reset
        Admin->>Panel: Prepare a reset
        Note over Panel: refused while a leave there runs, without each copy<br>(unless confirmed), with an account of someone<br>who stays, a join or adoption on its way,<br>or a reset pending
        Panel->>Panel: reset drafted
    else Give to an employee who stays
        Admin->>Panel: Give to, an employee chosen
        Panel-->>Admin: their page, Give a computer, from the leaver
        Admin->>Panel: Prepare, removal checked
        Panel->>Panel: employee-remove for each account,<br>then employee-join, one batch
    end
    Admin->>Sign: wmanager-sign sign company
    Sign->>PC: the jobs, signed
    Note over PC: reset, or the accounts removed<br>and the new one made
```

## reset

Windows' reset, "remove everything" (`library/once/reset.ps1`): for a computer that goes to someone new after
`employee-leave` and its copy, when the administrator chooses a reset over a new account. It calls
`MDM_RemoteWipe`'s `doWipeMethod` as SYSTEM (the lost wipe's protected one, which can leave a computer that can't
start, isn't used), after it puts Windows' recovery environment back when that is off.

```mermaid
sequenceDiagram
    participant Admin as Administrator
    participant Server
    participant Agent as Agent (SYSTEM)
    participant Win as Windows
    Admin->>Server: the reset's job, signed in wmanager-sign
    Agent->>Server: its script fetched
    Agent->>Server: its run starts (as the script starts)
    Note over Server: the computer marked as being reset:<br>its BitLocker keys deleted,<br>none asked for or taken
    Agent->>Win: reagentc: the recovery environment on
    Agent->>Win: doWipeMethod
    alt Windows doesn't start the reset
        Win-->>Agent: an error
        Agent->>Server: its run ends with exit code 1
        Note over Server: the mark off at once,<br>its keys taken again
    else it does
        Win-->>Agent: 0
        Agent-->>Server: its end, when there is time
        Win->>Win: restarts, resets (about 50 minutes),<br>then Windows' setup
        Note over Win: a person at the screen makes an account<br>and installs wmanager: a new computer
    end
    opt the computer asks again an hour after the run's end (its start while it runs)
        Agent->>Server: a poll
        Note over Server: not reset: its run failed,<br>the mark off, its keys taken again
    end
```

The mark stands from the run's start, not its end: Windows restarts a few seconds after the call, so the run's end
may never come, and a run that ended without an exit code (the agent stopped as Windows restarted) keeps it. The
agent tells that start only as the script starts, once the script is fetched, and runs it only once the server has
it, so a fetch that fails or waits marks nothing; it gives no keys for an hour (and 5 minutes) after, unless the
script ends with an error, and ends a reset it couldn't tell the server of as refused. A second reset of the same
computer takes the mark's place, the first, done or still running, then failed (it didn't reset the computer). A reset computer comes back as a new one, with a new id, enrolled by the
person at its screen from the company's installer (its provisioning makes that account standard); the old one stays
in the panel, marked as being reset, until an administrator removes it. Windows Home's setup asks for a Microsoft
account, and a computer the company registered in Windows Autopilot goes to the company's sign-in
([trial 33](trials.md#trial-33-a-windows-reset-from-a-single-job-v13)).
