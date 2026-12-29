# Provisioning

What a run does to a computer, the administrator account, the backup and how to undo it, the package lists and the
scheduled update.

The company's installer provisions a computer right after enrolling it, in the same console, with the payload of the
version the company's state names ([Enrolling](agent.md#provisioning)); `wmanager-agent provision`, as an
administrator, runs it again. Without wmanager-agent it stops at once: wmanager does nothing without its server. What
it does follows the state's settings (the panel's settings form, signed with the state): the setting names below are
the state's (`admin_account`, `update_time`...). Provisioning is meant for a person at the console: when a safety
step fails (restore point, backup, no internet), it asks whether to continue; without a console the answer is "no"
and it stops before changing anything.

## Provisioning steps

1. Check for Windows 11, administrator rights and wmanager-agent, determine the computer name. With
   `admin_account` set, ask the passwords of the accounts (see [Administrator account](#administrator-account)): all
   questions come first, so the run can be left alone afterwards.
2. Check that the Chocolatey servers answer. Without internet the script asks whether to go on without installing
   programs (Enter = stop, nothing changed yet); the scheduled update installs them later.
3. System restore point. If it can't be created, the script asks whether to go on without it (Enter = stop).
   `Provision.ps1 -SkipRestorePoint` (run by hand) skips the restore point and the question.
4. Backup of Store apps and the registry, and the start of the undo journal (see [Backup and restore](#backup-and-restore)).
   If it fails, the script asks the same way.
5. Copy files to `C:\ProgramData\wmanager` and set permissions.
6. Rename the computer (if a name was given; takes effect after a restart).
   Then, with `admin_account`, the administrator account and the person signed in made a standard user.
7. Debloat: apps from the `remove_appx` list (from the system image and for all users), OneDrive, policies, Edge.
   For DevHome and the new Outlook it also removes the Windows Update entries (`UScheduler_Oobe`) that would install
   them again minutes after removal. An installation Windows has already started (in the first minutes after setup)
   can still finish once; the next scheduled update removes the app again.
8. Privacy: telemetry, the `DiagTrack` and `dmwappushservice` services, ads, suggestions, local-only search.
9. Chocolatey, package sources, installing the packages: the common list plus the lists of the computer's groups
   ([Package lists](#package-lists)).
10. The default browser for new accounts (`default_browser`, Chrome by default; DISM); existing users get the
    Settings page once.
11. Register the scheduled tasks (folder `\wmanager\`: `wmanager-Update`, `wmanager-Retry`, `wmanager-Notify`,
    `wmanager-Jobs`, `wmanager-Logon` and `wmanager-Startup`; the `wmanager-Event-*` tasks of the event scripts come
    with the first run of `wmanager-Jobs`).

Provisioning doesn't run the group scripts itself: it runs as the person at the console, and scripts must run as
SYSTEM. `wmanager-Jobs` runs them a few minutes after provisioning (or right after the restart). A computer the
company's state doesn't list yet gets only the groups of `default_new` ([Groups](groups.md)) until an administrator
adds it to the state.

User settings are applied to every existing profile and to the default profile (new accounts).

### OneDrive

If Desktop, Documents or Pictures are redirected to OneDrive in any profile (local, domain or Entra ID account),
or a profile's registry cannot be checked, the script **does not remove** OneDrive on that computer
and writes a warning to the log.

## Administrator account

With the state's setting `admin_account` (a name; empty = off), provisioning gives the computer a separate local
administrator account, and the person signed in at the computer becomes a standard user:
what needs administrator rights then asks for the administrator account (the UAC prompt).

At the start, before anything changes, it asks at the computer (passwords are not shown, typed twice, kept nowhere:
not in the configuration, the log or Loki):

1. The password of the administrator account. A new account needs one, and so does an account that exists but is
   disabled or has no password; otherwise Enter keeps its password (and anything else typed sets it anew). Accounts
   Windows makes itself (Administrator, Guest, DefaultAccount, WDAGUtilityAccount) are refused as `admin_account`,
   whatever they are called.
2. Whether the person signed in (the user of the computer's screen, not the account provisioning runs as after UAC)
   becomes a standard user, Enter = yes. Not asked when they are a standard user already.
3. A new password for that person, Enter = no change; then their current password (Enter = none), checked right away,
   three tries. The password is changed with the current one, as Ctrl+Alt+Del does: set without it, Windows would lose
   what it keeps under the old one (passwords saved in the browser and in Credential Manager, EFS files). Not asked for
   a Microsoft account (its password is changed at account.microsoft.com) or a domain account.

A new password that the password rules of the computer (length, complexity) refuse is asked again right away, not
found out in the middle of the run.

Then, after the backup, in this order:

- The administrator account is created (password never expires), or enabled; added to the Administrators group and
  hidden from the sign-in screen (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList`).
- The UAC prompt asks for a name and a password (the policy "Enumerate administrator accounts on elevation" disabled:
  `EnumerateAdministrators = 0` in `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI`). It lists only
  the administrators the sign-in screen shows, so with the account hidden it would offer nothing but "No". A standard
  user types the account's name and password there.
- Checked: enabled and in the Administrators group. If not, the step stops here and nobody loses administrator rights.
- The person's password is changed. If Windows refuses (the password history of the computer, for example), the log
  says so and their password stays as it was.
- The person is written down for the restore (`state\accounts-demoted.txt`) and removed from the Administrators group.

If the computer signs in automatically as an account whose password was just changed (the person, or an
administrator account that existed), automatic sign-in is turned off: with the old password it would fail at the next
start, and keeping the new one would leave it stored on the computer. Windows keeps that password in the LSA secret
`DefaultPassword` (set up by Windows Setup, netplwiz or Sysinternals Autologon), or as plain text in the registry
value of that name in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` (set by hand or by a script;
any user can read that key). Provisioning sets `AutoAdminLogon = 0`
and removes `DefaultPassword` from both places, and `AutoLogonCount`; the log says so. Automatic sign-in as another
account, or when no password changes, stays as it is. `Restore-Backup.ps1` doesn't turn it on again (the old password
no longer works); set it up again by hand if it's needed.

Nobody becomes a standard user when nobody is signed in, when the person signed in can't be determined (a cloud
account offline, for example), when the administrator account itself is signed in, or when the answer was no. Without a console (provisioning not run by a person at the computer, e.g. over SSH) nothing is asked
and the accounts stay as they are; the log has a warning. Only membership of the Administrators group itself is
removed: an account that is an administrator through a group in it (a domain group, an Entra ID role) stays one, and
the log warns about such groups.

`Restore-Backup.ps1` asks whether to make those people administrators again, and shows the administrator account on
the sign-in screen and in the UAC prompt again (journaled registry values); the account itself stays, to be removed by
hand if not needed.

## Backup and restore

Before changing anything, provisioning writes a backup to `C:\ProgramData\wmanager\state\backup\<date>\`
(readable only by Administrators and SYSTEM; the first backup, marked with `first.txt`, and the latest one are kept):

| File | Content |
| --- | --- |
| `appx-installed.csv`, `appx-provisioned.csv` | Store apps installed for users and in the system image |
| `oem-default-associations.xml` or `.none` | Default apps for new accounts (`System32\OEMDefaultAssociations.xml`, which DISM import writes), or a marker that there were none |
| `machine-NN.reg`, `user-pNN-<profile>-NN.reg` | Registry branches that debloat and privacy change; user files use `HKEY_CURRENT_USER`, so that user can import them |
| `manifest.txt` | Which key went to which file, and which keys did not exist |

The undo journal `state\backup\journal.jsonl` records, for every registry value wmanager changes during provisioning,
its state before the very first change (old value and type, or "did not exist"); for a key it deletes (the
`UScheduler_Oobe` entries) that means every value in it, so the key comes back on restore. Each entry is written the moment the
value changes, so an interrupted run loses nothing. It is shared by all provisioning runs.

To undo, run on the computer as administrator:

```powershell
powershell -ExecutionPolicy Bypass -File C:\ProgramData\wmanager\Restore-Backup.ps1
```

It asks for confirmation, then puts every journaled value back (or removes it, and removes keys wmanager created
if they are empty; one Windows doesn't let go, such as the Widgets policy key `Dsh`, stays, with a note in the log:
an empty key changes nothing) for the computer and for every profile that still exists. Changes users made later in the same
keys are left alone. It also restores the default apps for new accounts from the first backup (or the Windows defaults
if there were none), lists Store apps
removed since then, and offers to disable the wmanager tasks (otherwise the scheduled update applies debloat again).
Restart the computer afterwards.

It asks whether to make the people provisioning made standard users administrators again (see
[Administrator account](#administrator-account)).

Not undone: removed Store apps (reinstall from the Store) and OneDrive (reinstall from Microsoft), installed
Chocolatey packages, what group scripts changed, the computer name, the administrator account (it stays), passwords and automatic sign-in turned off with them. Settings the scheduled update applies to profiles created after provisioning
are not in the journal, nor are `UScheduler_Oobe` entries that Windows created after provisioning and the scheduled update deleted. Programs and system files can be rolled back with the system restore point.

## Package lists

The company's state holds a common list (`choco-reqs.txt`, every computer the state lists) and each group's
(`groups/<group>/choco-reqs.txt`), edited in the panel ([Groups](groups.md)), whose catalog suggests packages with the
flags they need (Chrome, LibreOffice, Acrobat Reader, 7-Zip, VLC, RustDesk...); nothing is installed until a list
names it. `examples/choco-reqs.txt` is a list to start from. A line per package:

```
googlechrome !noupdate        # install the latest, don't update (it updates itself)
libreoffice-fresh             # latest, kept up to date
libreoffice-fresh@latest      # same thing, written explicitly
7zip@24.8.0                   # pinned version (choco pin), never updated
vlc | --params "/NoDesktopShortcut"   # extra choco parameters
firefox !signer="Mozilla Corporation"   # a download whose checksum doesn't match: its signature decides
```

- Write a pinned version exactly as `choco list` shows it (e.g. `24.8.0`).
- Changing the version number in the list changes the installed version on the next run (downgrades too).
- A new package on the list is installed on the next run. Packages removed from the list are not uninstalled.
- The panel checks a list as the payload parses it (an unknown option, a package twice) and shows the merge's result
  per computer; `wmanager-sign` checks it again before it signs.
- A list is part of the signed state, so only what an administrator signed reaches the computers. The part after
  `|` goes to choco as it is (even `--source` pointing to another server): read it before you sign.

### A checksum that doesn't match

Some programs are always published at the same address, the newest version replacing the last one (Chrome, for
one). Their Chocolatey package holds the checksum of the version it was made for, so from a new release until its
maintainer updates the package, choco refuses the download: `Checksum for '...' did not meet '...'`.

For such a package wmanager checks the download's Authenticode signature instead. It must be valid and by the
publisher given with `!signer="Name"` (the name in the signer's certificate, its CN, as the file's Properties >
Digital Signatures show it; in quotes when it has spaces). `googlechrome` needs nothing: `Google LLC` is built in.
With the right signature, choco runs once more with the checksum of that very file: it uses the copy it downloaded,
so only that file gets installed, without downloading it again (wmanager fetches it only if that copy is gone, and
checks that one the same way). A download that isn't signed, or is signed by
someone else, is not installed (an error in the log). Without a publisher the log says that the next update tries
again; by then the package has usually been updated.

Checksums given this way are not kept for later upgrades: each one is checked anew. `--ignore-checksums` after `|`
also gets such a package installed, but then nothing checks the download at all.

Not for a pinned version (`7zip@24.8.0`): the address then serves another version, which choco would record as the
pinned one, so the package is not installed and the log says why. Nor when the line gives a checksum of its own after
`|`. The checksum given applies to every download of the package, so a package that downloads several files, one of
them still matching the package, fails the second run too: then nothing is installed.

## Scheduled update

- `wmanager-Update` (SYSTEM): scheduled by `update_days` and `update_time`, every day at 12:00 by default
  (Monday alone makes it weekly), in local time, also after the clocks change for summer or winter.
  After a missed run it starts right after boot, so a computer that was off for a few days catches up with one run.
  It installs Chocolatey if it is missing, installs new packages of the lists, upgrades packages that are neither
  pinned nor `!noupdate`, reruns debloat and the privacy settings (`rerun_debloat`), sets the default browser, and
  updates its own schedule if the state's changed. Chocolatey's installer (`chocolatey_install_url`) is fetched into
  a new folder of its own that only SYSTEM and the administrators may write (under `state\private-new`, never
  SYSTEM's TEMP, where any user may make files) and runs from there, its own temporary files there too.
  Chocolatey's own (`https://community.chocolatey.org/install.ps1`) runs only when it is validly signed
  (Authenticode) by "Chocolatey Software, Inc" (its certificate's name, no period after "Inc"); a company's mirror (any
  other address) only when the settings give its SHA-256 (`chocolatey_install_sha256`,
  [level 6](state.md#what-a-state-holds)) and the file matches it. A mirror without one is refused before anything is
  fetched, and a file that fails its check is removed, never run.
- A computer that is usually off at `update_time` runs the missed update about 10 minutes after every boot (Windows waits
  that long with missed tasks), next to the hourly jobs. Pick an `update_time` when the computers are usually on.
- A package whose program is running (`running_process_map`) is deferred; `wmanager-Retry` tries again 2 minutes after sign-in.
  An empty process list (as for `rustdesk`, which always runs as a service) means the package is never deferred.
- When a restart is needed, `wmanager-Notify` shows the user a notification. The computer never restarts on its own.
- It also runs the group scripts whose content changed or that failed before (after debloat). When the state names
  another wmanager version for the computer, it first switches to it: the release wmanager-agent fetched and checked
  ([Updates](agent.md#updates)).
- Runs never overlap. When the hourly `wmanager-Jobs` is busy (e.g. both start after a boot), the update waits up
  to 50 minutes for it; if it is still busy, `wmanager-Retry` does the full run at the next sign-in. The hourly
  run skips its turn when another run is busy, and provisioning waits up to 10 minutes. The update starts
  `wmanager-Jobs` when it ends, so what came due meanwhile (a job's turn or its time) runs right after.
- Without internet (the Chocolatey servers don't answer) the update changes nothing
  and reports nothing; `wmanager-Retry` does the full run at the next sign-in.

Manual run: `Start-ScheduledTask -TaskPath '\wmanager\' -TaskName 'wmanager-Update'`.
