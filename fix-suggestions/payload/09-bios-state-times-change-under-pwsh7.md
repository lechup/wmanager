# Under PowerShell 7 the BIOS password items' "wrong tries since this start" counter resets on every run

- Severity: minor
- Confidence: confirmed by reading (PowerShell 7's `ConvertFrom-Json` turns ISO 8601 strings into `DateTime`; Windows PowerShell 5.1 doesn't); production runs 5.1, so today this shows only where the payload or its tests run under pwsh
- Where: lib/BiosPassword.ps1:173 (`Get-WmBiosBoot`, format `o`), :184-186 (`Read-WmBiosState`), :355, :494, :627 (the comparison)

## What is wrong

```powershell
if ($e) { return $e.TimeCreated.ToUniversalTime().ToString('o') }          # e.g. 2026-12-29T07:15:02.1234567Z
...
try { $kept = $text | ConvertFrom-Json } catch { return $s }
foreach ($k in @('pending', 'boot', ..., 'told', 'said', 'removed', 'settingboot', ...)) { $s.$k = [string]$kept.$k }
...
if ($State.boot -ne $Boot) { $State.boot = $Boot; $State.wrong = 0 }       # (a restart: the BIOS's count starts again)
```

In PowerShell 7 `ConvertFrom-Json` returns `boot` (and `told`, `removed`, `settingboot` when they hold times) as
`[datetime]`; `[string]` of it is `12/29/2026 07:15:02`, never equal to the `o` text `Get-WmBiosBoot` gives. So the
state looks like "another start" at every run and `wrong` is set to 0.

The repository requires the payload to work under both (docs/testing.md runs the Pester tests under both), and this
guard exists because "the makers' BIOSes lock after a few wrong tries".

## How it fails

Under pwsh, with a company BIOS password secret that is wrong for this computer: each hourly run of
`bios-password` tries it again, `wrong` never reaches `$script:WmBiosWrongPerStart`, and after a few runs the BIOS
locks its password interface until the next restart (on some models: until a person unlocks it).

## How to fix

In `Read-WmBiosState`, give a value that came back as a time its `o` text again, so the state reads the same
under both versions:

```powershell
foreach ($k in @('pending', 'boot', 'trying', 'rest', 'problem', 'told', 'said', 'removed', 'settingboot', 'settingmaybe')) {
    $v = $kept.$k
    if ($v -is [datetime]) { $v = $v.ToUniversalTime().ToString('o') }   # PowerShell 7's ConvertFrom-Json
    $s.$k = [string]$v
}
```

(PowerShell 7.5 and later also have `ConvertFrom-Json -DateKind String`; the check above needs no version test.)
The same is worth doing wherever a state file's time is read back and compared as text.

## How to test

Pester (tests/BiosPassword.Tests.ps1, runs under both versions in CI): write a state with
`boot = '2026-12-29T07:15:02.1234567Z'` and `wrong = 2` through `Write-WmBiosState`, read it with
`Read-WmBiosState`, and assert `boot` is exactly the same text and that the function at :355 called with the same
`$Boot` leaves `wrong` at 2.
