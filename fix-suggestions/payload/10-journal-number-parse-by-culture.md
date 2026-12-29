# Restoring a journaled DWord/QWord parses its text with the computer's culture

- Severity: minor
- Confidence: plausible (the culture-dependent call is confirmed; that .NET Framework refuses the ASCII minus under the cultures whose negative sign is U+2212 was not run here)
- Where: lib/Backup.ps1:213-214 (`Restore-WmJournalEntry`); the text is written by lib/Common.ps1:525 (`Get-WmJournalValueState`: `[string]$raw`)

## What is wrong

```powershell
if ($kind -eq 'DWord') { $value = [int]::Parse([string]$Entry.Value) }
elseif ($kind -eq 'QWord') { $value = [long]::Parse([string]$Entry.Value) }
```

The journal keeps a number as PowerShell's `[string]` of it, which is culture-invariant (`-1` for a DWord with its
high bit set, as the registry API returns DWords as signed). `[int]::Parse(string)` uses the current culture. On
Windows 10 and later several cultures (Swedish, Norwegian, Finnish, Croatian, Slovenian, Lithuanian and others) have
U+2212 as their negative sign, and .NET Framework's parser then doesn't accept `-`.

## How it fails

`Restore-Backup.ps1` on a computer with such a culture, with a journaled value that was `0xFFFFFFFF` (or any DWord
of `0x80000000` and above) before wmanager changed it: `Parse` throws, the entry is logged as
`backup.value_restore_failed` and the value stays as wmanager set it. Values below `0x80000000` are not affected.

## How to fix

```powershell
$inv = [Globalization.CultureInfo]::InvariantCulture
if ($kind -eq 'DWord') { $value = [int]::Parse([string]$Entry.Value, $inv) }
elseif ($kind -eq 'QWord') { $value = [long]::Parse([string]$Entry.Value, $inv) }
```

## How to test

Pester (tests/Backup.Tests.ps1): set `[Threading.Thread]::CurrentThread.CurrentCulture = 'sv-SE'` for the test,
restore an entry `{ Kind = 'DWord'; Value = '-1'; Existed = $true }` into a test key (the tests' registry stand-in),
and assert it returns `$true` and the value written is `-1` (`0xFFFFFFFF`). Put the culture back afterwards.
