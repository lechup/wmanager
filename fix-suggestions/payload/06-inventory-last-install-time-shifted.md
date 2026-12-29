# The inventory's last_install is off by the computer's UTC offset

- Severity: minor
- Confidence: confirmed by reading (Windows Update's history dates are UTC with no kind; the library's two other readers of the same value treat them so); not run
- Where: lib/Inventory.ps1:316 (and the comparison at :321); compare library/jobs/daily/check-updates.ps1:29-32 and library/jobs/daily/system-report.ps1:75 (and :71)

## What is wrong

```powershell
last_install = $(if ($ok) { $ok.Date.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', ...) } else { $null })
...
failed_30d = @($installs | Where-Object { (...) -and $_.Date -gt (Get-Date).AddDays(-30) }).Count
```

`IUpdateHistoryEntry.Date` is UTC and arrives in PowerShell as a `DateTime` of kind `Unspecified`.
`ToUniversalTime()` takes an unspecified time for local time and shifts it by the UTC offset once more. The library
knows the value is UTC: `check-updates.ps1` and `system-report.ps1` call `.Date.ToLocalTime()` on the same property.
`Get-WmUpdateLastSearch` (lib/WindowsUpdate.ps1:84-86) formats its UTC value with `Z` and no conversion, correctly.

## How it fails

On a computer in Poland in summer (UTC+2) an update installed at 10:00 UTC is reported as
`last_install: ...T08:00:00Z`; the panel shows the install two hours early, and the server records a "change" of the
value if the computer's time zone or DST changes. The 30-day comparison at :321 (and system-report.ps1:71) compares
a UTC time with local time: an install that failed just inside the limit is counted or not by the offset.

## How to fix

```powershell
$utc = { param($d) [datetime]::SpecifyKind([datetime]$d, [DateTimeKind]::Utc) }
last_install = $(if ($ok) { (& $utc $ok.Date).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $null })
...
$limit = [datetime]::UtcNow.AddDays(-30)
failed_30d = @($installs | Where-Object { (...) -and $_.Date -gt $limit }).Count
```

and the same `UtcNow` limit in system-report.ps1:71 (check-updates.ps1 already converts before comparing).

## How to test

Pester (tests/Inventory.Tests.ps1): the update session mocked (as the tests already stand in for COM objects) with a
history entry whose `Date` is `[datetime]'2026-07-01T10:00:00'` (kind Unspecified); with the process's time zone
not UTC (`[TimeZoneInfo]::ClearCachedData()` after setting `TZ` on Linux, or a fixed-offset check that the result
equals `2026-07-01T10:00:00Z` whatever the zone), assert `inventory.updates.last_install` is `2026-07-01T10:00:00Z`.
