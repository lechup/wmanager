# Chocolatey's installer is saved under a fixed name in SYSTEM's user-writable TEMP and run as SYSTEM unchecked

- Severity: important
- Confidence: confirmed (by reading the call path and Windows' default ACL of `C:\Windows\Temp`; not run on a computer)
- Where: lib/Choco.ps1:189-195 (`Install-WmChocolatey`), reached as SYSTEM from Update-Packages.ps1:118

## What is wrong

```powershell
$url = Get-WmSetting $Config 'ChocolateyInstallUrl' 'https://community.chocolatey.org/install.ps1'
$installer = Join-Path $env:TEMP 'wmanager-choco-install.ps1'
Invoke-WebRequest -Uri $url -OutFile $installer -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
$out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer 2>&1
```

`Update-Packages.ps1` runs as SYSTEM (the task `wmanager-Update`) and calls `Install-WmChocolatey` whenever
`choco.exe` is missing: after an offline provisioning (which leaves the install to the scheduled update), or when
Chocolatey was removed or broken. For SYSTEM `$env:TEMP` is `C:\Windows\Temp`. Windows' default ACL there gives
`BUILTIN\Users` the right to create files and folders (they can't list it), and whoever creates a file is its owner
with full control (CREATOR OWNER).

Two things follow:

1. The file's name is fixed. A standard user can create `C:\Windows\Temp\wmanager-choco-install.ps1` beforehand.
   `Invoke-WebRequest -OutFile` then writes into the existing file: its owner and ACL stay the user's. Between the end
   of the download and `powershell.exe -File` reading it, the user can rewrite it (a loop that keeps writing, or an
   opportunistic lock on the file, wins this reliably).
2. Nothing checks what was downloaded: no Authenticode signature, no hash. Everything else the payload runs is
   hash-checked against the signed state; this one script is run as SYSTEM on the strength of its URL alone.

## How it fails

A standard user on a computer where Chocolatey isn't installed yet (or who waits for a repair) creates
`C:\Windows\Temp\wmanager-choco-install.ps1`, keeps the handle or a rewriting loop going, and starts the update
(a sign-in starts the pending run; `update-now` from the panel; or the daily time). SYSTEM downloads the real installer
into the user's file, the user replaces its content, SYSTEM runs it: code execution as SYSTEM.

## How to fix

- Download into a folder only SYSTEM and the administrators can write (a fresh folder under
  `state\private-new`, made with `Set-WmExplicitAcl` before the download; or `Write-WmPrivateFile` with the bytes of
  `Invoke-WebRequest`'s response), never into `$env:TEMP`.
- Check the file before running it, with the file held open so it can't change in between (as
  `Get-WmSignedFileHash` does for packages): Authenticode status `Valid` and the signer's subject
  `Chocolatey Software, Inc.`. When `ChocolateyInstallUrl` is the company's own mirror, accept a SHA-256 the state
  gives instead (a new setting), and refuse otherwise.

```powershell
$dir = Join-Path $script:WmStateDir ('private-new\choco-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
Set-WmExplicitAcl -Path $dir                       # SYSTEM and administrators only, before anything is in it
$installer = Join-Path $dir 'install.ps1'
try {
    Invoke-WebRequest -Uri $url -OutFile $installer -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
    $sig = Get-AuthenticodeSignature -LiteralPath $installer
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Chocolatey Software, Inc\.') {
        throw (New-WmError 'choco.installer_not_signed')
    }
    $out = & $ps -NoProfile -ExecutionPolicy Bypass -File $installer 2>&1
} finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
```

(Also call `powershell.exe` by its full path under `$env:SystemRoot`, as the rest of the payload does.)

## How to test

Pester (tests/PackageLists.Tests.ps1 or a new Choco.Tests.ps1), with `Invoke-WebRequest`, `Get-AuthenticodeSignature`
and the installer's run mocked:
- the path given to `Invoke-WebRequest -OutFile` is under `$script:WmStateDir`, not under `$env:TEMP`, and differs
  between two calls;
- with the signature mocked as `NotSigned`, or `Valid` with another subject, the installer is not run and
  `Install-WmChocolatey` throws;
- the folder is removed afterwards in both cases.
