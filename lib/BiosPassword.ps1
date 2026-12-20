# Each computer's own BIOS password (v1.4, part 33c; decided 2026-12-19, docs/v1.4.md "Drivers and BIOS"): set in the
# BIOS through its maker's WMI interface (Dell's, Lenovo's, HP's; no maker's tool), by the library's item
# bios-password (a group script) and its single job bios-password-new (after one was shown). The agent makes the
# password and sends it to the server before it is set (`wmanager-agent bios-password`, which gives it on its standard
# output only once the server holds it: kept in a variable here, never on a command line nor in an output); the item
# tells the agent when the BIOS took it (`taken <id>`). A set whose outcome isn't known keeps both: the next run tries
# the passwords the BIOS may have in turn, one wrong try a run (the makers' BIOSes lock after a few, until a restart),
# which a file of the payload's state keeps (the ids only). Why the item can't set one goes to the panel through the
# agent (`problem`). Needs lib\WakeOnLan.ps1 loaded first (the makers' interfaces). The makers' interfaces are tested
# against mocks: a real Dell, Lenovo and HP are tried before the release. Compatible with Windows PowerShell 5.1.

# The agent's program, in the 64-bit Program Files (the administrators' only), also from a 32-bit PowerShell
$script:WmBiosAgentExe = ''
foreach ($pf in @($env:ProgramW6432, $env:ProgramFiles)) {
    if ($pf) { $script:WmBiosAgentExe = Join-Path $pf 'wmanager\wmanager-agent.exe'; break }
}

# The tries of the pending one (its id, the boot they were in, the passwords the BIOS refused, the one being tried, and
# whether the BIOS took it before the agent was told): SYSTEM's and the administrators' only, as the state
$script:WmBiosTriesFile = Join-Path $env:ProgramData 'wmanager\state\bios-password-tries.json'

# The makers' password changes: Dell's SecurityInterface (BIOSes since 2018), Lenovo's Lenovo_SetBiosPassword (its
# supervisor password, "pap"), HP's HP_BIOSSettingInterface ("Setup Password")
$script:WmDellPasswordCodes = @{ 1 = 'failed'; 2 = 'invalid parameter (its password rules?)'; 4 = 'not supported'; 5 = 'memory error'; 6 = 'protocol error' }
$script:WmHpPasswordCodes = @{ 1 = 'not supported'; 2 = 'unknown error'; 3 = 'timeout'; 4 = 'failed'; 5 = 'invalid parameter (its password rules?)' }

# Runs `wmanager-agent bios-password` with its arguments (never a password): its exit code, what it printed (JSON,
# read: $null when it printed none) and its errors. Its output is never written anywhere.
function Invoke-WmAgentBiosPassword {
    param([string[]]$Arguments = @())
    if (-not $script:WmBiosAgentExe -or -not (Test-Path -LiteralPath $script:WmBiosAgentExe -PathType Leaf)) {
        throw 'wmanager-agent isn''t installed: the computer''s own BIOS password needs it'
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:WmBiosAgentExe
    $psi.Arguments = (@('bios-password') + $Arguments) -join ' '
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object Text.UTF8Encoding $false
    $psi.StandardErrorEncoding = New-Object Text.UTF8Encoding $false
    $p = [Diagnostics.Process]::Start($psi)
    try {
        $p.StandardInput.Close()
        $out = $p.StandardOutput.ReadToEndAsync()
        $err = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(240000)) {
            try { $p.Kill() } catch { }
            throw 'wmanager-agent bios-password gave no answer in 4 minutes'
        }
        $p.WaitForExit()
        $json = $null
        if ($p.ExitCode -eq 0 -and $out.Result.Trim()) { $json = $out.Result | ConvertFrom-Json }
        return [pscustomobject]@{ ExitCode = $p.ExitCode; Json = $json; Errors = $err.Result.Trim() }
    } finally {
        $p.Dispose()
    }
}

# Whether the BIOS has its maker's password interface (none: an older model, or another maker's).
function Test-WmBiosInterface {
    param([Parameter(Mandatory)][string]$Maker)
    switch ($Maker) {
        'dell' { return [bool](@(Get-WmCim -Namespace $script:WmDellSecurity -Class 'PasswordObject' -Filter "NameId='Admin'").Count) }
        'lenovo' { return [bool](@(Get-WmCim -Namespace $script:WmLenovo -Class 'Lenovo_BiosPasswordSettings').Count) }
        'hp' { return [bool](@(Get-WmCim -Namespace $script:WmHp -Class 'HP_BIOSPassword' -Filter "Name='Setup Password'").Count) }
    }
    $false
}

# The BIOS's administrator password changed from Old ('' none) to New through its maker's interface: 'set', or
# 'refused' when the BIOS says the old one is wrong (a wrong try, which it counts); throws when it refuses for another
# reason (never with a password in the message), or when its answer doesn't come (the outcome not known).
function Set-WmBiosAdminPassword {
    param([Parameter(Mandatory)][string]$Maker, [string]$Old = '', [Parameter(Mandatory)][string]$New)
    switch ($Maker) {
        'dell' {
            $bytes = [byte[]]@()
            if ($Old) { $bytes = [System.Text.Encoding]::UTF8.GetBytes($Old) }
            $r = Invoke-WmCim -Namespace $script:WmDellSecurity -Class 'SecurityInterface' -Method 'SetnewPassword' -Arguments @{
                SecType = [uint32]([int][bool]$Old); SecHndCount = [uint32]$bytes.Length; SecHandle = $bytes
                NameId = 'Admin'; OldPassword = $Old; NewPassword = $New }
            if ($null -ne $r.Status -and [int]$r.Status -eq 0) { return 'set' }
            if ($null -ne $r.Status -and [int]$r.Status -eq 3) { return 'refused' }
            throw "the BIOS refused the new password: $($script:WmDellPasswordCodes[[int]$r.Status]) ($($r.Status))"
        }
        'lenovo' {
            $null = Get-WmLenovoAuth $Old
            $null = Get-WmLenovoAuth $New   # (each as Lenovo's interface carries it, or refused before any try)
            $r = Invoke-WmCim -Namespace $script:WmLenovo -Class 'Lenovo_SetBiosPassword' -Method 'SetBiosPassword' -Arguments @{
                parameter = "pap,$Old,$New,ascii,us" }
            switch ([string]$r.return) {
                'Success' { return 'set' }
                'Access Denied' { return 'refused' }
            }
            throw "the BIOS refused the new password: $($r.return)"
        }
        'hp' {
            $r = Invoke-WmCim -Namespace $script:WmHp -Class 'HP_BIOSSettingInterface' -Method 'SetBIOSSetting' -Arguments @{
                Name = 'Setup Password'; Value = '<utf-16/>' + $New; Password = '<utf-16/>' + $Old }
            if ($null -ne $r.Return -and [int]$r.Return -eq 0) { return 'set' }
            if ($null -ne $r.Return -and [int]$r.Return -eq 6) { return 'refused' }
            throw "the BIOS refused the new password: $($script:WmHpPasswordCodes[[int]$r.Return]) ($($r.Return))"
        }
    }
    throw "no BIOS interface of the maker $Maker"
}

# This boot, as Windows counts them (each start, Fast Startup's too: its BIOS starts again, its wrong tries forgotten).
function Get-WmBiosBoot {
    $e = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Boot'; Id = 27 } `
            -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($e) { return [string]$e.RecordId }
    [string](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')
}

# The tries of a pending one in this boot (a new pending one, or a restart, starts them again).
function Read-WmBiosTries {
    param([Parameter(Mandatory)][string]$Pending, [Parameter(Mandatory)][string]$Boot, [string]$Path = $script:WmBiosTriesFile)
    $t = [pscustomobject]@{ pending = $Pending; boot = $Boot; refused = @(); trying = ''; set = $false }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $t }
    try {
        $kept = [IO.File]::ReadAllText($Path) | ConvertFrom-Json
    } catch {
        return $t   # (not as written: started again)
    }
    if ([string]$kept.pending -ne $Pending) { return $t }
    $t.set = [bool]$kept.set
    $t.trying = [string]$kept.trying
    if ([string]$kept.boot -eq $Boot) { $t.refused = @($kept.refused | ForEach-Object { [string]$_ }) }
    $t
}

function Write-WmBiosTries {
    param([Parameter(Mandatory)]$Tries, [string]$Path = $script:WmBiosTriesFile)
    $dir = Split-Path $Path -Parent
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $json = [pscustomobject]@{ pending = $Tries.pending; boot = $Tries.boot; refused = @($Tries.refused); trying = $Tries.trying
                               set = [bool]$Tries.set } | ConvertTo-Json -Compress
    [IO.File]::WriteAllText($Path, $json, (New-Object Text.UTF8Encoding $false))
}

# Tells the server, through the agent, why the item can't set one ('' none now); a line when it couldn't.
function Set-WmBiosPasswordProblem {
    param([string]$Problem = '')
    $word = $Problem
    if (-not $word) { $word = 'none' }
    $r = Invoke-WmAgentBiosPassword -Arguments @('problem', $word)
    if ($r.ExitCode -ne 0) { "The server wasn't told why (wmanager-agent bios-password problem: $($r.ExitCode)); the next run tells it." }
}

# The item's work (bios-password; -Fresh: the job bios-password-new, a new one beside the current one): its lines,
# then its exit code, last (0 done; 75 not now: the server doesn't hold the new one yet, a Lenovo waiting for its first
# password by hand, or a password the BIOS refused, the next run trying the next; 1 when it can't).
function Invoke-WmBiosPasswordItem {
    param([string]$SecretName = '', [string]$Secret = '', [switch]$Fresh, [string]$Maker = (Get-WmBiosMaker), [string]$Boot = '')
    if (-not $Maker -or -not (Test-WmBiosInterface -Maker $Maker)) {
        Set-WmBiosPasswordProblem 'maker'
        'Not a Dell, Lenovo or HP, or a BIOS without its maker''s interface: its password is set by hand (wmanager makes none).'
        return 0
    }
    $ask = { param([string[]]$a)
        $r = Invoke-WmAgentBiosPassword -Arguments $a
        if ($r.ExitCode -eq 75) { return $null }
        if ($r.ExitCode -ne 0 -or $null -eq $r.Json) { throw "wmanager-agent bios-password $($a -join ' '): $($r.ExitCode) $($r.Errors)" }
        $r.Json
    }
    $notHeld = 'The server doesn''t hold the computer''s new BIOS password yet: nothing set (the next run tries again).'
    $args0 = @()
    if ($Fresh) { $args0 = @('new') }
    $p = & $ask $args0
    if ($null -eq $p) { $notHeld; return 75 }
    $has = Test-WmBiosPassword -Maker $Maker
    if (-not $p.pending) {
        if ($has) {
            Set-WmBiosPasswordProblem ''
            "The BIOS has a password; wmanager holds the computer's own ($($p.current.id))."
            return 0
        }
        # The BIOS has none (cleared at the computer, a new board): a new one, set
        $p = & $ask @('new')
        if ($null -eq $p) { $notHeld; return 75 }
    }
    $pending = $p.pending
    if (-not $has -and $Maker -eq 'lenovo') {
        Set-WmBiosPasswordProblem 'lenovo-first'
        if ($SecretName) {
            "A Lenovo's first supervisor password can't be set through its interface: set the company's temporary one (the secret $SecretName) by hand in the BIOS's setup; the next run changes it to the computer's own."
            return 75
        }
        'A Lenovo''s first supervisor password can''t be set through its interface: set one by hand in the BIOS''s setup and name its secret in BiosPasswordSecret; the BIOS is left without one.'
        return 1
    }
    if (-not $Boot) { $Boot = Get-WmBiosBoot }
    $tries = Read-WmBiosTries -Pending $pending.id -Boot $Boot
    $taken = {
        $r = Invoke-WmAgentBiosPassword -Arguments @('taken', $pending.id)
        if ($r.ExitCode -ne 0) {
            "The BIOS took the computer's own password $($pending.id); the agent wasn't told (wmanager-agent bios-password taken: $($r.ExitCode) $($r.Errors)): the next run tells it."
            return 75
        }
        Remove-Item -LiteralPath $script:WmBiosTriesFile -Force -ErrorAction SilentlyContinue
        "The BIOS took the computer's own password $($pending.id); the server holds it."
        return 0
    }
    if ($tries.set) { return (& $taken) }
    # What the BIOS may have, in turn: none; else (the one a try left unknown: maybe the new one, first) the current
    # one, the earlier ones, the company's, and the new one (set, its taking lost) when the agent held one before
    $candidates = @()
    if (-not $has) {
        $candidates += [pscustomobject]@{ Key = 'none'; Name = 'none'; Password = '' }
    } else {
        $own = @()
        if ($p.current) { $own += [pscustomobject]@{ Key = "current:$($p.current.id)"; Name = "the current one ($($p.current.id))"; Password = [string]$p.current.password } }
        foreach ($e in @($p.earlier)) {
            if ($e) { $own += [pscustomobject]@{ Key = "earlier:$($e.id)"; Name = "an earlier one ($($e.id))"; Password = [string]$e.password } }
        }
        $new = [pscustomobject]@{ Key = "pending:$($pending.id)"; Name = "the new one ($($pending.id))"; Password = [string]$pending.password }
        if ($tries.trying) { $candidates += $new }
        $candidates += $own
        if ($SecretName -and $Secret) { $candidates += [pscustomobject]@{ Key = 'secret'; Name = "the company's ($SecretName)"; Password = $Secret } }
        if (-not $tries.trying -and $own.Count -gt 0) { $candidates += $new }
    }
    $left = @($candidates | Where-Object { $tries.refused -notcontains $_.Key })
    if ($left.Count -eq 0) {
        if ($candidates.Count -eq 0) {
            Set-WmBiosPasswordProblem 'unknown'
            'The BIOS has a password wmanager doesn''t hold: name the company''s in BiosPasswordSecret, or remove it at the computer; the BIOS is left as it is.'
        } else {
            Set-WmBiosPasswordProblem 'refused'
            'The BIOS refused every password wmanager holds and the company''s: it has another one set by hand, or locked itself after wrong tries until a restart (tried again after it).'
        }
        return 1
    }
    $c = $left[0]
    $tries.trying = $c.Key
    Write-WmBiosTries -Tries $tries
    $result = Set-WmBiosAdminPassword -Maker $Maker -Old $c.Password -New ([string]$pending.password)   # (throws: the try stays unknown)
    $tries.trying = ''
    if ($result -eq 'refused') {
        $tries.refused = @($tries.refused) + $c.Key
        Write-WmBiosTries -Tries $tries
        "The BIOS refused $($c.Name) as its password: the next run tries the next one (one wrong try a run)."
        return 75
    }
    $tries.set = $true
    Write-WmBiosTries -Tries $tries
    & $taken
}

# The computer's own password for an item that sets the BIOS (wake-on-lan): what the agent holds, nothing made nor
# sent. Password: the current one ('' none); Changing: a change is under way (a pending or earlier one: the BIOS may
# have either; the item bios-password settles it), or the agent is busy with it.
function Get-WmBiosOwnPassword {
    if (-not $script:WmBiosAgentExe -or -not (Test-Path -LiteralPath $script:WmBiosAgentExe -PathType Leaf)) {
        return [pscustomobject]@{ Password = ''; Changing = $false }
    }
    $r = Invoke-WmAgentBiosPassword -Arguments @('held')
    if ($r.ExitCode -eq 75) { return [pscustomobject]@{ Password = ''; Changing = $true } }
    if ($r.ExitCode -ne 0 -or $null -eq $r.Json) { throw "wmanager-agent bios-password held: $($r.ExitCode) $($r.Errors)" }
    $password = ''
    if ($r.Json.current) { $password = [string]$r.Json.current.password }
    [pscustomobject]@{ Password = $password; Changing = [bool]($r.Json.pending -or @($r.Json.earlier | Where-Object { $_ }).Count) }
}
