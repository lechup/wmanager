# Each computer's own BIOS password (v1.4, part 33c; decided 2026-12-19, docs/v1.4.md "Drivers and BIOS"): set in the
# BIOS through its maker's WMI interface (Dell's, Lenovo's, HP's; no maker's tool), by the library's hourly job
# bios-password (decided 2026-12-20: each hour it finishes any change the agent holds) and the single job
# bios-password-new (after one was shown). The agent makes the password and sends it to the server before it is set
# (`wmanager-agent bios-password`, which gives it on its standard output only once the server holds it: kept in a
# variable here, never on a command line nor in an output); the item tells the agent when the BIOS took it (`taken
# <id>`). A set whose outcome isn't known keeps both: the next run tries the passwords the BIOS may have in turn, one
# wrong try a run and two a start of the computer (the makers' BIOSes lock after a few, until a restart), the next start
# going on with the next ones, which a file of the payload's state keeps (the ids only). Why the item can't set one goes
# to the panel through the agent (`problem`). One of them at a time changes the BIOS (a lock of its own: the single job
# isn't the payload's run). A Dell's or an HP's is removed for a BIOS update (Install-BiosUpdate.ps1, part 33d-3) and
# the computer's own set after its restart (Invoke-Startup.ps1, then the hourly job); a Lenovo's BIOS is let to flash
# without it (part 33d-3b). Needs lib\WakeOnLan.ps1 loaded first (the makers' interfaces). The makers' interfaces are
# tested against mocks: a real Dell, Lenovo and HP are tried before the release. Compatible with Windows PowerShell 5.1.

# The items' lock is a file in the agent's folder (lib\Common.ps1's Enter-WmFileLock): Common.ps1 loaded here when
# the caller hasn't (the library's items, Install-BiosUpdate.ps1)
if (-not (Get-Command Enter-WmFileLock -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'Common.ps1') }

# The agent's program, in the 64-bit Program Files (the administrators' only), also from a 32-bit PowerShell
$script:WmBiosAgentExe = ''
foreach ($pf in @($env:ProgramW6432, $env:ProgramFiles)) {
    if ($pf) { $script:WmBiosAgentExe = Join-Path $pf 'wmanager\wmanager-agent.exe'; break }
}

# What the items keep (SYSTEM's and the administrators' only, as the state): the tries of the pending one (its id, the
# start of the computer they were in and its wrong tries, the passwords the BIOS refused, the one being tried, whether
# the BIOS took it before the agent was told, the start that waits for a restart), why the item can't set one as the
# server was last told (and when), what the hourly job last said, when a password was removed for a BIOS update (none
# set before its restart: a volatile key, below), and the start a Lenovo's setting was changed for a flash in (and
# whether the change is only maybe made: its answer lost, or its keeping failed)
$script:WmBiosStateFile = Join-Path $env:ProgramData 'wmanager\state\bios-password.json'
$script:WmBiosLockFile = 'bios-password-item.lock'   # in the agent's folder (Enter-WmBiosLock)
$script:WmBiosWrongPerStart = 2
# A flash waiting for the restart after the password was removed for it: a volatile key (Windows keeps it in memory
# only, gone at the restart, kept through a Fast Startup "Shut down", which flashes nothing; the boot's reported time
# moves when the clock is corrected)
$script:WmBiosFlashHive = [Microsoft.Win32.RegistryHive]::LocalMachine
$script:WmBiosFlashKey = 'SOFTWARE\wmanager\BiosFlashWaits'
# A Lenovo's setting changed to let a flash go without its supervisor password, waiting for the restart (volatile too)
$script:WmBiosSettingKey = 'SOFTWARE\wmanager\BiosSettingWaits'
# A Lenovo's settings that let a flash go without its supervisor password (Lenovo's CDRT docs: a ThinkPad's "Flash BIOS
# Updating by End-Users", a ThinkStation's and a ThinkCentre's "Require SVP when Flashing"; an older one may have
# neither) and the values that let it (the BIOS's own spelling taken from what it offers)
$script:WmLenovoFlash = @(
    @{ Name = 'BIOSUpdateByEndUsers'; Let = @('Enable', 'Enabled') }
    @{ Name = 'RequireSVPwhenFlashing'; Let = @('No', 'Disable', 'Disabled') }
)

# The makers' password changes: Dell's SecurityInterface (BIOSes since 2018), Lenovo's Lenovo_SetBiosPassword (its
# supervisor password, "pap"), HP's HP_BIOSSettingInterface ("Setup Password")
$script:WmDellPasswordCodes = @{ 1 = 'failed'; 2 = 'invalid parameter (its password rules?)'; 4 = 'not supported'; 5 = 'memory error'; 6 = 'protocol error' }
$script:WmHpPasswordCodes = @{ 1 = 'not supported'; 2 = 'unknown error'; 3 = 'timeout'; 4 = 'failed'; 5 = 'invalid parameter (its password rules?)' }

# Runs `wmanager-agent bios-password` with its arguments (never a password): its exit code, what it printed (JSON,
# read: $null when it printed none) and its errors. Its output is never written anywhere, nor quoted in an error.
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
        if ($p.ExitCode -eq 0 -and $out.Result.Trim()) {
            # (Windows PowerShell's error would quote what it read: a password)
            try { $json = $out.Result | ConvertFrom-Json } catch { throw 'wmanager-agent bios-password: its output isn''t as it writes it' }
        }
        return [pscustomobject]@{ ExitCode = $p.ExitCode; Json = $json; Errors = $err.Result.Trim() }
    } finally {
        $p.Dispose()
    }
}

# The lock of the items that change the BIOS (the hourly job, the single job, wake-on-lan, Install-BiosUpdate.ps1;
# all of them SYSTEM's): $null when another holds it for WaitSeconds. The file bios-password-item.lock in the agent's
# folder (Enter-WmFileLock), not a named mutex, which any user could make first and hold to keep the items out (a BIOS
# update waiting for it then not installed); one whose process died is let go with it.
function Enter-WmBiosLock {
    param([int]$WaitSeconds = 300)
    return Enter-WmFileLock -Name $script:WmBiosLockFile -WaitSeconds $WaitSeconds
}

function Exit-WmBiosLock {
    param($Lock)
    Exit-WmLock $Lock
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

# The BIOS's administrator password changed from Old ('' none) to New (none with -Remove: a Dell's, an HP's for a BIOS
# update; never by an empty New) through its maker's interface: 'set';
# 'refused' when the BIOS says the old one is wrong (a wrong try, which it counts); 'other: <why>' when it answers
# refusing for another reason (never with a password); throws when its answer doesn't come (the outcome not known), or
# for a password its interface can't carry (before any try).
function Set-WmBiosAdminPassword {
    param([Parameter(Mandatory)][string]$Maker, [string]$Old = '', [AllowEmptyString()][string]$New = '', [switch]$Remove)
    if ([bool]$Remove -eq [bool]$New) { throw 'a new password, or -Remove alone' }
    if ($Remove -and $Maker -notin 'dell', 'hp') { throw "a password isn't removed through the maker $Maker's interface" }
    switch ($Maker) {
        'dell' {
            $bytes = [byte[]]@()
            if ($Old) { $bytes = [System.Text.Encoding]::UTF8.GetBytes($Old) }
            $r = Invoke-WmCim -Namespace $script:WmDellSecurity -Class 'SecurityInterface' -Method 'SetnewPassword' -Arguments @{
                SecType = [uint32]([int][bool]$Old); SecHndCount = [uint32]$bytes.Length; SecHandle = $bytes
                NameId = 'Admin'; OldPassword = $Old; NewPassword = $New }
            if ($null -eq $r -or $null -eq $r.Status) { throw 'the BIOS gave no answer' }
            if ([int]$r.Status -eq 0) { return 'set' }
            if ([int]$r.Status -eq 3) { return 'refused' }
            return "other: $($script:WmDellPasswordCodes[[int]$r.Status]) ($($r.Status))"
        }
        'lenovo' {
            $null = Get-WmLenovoAuth $Old
            $null = Get-WmLenovoAuth $New   # (each as Lenovo's interface carries it, or refused before any try)
            $r = Invoke-WmCim -Namespace $script:WmLenovo -Class 'Lenovo_SetBiosPassword' -Method 'SetBiosPassword' -Arguments @{
                parameter = "pap,$Old,$New,ascii,us" }
            if ($null -eq $r -or -not [string]$r.return) { throw 'the BIOS gave no answer' }
            switch ([string]$r.return) {
                'Success' { return 'set' }
                'Access Denied' { return 'refused' }
            }
            return "other: $($r.return)"
        }
        'hp' {
            $r = Invoke-WmCim -Namespace $script:WmHp -Class 'HP_BIOSSettingInterface' -Method 'SetBIOSSetting' -Arguments @{
                Name = 'Setup Password'; Value = '<utf-16/>' + $New; Password = '<utf-16/>' + $Old }
            if ($null -eq $r -or $null -eq $r.Return) { throw 'the BIOS gave no answer' }
            if ([int]$r.Return -eq 0) { return 'set' }
            if ([int]$r.Return -eq 6) { return 'refused' }
            return "other: $($script:WmHpPasswordCodes[[int]$r.Return]) ($($r.Return))"
        }
    }
    throw "no BIOS interface of the maker $Maker"
}

# This start of the computer, as Windows writes each (Fast Startup's too: its BIOS starts again, its wrong tries
# forgotten): its event's time; '' when the System log no longer has it (wrapped, cleared), the start kept as it was
# (a restart writes a new one).
function Get-WmBiosBoot {
    $e = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Boot'; Id = 27 } `
            -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($e) { return $e.TimeCreated.ToUniversalTime().ToString('o') }
    ''
}

# What the items keep (not as written: started again; not read: an error, the tries never forgotten).
function Read-WmBiosState {
    param([string]$Path = $script:WmBiosStateFile)
    $s = [pscustomobject]@{ pending = ''; boot = ''; wrong = 0; refused = @(); trying = ''; set = $false; rest = ''
                            problem = ''; told = ''; said = ''; removed = ''; settingboot = ''; settingmaybe = '' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $s }
    $text = [IO.File]::ReadAllText($Path)
    try { $kept = $text | ConvertFrom-Json } catch { return $s }
    if ($null -eq $kept) { return $s }
    foreach ($k in @('pending', 'boot', 'trying', 'rest', 'problem', 'told', 'said', 'removed', 'settingboot', 'settingmaybe')) {
        $v = $kept.$k
        # PowerShell 7's ConvertFrom-Json gives a time written as text (the start's, told's) as a DateTime, whose
        # [string] is another text: the start would look new at every run, its wrong tries forgotten. Its text again.
        if ($v -is [datetime]) { $v = $v.ToUniversalTime().ToString('o') }
        $s.$k = [string]$v
    }
    $s.wrong = [int]$kept.wrong
    $s.set = [bool]$kept.set
    $s.refused = @(@($kept.refused) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $s
}

function Write-WmBiosState {
    param([Parameter(Mandatory)]$State, [string]$Path = $script:WmBiosStateFile)
    $dir = Split-Path $Path -Parent
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $json = [pscustomobject]@{ pending = $State.pending; boot = $State.boot; wrong = [int]$State.wrong; refused = @($State.refused)
                               trying = $State.trying; set = [bool]$State.set; rest = $State.rest; problem = $State.problem
                               told = $State.told; said = $State.said; removed = $State.removed; settingboot = $State.settingboot
                               settingmaybe = $State.settingmaybe } |
        ConvertTo-Json -Compress
    [IO.File]::WriteAllText($Path, $json, (New-Object Text.UTF8Encoding $false))
}

# The tries started again: a new pending one (Pending its id: the passwords refused stay refused, the BIOS's password
# the same); the BIOS took one (-Taken: they all start again). The wrong tries of this start stay counted.
function Reset-WmBiosTries {
    param([Parameter(Mandatory)]$State, [string]$Pending = '', [switch]$Taken)
    $State.pending = $Pending
    $State.trying = ''
    $State.set = $false
    if ($Taken) {
        $State.refused = @()
        $State.rest = ''
    }
}

# The company's password as the tries keep it: its hash's start, a changed one tried again (never the password).
function Get-WmBiosSecretKey {
    param([Parameter(Mandatory)][string]$Secret)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("wmanager bios-password secret`n" + $Secret))
    } finally {
        $sha.Dispose()
    }
    'secret:' + [BitConverter]::ToString($h, 0, 8).Replace('-', '').ToLowerInvariant()
}

# Tells the server, through the agent, why the item can't set one ('' none now): when it changes, or a day after it was
# last told (the server may have lost it); a line when it couldn't (the next run tells it).
function Set-WmBiosPasswordProblem {
    param([Parameter(Mandatory)]$State, [string]$Problem = '')
    $at = [datetime]::MinValue
    if ($State.told -and $State.problem -eq $Problem -and [datetime]::TryParse($State.told, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::RoundtripKind, [ref]$at)) {
        $age = [DateTime]::UtcNow - $at.ToUniversalTime()
        if ($age.TotalHours -ge 0 -and $age.TotalHours -lt 24) { return }
    }
    $word = $Problem
    if (-not $word) { $word = 'none' }
    $r = Invoke-WmAgentBiosPassword -Arguments @('problem', $word)
    if ($r.ExitCode -ne 0) {
        $State.told = ''
        "The server wasn't told why (wmanager-agent bios-password problem: $($r.ExitCode)); the next run tells it."
        return
    }
    $State.problem = $Problem
    $State.told = [DateTime]::UtcNow.ToString('o')
}

# The items' work (the hourly job bios-password; -Fresh: the single job bios-password-new, a new one beside the current
# one), under the lock: its lines, then its exit code, last (0 done, or nothing to do; 75 not now: the server doesn't
# hold the new one yet, a Lenovo waiting for its first password by hand, a password the BIOS refused, the next run
# trying the next, or the BIOS waiting for a restart; 1 when it can't). -Quiet (the hourly job): the lines only when
# they aren't the last run's, an error a line of its own (code 1).
function Invoke-WmBiosPasswordItem {
    param([string]$SecretName = '', [string]$Secret = '', [switch]$Fresh, [switch]$Quiet, [string]$Maker = '', [string]$Boot = '')
    $detect = -not $PSBoundParameters.ContainsKey('Maker')
    $lock = Enter-WmBiosLock
    if (-not $lock) {
        if (-not $Quiet) { 'Another run changes the BIOS password now: tried again later.' }
        return 75
    }
    try {
        $state = Read-WmBiosState
        $failed = $null
        try {
            if ($detect) { $Maker = Get-WmBiosMaker }
            $out = @(Invoke-WmBiosPasswordWork -State $state -SecretName $SecretName -Secret $Secret -Fresh:$Fresh -Maker $Maker -Boot $Boot)
        } catch {
            $failed = $_
        }
        if ($failed -and -not $Quiet) { Write-WmBiosState -State $state; throw $failed }
        if ($failed) { $out = @("Error: $($failed.Exception.Message)", 1) }
        $lines = @($out | Select-Object -SkipLast 1)
        $code = [int]$out[-1]
        if ($Quiet) {
            $said = ([string]$code + "`n" + ($lines -join "`n"))
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $said = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($said))).Replace('-', '') } finally { $sha.Dispose() }
            if ($state.said -eq $said) { $lines = @() } else { $state.said = $said }
        }
        Write-WmBiosState -State $state
        $lines
        $code
    } finally {
        Exit-WmBiosLock $lock
    }
}

function Invoke-WmBiosPasswordWork {
    param([Parameter(Mandatory)]$State, [string]$SecretName = '', [string]$Secret = '', [switch]$Fresh, [string]$Maker = '',
          [string]$Boot = '')
    if (-not $Maker -or -not (Test-WmBiosInterface -Maker $Maker)) {
        Set-WmBiosPasswordProblem $State 'maker'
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
    # Removed for a BIOS update: the panel says the BIOS is without one (told once a day while it has none: the server
    # clears it when the BIOS takes one; not over one set by hand, nor over the BIOS refusing the computer's own); its
    # flash waiting for the restart, none set before it (the flash may need the BIOS without one)
    if ($State.removed -and (Test-WmBiosFlashWaits)) {
        Set-WmBiosPasswordProblem $State 'removed'
        'The BIOS password was removed for a BIOS update that flashes at the restart: the computer''s own is set after it.'
        return 75
    }
    $args0 = @()
    if ($Fresh) { $args0 = @('new') }
    $p = & $ask $args0
    if ($null -eq $p) { $notHeld; return 75 }
    $has = Test-WmBiosPassword -Maker $Maker
    if ($State.removed -and -not $has -and $State.problem -ne 'refused') { Set-WmBiosPasswordProblem $State 'removed' }
    if (-not $p.pending) {
        if ($has) {
            Set-WmBiosPasswordProblem $State ''
            $State.removed = ''
            "The BIOS has a password; wmanager holds the computer's own ($($p.current.id))."
            return 0
        }
        # The BIOS has none (cleared at the computer, a new board): a new one, set
        $p = & $ask @('new')
        if ($null -eq $p) { $notHeld; return 75 }
    }
    $pending = $p.pending
    $uncarried = "The company's password (the secret $SecretName) has characters Lenovo's interface can't carry (a comma, a semicolon, spaces at its ends, not ASCII): choose another one for its secret."
    $carried = $true
    if ($Maker -eq 'lenovo' -and $SecretName -and $Secret) {
        try { $null = Get-WmLenovoAuth $Secret } catch { $carried = $false }
    }
    if (-not $has -and $Maker -eq 'lenovo') {
        Set-WmBiosPasswordProblem $State 'lenovo-first'
        if ($SecretName -and -not $carried) {
            $uncarried
            return 1
        }
        if ($SecretName) {
            "A Lenovo's first supervisor password can't be set through its interface: set the company's temporary one (the secret $SecretName) by hand in the BIOS's setup; the next run changes it to the computer's own."
            return 75
        }
        'A Lenovo''s first supervisor password can''t be set through its interface: set one by hand in the BIOS''s setup and name its secret in BiosPasswordSecret; the BIOS is left without one.'
        return 1
    }
    if (-not $Boot) { $Boot = Get-WmBiosBoot }
    if (-not $Boot) { $Boot = $State.boot }
    if (-not $Boot) { $Boot = 'unknown' }
    if ($State.pending -ne [string]$pending.id) { Reset-WmBiosTries $State ([string]$pending.id) }
    if ($State.boot -ne $Boot) { $State.boot = $Boot; $State.wrong = 0 }   # (a restart: the BIOS's count starts again)
    $taken = {
        $r = Invoke-WmAgentBiosPassword -Arguments @('taken', $pending.id)
        if ($r.ExitCode -eq 75) {
            "The BIOS took the computer's own password $($pending.id); the agent wasn't told (wmanager-agent bios-password taken: busy): the next run tells it."
            return 75
        }
        if ($r.ExitCode -ne 0) {
            throw "the BIOS took the computer's own password $($pending.id), the agent wasn't told (the next run tells it): wmanager-agent bios-password taken: $($r.ExitCode) $($r.Errors)"
        }
        Reset-WmBiosTries $State -Taken
        $State.removed = ''
        $State.problem, $State.told = '', [DateTime]::UtcNow.ToString('o')   # (the server clears it)
        "The BIOS took the computer's own password $($pending.id); the server holds it."
        return 0
    }
    if ($State.set) { return (& $taken) }
    # What the BIOS may have, in turn: none; else (the one a try left unknown: maybe the new one, first) the current
    # one, the earlier ones, the company's, and the new one (set, its taking lost) when the agent held one before; on a
    # Lenovo, only those its interface carries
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
        if ($State.trying) { $candidates += $new }
        $candidates += $own
        if ($SecretName -and $Secret) { $candidates += [pscustomobject]@{ Key = (Get-WmBiosSecretKey $Secret); Name = "the company's ($SecretName)"; Password = $Secret } }
        if (-not $State.trying -and $own.Count -gt 0) { $candidates += $new }
        if ($Maker -eq 'lenovo') {
            $candidates = @($candidates | Where-Object { $ok = $true; try { $null = Get-WmLenovoAuth $_.Password } catch { $ok = $false }; $ok })
        }
    }
    # A whole round refused in an earlier start: each tried again (the BIOS may have been locked)
    if ($State.rest -and $State.rest -ne $Boot) {
        $State.refused = @()
        $State.rest = ''
    }
    $left = @($candidates | Where-Object { $State.refused -notcontains $_.Key })
    if ($left.Count -eq 0) {
        if ($candidates.Count -eq 0) {
            Set-WmBiosPasswordProblem $State 'unknown'
            if (-not $carried) {
                $uncarried
                return 1
            }
            'The BIOS has a password wmanager doesn''t hold: name the company''s in BiosPasswordSecret, or remove it at the computer; the BIOS is left as it is.'
            return 1
        }
        $State.rest = $Boot
        Set-WmBiosPasswordProblem $State 'refused'
        'The BIOS refused every password wmanager holds and the company''s: it has another one set by hand (each tried again after a restart).'
        return 1
    }
    if ($State.wrong -ge $script:WmBiosWrongPerStart) {
        "The BIOS refused $($State.wrong) tries since the computer started: the next ones wait for a restart (the makers' BIOSes lock after a few wrong tries)."
        return 75
    }
    if (-not [string]$pending.password) { throw 'wmanager-agent bios-password gave a pending one without its password' }   # (before a try counted)
    $c = $left[0]
    $before = $State.trying
    $State.trying = $c.Key
    $State.wrong = [int]$State.wrong + 1   # (a try whose answer is lost counted as a wrong one)
    Write-WmBiosState -State $State
    $result = Set-WmBiosAdminPassword -Maker $Maker -Old $c.Password -New ([string]$pending.password)   # (throws: the try stays unknown)
    $State.trying = ''
    if ($result -eq 'refused') {
        $State.refused = @($State.refused) + $c.Key
        Write-WmBiosState -State $State
        "The BIOS refused $($c.Name) as its password: the next run tries the next one (one wrong try a run, $script:WmBiosWrongPerStart a start of the computer)."
        return 75
    }
    if ($result -ne 'set') {
        $State.trying = $before   # (a try's answer lost before it: the BIOS may have the new one still)
        Write-WmBiosState -State $State
        "The BIOS refused the new password $($pending.id) for a reason other than the old one: $($result.Substring(7)) (tried again at the next run)."
        return 1
    }
    $State.set = $true
    $State.wrong = [int]$State.wrong - 1   # (not a wrong one)
    Write-WmBiosState -State $State
    & $taken
}

# The volatile key of a flash waiting for the restart (or a Lenovo's setting changed for it: -Key): made (-On),
# removed, or whether it is there
function Set-WmBiosFlashWaits {
    param([switch]$On, [string]$Key = $script:WmBiosFlashKey)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($script:WmBiosFlashHive, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        # Made again each time: one there that isn't volatile would outlast the restart
        $base.DeleteSubKey($Key, $false)
        if (-not $On) { return }
        # The parent not volatile (CreateSubKey would make a missing one with the same option)
        $base.CreateSubKey((Split-Path $Key -Parent)).Close()
        $base.CreateSubKey($Key, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                           [Microsoft.Win32.RegistryOptions]::Volatile).Close()
    } finally { $base.Close() }
}
function Test-WmBiosFlashWaits {
    param([string]$Key = $script:WmBiosFlashKey)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($script:WmBiosFlashHive, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $k = $base.OpenSubKey($Key)
        if ($k) { $k.Close(); return $true }
        $false
    } finally { $base.Close() }
}

# A Dell's or an HP's password removed for a BIOS update (v1.4, part 33d-3; decided 2026-12-19: never on the maker's
# command line), under the lock the caller holds: Code 0 (Removed: it had one, now none, the flash's key made; Password
# the one it had, to set back when nothing is installed), or 10 (a change of the computer's own under way, the BIOS's
# wrong tries of this start used, the agent or the BIOS not answering, any error: the next window) or 11 (one wmanager
# doesn't hold, or the BIOS refusing to remove it: no update), with Line saying why. Another maker's BIOS, or one
# without a password or its maker's interface: nothing removed (Code 0). Never throws.
function Remove-WmBiosPasswordForFlash {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Maker)
    $out = [pscustomobject]@{ Code = 0; Line = ''; Password = ''; Removed = $false }
    $made = $false
    try {
        if ($Maker -notin 'dell', 'hp' -or -not (Test-WmBiosInterface -Maker $Maker) -or -not (Test-WmBiosPassword -Maker $Maker)) {
            return $out
        }
        $own = Get-WmBiosOwnPassword
        if ($own.Changing) {
            $out.Code, $out.Line = 10, 'a change of the computer''s own BIOS password is under way, or the agent busy with it (the hourly job bios-password finishes it)'
            return $out
        }
        if (-not $own.Password) {
            $out.Code, $out.Line = 11, 'the BIOS has a password wmanager doesn''t hold (set by hand: the job bios-password changes it to the computer''s own)'
            return $out
        }
        $state = Read-WmBiosState
        $boot = Get-WmBiosBoot
        if ($boot -and $state.boot -ne $boot) { $state.boot = $boot; $state.wrong = 0 }   # (as the item counts them)
        if ($state.wrong -ge $script:WmBiosWrongPerStart) {
            $out.Code, $out.Line = 10, "the BIOS refused $($state.wrong) tries since the computer started (it locks after a few)"
            return $out
        }
        Set-WmBiosFlashWaits -On
        $made = $true
        $state.removed = [DateTime]::UtcNow.ToString('o')
        $state.wrong = [int]$state.wrong + 1   # (as the item counts them: a try whose answer is lost a wrong one)
        Write-WmBiosState -State $state   # (an answer lost: maybe removed, a new one set by the job's next run)
        try {
            $r = Set-WmBiosAdminPassword -Maker $Maker -Old $own.Password -Remove
        } catch {
            # Its answer lost: the BIOS read again (without one: removed; with one: not; not known, its interface not
            # seen too: the job sets a new one if it was)
            $why = $_.Exception.Message
            $has = try {
                if (Test-WmBiosInterface -Maker $Maker) { [bool](Test-WmBiosPassword -Maker $Maker) } else { $null }
            } catch { $null }
            if ($has -eq $false) { $r = 'set' } else {
                if ($has) { $state.removed = '' }
                throw "$why$(if ($null -eq $has) { ' (if it was, the job bios-password sets a new one)' })"
            }
        }
        if ($r -ne 'set') {
            $state.removed = ''   # (refused: a wrong try, counted; another reason's counted as the item does)
            Write-WmBiosState -State $state
            Set-WmBiosFlashWaits
            $made = $false
            $why = if ($r -eq 'refused') { 'the BIOS refused the password wmanager holds' } else { $r.Substring(7) }
            $out.Code, $out.Line = 11, "the BIOS password not removed: $why"
            return $out
        }
        $state.wrong = [int]$state.wrong - 1   # (not a wrong one)
        Write-WmBiosState -State $state
        $out.Removed, $out.Password = $true, [string]$own.Password
        try {
            $null = Set-WmBiosPasswordProblem $state 'removed'   # (the panel says the BIOS is without one)
            Write-WmBiosState -State $state
        } catch { }   # (not told, or not kept: the item's next run tells it)
        return $out
    } catch {
        $msg = $_.Exception.Message
        if ($made) {
            try { if ($state -and -not $state.removed) { Write-WmBiosState -State $state } } catch { }
            try { Set-WmBiosFlashWaits } catch { }
        }
        $out.Code, $out.Line, $out.Password, $out.Removed = 10, "the BIOS password not removed: $msg", '', $false
        return $out
    }
}

# The password removed for a BIOS update set back (nothing installed): a line saying so; not set back, the job
# bios-password sets a new one at its next run (no flash waiting for a restart; the start task at the next start).
# Never throws.
function Restore-WmBiosPassword {
    param([Parameter(Mandatory)][string]$Maker, [Parameter(Mandatory)][string]$Password)
    try {
        $r = Set-WmBiosAdminPassword -Maker $Maker -New $Password
    } catch { $r = "other: $($_.Exception.Message)" }
    if ($r -eq 'set') {
        try {
            $state = Read-WmBiosState
            $state.removed = ''
            Write-WmBiosState -State $state
            $state.told = ''   # (told none whatever was kept: a tell's answer lost, a state not written)
            $null = Set-WmBiosPasswordProblem $state ''
            Write-WmBiosState -State $state
        } catch { }   # (the item clears it: the BIOS with a password)
    }
    try { Set-WmBiosFlashWaits } catch { }   # (a key left: the item's wait ends at the restart)
    if ($r -eq 'set') { return 'the BIOS password set back' }
    $why = if ($r -eq 'refused') { 'the BIOS refused it' } else { $r.Substring(7) }
    "the BIOS password not set back ($why): the job bios-password sets a new one"
}

# A Lenovo's BIOS with a supervisor password let to flash without it (v1.4, part 33d-3b; decided 2026-12-23: its
# setting turned on by wmanager with the computer's own, and left on after, as Lenovo's default; a Lenovo without such
# a setting tried as without one), under the lock the caller holds: Code 0 (another maker's, without a password, one
# that lets it; Line saying so for a BIOS without the setting), 12 (its setting changed, the same Line each time: it
# counts from the next start, the flash in the next window), 10 (a change of the computer's own under way or the agent
# busy with it, the BIOS's wrong tries of this start used, the BIOS busy or not answering, a change maybe not kept, any
# error: the next window, its restart first when the change may have been made) or 11 (a password wmanager doesn't
# hold, the BIOS refusing the one it holds or the change, a setting without the value that lets it: no update). Never
# throws.
function Enable-WmLenovoFlash {
    param([AllowEmptyString()][string]$Maker)
    $out = [pscustomobject]@{ Code = 0; Line = '' }
    $made = $false
    try {
        if ($Maker -ne 'lenovo' -or -not (Test-WmBiosInterface -Maker lenovo) -or -not (Test-WmBiosPassword -Maker lenovo)) {
            return $out
        }
        $set, $want = $null, $null
        foreach ($w in $script:WmLenovoFlash) {
            $set = Get-WmBiosSetting -Maker lenovo -Name $w.Name
            if ($set) { $want = $w; break }
        }
        if (-not $set) {
            $out.Line = 'tried without the BIOS''s supervisor password (no setting for a flash without it: an older Lenovo?)'
            return $out
        }
        $line = "the BIOS's $($set.Name) changed to let a flash go without its supervisor password: from the restart"
        $state = Read-WmBiosState
        $boot = Get-WmBiosBoot
        # Changed in this start (the key gone at a restart; a start after Fast Startup's "Shut down", which keeps it,
        # ran the BIOS's start too): the same 12 until the restart
        if (Test-WmBiosFlashWaits -Key $script:WmBiosSettingKey) {
            if (-not $boot -or -not $state.settingboot -or $state.settingboot -eq $boot) {
                # A change only maybe made says so: one made after that restart isn't the same again (the agent
                # drops the BIOS update after the same 12 after its restart for it)
                if ($state.settingmaybe) { $line = $line.Replace(' changed to let', ' maybe changed to let') }
                $out.Code, $out.Line = 12, $line
                return $out
            }
            Set-WmBiosFlashWaits -Key $script:WmBiosSettingKey
        }
        if ($want.Let -contains $set.Current) { return $out }
        $value = @($set.Possible | Where-Object { $want.Let -contains $_ }) | Select-Object -First 1
        if (-not $value -and @($set.Possible).Count) {
            $out.Code, $out.Line = 11, "the BIOS's $($set.Name) offers none of $($want.Let -join ', ') (it has $($set.Possible -join ', ')): it asks for its supervisor password for a flash"
            return $out
        }
        if (-not $value) { $value = $want.Let[0] }
        $own = Get-WmBiosOwnPassword
        if ($own.Changing) {
            $out.Code, $out.Line = 10, 'a change of the computer''s own BIOS password is under way, or the agent busy with it (the hourly job bios-password finishes it)'
            return $out
        }
        if (-not $own.Password) {
            $out.Code, $out.Line = 11, "the BIOS asks for its supervisor password for a flash ($($set.Name) $($set.Current)), which wmanager doesn't hold (set by hand: the job bios-password needs the company's in a secret first)"
            return $out
        }
        if ($boot -and $state.boot -ne $boot) { $state.boot = $boot; $state.wrong = 0 }   # (as the item counts them)
        if ($state.wrong -ge $script:WmBiosWrongPerStart) {
            $out.Code, $out.Line = 10, "the BIOS refused $($state.wrong) tries since the computer started (it locks after a few)"
            return $out
        }
        $null = Get-WmLenovoAuth $own.Password   # (one its interface can't carry refused before any try)
        $state.wrong = [int]$state.wrong + 1   # (as the item counts them: any but a change made a wrong one)
        $state.settingboot, $state.settingmaybe = $boot, 'yes'   # (until the change is known made)
        Write-WmBiosState -State $state
        # The key first: a change made whose answer is lost waits for the restart too (no flash before it)
        try {
            Set-WmBiosFlashWaits -On -Key $script:WmBiosSettingKey
        } catch {
            $state.wrong = [int]$state.wrong - 1   # (no try made)
            try { Write-WmBiosState -State $state } catch { }
            throw
        }
        $made = $true
        try {
            Set-WmBiosSetting -Maker lenovo -Name $set.Name -Value $value -Password $own.Password
        } catch {
            $msg = $_.Exception.Message
            # The BIOS's answer (Lenovo's return words): nothing changed, the key removed; none (an error, no answer):
            # maybe held until a save, the key kept (10, then 12: its restart first)
            if ($msg -cmatch '^the BIOS refused [^:]*: (\S.*)$') {
                $said = $Matches[1].Trim()
                Set-WmBiosFlashWaits -Key $script:WmBiosSettingKey
                $made = $false
                if ($said -eq 'Access Denied') {
                    $out.Code, $out.Line = 11, "the BIOS refused the supervisor password wmanager holds ($msg)"
                } elseif ($said -eq 'System Busy') {
                    $out.Code, $out.Line = 10, "the BIOS's $($set.Name) not changed: $msg"
                } else {
                    $out.Code, $out.Line = 11, "the BIOS's $($set.Name) not changed: $msg"
                }
            } else {
                $made = $false
                $out.Code, $out.Line = 10, "the BIOS's $($set.Name) maybe not changed: $msg"
            }
            return $out
        }
        try {
            Save-WmLenovoBios -Password $own.Password
        } catch {
            # Maybe kept: the key kept, the next window's 12 too (the restart for it, then read again)
            $out.Code, $out.Line = 10, "the BIOS's $($set.Name) changed, maybe not kept: $($_.Exception.Message)"
            return $out
        }
        $made = $false   # (changed: the key stays, whatever follows)
        $state.wrong, $state.settingmaybe = ([int]$state.wrong - 1), ''   # (not a wrong one; known made)
        try { Write-WmBiosState -State $state } catch { }   # (not written: the try stays counted)
        $out.Code, $out.Line = 12, $line
        return $out
    } catch {
        if ($made) { try { Set-WmBiosFlashWaits -Key $script:WmBiosSettingKey } catch { } }
        $out.Code, $out.Line = 10, "the BIOS's setting for a flash without its supervisor password not read or changed: $($_.Exception.Message)"
        return $out
    }
}

# At the computer's start (Invoke-Startup.ps1): a password removed for a BIOS update whose flash is done, the
# computer's own set at once (the hourly job bios-password trying again later), a few tries while the network comes up:
# its lines, a failure's or an error's starting with 'Error: '.
function Invoke-WmBiosPasswordAfterFlash {
    param([int]$Tries = 5, [int]$WaitSeconds = 60)
    for ($i = 1; $i -le $Tries; $i++) {
        if (-not (Read-WmBiosState).removed -or (Test-WmBiosFlashWaits)) { return }
        try {
            $out = @(Invoke-WmBiosPasswordItem)
        } catch {
            "Error: the BIOS password after the BIOS update: $($_.Exception.Message) (the job bios-password tries again)"
            return
        }
        $code = [int]$out[-1]
        if ($code -eq 75 -and $i -lt $Tries) { Start-Sleep -Seconds $WaitSeconds; continue }
        $out | Select-Object -SkipLast 1
        if ($code -ne 0 -and $code -ne 75) { "Error: the BIOS password after the BIOS update: exit code $code (the job bios-password tries again)" }
        return
    }
}

# The computer's own password for an item that sets the BIOS (wake-on-lan): what the agent holds, nothing made nor
# sent. Password: the current one ('' none); Changing: a change is under way (a pending or earlier one: the BIOS may
# have either; the hourly job bios-password settles it), or the agent is busy with it.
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
