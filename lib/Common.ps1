# Shared functions: paths, configuration, logs, registry, Loki.
# Compatible with Windows PowerShell 5.1.

# Messages in the user's language: Get-WmText, New-WmError, Write-WmLog -Key (docs/languages.md)
. (Join-Path $PSScriptRoot 'Lang.ps1')

$script:WmRoot       = Join-Path $env:ProgramData 'wmanager'
$script:WmStateDir   = Join-Path $script:WmRoot 'state'
$script:WmLogDir     = Join-Path $script:WmRoot 'logs'
$script:WmLogFile    = $null
$script:WmJob        = 'provision'
$script:WmHostName   = $env:COMPUTERNAME
$script:WmWarnings   = 0
$script:WmErrors     = 0
$script:WmLogBuffer  = New-Object 'System.Collections.Generic.List[object]'

$script:WmRebootKey   = 'SOFTWARE\wmanager\RebootRequired'   # under HKLM, volatile
$script:WmRetryFlag   = Join-Path $script:WmStateDir 'retry-pending.flag'
$script:WmPublicState = Join-Path $script:WmStateDir 'public.json'
# A group script's exit code for "not now" (v1.1, decided 2026-12-03): nothing to do on this computer yet (a Wi-Fi
# network without a Wi-Fi adapter): not done, no error, tried again at the next run (lib\Managed.ps1)
$script:WmExitNotNow  = 75

$script:WmBackupDir   = Join-Path $script:WmStateDir 'backup'
$script:WmManagedDir  = Join-Path $script:WmStateDir 'managed'   # wmanager-agent's verified copy of the state (lib\Managed.ps1)
$script:WmWorkDir     = Join-Path $script:WmStateDir 'script-work'   # the working folder of what runs as SYSTEM (Initialize-WmWorkDir)
$script:WmUserWorkDir = Join-Path $script:WmStateDir 'user-work'     # a working folder per person, for what runs as them
$script:WmJournalFile = Join-Path $script:WmBackupDir 'journal.jsonl'
$script:WmJournalOn   = $false  # undo journal records only during provisioning (see lib\Backup.ps1)
$script:WmJournalSeen = @{}     # value id -> $true
$script:WmJournalKeys = @{}     # key id -> state of the key before wmanager first touched it
$script:WmHiveContext = $null   # the user hive Invoke-WmForEachUserHive is working on

# PowerShell 5.1 doesn't enable TLS 1.2 by default
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

# Version of this copy: the VERSION file of a release ZIP (tools/build-release.sh); none in a git checkout
$script:WmVersion = & {
    $file = Join-Path (Split-Path $PSScriptRoot -Parent) 'VERSION'
    if (Test-Path -LiteralPath $file) { ([IO.File]::ReadAllText($file)).Trim() } else { '' }
}

# 'wmanager v1.2.0' for the first line of a log, or just 'wmanager' without a VERSION file
function Get-WmName {
    if ($script:WmVersion) { return "wmanager $script:WmVersion" }
    return 'wmanager'
}

# The end of a run as one JSON line for Loki only (not on the screen or in the log file): the version that finished
# the run (after a self-update that failed, the old one, though the new one logged its start), the run's warnings and
# errors. Given to the agent with the rest of the run by Send-WmLokiLog.
function Add-WmRunRecord {
    param([Parameter(Mandatory = $true)][string]$Job)
    $line = '{"wmanager_run":' + (ConvertTo-WmJsonString ([string]$script:WmVersion)) + ',"job":' + (ConvertTo-WmJsonString $Job) +
            ',"warnings":' + [int]$script:WmWarnings + ',"errors":' + [int]$script:WmErrors + '}'
    $script:WmLogBuffer.Add([pscustomobject]@{ Time = Get-Date; Level = 'info'; Line = $line; Task = '' })
}

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# The configuration the stages read (Get-WmSetting) is a table under the names provision.config.psd1 had: the
# settings of the company's state wmanager-agent applied (Use-WmAgentConfig), empty before its first state. Without
# the agent wmanager does nothing (docs/architecture.md): every entry script stops at once (Test-WmAgentMode).

function Get-WmSetting {
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][string]$Name,
        $Default = $null
    )
    if ($Config.ContainsKey($Name) -and $null -ne $Config[$Name]) {
        $v = $Config[$Name]
        if ($v -is [string] -and $v -eq '') { return $Default }
        return $v
    }
    return $Default
}

# The management settings: the state wmanager-agent applied (Get-WmAgentSettings), or $null on a computer without the
# agent.
function Get-WmManagementSettings {
    param([Parameter(Mandatory = $true)][hashtable]$Config)
    if (Test-WmAgentMode) { return (Get-WmAgentSettings) }
    return $null
}

# ---------------------------------------------------------------------------
# wmanager-agent (v1): the company's state, as the agent verified it
# ---------------------------------------------------------------------------
# A computer with wmanager-agent runs what the state the agent applied names (docs/state.md): the agent writes the
# verified copy to state\managed (its files under files\), and `wmanager-agent verify` checks the copy and prints the
# computer's view of it, which is all the payload acts on.

# The 64-bit Program Files, also from a 32-bit PowerShell; Program Files is the administrators' only, so the program
# there is the agent's
$script:WmAgentExe = ''
foreach ($pf in @($env:ProgramW6432, $env:ProgramFiles)) {
    if ($pf) { $script:WmAgentExe = Join-Path $pf 'wmanager\wmanager-agent.exe'; break }
}
$script:WmContentDir = $null   # where the content's files are: the copy itself, or the agent's copy's files\
$script:WmAgentMode = $null
# The settings of the state applied last, for a run while the agent's copy has none (a swap under way, a copy it
# refuses): the company's settings stay, not the defaults in between. SYSTEM's and the administrators' only (the
# sources' addresses and users, the administrator account's name).
$script:WmAgentSettingsFile = Join-Path $script:WmStateDir 'agent-settings.json'

# Whether wmanager-agent manages this computer: its program installed. Without it nothing runs; with it, only what
# `verify` gives: it checks the agent's folder and the copy, and when they don't check, nothing runs.
function Test-WmAgentMode {
    if ($null -eq $script:WmAgentMode) {
        $script:WmAgentMode = [bool]($script:WmAgentExe -and (Test-Path -LiteralPath $script:WmAgentExe -PathType Leaf))
    }
    return $script:WmAgentMode
}

# Whether the agent manages this computer but its copy has no state now: before its first (a computer just enrolled),
# a swap cut short and not put back yet, the agent removed. Nothing runs then, and nothing is forgotten: the stages
# that keep what ran (the scripts done, the jobs' last runs, the event tasks) are left as they are, for the state to
# come.
function Test-WmAgentWaiting {
    return ((Test-WmAgentMode) -and -not (Test-Path -LiteralPath (Join-Path $script:WmManagedDir 'state.json') -PathType Leaf))
}

# The settings of the management for the agent's state: the time limits of the state's settings, from the view read
# in this run (today's until one is: the content reads it, under the lock, before it runs anything).
function Get-WmAgentSettings {
    $m = @{ Agent = $true; ScriptTimeoutMinutes = 15; JobTimeoutMinutes = 10 }
    if ($script:WmAgentView) {
        $st = $script:WmAgentView.Settings
        $m.ScriptTimeoutMinutes = [int]$st.script_timeout_minutes
        $m.JobTimeoutMinutes = [int]$st.job_timeout_minutes
    }
    return $m
}

# The computer's view of the state the agent applied, from `wmanager-agent verify`, read once per run (-Again: again,
# as a script at startup waits for the agent): Hash, Admins, Serial, Name, Listed, Groups (in the order their content
# runs), Files (path -> SHA-256, under the copy's files\) and Settings. Throws when the agent refuses the copy.
function Get-WmAgentView {
    param([switch]$Again)
    if ($Again) { $script:WmAgentView = $null; $script:WmAgentViewError = $null }
    if ($script:WmAgentView) { return $script:WmAgentView }
    if ($script:WmAgentViewError) { throw $script:WmAgentViewError }
    try {
        $r = Invoke-WmAgentVerify
        if ($r.ExitCode -ne 0) {
            $why = ([string]$r.Errors).Trim() -replace '\s+', ' '
            if (-not $why) { $why = "exit code $($r.ExitCode)" }
            throw (New-WmError 'managed.agent_refused' @($why))
        }
        # Its error would quote the text, the secrets' values in it: one of its own
        try { $j = $r.Output | ConvertFrom-Json } catch { throw (New-WmError 'managed.agent_refused' @('its view is not JSON')) }
        $files = @{}
        foreach ($p in @($j.files.PSObject.Properties)) { $files[$p.Name] = [string]$p.Value }
        $secrets = @{}
        if ($j.secrets) { foreach ($p in @($j.secrets.PSObject.Properties)) { $secrets[$p.Name] = [string]$p.Value } }
        $script:WmAgentView = [pscustomobject]@{
            Hash = [string]$j.hash; Admins = [long]$j.admins; Serial = [long]$j.serial; Name = [string]$j.name; Server = [string]$j.server
            Listed = [bool]$j.listed; Groups = [string[]]@($j.groups | ForEach-Object { [string]$_ }); Files = $files
            Settings = $j.settings; Secrets = $secrets; SecretsProblem = [string]$j.secrets_problem
            # The version for this computer, and its release's ZIP the agent fetched and checked (stage 6c), or ''
            Version = $j.version; ReleaseZip = [string]$j.release_zip
            # Its window and the restart's rule (v1.1; the agent restarts it), or $null for a state without
            Maintenance = $j.maintenance
        }
        return $script:WmAgentView
    } catch {
        $script:WmAgentViewError = $_.Exception
        throw
    }
}

# The settings of the state wmanager-agent applied, as the configuration's keys: the stages read those
# (provision.config.psd1's names and shapes). A source's password is the value of the secret it names, the state's
# (Get-WmSecrets: the agent's). Time limits: Get-WmAgentSettings.
function ConvertTo-WmStateConfig {
    param([Parameter(Mandatory = $true)]$Settings, [hashtable]$Secrets = @{})
    $sources = @(foreach ($s in @($Settings.chocolatey_sources)) {
        if ($null -eq $s) { continue }
        $pw = ''
        $missing = $false
        if ($s.password_secret) {
            $k = @($Secrets.Keys | Where-Object { $_ -ieq [string]$s.password_secret }) | Select-Object -First 1
            if ($k) { $pw = [string]$Secrets[$k] }
            else {
                # Not here (provisioning isn't SYSTEM, whose values they are; or the agent hasn't it): the source is left
                # as it is, not set with no password, until a run that has it
                Write-WmLog -Key 'managed.agent_source_password' -Arguments @([string]$s.name, [string]$s.password_secret) -Level warn
                $missing = $true
            }
        }
        @{ Name = [string]$s.name; Url = [string]$s.url; Priority = [int]$s.priority; Enabled = [bool]$s.enabled
           User = [string]$s.user; Password = $pw; PasswordMissing = [bool]$missing }
    })
    $map = @{}
    foreach ($p in @($Settings.running_process_map.PSObject.Properties)) { $map[$p.Name] = [string[]]@($p.Value | ForEach-Object { [string]$_ }) }
    $browser = $null
    if ($Settings.default_browser.package) {
        $browser = @{ Package = [string]$Settings.default_browser.package; Name = [string]$Settings.default_browser.name
                      ProgId = [string]$Settings.default_browser.prog_id }
    }
    $d = $Settings.debloat
    # The scheduled update starts at the window of the computer's group when it has one (the company's is its time)
    $days, $time = $Settings.update_days, [string]$Settings.update_time
    $m = $Settings.wm_maintenance
    if ($m -and $m.window_of -and $m.window.start) { $days, $time = $m.window.days, [string]$m.window.start }
    return @{
        MaintenanceWindow     = $(if ($m) { $m.window } else { $null })
        InstallWindowsUpdates = [bool]($m -and $m.install_updates)
        WindowsUpdateDrivers  = [bool]($m -and $m.update_drivers)
        UpdateDays           = [string[]]@($days | ForEach-Object { [string]$_ })
        UpdateTime           = $time
        ChocolateyInstallUrl = [string]$Settings.chocolatey_install_url
        # (v2.0: left out of a state without it)
        ChocolateyInstallSha256 = $(if ($Settings.PSObject.Properties['chocolatey_install_sha256']) { [string]$Settings.chocolatey_install_sha256 } else { '' })
        ChocolateySources    = $sources
        SkipRunningPackages  = [bool]$Settings.skip_running_packages
        RunningProcessMap    = $map
        RerunDebloat         = [bool]$Settings.rerun_debloat
        Debloat              = @{ RemoveApps = [bool]$d.remove_apps; OneDrive = [bool]$d.onedrive; Policies = [bool]$d.policies; Edge = [bool]$d.edge }
        Privacy              = [bool]$Settings.privacy
        RemoveAppx           = [string[]]@($Settings.remove_appx | ForEach-Object { [string]$_ })
        DefaultBrowser       = $browser
        AdminAccount         = [string]$Settings.admin_account
        LogRetentionDays     = [int]$Settings.log_retention_days
    }
}

# The configuration takes the settings of the state wmanager-agent applied, in place: what the stages read is the
# company's signed settings. While the agent's copy has none to give (a swap under way, a copy it refuses), those of
# the state applied last: the computer doesn't go back and forth between the company's settings and the defaults (an
# app removed can't be put back). Before any state, the stages' defaults, said so.
function Use-WmAgentConfig {
    # -LiveOnly: the agent's view only, not the settings kept (provisioning, before its folder is checked)
    param([Parameter(Mandatory = $true)][hashtable]$Config, [switch]$LiveOnly)
    if (-not (Test-WmAgentMode)) { return }
    $settings = $null
    if (-not (Test-WmAgentWaiting)) {
        try {
            $view = Get-WmAgentView -Again
            $settings = $view.Settings
            # The computer's maintenance (v1.1): its window, Windows' updates in it; kept with the settings, so it
            # stands when the agent's view can't be read
            if ($view.Maintenance) {
                $settings | Add-Member -NotePropertyName 'wm_maintenance' -NotePropertyValue $view.Maintenance -Force
            }
            Write-WmLog -Key 'managed.agent_settings' -Arguments @($view.Serial) -LocalOnly
            if (-not $LiveOnly) {
                try {
                    [IO.File]::WriteAllText($script:WmAgentSettingsFile, ($settings | ConvertTo-Json -Depth 8 -Compress),
                        (New-Object Text.UTF8Encoding $false))
                    Set-WmExplicitAcl -Path $script:WmAgentSettingsFile
                } catch { }
            }
        } catch { }
    }
    if ($null -eq $settings -and -not $LiveOnly -and (Test-Path -LiteralPath $script:WmAgentSettingsFile -PathType Leaf)) {
        try {
            $settings = [IO.File]::ReadAllText($script:WmAgentSettingsFile) | ConvertFrom-Json
            Write-WmLog -Key 'managed.agent_settings_last' -Level warn
        } catch { $settings = $null }
    }
    if ($null -eq $settings) {
        Write-WmLog -Key 'managed.agent_settings_none' -Level warn
        return
    }
    # The settings' only secrets are package sources' passwords: asked for only when a source names one, so that a
    # run without SYSTEM's values (provisioning, by an administrator) doesn't say it hasn't them for nothing
    $secrets = @{}
    if (@($settings.chocolatey_sources | Where-Object { $_ -and $_.password_secret }).Count -gt 0) {
        try { $secrets = Get-WmSecrets $Config } catch { }
    }
    $from = ConvertTo-WmStateConfig -Settings $settings -Secrets $secrets
    foreach ($k in @($from.Keys)) { $Config[$k] = $from[$k] }
}

# The secrets' values of the state the agent applied, as the configuration's Secrets were: by name, those the agent
# fetched and checked against the signed state (`verify -secrets`), only a value as the configuration took one (not
# empty, one line). None when it can't give them: why, said once (unsealed by another account than SYSTEM's, say).
function Get-WmAgentSecrets {
    $out = @{}
    try { $view = Get-WmAgentView } catch { return $out }
    if ($view.SecretsProblem -and -not $script:WmAgentSecretsSaid) {
        Write-WmLog -Key 'managed.agent_secrets_problem' -Arguments @($view.SecretsProblem) -Level warn
        if ($script:WmLogFile) { $script:WmAgentSecretsSaid = $true }   # once in the log: not only on the screen before it
    }
    foreach ($k in @($view.Secrets.Keys)) {
        $v = [string]$view.Secrets[$k]
        if ($v -and $v -notmatch '[\r\n]') { $out[$k] = $v }
    }
    return $out
}

# Runs `wmanager-agent verify` (as SYSTEM, as every run of the payload is): its exit code, output and errors.
function Invoke-WmAgentVerify {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:WmAgentExe
    $psi.Arguments = 'verify -secrets'   # the secrets' values too: on a pipe, never in a log
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object Text.UTF8Encoding $false
    $psi.StandardErrorEncoding = New-Object Text.UTF8Encoding $false
    $p = [Diagnostics.Process]::Start($psi)
    try {
        $p.StandardInput.Close()   # nothing to read: it never waits for a key
        $out = $p.StandardOutput.ReadToEndAsync()
        $err = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(120000)) {
            try { $p.Kill() } catch { }
            throw (New-WmError 'managed.agent_refused' @('no answer in 2 minutes'))
        }
        $p.WaitForExit()
        return [pscustomobject]@{ ExitCode = $p.ExitCode; Output = $out.Result; Errors = $err.Result }
    } finally {
        $p.Dispose()
    }
}

# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------

# -Daily: one file per day (the hourly job run), instead of one per run.
function Initialize-WmLog {
    param([Parameter(Mandatory = $true)][string]$Job, [switch]$Daily)
    $script:WmJob = $Job
    New-Item -ItemType Directory -Force -Path $script:WmLogDir | Out-Null
    $stamp = if ($Daily) { Get-Date -Format 'yyyy-MM-dd' } else { Get-Date -Format 'yyyy-MM-dd_HHmm' }
    $script:WmLogFile = Join-Path $script:WmLogDir ("{0}-{1}.log" -f $Job, $stamp)
}

# A log entry: on the screen in the user's language, in the log file and Loki in English, so every computer reads
# the same in Grafana. -Key/-Arguments: a message of the catalogs (lang\<code>\*.psd1); an argument may be a
# New-WmText or the Get-WmErrorText of an error. -Message: text that is the same in every language (the output of a
# program or a script, a path).
function Write-WmLog {
    [CmdletBinding(DefaultParameterSetName = 'Text')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Text', Position = 0)][AllowEmptyString()][string]$Message,
        [Parameter(Mandatory = $true, ParameterSetName = 'Key')][string]$Key,
        [Parameter(ParameterSetName = 'Key')][object[]]$Arguments = @(),
        [ValidateSet('info', 'warn', 'error')][string]$Level = 'info',
        # Local file only (e.g. full choco output), not sent to Loki
        [switch]$LocalOnly,
        # Group job the entry belongs to: the 'task' label in Loki
        [string]$Task = '',
        # To Loki without the time and level prefix (job output, e.g. JSON lines)
        [switch]$Raw
    )
    if ($PSCmdlet.ParameterSetName -eq 'Key') {
        $screen = Get-WmText -Key $Key -Arguments $Arguments
        $text = Get-WmText -Key $Key -Arguments $Arguments -English
    } else {
        $screen = $Message
        $text = $Message
    }
    $ts = Get-Date
    $prefix = '{0} [{1}] ' -f $ts.ToString('yyyy-MM-dd HH:mm:ss'), $Level.ToUpper()
    $line = $prefix + $text
    switch ($Level) {
        'warn'  { $script:WmWarnings++; Write-Host ($prefix + $screen) -ForegroundColor Yellow }
        'error' { $script:WmErrors++;   Write-Host ($prefix + $screen) -ForegroundColor Red }
        default { if ($LocalOnly) { Write-Host ($prefix + $screen) -ForegroundColor DarkGray } else { Write-Host ($prefix + $screen) } }
    }
    if ($script:WmLogFile) {
        try { Add-Content -LiteralPath $script:WmLogFile -Value $line -Encoding UTF8 } catch { }
    }
    if (-not $LocalOnly) {
        $lokiLine = if ($Raw) { $text } else { $line }
        $script:WmLogBuffer.Add([pscustomobject]@{ Time = $ts; Level = $Level; Line = $lokiLine; Task = $Task })
    }
}

# A note about sending the log itself (Loki): on the screen and in the log file, not in the batch
# being sent.
function Write-WmSendNote {
    param([Parameter(Mandatory = $true)][string]$Key, [object[]]$Arguments = @())
    Write-Host (Get-WmText -Key $Key -Arguments $Arguments) -ForegroundColor Yellow
    if ($script:WmLogFile) { Add-Content -LiteralPath $script:WmLogFile -Value (Get-WmText -Key $Key -Arguments $Arguments -English) -Encoding UTF8 }
}

function Remove-WmOldLogs {
    param([int]$Days = 90)
    $limit = (Get-Date).AddDays(-$Days)
    Get-ChildItem -LiteralPath $script:WmLogDir -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $limit } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}

function Get-WmLogTail {
    param([int]$Lines = 60)
    $all = @($script:WmLogBuffer | ForEach-Object { $_.Line })
    if ($all.Count -le $Lines) { return ($all -join "`n") }
    return ($all[($all.Count - $Lines)..($all.Count - 1)] -join "`n")
}

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

# Servers the run needs: the Chocolatey install script and the enabled package sources. Returns the hosts that did
# not answer at all (empty = online). Any HTTP answer, even an error status, counts as reachable.
function Get-WmUnreachableHosts {
    param([Parameter(Mandatory = $true)][hashtable]$Config)
    $urls = @(Get-WmSetting $Config 'ChocolateyInstallUrl' 'https://community.chocolatey.org/install.ps1')
    foreach ($s in @(Get-WmSetting $Config 'ChocolateySources' @())) {
        if ($s.Url -and $s.Enabled -ne $false) { $urls += $s.Url }
    }
    $bad = @()
    $checked = @{}
    foreach ($u in $urls) {
        try { $uri = [uri]$u } catch { continue }
        $origin = $uri.GetLeftPart([UriPartial]::Authority)
        if ($checked.ContainsKey($origin)) { continue }
        $checked[$origin] = $true
        try {
            Invoke-WebRequest -Uri $origin -Method Head -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop | Out-Null
        } catch {
            if (-not $_.Exception.Response) { $bad += $uri.Host }
        }
    }
    return $bad
}

# ---------------------------------------------------------------------------
# Stages
# ---------------------------------------------------------------------------

# Runs one stage. An exception is logged as an error (so the run reports a failure),
# but the stages after it still run. Returns $true when the stage finished without one.
# $Name: the key of the step's name (step.* in lang\<code>\Common.psd1).
function Invoke-WmStep {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][scriptblock]$Action)
    try {
        $null = & $Action
        return $true
    } catch {
        Write-WmLog -Key 'common.step_failed' -Arguments @((New-WmText $Name), (Get-WmErrorText $_)) -Level error
        return $false
    }
}

# ---------------------------------------------------------------------------
# Locks: against concurrent runs (provisioning, the scheduled update, the hourly jobs, the restore) and the agent's
# swap of its verified copy; and the payload's own (the event scripts, lib\Managed.ps1; the items that change the
# BIOS, lib\BiosPassword.ps1)
# ---------------------------------------------------------------------------

# A lock is a file in wmanager-agent's folder (state\agent), held open sharing nothing for as long as it is held.
# Closing it lets it go, as does the end of the process holding it. Only SYSTEM and the administrators may open
# anything in that folder (the agent makes it so and checks it at each start), so nobody else can hold a lock to keep
# the runs out, as anybody could a named mutex by making it first. Without the folder as the agent makes it
# (Test-WmAgentFolder) there is no lock: nothing that needs it runs. Made here, the file is the administrators' (the
# agent's check of its folder refuses one of the person at the console). Every run that takes one is SYSTEM's or an
# administrator's; no run as the signed-in user takes one. $null when another holds it for -WaitSeconds (a moment at
# least, as one only looking whether it is held holds it for a moment too), or when it can't be taken: why in
# $script:WmLockProblem, told by Get-WmLockText.
function Enter-WmFileLock {
    param([Parameter(Mandatory = $true)][string]$Name, [int]$WaitSeconds = 0)
    $script:WmLockProblem = $null
    $script:WmLockError = $null
    $dir = Join-Path $script:WmStateDir 'agent'
    if (-not (Test-WmAgentFolder $dir)) { $script:WmLockProblem = 'no_folder'; return $null }
    $file = Join-Path $dir $Name
    $security = New-Object System.Security.AccessControl.FileSecurity
    $security.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $rights = [System.Security.AccessControl.FileSystemRights]'Read, Write'
    # The FileStream made with a FileSecurity is Windows PowerShell's .NET Framework's only; PowerShell 7's .NET has
    # FileSystemAclExtensions.Create in its place, the same open (an administrator may start a script from either)
    $core = ($PSVersionTable.PSEdition -eq 'Core')
    $until = [DateTime]::UtcNow.AddSeconds([Math]::Max($WaitSeconds, 1))
    while ($true) {
        try {
            if ($core) {
                return [System.IO.FileSystemAclExtensions]::Create([System.IO.FileInfo]::new($file), [System.IO.FileMode]::OpenOrCreate,
                                                                    $rights, [System.IO.FileShare]::None, 1, [System.IO.FileOptions]::None, $security)
            }
            return [System.IO.FileStream]::new($file, [System.IO.FileMode]::OpenOrCreate, $rights, [System.IO.FileShare]::None,
                                               1, [System.IO.FileOptions]::None, $security)
        } catch {
            $e = $_.Exception
            while ($e.InnerException) { $e = $e.InnerException }
            # Held by another (ERROR_SHARING_VIOLATION) is waited for; anything else is no lock, said as it is
            if (($e.HResult -band 0xFFFF) -ne 32) {
                $script:WmLockProblem = 'failed'
                $script:WmLockError = "$($e.Message)".Trim().TrimEnd('.')
                return $null
            }
        }
        if ([DateTime]::UtcNow -ge $until) { $script:WmLockProblem = 'held'; return $null }
        Start-Sleep -Milliseconds 200
    }
}

# Why the last Enter-WmFileLock gave no lock: 'held' (another held it for -WaitSeconds), 'no_folder' (no agent's folder
# as the agent makes it: no wmanager-agent, or its folder changed), 'failed' (the file not opened otherwise, the error
# in $script:WmLockError); $null after one that gave it.
$script:WmLockProblem = $null
$script:WmLockError = $null

# What to tell of a lock Enter-WmFileLock didn't give: -Busy's text (a key) when another held it, else why there was
# none, so that a missing agent's folder or a file not opened isn't told as another run under way.
function Get-WmLockText {
    param([Parameter(Mandatory = $true)][string]$Busy)
    switch ($script:WmLockProblem) {
        'no_folder' { return (Get-WmText 'common.lock_no_folder' @((Join-Path $script:WmStateDir 'agent'))) }
        'failed'    { return (Get-WmText 'common.lock_failed' @($script:WmLockError)) }
        default     { return (Get-WmText $Busy) }
    }
}

# The lock of the runs, run.lock: the agent takes it too, to swap its copy (winagent.RunLock), and to look whether a
# run holds it. -WaitSeconds: how long to wait for a run that holds it (e.g. the hourly jobs).
function Enter-WmLock {
    param([int]$WaitSeconds = 0)
    return Enter-WmFileLock -Name 'run.lock' -WaitSeconds $WaitSeconds
}

# Lets a lock (Enter-WmFileLock, Enter-WmLock) go.
function Exit-WmLock {
    param($Lock)
    if ($Lock) { $Lock.Dispose() }
}

# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

# 'HKLM:\X' or 'Registry::HKEY_USERS\Y' -> 'HKEY_LOCAL_MACHINE\X' or 'HKEY_USERS\Y'
function ConvertTo-WmRegNativePath {
    param([Parameter(Mandatory = $true)][string]$Path)
    $p = $Path -replace '^Registry::', ''
    $p = $p -replace '^HKLM:\\?', 'HKEY_LOCAL_MACHINE\'
    return $p.TrimEnd('\')
}

# Opens a key with the .NET API: read-only, -Writable, or -Create (creates missing keys). $null if missing.
function Open-WmRegKey {
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$Writable, [switch]$Create)
    $hive, $sub = (ConvertTo-WmRegNativePath $Path) -split '\\', 2
    $base = switch ($hive) {
        'HKEY_LOCAL_MACHINE' { [Microsoft.Win32.Registry]::LocalMachine }
        'HKEY_USERS'         { [Microsoft.Win32.Registry]::Users }
        default              { throw (New-WmError 'common.registry_hive_unsupported' @($hive)) }
    }
    if ($Create) { return $base.CreateSubKey($sub) }
    return $base.OpenSubKey($sub, [bool]$Writable)
}

function Get-WmJournalId {
    param($Scope, $Sid, $ProfileName, $Key, $Name)
    $who = if ($Sid) { $Sid } else { $ProfileName }
    return ('{0}|{1}|{2}|{3}' -f $Scope, $who, $Key, $Name).ToLowerInvariant()
}

# The nearest existing parent of a key that does not exist (native path).
function Get-WmExistingAncestor {
    param([Parameter(Mandatory = $true)][string]$NativePath)
    $p = $NativePath
    while ($p.LastIndexOf('\') -gt 0) {
        $p = $p.Substring(0, $p.LastIndexOf('\'))
        if ($p.IndexOf('\') -lt 0) { break }   # hive root
        $k = Open-WmRegKey -Path $p
        if ($k) { $k.Close(); return $p }
    }
    return $p
}

# A registry value as the undo journal stores it: Kind and Value (Binary as base64, MultiString as an array,
# anything else as text, environment variables not expanded); $null if the key or the value doesn't exist.
function Get-WmJournalValueState {
    param($Key, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Name)
    if (-not $Key -or -not ($Key.GetValueNames() -contains $Name)) { return $null }
    $kind = $Key.GetValueKind($Name)
    $raw = $Key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($kind -eq 'Binary') { $value = [Convert]::ToBase64String([byte[]]$raw) }
    elseif ($kind -eq 'MultiString') { $value = [string[]]$raw }
    else { $value = [string]$raw }
    return [pscustomobject]@{ Kind = [string]$kind; Value = $value }
}

# A value of a key given by path (HKLM: or HKEY_USERS), as Get-WmJournalValueState gives it; $null if missing.
function Get-WmRegValueState {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Name)
    $k = Open-WmRegKey -Path $Path
    try { return Get-WmJournalValueState -Key $k -Name $Name } finally { if ($k) { $k.Close() } }
}

# Whether two values in the journal's form are equal: text compared exactly, a multi-string element by element
# (joining would make @() equal to @(''))
function Test-WmSameJournalValue {
    param($A, $B)
    $a = @($A); $b = @($B)
    if ($a.Count -ne $b.Count) { return $false }
    for ($i = 0; $i -lt $a.Count; $i++) {
        if ([string]$a[$i] -cne [string]$b[$i]) { return $false }
    }
    return $true
}

# Undo journal: before wmanager changes a registry value for the first time, the previous state
# (value and type, or "did not exist") is appended to journal.jsonl right away, one JSON line per
# value, so an interrupted run loses nothing. Values in user hives are stored relative to the hive,
# with the profile's SID and path. For a key that did not exist, Ancestor is its nearest existing
# parent: Restore-Backup.ps1 removes the keys wmanager created up to there, if they are empty.
# If the old state can't be read, no entry is written (a wrong entry would make restore delete data).
function Add-WmJournalEntry {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Name)
    if (-not $script:WmJournalOn) { return }
    $native = ConvertTo-WmRegNativePath $Path
    $scope = 'machine'; $sid = ''; $profileName = ''; $key = $native; $hiveRoot = ''
    $ctx = $script:WmHiveContext
    if ($ctx) {
        $root = ConvertTo-WmRegNativePath $ctx.Root
        if ($native.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) {
            $scope = 'user'; $sid = [string]$ctx.Sid; $profileName = [string]$ctx.Profile; $hiveRoot = $root
            $key = $native.Substring($root.Length + 1)
        }
    }
    $id = Get-WmJournalId $scope $sid $profileName $key $Name
    if ($script:WmJournalSeen.ContainsKey($id)) { return }
    $keyId = Get-WmJournalId $scope $sid $profileName $key ''

    $entry = [ordered]@{ Scope = $scope; Sid = $sid; Profile = $profileName; Key = $key; Name = $Name
                         KeyExisted = $true; Ancestor = ''; Existed = $false; Kind = ''; Value = $null }
    $k = $null
    try {
        $k = Open-WmRegKey -Path $native
        # The key's state is taken once, before wmanager's first change in it
        if (-not $script:WmJournalKeys.ContainsKey($keyId)) {
            $state = @{ Existed = [bool]$k; Ancestor = '' }
            if (-not $k) {
                $anc = Get-WmExistingAncestor $native
                if ($hiveRoot) { $anc = $anc.Substring([Math]::Min($anc.Length, $hiveRoot.Length)).TrimStart('\') }
                $state.Ancestor = $anc
            }
            $script:WmJournalKeys[$keyId] = $state
        }
        $entry.KeyExisted = $script:WmJournalKeys[$keyId].Existed
        $entry.Ancestor = $script:WmJournalKeys[$keyId].Ancestor
        $state = Get-WmJournalValueState -Key $k -Name $Name
        if ($state) {
            $entry.Existed = $true
            $entry.Kind = $state.Kind
            $entry.Value = $state.Value
        }
        $line = ConvertTo-Json -InputObject ([pscustomobject]$entry) -Compress -Depth 4
        [IO.File]::AppendAllText($script:WmJournalFile, $line + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
        $script:WmJournalSeen[$id] = $true
    } catch {
        Write-WmLog -Key 'common.journal_not_saved' -Arguments @("$native\$Name", (Get-WmErrorText $_)) -Level warn
    } finally {
        if ($k) { $k.Close() }
    }
}

# -OnError info: for keys that are sometimes protected, where access denied is expected.
function Set-WmRegValue {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$Value,
        [ValidateSet('DWord', 'QWord', 'String', 'ExpandString')][string]$Type = 'DWord',
        [ValidateSet('warn', 'info')][string]$OnError = 'warn'
    )
    Add-WmJournalEntry -Path $Path -Name $Name
    # Already set: nothing to write. This keeps the daily update quiet about values Windows lets no script rewrite
    # once set (e.g. a policy the UCPD driver protects from powershell.exe). The journal entry above is written
    # either way, so it still holds the state from before wmanager's first run.
    try {
        $state = Get-WmRegValueState -Path $Path -Name $Name
        if ($state -and $state.Kind -eq $Type -and (Test-WmSameJournalValue $state.Value $Value)) { return $true }
    } catch { }   # can't read it: write as before
    try {
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
        }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
        return $true
    } catch {
        Write-WmLog -Key 'common.registry_set_failed' -Arguments @("$Path\$Name", (Get-WmErrorText $_)) -Level $OnError
        return $false
    }
}

function Remove-WmRegValue {
    param([string]$Path, [string]$Name)
    if ($null -ne (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue)) {
        Add-WmJournalEntry -Path $Path -Name $Name
        Remove-ItemProperty -LiteralPath $Path -Name $Name -Force -ErrorAction SilentlyContinue
    }
}

# Runs $Action against the registry of every user profile and the default profile.
# $Action receives the root as 'Registry::HKEY_USERS\<...>' (the HKCU equivalent), the profile path
# ('Default' for the default profile) and the SID ($null for the default profile).
# Local and domain accounts have SIDs S-1-5-21-*, Entra ID (Azure AD) accounts S-1-12-1-*.
# User profiles that could not be processed are left in $script:WmHiveSkipped.
function Invoke-WmForEachUserHive {
    param([Parameter(Mandatory = $true)][scriptblock]$Action)

    $script:WmHiveSkipped = @()
    $targets = @()
    $profiles = Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue |
        Where-Object { -not $_.Special -and $_.LocalPath -and ($_.SID -like 'S-1-5-21-*' -or $_.SID -like 'S-1-12-1-*') }
    foreach ($p in $profiles) {
        $dat = Join-Path $p.LocalPath 'NTUSER.DAT'
        if (Test-Path -LiteralPath $dat) {
            $targets += [pscustomobject]@{ Name = $p.LocalPath; Sid = $p.SID; Dat = $dat }
        }
    }
    $defaultDat = Join-Path $env:SystemDrive 'Users\Default\NTUSER.DAT'
    if (Test-Path -LiteralPath $defaultDat) {
        $targets += [pscustomobject]@{ Name = 'Default'; Sid = $null; Dat = $defaultDat }
    }

    foreach ($t in $targets) {
        $mount = $null
        if ($t.Sid -and (Test-Path -LiteralPath "Registry::HKEY_USERS\$($t.Sid)")) {
            $root = "Registry::HKEY_USERS\$($t.Sid)"      # signed-in profile, hive already loaded
        } else {
            $mount = 'WM_' + ($t.Name -replace '[^A-Za-z0-9]', '_')
            & reg.exe load "HKU\$mount" "$($t.Dat)" 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-WmLog -Key 'common.profile_hive_load_failed' -Arguments @($t.Name) -Level warn
                if ($t.Sid) { $script:WmHiveSkipped += $t.Name }
                continue
            }
            $root = "Registry::HKEY_USERS\$mount"
        }
        try {
            $script:WmHiveContext = @{ Root = $root; Profile = $t.Name; Sid = $t.Sid }
            & $Action $root $t.Name $t.Sid
        } catch {
            if ($t.Sid) { $script:WmHiveSkipped += $t.Name }
            Write-WmLog -Key 'common.profile_error' -Arguments @($t.Name, (Get-WmErrorText $_)) -Level warn
        } finally {
            $script:WmHiveContext = $null
            if ($mount) {
                # A leftover handle keeps the hive loaded; a still-loaded Default profile breaks sign-in of new
                # accounts (they get a temporary profile), so retry and report a failure as an error
                $unloaded = $false
                for ($try = 1; $try -le 5 -and -not $unloaded; $try++) {
                    [GC]::Collect()
                    [GC]::WaitForPendingFinalizers()
                    & reg.exe unload "HKU\$mount" 2>&1 | Out-Null
                    $unloaded = ($LASTEXITCODE -eq 0)
                    if (-not $unloaded) { Start-Sleep -Seconds 2 }
                }
                if (-not $unloaded) {
                    Write-WmLog -Key 'common.profile_hive_unload_failed' -Arguments @($t.Name, $mount) -Level error
                }
            }
        }
    }
}

# ---------------------------------------------------------------------------
# wmanager folder permissions
# ---------------------------------------------------------------------------

$script:WmAdminSids = @('S-1-5-18', 'S-1-5-32-544')   # SYSTEM, Administrators
$script:WmUsersSid  = 'S-1-5-32-545'

# Replaces the whole ACL with explicit entries only (nothing inherited from the parent):
# Full Control for $FullControl, Read & Execute for $ReadExecute. On a folder the entries apply to its contents.
function Set-WmExplicitAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string[]]$FullControl = $script:WmAdminSids,
        [string[]]$ReadExecute = @()
    )
    $isDir = Test-Path -LiteralPath $Path -PathType Container
    $acl = New-WmExplicitAcl -Directory:$isDir -FullControl $FullControl -ReadExecute $ReadExecute
    if ($isDir) { [IO.Directory]::SetAccessControl($Path, $acl) } else { [IO.File]::SetAccessControl($Path, $acl) }
}

# A file only SYSTEM and the administrators read, written so that nobody else reads it on the way: made in a private
# folder of the state (its ACL set first, while empty) with its own ACL, then moved where it goes (its ACL kept).
function Write-WmPrivateFile {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][byte[]]$Bytes)
    $dir = Join-Path $script:WmStateDir 'private-new'
    New-Item -ItemType Directory -Force -Path $dir, (Split-Path $Path -Parent) | Out-Null
    Set-WmExplicitAcl -Path $dir
    $tmp = Join-Path $dir ('new-' + [guid]::NewGuid().ToString('N'))
    try {
        [IO.File]::WriteAllBytes($tmp, $Bytes)
        Set-WmExplicitAcl -Path $tmp
        Move-Item -LiteralPath $tmp -Destination $Path -Force
    } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

# A new folder only SYSTEM and the administrators may open, under the state's private folder: its ACL given as it is
# made (nobody can put anything in it first), a new name each time ($Prefix and a GUID). For what runs as SYSTEM from
# a download, never from a TEMP any user may write to. Its path; the caller removes it.
function New-WmPrivateDir {
    param([Parameter(Mandatory = $true)][string]$Prefix)
    $parent = Join-Path $script:WmStateDir 'private-new'
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
    Set-WmExplicitAcl -Path $parent
    $dir = Join-Path $parent ('{0}-{1}' -f $Prefix, [guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($dir, (New-WmExplicitAcl -Directory)) | Out-Null
    return $dir
}

# A working folder of wmanager's own for the programs it runs (state\script-work for what runs as SYSTEM,
# state\user-work\<SID> for what runs as a person): not the system TEMP, where any user may make files that cmd, a
# program started by a bare name or a DLL looked for would find first, nor a person's own TEMP, which they set, and not
# under state\managed, which is replaced with every new state (a program left running there would block that).
# SYSTEM's and the administrators' only, and $Modify's (the person whose scripts work in it) to change: made with that
# ACL in one step when it isn't there, given it again when it has another. Its path; an error when it is a link or a
# file (made by someone else than wmanager).
function Initialize-WmWorkDir {
    param([Parameter(Mandatory = $true)][string]$Path, [string[]]$Modify = @())
    $acl = New-WmExplicitAcl -Directory -Modify $Modify
    if (-not (Test-Path -LiteralPath $Path)) {
        [IO.Directory]::CreateDirectory($Path, $acl) | Out-Null
        return $Path
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer) { throw (New-WmError 'common.secure_failed' @($Path, (New-WmText 'common.root_not_folder'))) }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw (New-WmError 'common.secure_failed' @($Path, (New-WmText 'common.root_is_link')))
    }
    # Set again only when it differs: setting it goes through all that is in the folder
    $text = {
        param($Security)
        $rules = @($Security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            ForEach-Object { '{0}|{1}|{2}|{3}|{4}' -f $_.IdentityReference.Value, [int]$_.FileSystemRights, $_.InheritanceFlags,
                             $_.AccessControlType, $_.IsInherited } | Sort-Object)
        '{0};{1}' -f $Security.AreAccessRulesProtected, ($rules -join ';')
    }
    if ((& $text (Get-Acl -LiteralPath $Path)) -ne (& $text $acl)) { [IO.Directory]::SetAccessControl($Path, $acl) }
    return $Path
}

# The security descriptor used by Set-WmExplicitAcl (also for creating a folder with it directly): Full Control for
# $FullControl, Modify for $Modify, Read & Execute for $ReadExecute, nothing inherited.
function New-WmExplicitAcl {
    param([switch]$Directory, [string[]]$FullControl = $script:WmAdminSids, [string[]]$ReadExecute = @(), [string[]]$Modify = @())
    $isDir = [bool]$Directory
    if ($isDir) {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    } else {
        $acl = New-Object System.Security.AccessControl.FileSecurity
        $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    }
    $acl.SetAccessRuleProtection($true, $false)
    $grants = @()
    foreach ($s in $FullControl) { $grants += ,@($s, [System.Security.AccessControl.FileSystemRights]::FullControl) }
    foreach ($s in $Modify) { $grants += ,@($s, [System.Security.AccessControl.FileSystemRights]::Modify) }
    foreach ($s in $ReadExecute) { $grants += ,@($s, [System.Security.AccessControl.FileSystemRights]::ReadAndExecute) }
    foreach ($g in $grants) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($g[0])
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $g[1], $inherit,
                    [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    return $acl
}

# SIDs other than $Allowed that have any Allow entry on the path.
function Get-WmUnexpectedAclSids {
    param([Parameter(Mandatory = $true)][string]$Path, [string[]]$Allowed = $script:WmAdminSids)
    $rules = (Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    return @($rules | Where-Object { $_.AccessControlType -eq 'Allow' -and $Allowed -notcontains $_.IdentityReference.Value } |
             ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
}

# Prepares C:\ProgramData\wmanager before anything is written there. Any user can create folders
# in ProgramData, so an existing folder that is a link or is not owned by SYSTEM/Administrators
# may have been planted (its owner can always change the ACL); it is moved aside, not reused.
function Initialize-WmRoot {
    if (Test-Path -LiteralPath $script:WmRoot) {
        $item = Get-Item -LiteralPath $script:WmRoot -Force
        $reason = $null
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $reason = New-WmText 'common.root_is_link' }
        elseif (-not $item.PSIsContainer) { $reason = New-WmText 'common.root_not_folder' }
        else {
            $owner = (Get-Acl -LiteralPath $script:WmRoot).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if ($script:WmAdminSids -notcontains $owner) { $reason = New-WmText 'common.root_foreign_owner' @($owner) }
        }
        if ($reason) {
            $aside = '{0}.untrusted-{1}' -f $script:WmRoot, (Get-Date -Format 'yyyyMMddHHmmss')
            Write-WmLog -Key 'common.root_moved_aside' -Arguments @($script:WmRoot, $reason, $aside) -Level warn
            Move-Item -LiteralPath $script:WmRoot -Destination $aside -ErrorAction Stop
            if (Test-Path -LiteralPath (Join-Path $aside 'state\backup')) {
                Write-WmLog -Key 'common.root_moved_backups' -Arguments @($aside) -Level warn
            }
        }
    }
    # A new folder is created with its final ACL in one step, so no user can put anything in it first
    if (-not (Test-Path -LiteralPath $script:WmRoot)) {
        $acl = New-WmExplicitAcl -Directory -ReadExecute @($script:WmUsersSid)
        [IO.Directory]::CreateDirectory($script:WmRoot, $acl) | Out-Null
    }
    New-Item -ItemType Directory -Force -Path $script:WmStateDir, $script:WmLogDir, (Join-Path $script:WmRoot 'lib') -ErrorAction Stop | Out-Null
    # Lock down everything before anything is read from the folder (e.g. the undo journal)
    Set-WmFolderAcl -Path $script:WmRoot
}

# The folders wmanager-agent makes under state, when it is installed: its own (state\agent), the verified copy it
# writes (managed, managed.new, managed.old-*), and the folders of the jobs it runs as the person signed in
# (agent-user-run: each job's readable by that person only). Each is SYSTEM's and the administrators' only, as the
# agent made it and checks it (docs/agent.md): Set-WmFolderAcl leaves them as they are.
function Get-WmAgentPaths {
    $agentDir = Join-Path $script:WmStateDir 'agent'
    if (-not (Test-WmAgentFolder $agentDir)) { return @() }
    $copies = @(Get-ChildItem -LiteralPath $script:WmStateDir -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { ($_.Name -ieq 'managed' -or $_.Name -like 'managed.*' -or $_.Name -ieq 'agent-user-run') -and
                       (Test-WmAgentFolder $_.FullName) } |
        ForEach-Object { $_.FullName })
    return @(@($agentDir) + $copies)
}

# Whether a folder is as wmanager-agent makes and checks one: no link, owned by SYSTEM, the administrators or
# TrustedInstaller, its access its own (not inherited) and SYSTEM's and the administrators' only. One that isn't (a
# user could have made it under a root that let them) is given the security of everything else, as before.
function Test-WmAgentFolder {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
        $acl = Get-Acl -LiteralPath $Path
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        $owners = @($script:WmAdminSids) + @('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') # TrustedInstaller
        if ($owners -notcontains $owner -or -not $acl.AreAccessRulesProtected) { return $false }
        return (@(Get-WmUnexpectedAclSids -Path $Path).Count -eq 0)
    } catch {
        return $false
    }
}

# What Set-WmFolderAcl gives the owner and the inherited ACL around the agent's folders ($Skip): each item under
# $Path whole (Tree) but those, and each folder on the way to one alone, as objects with Path and Tree.
function Get-WmAclItems {
    param([Parameter(Mandatory = $true)][string]$Path, [string[]]$Skip = @())
    foreach ($c in @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)) {
        $full = $c.FullName
        if (@($Skip | Where-Object { $_ -ieq $full }).Count -gt 0) { continue }
        $prefix = $full + [IO.Path]::DirectorySeparatorChar
        $under = @($Skip | Where-Object { $_.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
        if ($under.Count -gt 0 -and $c.PSIsContainer) {
            [pscustomobject]@{ Path = $full; Tree = $false }
            Get-WmAclItems -Path $full -Skip $Skip
        } else {
            [pscustomobject]@{ Path = $full; Tree = $true }
        }
    }
}

# Folder: owned by Administrators; only SYSTEM and Administrators can write; Users can read and execute.
# Everything inside only inherits the folder's ACL (explicit entries are removed).
# state\backup, state\managed and the state's settings kept: SYSTEM and Administrators only.
# Checked after setting; a failure is an error.
function Set-WmFolderAcl {
    param([Parameter(Mandatory = $true)][string]$Path)
    # The agent's folders are left as it made them (it refuses one changed): the owner and the inherited ACL are set
    # on everything else, one item at a time around them
    $agent = @(Get-WmAgentPaths)
    # Private: the backups (other users' settings), the management copy (group scripts), the state's settings kept
    # (the sources' addresses and users), the key of the scripts' marks, the Wi-Fi profiles' files, the WireGuard keys
    # and the OpenVPN logins (v1.1), the working folder of what runs as SYSTEM (what it leaves there) and those of the
    # people (each one's own: its ACL, protected, stays); the agent's copy is its own, as it made it. Left out of the
    # reset too: reset, they would be readable by Users until made private again (a handle opened meanwhile kept)
    $privates = @(@($script:WmBackupDir, $script:WmManagedDir, $script:WmAgentSettingsFile,
                    (Join-Path $script:WmStateDir 'script-mark.key'), (Join-Path $script:WmStateDir 'wifi-profiles'),
                    (Join-Path $script:WmStateDir 'wireguard'), (Join-Path $script:WmStateDir 'openvpn'),
                    (Join-Path $script:WmStateDir 'private-new'), $script:WmWorkDir, $script:WmUserWorkDir) |
                  Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    $privates = @(foreach ($private in $privates) { if (-not @($agent | Where-Object { $_ -ieq $private }).Count) { $private } })
    # A private folder's owner is set on its whole tree, but user-work's on itself alone: each person's folder in it is
    # theirs to change, so a link they made there would take icacls /T outside wmanager's folder (another person's
    # profile); Initialize-WmWorkDir keeps each person's folder as it should be
    if ($agent.Count -eq 0 -and $privates.Count -eq 0) {
        $owned = @([pscustomobject]@{ Path = $Path; Tree = $true })
        $reset = @([pscustomobject]@{ Path = (Join-Path $Path '*'); Tree = $true })
    } else {
        $reset = @(Get-WmAclItems -Path $Path -Skip @($agent + $privates))
        $owned = @(@([pscustomobject]@{ Path = $Path; Tree = $false }) + $reset +
                   @($privates | ForEach-Object { [pscustomobject]@{ Path = $_
                       Tree = ((Test-Path -LiteralPath $_ -PathType Container) -and $_ -ine $script:WmUserWorkDir) } }))
    }
    foreach ($o in $owned) {
        $tree = @(); if ($o.Tree) { $tree = @('/T') }
        & icacls.exe $o.Path /setowner '*S-1-5-32-544' @tree /C /Q 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-WmLog -Key 'common.icacls_setowner_failed' -Arguments @($LASTEXITCODE, $o.Path) -Level warn }
    }
    try {
        Set-WmExplicitAcl -Path $Path -ReadExecute @($script:WmUsersSid)
    } catch {
        Write-WmLog -Key 'common.acl_failed' -Arguments @($Path, (Get-WmErrorText $_)) -Level error
    }
    foreach ($i in $reset) {
        $tree = @(); if ($i.Tree) { $tree = @('/T') }
        & icacls.exe $i.Path /reset @tree /C /Q 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-WmLog -Key 'common.icacls_reset_failed' -Arguments @($LASTEXITCODE, $i.Path) -Level warn }
    }
    foreach ($private in $privates) {
        try {
            Set-WmExplicitAcl -Path $private
            $extra = @(Get-WmUnexpectedAclSids -Path $private)
            if ($extra.Count -gt 0) { throw (New-WmError 'common.acl_extra_access' @($extra -join ', ')) }
        } catch {
            Write-WmLog -Key 'common.secure_failed' -Arguments @($private, (Get-WmErrorText $_)) -Level error
        }
    }
}

# ---------------------------------------------------------------------------
# Console
# ---------------------------------------------------------------------------

function Test-WmInteractive {
    if (-not [Environment]::UserInteractive) { return $false }
    if ([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '^-NonI' }) { return $false }
    try { if ([Console]::IsInputRedirected) { return $false } } catch { return $false }
    return $true
}

# Yes/no question at the console. Enter, or no console at all, gives the default (no, unless -DefaultYes).
# $Question: the key of the question (and its -Arguments). Read-WmYesNo (lib\Lang.ps1) asks again on an answer it
# doesn't know, in the user's language or English.
function Confirm-WmContinue {
    param([Parameter(Mandatory = $true)][string]$Question, [object[]]$Arguments = @(), [switch]$DefaultYes)
    if (-not (Test-WmInteractive)) { return [bool]$DefaultYes }
    return Read-WmYesNo -Prompt (Get-WmText -Key $Question -Arguments $Arguments) -Default ([bool]$DefaultYes)
}

# ---------------------------------------------------------------------------
# Restart
# ---------------------------------------------------------------------------

# -NoFiles: without files waiting to be replaced (PendingFileRenameOperations), which some programs ask for after each
# update: what the restart in the maintenance window (v1.1) restarts for, the rest only told the user.
function Test-WmPendingReboot {
    param([switch]$NoFiles)
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach ($k in $keys) { if (Test-Path -LiteralPath $k) { return $true } }
    $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    if (-not $NoFiles -and $sm -and $sm.PendingFileRenameOperations) { return $true }
    $active  = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -ErrorAction SilentlyContinue).ComputerName
    $pending = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -ErrorAction SilentlyContinue).ComputerName
    if ($active -and $pending -and $active -ne $pending) { return $true }
    return $false
}

# "Restart needed" flag: a volatile registry key. Windows keeps volatile keys only in memory,
# so the flag disappears by itself at the next restart. (Comparing boot times was unreliable:
# Windows shifts the reported boot time when the clock is corrected, e.g. after sleep.)
# Notify-User.ps1 checks the same key. Users can read it (HKLM\SOFTWARE permissions).
# -Restart: one wmanager-agent makes in the maintenance window (v1.1) when the state turns it on (its value Restart, 1).
function Set-WmRebootFlag {
    param([switch]$Restart)
    $lm = [Microsoft.Win32.Registry]::LocalMachine
    # The parent must not be volatile (CreateSubKey would create missing parents with the same option)
    $lm.CreateSubKey((Split-Path $script:WmRebootKey -Parent)).Close()
    $k = $lm.CreateSubKey($script:WmRebootKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                          [Microsoft.Win32.RegistryOptions]::Volatile)
    try {
        $k.SetValue('Since', (Get-Date).ToString('o'))
        if ($Restart) { $k.SetValue('Restart', 1, [Microsoft.Win32.RegistryValueKind]::DWord) }
    } finally { $k.Close() }
}

# ---------------------------------------------------------------------------
# JSON (built by hand, because ConvertTo-Json in 5.1 can mangle nested arrays)
# ---------------------------------------------------------------------------

function ConvertTo-WmJsonString {
    param([AllowEmptyString()][string]$Text)
    $s = $Text.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`n", '\n').Replace("`t", '\t')
    $s = [regex]::Replace($s, '[\x00-\x1f]', '')
    return '"' + $s + '"'
}

# ---------------------------------------------------------------------------
# Loki, through the agent
# ---------------------------------------------------------------------------

# The run's lines, as Loki's push batch, into logs\outbox: the agent gives the outbox to the server, which passes it
# to the company's tenant in Loki (no Loki token on the computer).
function Send-WmLokiLog {
    param([Parameter(Mandatory = $true)][hashtable]$Config)
    if (-not (Test-WmAgentMode)) { return }

    $outbox = Join-Path $script:WmLogDir 'outbox'
    New-Item -ItemType Directory -Force -Path $outbox | Out-Null

    # Current run -> a file in outbox (sent together with the backlog)
    if ($script:WmLogBuffer.Count -gt 0) {
        $hostLabel = $script:WmHostName.ToLower()
        $streams = New-Object System.Collections.Generic.List[string]
        $i = 0
        # One stream per level and job (entries outside jobs have no task label)
        $tasks = @($script:WmLogBuffer | ForEach-Object { [string]$_.Task } | Sort-Object -Unique)
        foreach ($level in @('info', 'warn', 'error')) {
            foreach ($task in $tasks) {
                $entries = @($script:WmLogBuffer | Where-Object { $_.Level -eq $level -and [string]$_.Task -eq $task })
                if ($entries.Count -eq 0) { continue }
                $values = New-Object System.Collections.Generic.List[string]
                foreach ($e in $entries) {
                    # nanoseconds; +$i keeps entries unique and ordered within a millisecond
                    $ns = ([DateTimeOffset]$e.Time).ToUnixTimeMilliseconds() * 1000000 + $i
                    $i++
                    $values.Add('[' + (ConvertTo-WmJsonString ([string]$ns)) + ',' + (ConvertTo-WmJsonString $e.Line) + ']')
                }
                $labels = '{"service_name":"wmanager","host":' + (ConvertTo-WmJsonString $hostLabel) +
                          ',"job":' + (ConvertTo-WmJsonString $script:WmJob) +
                          ',"level":' + (ConvertTo-WmJsonString $level)
                if ($task) { $labels += ',"task":' + (ConvertTo-WmJsonString $task) }
                $labels += '}'
                $streams.Add('{"stream":' + $labels + ',"values":[' + ($values -join ',') + ']}')
            }
        }
        $json = '{"streams":[' + ($streams -join ',') + ']}'
        $file = Join-Path $outbox ('{0}-{1}.json' -f (Get-Date -Format 'yyyyMMddHHmmssfff'), $script:WmJob)
        # Whole or not at all: the agent takes *.json only, so it never reads one half written
        [IO.File]::WriteAllText("$file.tmp", $json, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -LiteralPath "$file.tmp" -Destination $file -Force
    }

    # Backlog older than 30 days is no longer worth giving; nor what a run left half written
    Get-ChildItem -LiteralPath $outbox -Filter '*.json' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } |
        Remove-Item -Force -ErrorAction SilentlyContinue
    Get-ChildItem -LiteralPath $outbox -Filter '*.tmp' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-1) } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}

# Runs $ScriptBlock in a new PowerShell process and waits at most $TimeoutSeconds: a Windows component that stops
# answering must not hold the console without a word (seen: the Volume Shadow Copy service behind
# Checkpoint-Computer, for hours). On timeout the process is killed (Stop-Job would ask the pipeline to stop and
# wait for a blocked WMI call just as long) and common.timed_out is thrown. Only the text of the block and its
# arguments go along, as CLIXML files with the script that reads them, in a new folder only SYSTEM and the
# administrators may open (New-WmPrivateDir): not TEMP, whose folders SYSTEM's lets any user make files in (an
# in.xml or run.ps1 of theirs there first would run as SYSTEM). Its error is thrown here, its warnings are written
# as warnings (-WarningVariable catches them) and its output is returned.
function Invoke-WmTimeLimited {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][scriptblock]$ScriptBlock, [object[]]$ArgumentList = @(),
          [Parameter(Mandatory = $true)][ValidateRange(1, 86400)][int]$TimeoutSeconds)
    $dir = New-WmPrivateDir -Prefix 'time-limited'
    try {
        $in = Join-Path $dir 'in.xml'
        $out = Join-Path $dir 'out.xml'
        $runner = Join-Path $dir 'run.ps1'
        Export-Clixml -LiteralPath $in -InputObject @{ Script = $ScriptBlock.ToString(); Arguments = @($ArgumentList) }
        Set-Content -LiteralPath $runner -Encoding ASCII -Value @'
param($in, $out)
$ErrorActionPreference = 'Stop'
$job = Import-Clixml -LiteralPath $in
$result = @{ Output = @(); Warnings = @(); Error = $null }
try {
    $arguments = @($job.Arguments)
    $all = @(& ([scriptblock]::Create($job.Script)) @arguments 3>&1)
    $result.Warnings = @($all | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
    $result.Output = @($all | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] })
} catch {
    $result.Error = $_.Exception.Message
}
Export-Clixml -LiteralPath $out -InputObject $result
'@
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" "{1}" "{2}"' -f $runner, $in, $out
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
            try { $p.Kill(); $null = $p.WaitForExit(10000) } catch { }
            throw (New-WmError 'common.timed_out' @($TimeoutSeconds))
        }
        if (-not (Test-Path -LiteralPath $out)) { throw "PowerShell ended with exit code $($p.ExitCode) and no result." }
        $result = Import-Clixml -LiteralPath $out
        foreach ($w in @($result.Warnings)) { if ($w) { Write-Warning $w } }
        if ($result.Error) { throw $result.Error }
        return $result.Output
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
