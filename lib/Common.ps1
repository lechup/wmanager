# Shared functions: paths, configuration, logs, registry, Loki, Healthchecks.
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
$script:WmMutexName   = 'Global\wmanager-run'

$script:WmBackupDir   = Join-Path $script:WmStateDir 'backup'
$script:WmManagedDir  = Join-Path $script:WmStateDir 'managed'   # verified copy of the management source (lib\Managed.ps1)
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

# Fetches a file: an https:// address (with an optional Authorization header) or a path. Used for the management
# source and by the installer from the internet (lib\Install.ps1); the wizard has its own copy, since it also runs
# outside Windows without this file.
function Get-WmRemoteFile {
    param(
        [Parameter(Mandatory = $true)][string]$Location,
        [Parameter(Mandatory = $true)][string]$Destination,
        [string]$AuthHeader
    )
    $ProgressPreference = 'SilentlyContinue'   # the progress bar slows Invoke-WebRequest down a lot in 5.1
    $dir = Split-Path $Destination -Parent
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir -ErrorAction Stop | Out-Null }
    if ($Location -match '^https://') {
        $headers = @{}
        if ($AuthHeader) { $headers['Authorization'] = $AuthHeader }
        Invoke-WebRequest -Uri $Location -OutFile $Destination -Headers $headers -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
    } else {
        Copy-Item -LiteralPath $Location -Destination $Destination -Force -ErrorAction Stop
    }
}

# 'wmanager v1.2.0' for the first line of a log, or just 'wmanager' without a VERSION file
function Get-WmName {
    if ($script:WmVersion) { return "wmanager $script:WmVersion" }
    return 'wmanager'
}

# The end of a run as one JSON line for Loki only (not on the screen or in the log file), read by tools/wm.ps1 status:
# the version that finished the run (after a self-update that failed, the old one, though the new one logged its
# start), the run's warnings and errors, and the signing certificates the computer trusts (its own, and the next one
# during a key change: lib\Managed.ps1), so the administrator sees which computers are ready to switch. Sent with
# the rest of the run by Send-WmLokiLog.
function Add-WmRunRecord {
    param([Parameter(Mandatory = $true)][string]$Job)
    $current = [string](Get-Variable -Name WmCertCurrent -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
    $next = [string](Get-Variable -Name WmCertNext -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
    $line = '{"wmanager_run":' + (ConvertTo-WmJsonString ([string]$script:WmVersion)) + ',"job":' + (ConvertTo-WmJsonString $Job) +
            ',"warnings":' + [int]$script:WmWarnings + ',"errors":' + [int]$script:WmErrors +
            ',"cert":' + (ConvertTo-WmJsonString $current) + ',"next":' + (ConvertTo-WmJsonString $next) + '}'
    $script:WmLogBuffer.Add([pscustomobject]@{ Time = Get-Date; Level = 'info'; Line = $line; Task = '' })
}

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

function Import-WmConfig {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        throw (New-WmError 'common.config_missing' @($Path))
    }
    return Import-PowerShellDataFile -LiteralPath $Path
}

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

# The Management section (computer groups, see lib\Managed.ps1), or $null when no source is set.
# Throws when the source is neither an https:// address nor a full folder path, or SourceId is missing.
function Get-WmManagementSettings {
    param([Parameter(Mandatory = $true)][hashtable]$Config)
    # A computer with wmanager-agent is managed by the company's state, whatever the configuration names
    if (Test-WmAgentMode) { return (Get-WmAgentSettings) }
    $m = Get-WmSetting $Config 'Management' $null
    if (-not ($m -is [hashtable]) -or -not $m.Source) { return $null }
    $src = [string]$m.Source
    if ($src -match '^[A-Za-z][A-Za-z0-9+.-]*://') {
        if ($src -notmatch '^https://') { throw (New-WmError 'common.mgmt_source_https' @($src)) }
    } elseif (-not [IO.Path]::IsPathRooted($src)) {
        throw (New-WmError 'common.mgmt_source_full_path' @($src))
    }
    if ([string]$m.SourceId -notmatch '^[A-Za-z0-9._-]{8,64}$') {
        throw (New-WmError 'common.mgmt_source_id')
    }
    return $m
}

# ---------------------------------------------------------------------------
# wmanager-agent (v1): the company's state, as the agent verified it
# ---------------------------------------------------------------------------
# A computer with wmanager-agent runs what the state the agent applied names (docs/state.md): the agent writes the
# verified copy to state\managed (its files under files\), and `wmanager-agent verify` checks the copy and prints the
# computer's view of it, which is all the payload acts on; the management source of the configuration isn't read.

# The 64-bit Program Files, also from a 32-bit PowerShell; Program Files is the administrators' only, so the program
# there is the agent's
$script:WmAgentExe = ''
foreach ($pf in @($env:ProgramW6432, $env:ProgramFiles)) {
    if ($pf) { $script:WmAgentExe = Join-Path $pf 'wmanager\wmanager-agent.exe'; break }
}
$script:WmContentDir = $null   # where the content's files are: the copy itself, or the agent's copy's files\
$script:WmAgentMode = $null
# The settings of the state applied last, for a run while the agent's copy has none (a swap under way, a copy it
# refuses): the company's settings stay, not the configuration's in between. SYSTEM's and the administrators' only,
# as the configuration is (the sources' addresses and users, the administrator account's name).
$script:WmAgentSettingsFile = Join-Path $script:WmStateDir 'agent-settings.json'

# Whether wmanager-agent manages this computer: its program installed. Then nothing of the configuration's source
# runs, whatever happens to the agent's copy: `verify` checks the agent's folder and the copy, and when they don't
# check, nothing runs.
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
    return @{
        UpdateDays           = [string[]]@($Settings.update_days | ForEach-Object { [string]$_ })
        UpdateTime           = [string]$Settings.update_time
        ChocolateyInstallUrl = [string]$Settings.chocolatey_install_url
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

# On a computer with wmanager-agent, the configuration takes the settings of the state it applied, in place: what
# the stages read is the company's signed settings, not the ones written at the computer. While the agent's copy has
# none to give (a swap under way, a copy it refuses), those of the state applied last: the computer doesn't go back
# and forth between the company's settings and the configuration's (an app removed can't be put back). Before any
# state, the configuration's own, said so.
function Use-WmAgentConfig {
    # -LiveOnly: the agent's view only, not the settings kept (provisioning, before its folder is checked)
    param([Parameter(Mandatory = $true)][hashtable]$Config, [switch]$LiveOnly)
    if (-not (Test-WmAgentMode)) { return }
    $settings = $null
    if (-not (Test-WmAgentWaiting)) {
        try {
            $view = Get-WmAgentView -Again
            $settings = $view.Settings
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
    $secrets = @{}
    try { $secrets = Get-WmSecrets $Config } catch { }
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

# File name of the public signing certificate, kept next to the configuration file; $null without a management source.
function Get-WmCertificateFileName {
    param([Parameter(Mandatory = $true)][hashtable]$Config)
    $m = Get-WmManagementSettings $Config
    if (-not $m -or $m.Agent) { return $null }
    $name = [string]$m.Certificate
    if (-not $name) { $name = 'wmanager-signing.cer' }
    if ($name -ne (Split-Path $name -Leaf)) { throw (New-WmError 'common.mgmt_certificate_name' @($name)) }
    return $name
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

# A note about sending the log itself (Loki, Healthchecks): on the screen and in the log file, not in the batch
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

# Servers the run needs: the Chocolatey install script, the enabled package sources, and the management
# source (or, without one, the package-list URLs). Returns the hosts that did not answer at all
# (empty = online). Any HTTP answer, even an error status, counts as reachable.
function Get-WmUnreachableHosts {
    param([Parameter(Mandatory = $true)][hashtable]$Config)
    $urls = @(Get-WmSetting $Config 'ChocolateyInstallUrl' 'https://community.chocolatey.org/install.ps1')
    foreach ($s in @(Get-WmSetting $Config 'ChocolateySources' @())) {
        if ($s.Url -and $s.Enabled -ne $false) { $urls += $s.Url }
    }
    $mg = $null
    try { $mg = Get-WmManagementSettings $Config } catch { }   # an invalid setting is reported by the stage using it
    if ($mg) {
        if ([string]$mg.Source -match '^https://') { $urls += [string]$mg.Source }
    } else {
        foreach ($s in @(Get-WmSetting $Config 'ReqsSources' @())) {
            if ($s -match '^https?://') { $urls += $s }
        }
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
# Lock against concurrent runs (provisioning and the scheduled task)
# ---------------------------------------------------------------------------

# -WaitSeconds: how long to wait for a run that holds the lock (e.g. the hourly jobs) to finish.
function Enter-WmLock {
    param([int]$WaitSeconds = 0)
    $m = New-Object System.Threading.Mutex($false, $script:WmMutexName)
    try {
        if ($m.WaitOne([TimeSpan]::FromSeconds($WaitSeconds))) { return $m }
    } catch [System.Threading.AbandonedMutexException] {
        return $m   # the previous process died, but the lock is ours
    }
    $m.Dispose()
    return $null
}

function Exit-WmLock {
    param($Mutex)
    if ($Mutex) {
        try { $Mutex.ReleaseMutex() } catch { }
        $Mutex.Dispose()
    }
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

# The security descriptor used by Set-WmExplicitAcl (also for creating a folder with it directly).
function New-WmExplicitAcl {
    param([switch]$Directory, [string[]]$FullControl = $script:WmAdminSids, [string[]]$ReadExecute = @())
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
# Configuration file (tokens), state\backup and state\managed: SYSTEM and Administrators only.
# Checked after setting; a failure is an error.
function Set-WmFolderAcl {
    param([Parameter(Mandatory = $true)][string]$Path, [string]$ConfigFile)
    # The agent's folders are left as it made them (it refuses one changed): the owner and the inherited ACL are set
    # on everything else, one item at a time around them
    $agent = @(Get-WmAgentPaths)
    if ($agent.Count -eq 0) {
        $owned = @([pscustomobject]@{ Path = $Path; Tree = $true })
        $reset = @([pscustomobject]@{ Path = (Join-Path $Path '*'); Tree = $true })
    } else {
        $reset = @(Get-WmAclItems -Path $Path -Skip $agent)
        $owned = @(@([pscustomobject]@{ Path = $Path; Tree = $false }) + $reset)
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
    # Private: the config (tokens), the backups (other users' settings), the management copy (group scripts),
    # also an old copy left behind by a swap (managed.old-*); the agent's copy is its own, as it made it
    $oldCopies = @(Get-ChildItem -LiteralPath $script:WmStateDir -Directory -Filter 'managed.*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    foreach ($private in @(@($ConfigFile, (Join-Path $Path 'provision.config.psd1'), $script:WmBackupDir, $script:WmManagedDir,
                             $script:WmAgentSettingsFile) + $oldCopies) | Select-Object -Unique) {
        if (-not $private -or -not (Test-Path -LiteralPath $private)) { continue }
        if (@($agent | Where-Object { $_ -ieq $private }).Count -gt 0) { continue }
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
# Configurations of several companies (docs/companies.md)
# ---------------------------------------------------------------------------

# The configurations of several companies in a folder: configs\<company>\provision.config.psd1 (a wmanager folder
# prepared by tools/wm.ps1 usb), or else <company>\provision.config.psd1 (a folder of configurations). Name and Path
# of each, by name. [IO.Path], not Join-Path: that looks the drive up (a USB drive letter or a share may not be mapped).
function Get-WmCompanyConfigs {
    param([Parameter(Mandatory = $true)][string]$Folder)
    foreach ($parent in @([IO.Path]::Combine($Folder, 'configs'), $Folder)) {
        if (-not [IO.Directory]::Exists($parent)) { continue }
        $found = @(foreach ($dir in [IO.Directory]::GetDirectories($parent)) {
            $file = [IO.Path]::Combine($dir, 'provision.config.psd1')
            if ([IO.File]::Exists($file)) { [pscustomobject]@{ Name = [IO.Path]::GetFileName($dir); Path = $file } }
        })
        if ($found.Count -gt 0) { return @($found | Sort-Object Name) }
    }
    return @()
}

# The configuration in a folder: its provision.config.psd1, or, when the folder holds the configurations of several
# companies, the one chosen at the console (a single company's without a question). $null when the folder has none.
# Throws when there is nobody to choose (no console): provisioning must not guess the company.
function Find-WmConfig {
    param([Parameter(Mandatory = $true)][string]$Folder)
    $single = [IO.Path]::Combine($Folder, 'provision.config.psd1')
    if ([IO.File]::Exists($single)) { return $single }
    $companies = @(Get-WmCompanyConfigs $Folder)
    if ($companies.Count -eq 0) { return $null }
    $chosen = $companies[0]
    if ($companies.Count -gt 1) {
        if (-not (Test-WmInteractive)) { throw (New-WmError 'common.company_no_console' @($Folder)) }
        $chosen = Read-WmCompany -Companies $companies -Folder $Folder
    }
    Write-Host ('  ' + (Get-WmText 'common.company_config' @($chosen.Name, $chosen.Path)))
    return $chosen.Path
}

# Which company: its name or its number on the list, asked again until the answer is one of them.
function Read-WmCompany {
    param([Parameter(Mandatory = $true)][object[]]$Companies, [Parameter(Mandatory = $true)][string]$Folder)
    Write-Host ''
    Write-Host (Get-WmText 'common.company_question')
    for ($i = 0; $i -lt $Companies.Count; $i++) { Write-Host ('  {0}) {1}' -f ($i + 1), $Companies[$i].Name) }
    while ($true) {
        $answer = Read-Host (Get-WmText 'common.company_prompt')
        # The end of redirected input: nobody is there to choose
        if ($null -eq $answer) { throw (New-WmError 'common.company_no_console' @($Folder)) }
        $answer = $answer.Trim()
        # The name first: a folder named with digits must not stand for another company's place on the list
        $named = @($Companies | Where-Object { $_.Name -eq $answer })
        if ($named.Count -eq 1) { return $named[0] }
        $n = 0
        if ([int]::TryParse($answer, [ref]$n) -and $n -ge 1 -and $n -le $Companies.Count) { return $Companies[$n - 1] }
        Write-Host ('  ' + (Get-WmText 'common.company_unknown' @($Companies.Count))) -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------------------------
# Restart
# ---------------------------------------------------------------------------

function Test-WmPendingReboot {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach ($k in $keys) { if (Test-Path -LiteralPath $k) { return $true } }
    $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    if ($sm -and $sm.PendingFileRenameOperations) { return $true }
    $active  = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -ErrorAction SilentlyContinue).ComputerName
    $pending = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -ErrorAction SilentlyContinue).ComputerName
    if ($active -and $pending -and $active -ne $pending) { return $true }
    return $false
}

# "Restart needed" flag: a volatile registry key. Windows keeps volatile keys only in memory,
# so the flag disappears by itself at the next restart. (Comparing boot times was unreliable:
# Windows shifts the reported boot time when the clock is corrected, e.g. after sleep.)
# Notify-User.ps1 checks the same key. Users can read it (HKLM\SOFTWARE permissions).
function Set-WmRebootFlag {
    $lm = [Microsoft.Win32.Registry]::LocalMachine
    # The parent must not be volatile (CreateSubKey would create missing parents with the same option)
    $lm.CreateSubKey((Split-Path $script:WmRebootKey -Parent)).Close()
    $k = $lm.CreateSubKey($script:WmRebootKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                          [Microsoft.Win32.RegistryOptions]::Volatile)
    try { $k.SetValue('Since', (Get-Date).ToString('o')) } finally { $k.Close() }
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
# Grafana Cloud Loki
# ---------------------------------------------------------------------------

function Send-WmLokiLog {
    param([Parameter(Mandatory = $true)][hashtable]$Config)

    $url   = Get-WmSetting $Config 'LokiUrl' ''
    $user  = Get-WmSetting $Config 'LokiUser' ''
    $token = Get-WmSetting $Config 'LokiToken' ''
    # A computer with wmanager-agent sends none itself: the agent gives the outbox to the server, which passes it to
    # the company's tenant in Loki (no Loki token on the computer)
    $viaAgent = Test-WmAgentMode
    if (-not $viaAgent -and (-not $url -or -not $token)) { return }
    if ($url -notmatch '/loki/api/v1/push$') { $url = $url.TrimEnd('/') + '/loki/api/v1/push' }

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

    if ($viaAgent) {
        # Backlog older than 30 days is no longer worth giving either; nor what a run left half written
        Get-ChildItem -LiteralPath $outbox -Filter '*.json' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } |
            Remove-Item -Force -ErrorAction SilentlyContinue
        Get-ChildItem -LiteralPath $outbox -Filter '*.tmp' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-1) } |
            Remove-Item -Force -ErrorAction SilentlyContinue
        return
    }

    $pair = '{0}:{1}' -f $user, $token
    $headers = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair)) }

    foreach ($f in (Get-ChildItem -LiteralPath $outbox -Filter '*.json' -File | Sort-Object Name)) {
        try {
            $body = [IO.File]::ReadAllBytes($f.FullName)
            Invoke-RestMethod -Uri $url -Method Post -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 30 -UseBasicParsing | Out-Null
            Remove-Item -LiteralPath $f.FullName -Force
        } catch {
            $err = $_
            $status = 0
            if ($err.Exception.Response) { try { $status = [int]$err.Exception.Response.StatusCode } catch { } }
            if ($status -eq 400 -or $status -eq 413) {
                # Loki will never accept this batch (e.g. entries too old, too large): move it aside
                # so newer batches are not stuck behind it. Other errors (auth, 429, 5xx, network) keep the queue.
                $rejected = Join-Path $outbox 'rejected'
                New-Item -ItemType Directory -Force -Path $rejected | Out-Null
                Move-Item -LiteralPath $f.FullName -Destination $rejected -Force -ErrorAction SilentlyContinue
                Write-WmSendNote -Key 'common.loki_rejected' -Arguments @($f.Name, $status, $err.Exception.Message)
                continue
            }
            Write-WmSendNote -Key 'common.loki_send_failed' -Arguments @($f.Name, $err.Exception.Message)
            break
        }
    }

    # Backlog older than 30 days is no longer worth sending
    Get-ChildItem -LiteralPath $outbox -Filter '*.json' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# Healthchecks.io
# ---------------------------------------------------------------------------

function Send-WmHealthcheck {
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][ValidateSet('start', 'success', 'fail')][string]$Signal,
        [string]$Body = ''
    )
    $key = Get-WmSetting $Config 'HealthchecksPingKey' ''
    if (-not $key) { return }
    # A computer with wmanager-agent: each connection of the agent is its sign of life, on the server
    if (Test-WmAgentMode) { return }
    $base   = (Get-WmSetting $Config 'HealthchecksBaseUrl' 'https://hc-ping.com').TrimEnd('/')
    $prefix = Get-WmSetting $Config 'HealthchecksSlugPrefix' ''
    $slug   = ($prefix + $script:WmHostName).ToLower() -replace '[^a-z0-9_-]', '-'
    $suffix = ''
    if ($Signal -eq 'start') { $suffix = '/start' }
    if ($Signal -eq 'fail')  { $suffix = '/fail' }
    $url = '{0}/{1}/{2}{3}?create=1' -f $base, $key, $slug, $suffix
    if ($Body.Length -gt 90000) { $Body = $Body.Substring($Body.Length - 90000) }
    try {
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Body)
        Invoke-RestMethod -Uri $url -Method Post -Body $bytes -ContentType 'text/plain; charset=utf-8' -TimeoutSec 15 -UseBasicParsing | Out-Null
    } catch {
        Write-WmSendNote -Key 'common.healthchecks_failed' -Arguments @($Signal, $_.Exception.Message)
    }
}

# Runs $ScriptBlock in a new PowerShell process and waits at most $TimeoutSeconds: a Windows component that stops
# answering must not hold the console without a word (seen: the Volume Shadow Copy service behind
# Checkpoint-Computer, for hours). On timeout the process is killed (Stop-Job would ask the pipeline to stop and
# wait for a blocked WMI call just as long) and common.timed_out is thrown. Only the text of the block and its
# arguments go along (as CLIXML files in a temporary folder). Its error is thrown here, its warnings are written
# as warnings (-WarningVariable catches them) and its output is returned.
function Invoke-WmTimeLimited {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][scriptblock]$ScriptBlock, [object[]]$ArgumentList = @(),
          [Parameter(Mandatory = $true)][ValidateRange(1, 86400)][int]$TimeoutSeconds)
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('wmanager-run-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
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
