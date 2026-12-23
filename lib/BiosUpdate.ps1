# The BIOS update in the maintenance window (v1.4, part 33d-2; docs/agent.md "A BIOS update in the window"): the
# library's single job bios-update marks the computer, and the scheduled update fetches the update at the window's
# start, both through `wmanager-agent bios-update`, which keeps the record (bios-update.json, printed as JSON) and
# checks the maker's file; the agent's service installs it at the end of the restart's notice (Install-BiosUpdate.ps1).

# Runs `wmanager-agent bios-update` with its arguments: its exit code, the record it printed ($null: none) and its
# errors.
function Invoke-WmAgentBiosUpdate {
    param([string[]]$Arguments = @(), [string]$AgentExe = $script:WmAgentExe, [int]$WaitSeconds = 2400)
    if (-not $AgentExe -or -not (Test-Path -LiteralPath $AgentExe -PathType Leaf)) {
        throw 'wmanager-agent isn''t installed: the BIOS update needs it'
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $AgentExe
    $psi.Arguments = (@('bios-update') + $Arguments) -join ' '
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
        if (-not $p.WaitForExit($WaitSeconds * 1000)) {
            try { $p.Kill() } catch { }
            throw "wmanager-agent bios-update gave no answer in $([int]($WaitSeconds / 60)) minutes"
        }
        $p.WaitForExit()
        $rec = $null
        if ($out.Result.Trim()) { try { $rec = $out.Result | ConvertFrom-Json } catch { } }
        return [pscustomobject]@{ ExitCode = $p.ExitCode; Record = $rec; Errors = $err.Result.Trim() }
    } finally {
        $p.Dispose()
    }
}

# The record's last outcome, as the agent words it ('' none).
function Get-WmBiosUpdateOutcome {
    param($Record)
    if ($Record -and $Record.outcome) { return [string]$Record.outcome }
    return ''
}

# The single job bios-update (its value when: window, its next maintenance window; now, at once, fetched in the job
# itself): its lines, then its exit code. A fetch failing (or cut by the job's limit) leaves the mark: the scheduled
# update fetches it at the window's start.
function Invoke-WmBiosUpdateItem {
    param([string]$When, [string]$AgentExe = $script:WmAgentExe)
    if ($When -cnotin 'window', 'now') {
        "The job's value when is window or now, not '$When'."
        2
        return
    }
    $a = @('mark')
    if ($When -eq 'now') { $a += 'now' }
    try { $r = Invoke-WmAgentBiosUpdate -Arguments $a -AgentExe $AgentExe -WaitSeconds 300 }
    catch { $r = [pscustomobject]@{ ExitCode = 1; Record = $null; Errors = $_.Exception.Message } }
    if ($r.ExitCode -ne 0) {
        "Not marked for the BIOS update: $($r.Errors)"
        1
        return
    }
    if ($When -eq 'window') {
        'Marked for the BIOS update: fetched at the start of the next maintenance window, then installed at the end of the restart''s notice.'
        0
        return
    }
    'Marked for the BIOS update at once: fetching it.'
    try { $r = Invoke-WmAgentBiosUpdate -Arguments @('fetch') -AgentExe $AgentExe }
    catch { $r = [pscustomobject]@{ ExitCode = 1; Record = [pscustomobject]@{ marked_at = 'kept' }; Errors = $_.Exception.Message } }
    $o = Get-WmBiosUpdateOutcome $r.Record
    if ($r.ExitCode -ne 0) {
        "Not fetched: $($r.Errors)"
        if ($r.Record -and $r.Record.marked_at) { 'The mark is kept: the scheduled update fetches it at the start of the next maintenance window.' }
        1
        return
    }
    if ($r.Record -and $r.Record.fetched) {
        "Fetched and checked: BIOS $($r.Record.fetched.version), installed at the end of the restart's notice, which comes now."
    } elseif ($o) {
        "The agent: $o"
    }
    0
}

# The scheduled update's step at the window's start: the BIOS update fetched for the job's mark (nothing without
# one). The agent keeps one fetched before while its file is there and the computer's BIOS is the one it was fetched
# for, and drops a mark too old; what changed goes to the log.
function Invoke-WmBiosUpdateFetch {
    param($Config, [datetime]$At = (Get-Date), [string]$AgentExe = $script:WmAgentExe)
    if (-not (Test-WmInWindow -Window (Get-WmSetting $Config 'MaintenanceWindow' $null) -At $At)) { return }
    $st = Invoke-WmAgentBiosUpdate -Arguments @('status') -AgentExe $AgentExe -WaitSeconds 120
    # No mark; or an install that ran (or runs) waits for the restart: nothing fetched for it
    if (-not $st.Record -or -not $st.Record.marked_at -or $st.Record.installing_at -or $st.Record.flashed_at) { return }
    $r = Invoke-WmAgentBiosUpdate -Arguments @('fetch') -AgentExe $AgentExe
    $o = Get-WmBiosUpdateOutcome $r.Record
    if ($r.ExitCode -ne 0) {
        Write-WmLog -Key 'update.bios_update_failed' -Arguments @($(if ($r.Errors) { $r.Errors } else { $o })) -Level warn
    } elseif ($r.Record -and $r.Record.fetched) {
        if ($st.Record.fetched -and "$($st.Record.fetched_at)" -eq "$($r.Record.fetched_at)") { return }   # kept: said before
        Write-WmLog -Key 'update.bios_update_fetched' -Arguments @([string]$r.Record.fetched.version)
    } elseif ($o) {
        Write-WmLog -Key 'update.bios_update_none' -Arguments @($o)
    }
}
