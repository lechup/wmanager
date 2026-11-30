# Lifting a computer's isolation (lib\Isolation.ps1 makes it; docs/agent.md "Isolating a computer"). It is built into
# wmanager-agent.exe (wmanager-agent isolation off, which the action release runs too), so the way out depends neither
# on the payload nor on a file in ProgramData only an administrator should have written: the agent checks the record
# is an administrator's before this reads it. Windows PowerShell 5.1.

# Disable-WmIsolation puts the firewall back as the record says it was (its profiles, the rules it turned off: one
# removed since stays removed), removes isolation's own rules, then the record (lifting cut short can be done again).
# Without a record but with isolation's rules, the profiles are set as Windows has them (on, blocking what comes in,
# letting out what goes): never left blocking. It returns what it did: lifted, defaults or none.
function Disable-WmIsolation {
    param([string]$RecordFile = '')   # none: a record not to be trusted, not read
    $rec = $null
    if ($RecordFile -and (Test-Path -LiteralPath $RecordFile -PathType Leaf)) {
        $rec = Get-Content -LiteralPath $RecordFile -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    $own = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'wmanager-isolation-*' })
    if ($rec) {
        foreach ($p in @($rec.profiles)) {
            Set-NetFirewallProfile -PolicyStore PersistentStore -Name ([string]$p.name) -Enabled ([string]$p.enabled) `
                -DefaultInboundAction ([string]$p.default_inbound) -DefaultOutboundAction ([string]$p.default_outbound)
        }
        $names = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($n in @($rec.disabled)) { if ($n) { [void]$names.Add([string]$n) } }
        if ($names.Count -gt 0) {
            # Found among all, by their exact names (-Name takes wildcards, and hundreds of them is a WMI quota violation)
            Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
                Where-Object { $names.Contains([string]$_.Name) } | Enable-NetFirewallRule
        }
    } elseif ($own.Count -gt 0) {
        Set-NetFirewallProfile -PolicyStore PersistentStore -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
    }
    if ($own.Count -gt 0) { $own | Remove-NetFirewallRule }
    if ($rec) {
        Remove-Item -LiteralPath $RecordFile -Force
        return 'lifted'
    }
    if ($own.Count -gt 0) { return 'defaults' }
    return 'none'
}
