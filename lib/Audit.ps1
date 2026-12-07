# The security audit whose events wmanager-agent reads (v1.2, requirement 29; trial 26): Windows logs them as it
# comes; a policy may have turned their subcategories off, so the payload sets them again, every hour, by their GUIDs
# (their names are translated): Logon's failures (4625; its successes left as a policy has them: many, and not read)
# and Security Group Management's successes (4732, 4733).

$script:WmAuditSubcategories = @(
    @{ Name = 'Logon'; Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Success = $false; Failure = $true }
    @{ Name = 'Security Group Management'; Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Success = $true; Failure = $false }
)

# auditpol, a function of its own for the tests to stand in for: its output, and its exit code last.
function Invoke-WmAuditpol {
    param([string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $out = & (Join-Path $env:SystemRoot 'System32\auditpol.exe') @Arguments 2>&1 | Out-String
    $out.Trim()
    $LASTEXITCODE
}

# The subcategories' audit on, as wmanager-agent reads it; an error names the subcategory.
function Enable-WmSecurityAudit {
    foreach ($s in $script:WmAuditSubcategories) {
        $a = @('/set', "/subcategory:$($s.Guid)")
        if ($s.Success) { $a += '/success:enable' }
        if ($s.Failure) { $a += '/failure:enable' }
        $r = @(Invoke-WmAuditpol -Arguments $a)
        if ($r[-1] -ne 0) { throw "auditpol, $($s.Name): exit code $($r[-1]): $($r[0])" }
    }
}
