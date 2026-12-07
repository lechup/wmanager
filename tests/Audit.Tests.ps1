# Tests for the security audit (lib\Audit.ps1, v1.2 requirement 29). To run (Pester 5):
#   Invoke-Pester .\tests\Audit.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Audit.ps1')
}

Describe 'Enable-WmSecurityAudit' {
    It 'turns the subcategories on by their GUIDs: Logon success and failure, Security Group Management success' {
        $script:calls = @()
        Mock Invoke-WmAuditpol { $script:calls += ($Arguments -join ' '); 'The command was successfully executed.'; 0 }
        Enable-WmSecurityAudit
        $script:calls | Should -Be @(
            '/set /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030} /success:enable /failure:enable',
            '/set /subcategory:{0CCE9237-69AE-11D9-BED3-505054503030} /success:enable')
    }

    It 'names the subcategory auditpol refused' {
        Mock Invoke-WmAuditpol { 'Error 0x00000005 occurred'; 5 }
        { Enable-WmSecurityAudit } | Should -Throw '*Logon: exit code 5*'
    }
}
