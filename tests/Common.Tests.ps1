# Tests for the shared helpers in lib\Common.ps1. To run (Pester 5):
#   Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser
#   Invoke-Pester .\tests

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    Initialize-WmLanguage -Lang 'en'
    $script:me = [Security.Principal.WindowsIdentity]::GetCurrent().User

    # A folder only SYSTEM and the administrators may open keeps out the person running the tests too (unless an
    # administrator); its owner (who made it) may always change that, so the test's folder can go afterwards
    function Open-TestFolder {
        param([string]$Path)
        $acl = [IO.Directory]::GetAccessControl($Path)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($script:me, 'FullControl',
            'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        [IO.Directory]::SetAccessControl($Path, $acl)
    }
    # A path's Allow entries, as "<SID> <rights>", sorted
    function Get-TestAccess {
        param([string]$Path)
        @((Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            ForEach-Object { '{0} {1}' -f $_.IdentityReference.Value, $_.FileSystemRights } | Sort-Object)
    }
}

Describe 'Invoke-WmTimeLimited' {
    BeforeEach {
        # Its folder where New-WmPrivateDir makes it, without the ACL that keeps out the person running the tests
        $script:runDirs = New-Object System.Collections.Generic.List[string]
        Mock New-WmPrivateDir {
            $d = Join-Path $TestDrive ('{0}-{1}' -f $Prefix, [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $d | Out-Null
            $script:runDirs.Add($d)
            $d
        }
    }

    It 'returns the output of the script block, with its arguments' {
        Invoke-WmTimeLimited -TimeoutSeconds 60 -ArgumentList @(2, 3) -ScriptBlock { param($a, $b) $a * $b } | Should -Be 6
    }

    It 'throws the error of the script block' {
        { Invoke-WmTimeLimited -TimeoutSeconds 60 -ScriptBlock { throw 'VSS said no' } } | Should -Throw '*VSS said no*'
    }

    It 'passes the warnings of the script block on' {
        $w = @()
        $null = Invoke-WmTimeLimited -TimeoutSeconds 60 -ScriptBlock { Write-Warning 'only one per day' } -WarningVariable w -WarningAction SilentlyContinue
        @($w).Count | Should -Be 1
        "$($w[0])" | Should -Be 'only one per day'
    }

    It 'keeps its files in a private folder of the state, never in TEMP, and removes it' {
        $temp = @(Get-ChildItem ([IO.Path]::GetTempPath()) -Directory -Filter 'wmanager-run-*').Count
        Invoke-WmTimeLimited -TimeoutSeconds 60 -ScriptBlock { 'done' } | Should -Be 'done'
        Should -Invoke New-WmPrivateDir -Times 1 -Exactly -ParameterFilter { $Prefix -eq 'time-limited' }
        $script:runDirs.Count | Should -Be 1
        Test-Path -LiteralPath $script:runDirs[0] | Should -BeFalse
        @(Get-ChildItem ([IO.Path]::GetTempPath()) -Directory -Filter 'wmanager-run-*').Count | Should -Be $temp
    }

    It 'stops waiting after the time limit even in a call PowerShell cannot interrupt, and leaves nothing behind' {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $caught = $null
        # a blocking .NET call, like the WMI call to a stuck service: Stop-Job would wait for it
        try { Invoke-WmTimeLimited -TimeoutSeconds 3 -ScriptBlock { [System.Threading.Thread]::Sleep(120000) } } catch { $caught = $_ }
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 30
        $caught | Should -Not -BeNullOrEmpty
        (Get-WmErrorText $caught).Key | Should -Be 'common.timed_out'
        Format-WmErrorText $caught -English | Should -Be 'no result after 3 s; stopped waiting'
        $script:runDirs.Count | Should -Be 1
        Test-Path -LiteralPath $script:runDirs[0] | Should -BeFalse
        $leaf = Split-Path $script:runDirs[0] -Leaf
        @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object { $_.CommandLine -like "*$leaf*" }).Count | Should -Be 0
    }

    It 'refuses a time limit that would not limit anything' {
        { Invoke-WmTimeLimited -TimeoutSeconds 0 -ScriptBlock { 1 } } | Should -Throw
        { Invoke-WmTimeLimited -TimeoutSeconds -1 -ScriptBlock { 1 } } | Should -Throw
    }
}

Describe 'New-WmPrivateDir' {
    BeforeAll { $script:WmStateDir = Join-Path $TestDrive 'state' }

    It 'makes a new folder each time under the state''s private one, SYSTEM''s and the administrators'' only from the start' {
        Mock Set-WmExplicitAcl { }   # the state's private folder itself (Set-WmFolderAcl keeps it so)
        $a = New-WmPrivateDir -Prefix 'choco-install'
        $b = New-WmPrivateDir -Prefix 'choco-install'
        try {
            $a | Should -Not -Be $b
            Split-Path $a -Parent | Should -Be (Join-Path $script:WmStateDir 'private-new')
            Split-Path $a -Leaf | Should -Match '^choco-install-[0-9a-f]{32}$'
            Should -Invoke Set-WmExplicitAcl -Times 2 -Exactly -ParameterFilter { $Path -eq (Join-Path $script:WmStateDir 'private-new') }
            (Get-Acl -LiteralPath $a).AreAccessRulesProtected | Should -BeTrue
            Get-TestAccess $a | Should -Be @('S-1-5-18 FullControl', 'S-1-5-32-544 FullControl')
        } finally {
            Open-TestFolder $a
            Open-TestFolder $b
        }
    }
}

Describe 'Initialize-WmWorkDir' {
    BeforeEach { $script:dir = Join-Path $TestDrive ('work-' + [guid]::NewGuid().ToString('N')) }

    It 'makes the working folder SYSTEM''s and the administrators'' only from the start, no user may write to it' {
        try {
            Initialize-WmWorkDir -Path $script:dir | Should -Be $script:dir
            (Get-Acl -LiteralPath $script:dir).AreAccessRulesProtected | Should -BeTrue
            Get-TestAccess $script:dir | Should -Be @('S-1-5-18 FullControl', 'S-1-5-32-544 FullControl')
        } finally { Open-TestFolder $script:dir }
    }

    It 'gives a working folder that is there its ACL again when it has another' {
        New-Item -ItemType Directory -Path $script:dir | Out-Null   # inherits the test's folder: Users, the person
        try {
            Initialize-WmWorkDir -Path $script:dir | Should -Be $script:dir
            (Get-Acl -LiteralPath $script:dir).AreAccessRulesProtected | Should -BeTrue
            Get-TestAccess $script:dir | Should -Be @('S-1-5-18 FullControl', 'S-1-5-32-544 FullControl')
        } finally { Open-TestFolder $script:dir }
    }

    It 'gives the person whose scripts work in it the right to change what is in it, nobody else' {
        $sid = $script:me.Value
        Initialize-WmWorkDir -Path $script:dir -Modify @($sid) | Should -Be $script:dir
        (Get-Acl -LiteralPath $script:dir).AreAccessRulesProtected | Should -BeTrue
        Get-TestAccess $script:dir | Sort-Object | Should -Be (@('S-1-5-18 FullControl', 'S-1-5-32-544 FullControl',
            "$sid Modify, Synchronize") | Sort-Object)
        # Theirs to write in (the person running the tests is that person here)
        Set-Content -LiteralPath (Join-Path $script:dir 'out.txt') -Value 'x'
        Remove-Item -LiteralPath (Join-Path $script:dir 'out.txt')
        Remove-Item -LiteralPath $script:dir
    }

    It 'refuses a file where the folder should be' {
        Set-Content -LiteralPath $script:dir -Value 'planted'
        { Initialize-WmWorkDir -Path $script:dir } | Should -Throw '*is not a folder*'
    }
}

Describe 'Set-WmFolderAcl' {
    BeforeAll {
        $script:savedPaths = @($script:WmRoot, $script:WmStateDir, $script:WmBackupDir, $script:WmManagedDir,
                               $script:WmAgentSettingsFile, $script:WmWorkDir, $script:WmUserWorkDir)
        $script:WmRoot = Join-Path $TestDrive 'wmanager'
        $script:WmStateDir = Join-Path $script:WmRoot 'state'
        $script:WmBackupDir = Join-Path $script:WmStateDir 'backup'
        $script:WmManagedDir = Join-Path $script:WmStateDir 'managed'
        $script:WmAgentSettingsFile = Join-Path $script:WmStateDir 'agent-settings.json'
        $script:WmWorkDir = Join-Path $script:WmStateDir 'script-work'
        $script:WmUserWorkDir = Join-Path $script:WmStateDir 'user-work'
        # A person's working folder with a folder of theirs in it (where a link of theirs could be)
        New-Item -ItemType Directory -Force -Path (Join-Path $script:WmUserWorkDir 'S-1-5-21-1-2-3-1001\mine'),
            $script:WmWorkDir, (Join-Path $script:WmRoot 'lib') | Out-Null
        # icacls as Set-WmFolderAcl calls it: each call's arguments, nothing changed
        function icacls.exe { [void]$script:icacls.Add(($args -join ' ')); $global:LASTEXITCODE = 0 }
    }
    AfterAll {
        $script:WmRoot, $script:WmStateDir, $script:WmBackupDir, $script:WmManagedDir, $script:WmAgentSettingsFile,
            $script:WmWorkDir, $script:WmUserWorkDir = $script:savedPaths
    }

    It 'sets the owner of user-work alone, never icacls /T into a person''s own folder; SYSTEM''s working folder whole' {
        Mock Get-WmAgentPaths { @() }
        Mock Set-WmExplicitAcl { }
        Mock Get-WmUnexpectedAclSids { @() }
        Mock Write-WmLog { }
        $script:icacls = New-Object System.Collections.Generic.List[string]
        Set-WmFolderAcl -Path $script:WmRoot
        $script:icacls | Should -Contain ('{0} /setowner *S-1-5-32-544 /C /Q' -f $script:WmUserWorkDir)
        $script:icacls | Should -Contain ('{0} /setowner *S-1-5-32-544 /T /C /Q' -f $script:WmWorkDir)
        $under = $script:WmUserWorkDir + '\'
        foreach ($c in $script:icacls) {
            $p = ($c -split ' /')[0]
            $p.StartsWith($under, [StringComparison]::OrdinalIgnoreCase) | Should -BeFalse -Because $c
            if ($c -like '* /T *') {
                ($p -ieq $script:WmUserWorkDir -or $under.StartsWith($p + '\', [StringComparison]::OrdinalIgnoreCase)) |
                    Should -BeFalse -Because $c
            }
        }
    }
}

Describe 'Add-WmRunRecord' {
    It 'puts a JSON line with the version, the job, the warnings and the errors into the Loki batch only' {
        $script:WmLogBuffer.Clear()
        $saved = $script:WmVersion, $script:WmWarnings, $script:WmErrors
        try {
            $script:WmVersion = 'v0.3.0'; $script:WmWarnings = 1; $script:WmErrors = 2
            Mock Write-Host { }
            Add-WmRunRecord -Job 'update'
            Should -Invoke Write-Host -Times 0
            $script:WmLogBuffer.Count | Should -Be 1
            $line = $script:WmLogBuffer[0].Line
            $line | Should -Match '^\{"wmanager_run":'
            $run = $line | ConvertFrom-Json
            $run.wmanager_run | Should -Be 'v0.3.0'
            $run.job | Should -Be 'update'
            $run.warnings | Should -Be 1
            $run.errors | Should -Be 2
            $script:WmLogBuffer[0].Level | Should -Be 'info'
        } finally {
            $script:WmVersion, $script:WmWarnings, $script:WmErrors = $saved
            $script:WmLogBuffer.Clear()
        }
    }
}
