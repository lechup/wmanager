# Tests for the management source checks (lib\Managed.ps1). To run (Pester 5):
#   Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser
#   Invoke-Pester .\tests

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\Choco.ps1')
    . (Join-Path $root 'lib\Managed.ps1')
    Initialize-WmLanguage -Lang 'en'
    $hashA = 'A' * 64
    $sid = 'test-source-0001'
}

Describe 'Test-WmManagedPath' {
    It 'accepts relative paths with safe characters' {
        Test-WmManagedPath 'groups.psd1' | Should -BeTrue
        Test-WmManagedPath 'groups/accounting/scripts/10-power_plan.ps1' | Should -BeTrue
    }

    It 'rejects paths that could leave the folder or confuse Windows' {
        foreach ($p in @('', '../x', 'a/../b', './a', '/abs', 'C:/x', 'a\b', 'a//b', 'a b', 'dir./x', 'x.', 'nul', 'groups/CON.txt', 'com1.ps1')) {
            Test-WmManagedPath $p | Should -BeFalse -Because $p
        }
    }
}

Describe 'Resolve-WmComputerContent' {
    It 'merges the lists of the groups that have files, in order, and says which have none' {
        $script:WmLogBuffer.Clear()
        $files = @{ 'choco-reqs.txt' = $hashA; 'groups/pilot/choco-reqs.txt' = $hashA; 'groups/pilot/scripts/10-a.ps1' = $hashA }
        # As the agent's content reads them: the parser's list as it is (@() would nest it)
        $lists = @{ '' = (ConvertFrom-WmRequirements -Text "7zip`nvlc"); 'pilot' = (ConvertFrom-WmRequirements -Text 'vlc@3.0.20') }
        $c = Resolve-WmComputerContent -Lists $lists -Files $files -Groups @('pilot', 'ghost')
        @($c.Groups) | Should -Be @('pilot', 'ghost')
        ($c.Requirements | Where-Object Name -eq 'vlc').Version | Should -Be '3.0.20'
        @($c.Scripts | ForEach-Object Path) | Should -Be @('groups/pilot/scripts/10-a.ps1')
        $warn = @($script:WmLogBuffer | Where-Object { $_.Level -eq 'warn' } | ForEach-Object { $_.Line }) -join "`n"
        $warn | Should -Match 'Group ghost has no files'
        $warn | Should -Not -Match 'Group pilot'
        (Resolve-WmComputerContent -Lists @{ '' = @() } -Files @{} -Groups @()).Scripts.Count | Should -Be 0
    }
}
Describe 'Merge-WmRequirements' {
    BeforeAll {
        # the logged messages, in English
        Mock Write-WmLog { [void]$script:log.Add($(if ($Key) { Get-WmText -Key $Key -Arguments $Arguments -English } else { $Message })) }
        $common = ConvertFrom-WmRequirements -Text "vlc`n7zip@24.8.0"
        $acc    = ConvertFrom-WmRequirements -Text "7zip`nadobereader !noupdate"
        $other  = ConvertFrom-WmRequirements -Text "adobereader"
    }
    BeforeEach { $script:log = New-Object 'System.Collections.Generic.List[string]' }

    It 'lets a group entry replace the common one and adds new packages' {
        $r = Merge-WmRequirements -Lists @(
            @{ Label = 'common'; IsGroup = $false; Items = $common },
            @{ Label = 'accounting'; IsGroup = $true; Items = $acc })
        $r.Count | Should -Be 3
        ($r | Where-Object Name -eq '7zip').Pinned | Should -BeFalse
        ($r | Where-Object Name -eq 'adobereader').NoUpdate | Should -BeTrue
        $script:log | Should -Contain 'Package 7zip: the entry of group accounting replaces the entry of the common list.'
    }

    It 'warns when a later group differs from a group that repeated the common entry' {
        $same  = ConvertFrom-WmRequirements -Text '7zip@24.8.0'
        $other = ConvertFrom-WmRequirements -Text '7zip'
        $r = Merge-WmRequirements -Lists @(
            @{ Label = 'common'; IsGroup = $false; Items = $common },
            @{ Label = 'a'; IsGroup = $true; Items = $same },
            @{ Label = 'b'; IsGroup = $true; Items = $other })
        ($r | Where-Object Name -eq '7zip').Pinned | Should -BeTrue
        Should -Invoke Write-WmLog -ParameterFilter { $Level -eq 'warn' }
        $script:log | Should -Contain "Package 7zip is described differently in 'a' and 'b'; using the entry from 'a'."
    }

    It 'keeps the first group when two groups disagree' {
        $r = Merge-WmRequirements -Lists @(
            @{ Label = 'common'; IsGroup = $false; Items = @() },
            @{ Label = 'accounting'; IsGroup = $true; Items = $acc },
            @{ Label = 'other'; IsGroup = $true; Items = $other })
        ($r | Where-Object Name -eq 'adobereader').NoUpdate | Should -BeTrue
        Should -Invoke Write-WmLog -ParameterFilter { $Level -eq 'warn' }
        $script:log | Should -Contain "Package adobereader is described differently in 'accounting' and 'other'; using the entry from 'accounting'."
    }
}

Describe 'Add-WmScriptSecrets' {
    BeforeAll {
        $file = Join-Path $TestDrive 'share.ps1'
        $secrets = @{ ShareUser = 'office'; SharePassword = 'p4ss'; Other = 'x' }
    }
    It 'gives a script only the secrets it names, as WMANAGER_SECRET_ and the name in capitals' {
        [IO.File]::WriteAllText($file, "# wmanager-secrets: shareuser, SharePassword`r`nWrite-Output 1`r`n")
        $vars = @{ WMANAGER_GROUP = 'all' }
        Add-WmScriptSecrets -Environment $vars -Secrets $secrets -File $file
        $vars['WMANAGER_SECRET_SHAREUSER'] | Should -BeExactly 'office'
        $vars['WMANAGER_SECRET_SHAREPASSWORD'] | Should -BeExactly 'p4ss'
        $vars.Count | Should -Be 3
    }
    It 'adds nothing for a script that names none' {
        [IO.File]::WriteAllText($file, "Write-Output 1`r`n")
        $vars = @{}
        Add-WmScriptSecrets -Environment $vars -Secrets $secrets -File $file
        $vars.Count | Should -Be 0
    }
    It 'refuses a script whose secret the configuration lacks, or with a name that is not one' {
        [IO.File]::WriteAllText($file, "# wmanager-secrets: ShareUser, Missing`r`n")
        { Add-WmScriptSecrets -Environment @{} -Secrets $secrets -File $file } | Should -Throw '*has no secret Missing*'
        [IO.File]::WriteAllText($file, "# wmanager-secrets: 1st`r`n")
        { Add-WmScriptSecrets -Environment @{} -Secrets $secrets -File $file } | Should -Throw "*'1st' is not a secret's name*"
    }
}

Describe 'Invoke-WmScriptProcess' {
    BeforeAll {
        $script:WmWorkDir = Join-Path $TestDrive 'script-work'
        $script:marker = Join-Path $TestDrive 'ran.txt'
        $where = Join-Path $TestDrive 'where.ps1'
        [IO.File]::WriteAllText($where, "Set-Content -LiteralPath '$($script:marker)' -Value 1`r`n(Get-Location).Path`r`n[IO.Directory]::GetCurrentDirectory()`r`nexit 4`r`n")
    }
    BeforeEach {
        Remove-Item -LiteralPath $script:marker -ErrorAction SilentlyContinue
        # Its working folder where Initialize-WmWorkDir makes it, without the ACL that keeps out the person running
        # the tests (tests\Common.Tests.ps1 checks that one)
        Mock Initialize-WmWorkDir { New-Item -ItemType Directory -Force -Path $Path | Out-Null; $Path }
    }

    It 'runs the script in wmanager''s own working folder, not in the system TEMP' {
        $r = Invoke-WmScriptProcess -File $where -TimeoutMinutes 2
        $r.ExitCode | Should -Be 4
        $lines = @($r.Output -split "\r?\n" | Where-Object { $_ })
        $lines | Should -Be @($script:WmWorkDir, $script:WmWorkDir)
        $lines[0] | Should -Not -Be ([IO.Path]::GetTempPath().TrimEnd('\'))
        Should -Invoke Initialize-WmWorkDir -Times 1 -Exactly -ParameterFilter { $Path -eq $script:WmWorkDir }
    }

    It 'compiles only its output reader, not the code for a person''s session' {
        Mock Initialize-WmUserSession { }
        $r = Invoke-WmScriptProcess -File $where -TimeoutMinutes 2
        $r.ExitCode | Should -Be 4
        Should -Invoke Initialize-WmUserSession -Times 0
        'Wmanager.Output.OutputReader' -as [type] | Should -Not -BeNullOrEmpty
    }

    It 'reads the output to its end, as before, when the output reader can''t be compiled' {
        Mock Initialize-WmOutputReader { $null }
        $r = Invoke-WmScriptProcess -File $where -TimeoutMinutes 2
        $r.ExitCode | Should -Be 4
        @($r.Output -split "\r?\n" | Where-Object { $_ }) | Should -Be @($script:WmWorkDir, $script:WmWorkDir)
    }

    It 'runs nothing when its working folder can''t be made' {
        Mock Initialize-WmWorkDir { throw 'Access is denied' }
        { Invoke-WmScriptProcess -File $where -TimeoutMinutes 2 } | Should -Throw '*Access is denied*'
        Test-Path -LiteralPath $script:marker | Should -BeFalse
    }

    It 'keeps what a script wrote when it leaves a program running that holds its output open, without waiting for it' {
        $left = Join-Path $TestDrive 'left.pid'
        $leaves = Join-Path $TestDrive 'leaves.ps1'
        # Started without a window of its own, the program gets the script's output and error pipes (as an installer's
        # tray program or an updater does)
        [IO.File]::WriteAllText($leaves, @(
            "'before'"
            "`$p = Start-Process -FilePath (Join-Path `$env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 60' -NoNewWindow -PassThru"
            "Set-Content -LiteralPath '$left' -Value `$p.Id"
            "'after'"
            "[Console]::Error.WriteLine('on stderr')"
            'exit 3') -join "`r`n")
        $watch = [Diagnostics.Stopwatch]::StartNew()
        try {
            $r = Invoke-WmScriptProcess -File $leaves -TimeoutMinutes 2
            $watch.Stop()
            $r.ExitCode | Should -Be 3
            $r.Output | Should -Match 'before'
            $r.Output | Should -Match 'after'
            $r.Errors | Should -Match 'on stderr'
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 15
        } finally {
            if (Test-Path -LiteralPath $left) { Stop-Process -Id ([int](Get-Content -LiteralPath $left)) -Force -ErrorAction SilentlyContinue }
        }
    }
}

Describe 'Wmanager.Output.OutputReader' {
    BeforeAll {
        $script:readerType = Initialize-WmOutputReader
        Initialize-WmUserSession   # its own copy, of the same code, for the user runs
    }

    It 'is compiled alone, and in the user runs'' code too' {
        $script:readerType.FullName | Should -Be 'Wmanager.Output.OutputReader'
        'Wmanager.OutputReader' -as [type] | Should -Not -BeNullOrEmpty
    }

    It 'gives what came while the pipe is still open, and all of it at its end' {
        $server = New-Object System.IO.Pipes.AnonymousPipeServerStream([System.IO.Pipes.PipeDirection]::Out)
        $client = New-Object System.IO.Pipes.AnonymousPipeClientStream([System.IO.Pipes.PipeDirection]::In, $server.ClientSafePipeHandle)
        try {
            $reader = New-Object Wmanager.Output.OutputReader((New-Object System.IO.StreamReader($client)))
            $bytes = [Text.Encoding]::UTF8.GetBytes("first line`r`n")
            $server.Write($bytes, 0, $bytes.Length)
            $server.Flush()
            [Wmanager.Output.OutputReader]::WaitAll([Wmanager.Output.OutputReader[]]@($reader), 500) | Should -BeFalse   # still open
            $deadline = (Get-Date).AddSeconds(10)
            while ($reader.Take() -ne "first line`r`n" -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 50 }
            $reader.Take() | Should -Be "first line`r`n"
            $bytes = [Text.Encoding]::UTF8.GetBytes('last')
            $server.Write($bytes, 0, $bytes.Length)
            $server.Dispose()   # its end
            [Wmanager.Output.OutputReader]::WaitAll([Wmanager.Output.OutputReader[]]@($reader), 10000) | Should -BeTrue
            $reader.Take() | Should -Be "first line`r`nlast"
        } finally {
            $server.Dispose()
        }
    }

    It 'gives no type when it can''t be compiled, said once, not compiled again' {
        $saved = $script:WmOutputReaderNamespace, $script:WmOutputReaderCode, $script:WmOutputReaderFailed
        $script:WmOutputReaderNamespace, $script:WmOutputReaderCode, $script:WmOutputReaderFailed = 'Wmanager.OutputNone', 'not C# {', $false
        try {
            Mock Write-WmLog { }
            Initialize-WmOutputReader | Should -BeNullOrEmpty
            Initialize-WmOutputReader | Should -BeNullOrEmpty
            Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'managed.output_reader_failed' -and $Level -eq 'warn' }
        } finally {
            $script:WmOutputReaderNamespace, $script:WmOutputReaderCode, $script:WmOutputReaderFailed = $saved
        }
    }
}

Describe 'Invoke-WmUserScript' {
    BeforeAll {
        $script:WmUserWorkDir = Join-Path $TestDrive 'user-work'
        $script:anna = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
    }
    BeforeEach {
        # lib\UserSession.ps1's Windows API (SYSTEM, a person's session) stands in; the folders are made without the ACL
        # that keeps out the person running the tests (tests\Common.Tests.ps1 checks that one)
        Mock Initialize-WmUserSession { }
        Mock Get-WmSessionSid { $script:anna }
        Mock Initialize-WmWorkDir { New-Item -ItemType Directory -Force -Path $Path | Out-Null; $Path }
        Mock Invoke-WmUserProcess { [pscustomobject]@{ TimedOut = $false; ExitCode = 3; Output = 'out'; Errors = 'err' } }
    }

    It 'runs the script in a folder of wmanager''s own for that person, which they may change, never in their TEMP' {
        $file = 'C:\ProgramData\wmanager\state\logon\all+logon+10-drive.ps1'
        $r = Invoke-WmUserScript -SessionId 2 -File $file -Environment @{ WMANAGER_GROUP = 'all' } -TimeoutMinutes 5
        $r.ExitCode | Should -Be 3
        $r.Output | Should -Be 'out'
        $r.Errors | Should -Be 'err'
        $work = Join-Path $script:WmUserWorkDir $script:anna
        Should -Invoke Invoke-WmUserProcess -Times 1 -Exactly -ParameterFilter {
            $SessionId -eq 2 -and $Sid -eq $script:anna -and $Directory -eq $work -and $TimeoutMs -eq 300000 -and
            $Environment['WMANAGER_GROUP'] -eq 'all' -and
            $CommandLine -like "*\System32\WindowsPowerShell\v1.0\powershell.exe`" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$file`"" }
        # The folder of the people's folders SYSTEM's and the administrators' only; the person's own theirs to change
        Should -Invoke Initialize-WmWorkDir -Times 1 -Exactly -ParameterFilter { $Path -eq $script:WmUserWorkDir -and -not $Modify }
        Should -Invoke Initialize-WmWorkDir -Times 1 -Exactly -ParameterFilter { $Path -eq $work -and ($Modify -join ',') -eq $script:anna }
        Should -Invoke Invoke-WmUserProcess -Times 0 -ParameterFilter { $Directory -eq $env:TEMP -or -not $Directory }
    }

    It 'starts nothing when the person''s folder can''t be made, or the session has no user''s SID' {
        Mock Initialize-WmWorkDir { throw 'Access is denied' }
        { Invoke-WmUserScript -SessionId 2 -File 'C:\x.ps1' } | Should -Throw '*Access is denied*'
        Mock Initialize-WmWorkDir { New-Item -ItemType Directory -Force -Path $Path | Out-Null; $Path }
        Mock Get-WmSessionSid { '..\..\elsewhere' }
        { Invoke-WmUserScript -SessionId 2 -File 'C:\x.ps1' } | Should -Throw "*has no user's SID*"
        Should -Invoke Invoke-WmUserProcess -Times 0
    }

    It 'gives a run that reached its time limit no exit code' {
        Mock Invoke-WmUserProcess { [pscustomobject]@{ TimedOut = $true; ExitCode = 0; Output = 'half'; Errors = '' } }
        $r = Invoke-WmUserScript -SessionId 2 -File 'C:\x.ps1' -TimeoutMinutes 1
        $r.ExitCode | Should -BeNullOrEmpty
        $r.Output | Should -Be 'half'
    }
}

Describe 'Copy-WmCheckedScripts' {
    BeforeAll {
        $script:WmManagedDir = Join-Path $TestDrive 'managed'
        $script:WmContentDir = $null   # the files straight in WmManagedDir
        # A script in the verified copy, as the content lists it
        function New-TestScript {
            param([string]$Rel, [string]$Text)
            $file = Join-Path $script:WmManagedDir ($Rel -replace '/', '\')
            New-Item -ItemType Directory -Force -Path (Split-Path $file -Parent) | Out-Null
            [IO.File]::WriteAllText($file, $Text)
            return [pscustomobject]@{ Path = $Rel; Hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash }
        }
    }
    BeforeEach { $dir = Join-Path $TestDrive ('copies-' + [guid]::NewGuid().ToString('N')) }

    It 'gives two scripts whose paths differ only in where a - is two copies, each with its own bytes' {
        # With / as -, both were office-logon-logon-drive.ps1: one ran twice, the other never
        $a = New-TestScript 'groups/office/logon/logon-drive.ps1' "'first'`r`n"
        $b = New-TestScript 'groups/office-logon/logon/drive.ps1' "'second'`r`n"
        $r = Copy-WmCheckedScripts -Scripts @($a, $b) -Dir $dir
        $r.Errors.Count | Should -Be 0
        $r.Copies[$a.Path] | Should -Not -Be $r.Copies[$b.Path]
        [IO.File]::ReadAllText($r.Copies[$a.Path]) | Should -Be "'first'`r`n"
        [IO.File]::ReadAllText($r.Copies[$b.Path]) | Should -Be "'second'`r`n"
        Split-Path $r.Copies[$a.Path] -Leaf | Should -Be 'office+logon+logon-drive.ps1'
        Split-Path $r.Copies[$b.Path] -Leaf | Should -Be 'office-logon+logon+drive.ps1'
    }

    It 'removes the copies under the names before, also where it keeps the copies of other scripts' {
        $a = New-TestScript 'groups/all/scripts/10-profile.ps1' "exit 0`r`n"
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'all-scripts-10-profile.ps1'), "exit 1`r`n")   # named as before
        [IO.File]::WriteAllText((Join-Path $dir 'all+jobs+daily+inbox.ps1'), "exit 0`r`n")     # another script's
        $r = Copy-WmCheckedScripts -Scripts @($a) -Dir $dir -Keep
        @(Get-ChildItem -LiteralPath $dir -File | ForEach-Object Name | Sort-Object) |
            Should -Be @('all+jobs+daily+inbox.ps1', 'all+scripts+10-profile.ps1')
        $r = Copy-WmCheckedScripts -Scripts @($a) -Dir $dir
        @(Get-ChildItem -LiteralPath $dir -File | ForEach-Object Name) | Should -Be @('all+scripts+10-profile.ps1')
    }
}

Describe 'Invoke-WmLogonScripts' {
    BeforeAll {
        # The management settings and the secrets as the test's configuration gives them (the agent's state's, on a
        # computer)
        Mock Get-WmManagementSettings { $m = $Config['Management']; if ($m -is [hashtable]) { $m } }
        Mock Get-WmSecrets { $s = $Config['Secrets']; if ($s -is [hashtable]) { $s } else { @{} } }
        # lib\UserSession.ps1 (Windows API, SYSTEM) is replaced by mocks; these stand in so they can be mocked
        function Get-WmUserSessions { }
        function Invoke-WmUserScript { param([int]$SessionId, [string]$File, [hashtable]$Environment, [int]$TimeoutMinutes) }
        function Start-WmJobsTask { }
        $script:WmManagedDir = Join-Path $TestDrive 'managed'
        $script:WmLogonDir = Join-Path $TestDrive 'logon'
        $script:WmLogonServed = Join-Path $TestDrive 'logon-served.txt'
        $cfg = @{ Management = @{ Source = 'https://example.test/acme'; SourceId = $sid }; Secrets = @{ ShareUser = 'office'; SharePassword = 'p4ss-W0rd' } }

        # A sign-in script in the verified copy, as the manifest lists it
        function Add-LogonScript {
            param([string]$Rel, [string]$Text)
            $file = Join-Path $script:WmManagedDir ($Rel -replace '/', '\')
            New-Item -ItemType Directory -Force -Path (Split-Path $file -Parent) | Out-Null
            [IO.File]::WriteAllText($file, $Text)
            $parts = $Rel.Split('/')
            return [pscustomobject]@{ Group = $parts[1]; Path = $Rel; Hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
                                      Name = $parts[1] + '/' + [IO.Path]::GetFileNameWithoutExtension($parts[3]) }
        }
        function New-Session { param([int]$Id, [string]$LogonId) [pscustomobject]@{ SessionId = $Id; User = "user$Id"; Domain = 'PC'; LogonId = $LogonId } }
    }
    BeforeEach {
        Remove-Item -LiteralPath $script:WmLogonServed, $script:WmLogonDir, $script:WmManagedDir -Recurse -Force -ErrorAction SilentlyContinue
        Mock Write-WmLog { }
    }

    It 'runs them once per sign-in, in the user''s session, with only the secrets each names, and hides those in the log' {
        $drive = Add-LogonScript 'groups/all/logon/10-drive.ps1' "# wmanager-secrets: ShareUser, SharePassword`r`nexit 0`r`n"
        $hello = Add-LogonScript 'groups/all/logon/20-hello.ps1' "exit 0`r`n"
        Mock Get-WmLogonContent { [pscustomobject]@{ Scripts = @($drive, $hello); UserRuns = $false } }
        Mock Get-WmUserSessions { @(New-Session 1 '00000000000A1B2C') }
        Mock Invoke-WmUserScript { [pscustomobject]@{ ExitCode = 0; Output = 'mapped as office with p4ss-W0rd'; Errors = '' } }
        Invoke-WmLogonScripts -Config $cfg
        Should -Invoke Invoke-WmUserScript -Times 2 -Exactly
        Should -Invoke Invoke-WmUserScript -Times 1 -Exactly -ParameterFilter {
            $SessionId -eq 1 -and $File -like '*all+logon+10-drive.ps1' -and $Environment['WMANAGER_SECRET_SHAREPASSWORD'] -eq 'p4ss-W0rd' -and
            $Environment['WMANAGER_SECRET_SHAREUSER'] -eq 'office' -and $Environment['WMANAGER_GROUP'] -eq 'all' -and $TimeoutMinutes -eq 5 }
        Should -Invoke Invoke-WmUserScript -Times 1 -Exactly -ParameterFilter { $File -like '*all+logon+20-hello.ps1' -and $Environment.Count -eq 2 }
        Should -Invoke Write-WmLog -Times 2 -Exactly -ParameterFilter { $Message -match 'mapped as \*\*\* with \*\*\*' }
        Should -Invoke Write-WmLog -Times 0 -ParameterFilter { "$Message" -match 'p4ss|office' }
        Should -Invoke Write-WmLog -Times 2 -Exactly -ParameterFilter { $Key -eq 'logon.script_done' }
        # What the users' processes read: the verified file, in the folder only administrators change
        [IO.File]::ReadAllText((Join-Path $script:WmLogonDir 'all+logon+20-hello.ps1')) | Should -Be "exit 0`r`n"

        # The same sign-in again: nothing more
        Invoke-WmLogonScripts -Config $cfg
        Should -Invoke Invoke-WmUserScript -Times 2 -Exactly
    }

    It 'serves a new sign-in alongside one already served, and forgets the ones that ended' {
        $hello = Add-LogonScript 'groups/all/logon/20-hello.ps1' "exit 0`r`n"
        Mock Get-WmLogonContent { [pscustomobject]@{ Scripts = @($hello); UserRuns = $false } }
        Mock Invoke-WmUserScript { [pscustomobject]@{ ExitCode = 0; Output = ''; Errors = '' } }
        Mock Get-WmUserSessions { @(New-Session 1 'AAAA') }
        Invoke-WmLogonScripts -Config $cfg
        Mock Get-WmUserSessions { @((New-Session 1 'AAAA'), (New-Session 2 'BBBB')) }
        Invoke-WmLogonScripts -Config $cfg
        Should -Invoke Invoke-WmUserScript -Times 1 -Exactly -ParameterFilter { $SessionId -eq 2 }
        Should -Invoke Invoke-WmUserScript -Times 2 -Exactly
        Mock Get-WmUserSessions { @(New-Session 2 'BBBB') }
        Invoke-WmLogonScripts -Config $cfg
        @((Read-WmTabState $script:WmLogonServed).Keys) | Should -Be @('BBBB')
        # Signed in again in session 1: a new sign-in, so they run again
        Mock Get-WmUserSessions { @((New-Session 1 'CCCC'), (New-Session 2 'BBBB')) }
        Invoke-WmLogonScripts -Config $cfg
        Should -Invoke Invoke-WmUserScript -Times 3 -Exactly
    }

    It 'skips a script whose secret is missing or whose file is not the verified one, and logs exit codes and time limits' {
        $missing = Add-LogonScript 'groups/all/logon/30-missing.ps1' "# wmanager-secrets: Nope`r`nexit 0`r`n"
        $changed = Add-LogonScript 'groups/all/logon/40-changed.ps1' "exit 0`r`n"
        [IO.File]::WriteAllText((Join-Path $script:WmManagedDir 'groups\all\logon\40-changed.ps1'), "exit 5`r`n")
        $fails = Add-LogonScript 'groups/all/logon/50-fails.ps1' "exit 3`r`n"
        $hangs = Add-LogonScript 'groups/all/logon/60-hangs.ps1' "Start-Sleep 600`r`n"
        Mock Get-WmLogonContent { [pscustomobject]@{ Scripts = @($missing, $changed, $fails, $hangs); UserRuns = $false } }
        Mock Get-WmUserSessions { @(New-Session 1 'AAAA') }
        Mock Invoke-WmUserScript {
            if ($File -like '*50-fails.ps1') { [pscustomobject]@{ ExitCode = 3; Output = ''; Errors = 'boom' } }
            else { [pscustomobject]@{ ExitCode = $null; Output = ''; Errors = '' } }
        }
        Invoke-WmLogonScripts -Config $cfg
        Should -Invoke Invoke-WmUserScript -Times 2 -Exactly
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'logon.script_not_run' -and $Arguments[0] -eq 'all/30-missing' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'logon.script_not_run' -and $Arguments[0] -eq 'all/40-changed' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'logon.script_exit_code' -and $Arguments[1] -eq 3 -and $Level -eq 'error' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'logon.script_timeout' -and $Arguments[0] -eq 'all/60-hangs' }
        Test-Path -LiteralPath (Join-Path $script:WmLogonDir 'all+logon+40-changed.ps1') | Should -BeFalse
    }

    It 'starts wmanager-Jobs after a sign-in when scripts or jobs run as the user, also without sign-in scripts' {
        Mock Get-WmLogonContent { [pscustomobject]@{ Scripts = @(); UserRuns = $true } }
        Mock Get-WmUserSessions { @(New-Session 1 'AAAA') }
        Mock Start-WmJobsTask { }
        Invoke-WmLogonScripts -Config $cfg
        Should -Invoke Start-WmJobsTask -Times 1 -Exactly
        Invoke-WmLogonScripts -Config $cfg   # the same sign-in: no
        Should -Invoke Start-WmJobsTask -Times 1 -Exactly
    }

    It 'reads the sign-in scripts of the computer''s groups from the verified copy, and whether anything runs as the user' {
        $a = Add-LogonScript 'groups/all/logon/10-a.ps1' "exit 0`r`n"
        $b = Add-LogonScript 'groups/all/logon/20-b.ps1' "exit 0`r`n"
        $other = Add-LogonScript 'groups/other/logon/10-c.ps1' "exit 0`r`n"
        $plain = Add-LogonScript 'groups/all/scripts/10-plain.ps1' "exit 0`r`n"
        $files = @{ 'groups.psd1' = 'X'; 'groups/all/logon/10-a.ps1' = $a.Hash; 'groups/all/logon/20-b.ps1' = $b.Hash
                    'groups/other/logon/10-c.ps1' = $other.Hash; 'groups/all/scripts/10-plain.ps1' = $plain.Hash }
        Mock Get-WmVerifiedGroups { [pscustomobject]@{ Files = $files; Groups = @('all'); Settings = @{} } }
        $savedHost = $script:WmHostName
        $script:WmHostName = 'OFFICE-01'
        try {
        $c = Get-WmLogonContent $cfg
        @($c.Scripts | ForEach-Object Path) | Should -Be @('groups/all/logon/10-a.ps1', 'groups/all/logon/20-b.ps1')
        $c.UserRuns | Should -BeFalse
        [IO.File]::WriteAllText((Join-Path $script:WmManagedDir 'groups\all\scripts\10-plain.ps1'), "# wmanager-run-as: user`r`nexit 0`r`n")
        (Get-WmLogonContent $cfg).UserRuns | Should -BeTrue
        } finally { $script:WmHostName = $savedHost }
    }

    It 'does nothing without a new sign-in or without sign-in scripts' {
        Mock Get-WmLogonContent { [pscustomobject]@{ Scripts = @(); UserRuns = $false } }
        Mock Get-WmUserSessions { @(New-Session 1 'AAAA') }
        Mock Invoke-WmUserScript { }
        Invoke-WmLogonScripts -Config $cfg
        Mock Get-WmUserSessions { @() }
        Invoke-WmLogonScripts -Config $cfg
        Should -Invoke Invoke-WmUserScript -Times 0
        Should -Invoke Write-WmLog -Times 0
    }
}

Describe 'Invoke-WmStartupScripts' {
    BeforeAll {
        # The management settings and the secrets as the test's configuration gives them (the agent's state's, on a
        # computer)
        Mock Get-WmManagementSettings { $m = $Config['Management']; if ($m -is [hashtable]) { $m } }
        Mock Get-WmSecrets { $s = $Config['Secrets']; if ($s -is [hashtable]) { $s } else { @{} } }
        $script:WmManagedDir = Join-Path $TestDrive 'managed-startup'
        $script:WmStartupDir = Join-Path $TestDrive 'startup'
        $script:WmStartupServed = Join-Path $TestDrive 'startup-served.txt'
        $script:WmHostName = 'PC-1'
        $cfg = @{ Management = @{ Source = 'https://example.test/acme'; SourceId = $sid; ScriptTimeoutMinutes = 7 }
                  Secrets = @{ ShareUser = 'office'; SharePassword = 'p4ss-W0rd' } }

        # Startup scripts in the verified copy, as its manifest lists them (path -> SHA256)
        function Set-StartupFiles {
            param([hashtable]$Scripts)
            $script:startupFiles = @{}
            foreach ($rel in $Scripts.Keys) {
                $file = Join-Path $script:WmManagedDir ($rel -replace '/', '\')
                New-Item -ItemType Directory -Force -Path (Split-Path $file -Parent) | Out-Null
                [IO.File]::WriteAllText($file, $Scripts[$rel])
                $script:startupFiles[$rel] = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
            }
        }
    }
    BeforeEach {
        Remove-Item -LiteralPath $script:WmStartupDir, $script:WmManagedDir, $script:WmStartupServed -Recurse -Force -ErrorAction SilentlyContinue
        Mock Write-WmLog { }
        Mock Get-WmBootMark { '' }
        Mock Get-WmVerifiedGroups { [pscustomobject]@{ Files = $script:startupFiles; Groups = @('all', 'office'); Settings = $cfg.Management } }
        Mock Invoke-WmScriptProcess { [pscustomobject]@{ ExitCode = 0; Output = 'mapped as office with p4ss-W0rd'; Errors = '' } }
    }

    It 'runs them group by group and by name, with only the secrets each names, hidden in the log' {
        Set-StartupFiles @{
            'groups/office/startup/10-share.ps1' = "# wmanager-secrets: ShareUser, SharePassword`r`nexit 0`r`n"
            'groups/all/startup/20-clean.ps1'    = "exit 0`r`n"
            'groups/all/startup/10-first.ps1'    = "exit 0`r`n"
            'groups/all/startup/sub/10-deep.ps1' = "exit 0`r`n"
            'groups/other/startup/10-not.ps1'    = "exit 0`r`n"
        }
        $script:order = New-Object System.Collections.Generic.List[string]
        Mock Invoke-WmScriptProcess { [void]$script:order.Add((Split-Path $File -Leaf)); [pscustomobject]@{ ExitCode = 0; Output = 'mapped as office with p4ss-W0rd'; Errors = '' } }
        Invoke-WmStartupScripts -Config $cfg
        $script:order | Should -Be @('all+startup+10-first.ps1', 'all+startup+20-clean.ps1', 'office+startup+10-share.ps1')
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly -ParameterFilter {
            $File -like '*office+startup+10-share.ps1' -and $Environment['WMANAGER_SECRET_SHAREPASSWORD'] -eq 'p4ss-W0rd' -and
            $Environment['WMANAGER_GROUP'] -eq 'office' -and $Environment['WMANAGER_COMPUTER'] -eq 'PC-1' -and $TimeoutMinutes -eq 7 }
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly -ParameterFilter { $File -like '*all+startup+20-clean.ps1' -and $Environment.Count -eq 2 }
        Should -Invoke Write-WmLog -Times 0 -ParameterFilter { "$Message" -match 'p4ss|office with' }
        Should -Invoke Write-WmLog -Times 3 -Exactly -ParameterFilter { $Key -eq 'startup.script_done' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'startup.scripts' -and $Arguments[0] -eq 3 }
    }

    It 'skips a script whose secret is missing or whose file is not the verified one, and logs exit codes and time limits' {
        Set-StartupFiles @{
            'groups/all/startup/10-missing.ps1' = "# wmanager-secrets: Nope`r`nexit 0`r`n"
            'groups/all/startup/20-changed.ps1' = "exit 0`r`n"
            'groups/all/startup/30-fails.ps1'   = "exit 3`r`n"
            'groups/all/startup/40-hangs.ps1'   = "Start-Sleep 600`r`n"
        }
        [IO.File]::WriteAllText((Join-Path $script:WmManagedDir 'groups\all\startup\20-changed.ps1'), "exit 5`r`n")
        Mock Invoke-WmScriptProcess {
            if ($File -like '*30-fails.ps1') { [pscustomobject]@{ ExitCode = 3; Output = ''; Errors = 'boom' } }
            else { [pscustomobject]@{ ExitCode = $null; Output = ''; Errors = '' } }
        }
        Invoke-WmStartupScripts -Config $cfg
        Should -Invoke Invoke-WmScriptProcess -Times 2 -Exactly
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'startup.script_not_run' -and $Arguments[0] -eq 'all/10-missing' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'startup.script_not_run' -and $Arguments[0] -eq 'all/20-changed' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'startup.script_exit_code' -and $Arguments[1] -eq 3 }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'startup.script_timeout' -and $Arguments[1] -eq 7 }
    }

    It 'says so without a verified copy, after waiting for one, and drops the copies of scripts gone from the source' {
        Mock Get-WmVerifiedGroups { $null }
        Invoke-WmStartupScripts -Config $cfg -CopyWaitSeconds 0
        Should -Invoke Invoke-WmScriptProcess -Times 0
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'startup.no_copy' -and $Level -eq 'warn' }

        Set-StartupFiles @{ 'groups/all/startup/10-first.ps1' = "exit 0`r`n" }
        Mock Get-WmVerifiedGroups { [pscustomobject]@{ Files = $script:startupFiles; Groups = @('all'); Settings = $cfg.Management } }
        Invoke-WmStartupScripts -Config $cfg
        Test-Path -LiteralPath (Join-Path $script:WmStartupDir 'all+startup+10-first.ps1') | Should -BeTrue
        $script:startupFiles = @{}
        Invoke-WmStartupScripts -Config $cfg
        @(Get-ChildItem -LiteralPath $script:WmStartupDir -File).Count | Should -Be 0
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'startup.scripts' }
    }

    It 'serves a start once, whichever of its two triggers comes second' {
        Set-StartupFiles @{ 'groups/all/startup/10-first.ps1' = "exit 0`r`n" }
        Mock Get-WmBootMark { '4711' }
        Invoke-WmStartupScripts -Config $cfg
        Invoke-WmStartupScripts -Config $cfg
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly
        Mock Get-WmBootMark { '4800' }
        Invoke-WmStartupScripts -Config $cfg
        Should -Invoke Invoke-WmScriptProcess -Times 2 -Exactly
    }

    It 'takes 3010 as done, and goes on after a script that can''t start' {
        Set-StartupFiles @{
            'groups/all/startup/10-restart.ps1' = "exit 3010`r`n"
            'groups/all/startup/20-blocked.ps1' = "exit 0`r`n"
            'groups/all/startup/30-after.ps1'   = "exit 0`r`n"
        }
        Mock Invoke-WmScriptProcess {
            if ($File -like '*10-restart.ps1') { return [pscustomobject]@{ ExitCode = 3010; Output = ''; Errors = '' } }
            if ($File -like '*20-blocked.ps1') { throw 'Access is denied' }
            [pscustomobject]@{ ExitCode = 0; Output = ''; Errors = '' }
        }
        Invoke-WmStartupScripts -Config $cfg
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'startup.script_restart' -and $Arguments[0] -eq 'all/10-restart' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'startup.script_not_run' -and $Arguments[0] -eq 'all/20-blocked' -and $Level -eq 'error' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'startup.script_done' -and $Arguments[0] -eq 'all/30-after' }
        Should -Invoke Write-WmLog -Times 0 -ParameterFilter { $Key -eq 'startup.script_exit_code' }
    }
}

Describe 'scripts and jobs that run as the user' {
    BeforeAll {
        # The management settings and the secrets as the test's configuration gives them (the agent's state's, on a
        # computer)
        Mock Get-WmManagementSettings { $m = $Config['Management']; if ($m -is [hashtable]) { $m } }
        Mock Get-WmSecrets { $s = $Config['Secrets']; if ($s -is [hashtable]) { $s } else { @{} } }
        Mock Set-WmExplicitAcl { }   # the scripts' marks' key (Get-WmMarkKey)
        Mock Get-WmProfiles { @() }   # no profiles made (lib\Profiles.ps1)
        function Get-WmUserSessions { }
        function Invoke-WmUserScript { param([int]$SessionId, [string]$File, [hashtable]$Environment, [int]$TimeoutMinutes) }
        $script:WmManagedDir = Join-Path $TestDrive 'managed'
        $script:WmUserRunDir = Join-Path $TestDrive 'user-run'
        $script:WmScriptsState = Join-Path $TestDrive 'scripts-done.txt'
        $script:WmScriptsFailed = Join-Path $TestDrive 'scripts-failed.txt'
        $script:WmScriptsNotNow = Join-Path $TestDrive 'scripts-not-now.txt'
        $script:WmJobsState = Join-Path $TestDrive 'jobs-state.txt'
        $cfg = @{ Management = @{ Source = 'https://example.test/acme'; SourceId = $sid }; Secrets = @{ Pw = 's3cret-Value' } }

        # A script or job in the verified copy, as the content lists it
        function Add-Item {
            param([string]$Rel, [string]$Text, [string]$Every)
            $file = Join-Path $script:WmManagedDir ($Rel -replace '/', '\')
            New-Item -ItemType Directory -Force -Path (Split-Path $file -Parent) | Out-Null
            [IO.File]::WriteAllText($file, $Text)
            $parts = $Rel.Split('/')
            $item = [pscustomobject]@{ Group = $parts[1]; Path = $Rel; Hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash }
            if ($Every) {
                $item | Add-Member Every $Every
                $item | Add-Member Name ($parts[1] + '/' + [IO.Path]::GetFileNameWithoutExtension($parts[-1]))
            }
            return $item
        }
        function New-Session { param([int]$Id, [string]$Sid) [pscustomobject]@{ SessionId = $Id; User = "user$Id"; Domain = 'PC'; LogonId = "L$Id"; Sid = $Sid } }
        $ok = [pscustomobject]@{ ExitCode = 0; Output = 'set for s3cret-Value'; Errors = '' }
    }
    BeforeEach {
        Remove-Item -LiteralPath $script:WmManagedDir, $script:WmUserRunDir, $script:WmScriptsState, $script:WmScriptsFailed, $script:WmJobsState,
            $script:WmScriptsNotNow -Recurse -Force -ErrorAction SilentlyContinue
        $script:WmManagedQuiet = $false
        $script:WmRunSessions = $null
        $script:WmManaged = $null
        Mock Write-WmLog { }
        Mock Invoke-WmScriptProcess { [pscustomobject]@{ ExitCode = 0; Output = ''; Errors = '' } }
    }

    It 'reads who a script runs as from its wmanager-run-as line' {
        Get-WmScriptRunAs "exit 0" | Should -Be 'system'
        Get-WmScriptRunAs "# x`r`n  # wmanager-run-as: User`r`nexit 0" | Should -Be 'user'
        Get-WmScriptRunAs "# wmanager-run-as: system" | Should -Be 'system'
        { Get-WmScriptRunAs "# wmanager-run-as: admin" } | Should -Throw "*'admin' is neither user nor system*"
        { Get-WmScriptRunAs "# wmanager-run-as: user`r`n# wmanager-run-as: user" } | Should -Throw '*more than once*'
    }

    It 'runs a user script once per signed-in person and content, as that person, and a SYSTEM script once' {
        $user = Add-Item 'groups/all/scripts/10-profile.ps1' "# wmanager-run-as: user`r`n# wmanager-secrets: Pw`r`nexit 0`r`n"
        $system = Add-Item 'groups/all/scripts/20-machine.ps1' "exit 0`r`n"
        Mock Get-WmManagedContent { [pscustomobject]@{ Scripts = @($user, $system) } }
        Mock Get-WmUserSessions { @((New-Session 1 'S-1-5-21-1'), (New-Session 2 'S-1-5-21-2')) }
        Mock Invoke-WmUserScript { $ok }
        Invoke-WmGroupScripts -Config $cfg
        Should -Invoke Invoke-WmUserScript -Times 2 -Exactly
        Should -Invoke Invoke-WmUserScript -Times 1 -Exactly -ParameterFilter {
            $SessionId -eq 2 -and $File -like '*user-run*all+scripts+10-profile.ps1' -and $Environment['WMANAGER_SECRET_PW'] -eq 's3cret-Value' -and
            -not $Environment.ContainsKey('WMANAGER_GROUP_DIR') -and $Environment['WMANAGER_GROUP'] -eq 'all' }
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly -ParameterFilter { $File -like '*20-machine.ps1' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'managed.script_done' -and $Arguments[0] -eq 'groups/all/scripts/10-profile.ps1 (user2)' }
        Should -Invoke Write-WmLog -Times 0 -ParameterFilter { "$Message" -match 's3cret' }
        $done = Read-WmTabState $script:WmScriptsState
        $done['groups/all/scripts/10-profile.ps1|S-1-5-21-1'] | Should -Match ('^' + $user.Hash + ':[0-9a-f]{32}$')   # its secret's too
        $done['groups/all/scripts/20-machine.ps1'] | Should -Be $system.Hash

        # Again: nothing; a third person signs in: only for them
        $script:WmRunSessions = $null
        Invoke-WmGroupScripts -Config $cfg
        Should -Invoke Invoke-WmUserScript -Times 2 -Exactly
        $script:WmRunSessions = $null
        Mock Get-WmUserSessions { @((New-Session 1 'S-1-5-21-1'), (New-Session 3 'S-1-5-21-3')) }
        Invoke-WmGroupScripts -Config $cfg
        Should -Invoke Invoke-WmUserScript -Times 3 -Exactly
        Should -Invoke Invoke-WmUserScript -Times 1 -Exactly -ParameterFilter { $SessionId -eq 3 }
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly
    }

    It 'waits for a person when nobody is signed in, and records a failure per person' {
        $user = Add-Item 'groups/all/scripts/10-profile.ps1' "# wmanager-run-as: user`r`nexit 0`r`n"
        Mock Get-WmManagedContent { [pscustomobject]@{ Scripts = @($user) } }
        Mock Get-WmUserSessions { @() }
        Mock Invoke-WmUserScript { $ok }
        Invoke-WmGroupScripts -Config $cfg
        Should -Invoke Invoke-WmUserScript -Times 0
        (Read-WmTabState $script:WmScriptsState).Count | Should -Be 0

        $script:WmRunSessions = $null
        Mock Get-WmUserSessions { @((New-Session 1 'S-1'), (New-Session 2 'S-2')) }
        Mock Invoke-WmUserScript { if ($SessionId -eq 1) { [pscustomobject]@{ ExitCode = 2; Output = ''; Errors = '' } } else { $ok } }
        Invoke-WmGroupScripts -Config $cfg -RetryFailedAfterHours 20
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'managed.script_exit_code' -and $Arguments[0] -eq 'groups/all/scripts/10-profile.ps1 (user1)' }
        (Read-WmTabState $script:WmScriptsFailed).ContainsKey('groups/all/scripts/10-profile.ps1|S-1') | Should -BeTrue
        (Read-WmTabState $script:WmScriptsState).ContainsKey('groups/all/scripts/10-profile.ps1|S-2') | Should -BeTrue
        # Within the 20 hours: not again for the person it failed for
        $script:WmRunSessions = $null
        Invoke-WmGroupScripts -Config $cfg -RetryFailedAfterHours 20
        Should -Invoke Invoke-WmUserScript -Times 2 -Exactly
    }

    It 'doesn''t run a SYSTEM script whose working folder can''t be made: failed, tried again, the next ones run' {
        $first = Add-Item 'groups/all/scripts/10-first.ps1' "exit 0`r`n"
        $second = Add-Item 'groups/all/scripts/20-second.ps1' "exit 0`r`n"
        Mock Get-WmManagedContent { [pscustomobject]@{ Scripts = @($first, $second) } }
        Mock Invoke-WmScriptProcess {
            if ($File -like '*10-first.ps1') { throw (New-WmError 'common.secure_failed' @('C:\ProgramData\wmanager\state\script-work', 'is a link')) }
            [pscustomobject]@{ ExitCode = 0; Output = ''; Errors = '' }
        }
        Invoke-WmGroupScripts -Config $cfg
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter {
            $Key -eq 'managed.script_not_run' -and $Arguments[0] -eq 'groups/all/scripts/10-first.ps1' -and $Level -eq 'error' }
        (Read-WmTabState $script:WmScriptsFailed).ContainsKey('groups/all/scripts/10-first.ps1') | Should -BeTrue
        (Read-WmTabState $script:WmScriptsState).ContainsKey('groups/all/scripts/20-second.ps1') | Should -BeTrue
    }

    It 'takes 75 as not now: neither done nor failed, tried again at the next run, no error' {
        $wifi = Add-Item 'groups/all/scripts/50-wifi.ps1' "exit 75`r`n"
        Mock Get-WmManagedContent { [pscustomobject]@{ Scripts = @($wifi) } }
        Mock Invoke-WmScriptProcess { [pscustomobject]@{ ExitCode = 75; Output = 'No Wi-Fi on this computer now'; Errors = '' } }
        Invoke-WmGroupScripts -Config $cfg -RetryFailedAfterHours 20
        Invoke-WmGroupScripts -Config $cfg -RetryFailedAfterHours 20
        Should -Invoke Invoke-WmScriptProcess -Times 2 -Exactly
        Should -Invoke Write-WmLog -Times 2 -Exactly -ParameterFilter { $Key -eq 'managed.script_not_now' -and $Arguments[0] -eq 'groups/all/scripts/50-wifi.ps1' }
        Should -Invoke Write-WmLog -Times 0 -ParameterFilter { $Level -eq 'error' }
        (Read-WmTabState $script:WmScriptsState).Count | Should -Be 0
        (Read-WmTabState $script:WmScriptsFailed).Count | Should -Be 0
        # The quiet hourly run: told the first time, then only in the computer's own log while unchanged
        $script:WmManagedQuiet = $true
        Invoke-WmGroupScripts -Config $cfg -RetryFailedAfterHours 20
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'managed.script_not_now' -and $LocalOnly }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'managed.script_starting' -and $LocalOnly }
    }

    It "keeps a script done under v1.0 done under v1.1's mark when it names no secret, once" {
        $script:WmStateDir = Join-Path $TestDrive 'state-v11'
        New-Item -ItemType Directory -Force $script:WmStateDir | Out-Null
        Remove-Item (Join-Path $script:WmStateDir 'script-marks-v1.1') -ErrorAction SilentlyContinue
        $script:WmMarkKey = $null
        $msi = Add-Item 'groups/all/scripts/10-setup.ps1' "msiexec /i setup.msi /qn`r`n"
        $pw = Add-Item 'groups/all/scripts/20-share.ps1' "# wmanager-secrets: Pw`r`nexit 0`r`n"
        $setup = Join-Path $script:WmManagedDir 'groups\all\setup.msi'
        [IO.File]::WriteAllText($setup, 'msi')
        $files = @{ 'groups/all/setup.msi' = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant() }
        Mock Get-WmManagedContent { [pscustomobject]@{ Scripts = @($msi, $pw); Files = $files } }
        Save-WmTabState -Path $script:WmScriptsState -Map @{ 'groups/all/scripts/10-setup.ps1' = $msi.Hash; 'groups/all/scripts/20-share.ps1' = $pw.Hash
                                                              'groups/all/scripts/10-setup.ps1|S-1-5-21-9' = $msi.Hash }   # a person not signed in now
        Invoke-WmGroupScripts -Config $cfg
        # The one naming a secret runs again (its value now part of its mark); the installer doesn't
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly -ParameterFilter { $File -like '*20-share.ps1' }
        (Read-WmTabState $script:WmScriptsState)['groups/all/scripts/10-setup.ps1'] | Should -Match ('^' + $msi.Hash + ':[0-9a-f]{32}$')
        (Read-WmTabState $script:WmScriptsState)['groups/all/scripts/10-setup.ps1|S-1-5-21-9'] | Should -Match ('^' + $msi.Hash + ':[0-9a-f]{32}$')
        Join-Path $script:WmStateDir 'script-marks-v1.1' | Should -Exist
        # Once only: a script done with its hash alone later (none of its files there then) runs when one comes
        Save-WmTabState -Path $script:WmScriptsState -Map @{ 'groups/all/scripts/10-setup.ps1' = $msi.Hash }
        Mock Get-WmManagedContent { [pscustomobject]@{ Scripts = @($msi); Files = $files } }
        Invoke-WmGroupScripts -Config $cfg
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly -ParameterFilter { $File -like '*10-setup.ps1' }
    }

    It 'does not run a script whose run-as line it cannot read, or whose copy is not the verified file' {
        $bad = Add-Item 'groups/all/scripts/10-bad.ps1' "# wmanager-run-as: everyone`r`nexit 0`r`n"
        $changed = Add-Item 'groups/all/scripts/20-changed.ps1' "# wmanager-run-as: user`r`nexit 0`r`n"
        [IO.File]::WriteAllText((Join-Path $script:WmManagedDir 'groups\all\scripts\20-changed.ps1'), "# wmanager-run-as: user`r`nexit 5`r`n")
        Mock Get-WmManagedContent { [pscustomobject]@{ Scripts = @($bad, $changed) } }
        Mock Get-WmUserSessions { @(New-Session 1 'S-1') }
        Mock Invoke-WmUserScript { $ok }
        Invoke-WmGroupScripts -Config $cfg
        Should -Invoke Invoke-WmScriptProcess -Times 0
        Should -Invoke Invoke-WmUserScript -Times 0
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'managed.script_not_run' -and $Arguments[0] -eq 'groups/all/scripts/10-bad.ps1' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'managed.script_not_run' -and $Arguments[0] -eq 'groups/all/scripts/20-changed.ps1 (user1)' }
    }

    It 'runs a job with a time at that time, once, and not when it first appears' {
        # Its time within the next minute: the 2 minutes of slack make it due at the second run
        $at = (Get-Date).AddMinutes(1).ToString('HH:mm')
        $job = Add-Item 'groups/all/jobs/daily/backup.ps1' "# wmanager-at: $at`r`nexit 0`r`n" 'daily'
        $content = [pscustomobject]@{ Jobs = @($job) }
        Mock Invoke-WmScriptProcess { [pscustomobject]@{ ExitCode = 0; Output = ''; Errors = '' } }
        Invoke-WmGroupJobs -Config $cfg -Content $content
        Should -Invoke Invoke-WmScriptProcess -Times 0
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'managed.job_first_time' -and $Arguments[1] -eq $at }
        Invoke-WmGroupJobs -Config $cfg -Content $content
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'managed.job_starting' -and $Arguments[1] -eq "daily $at" }
        # Started a moment before its time, it counts as run at it: the trigger of that time doesn't run it again
        Invoke-WmGroupJobs -Config $cfg -Content $content
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly
    }

    It 'does not run a job whose time it can''t read' {
        $job = Add-Item 'groups/all/jobs/hourly/ping.ps1' "# wmanager-at: 18:00`r`nexit 0`r`n" 'hourly'
        Mock Invoke-WmScriptProcess { [pscustomobject]@{ ExitCode = 0; Output = ''; Errors = '' } }
        Invoke-WmGroupJobs -Config $cfg -Content ([pscustomobject]@{ Jobs = @($job) })
        Should -Invoke Invoke-WmScriptProcess -Times 0
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'managed.job_not_run' -and $Arguments[0] -eq 'all/ping' }
    }

    It 'runs a user job on its schedule for each signed-in person' {
        $job = Add-Item 'groups/all/jobs/daily/inbox.ps1' "# wmanager-run-as: user`r`nexit 0`r`n" 'daily'
        $content = [pscustomobject]@{ Jobs = @($job) }
        Mock Get-WmUserSessions { @((New-Session 1 'S-1'), (New-Session 2 'S-2')) }
        Mock Invoke-WmUserScript { [pscustomobject]@{ ExitCode = 0; Output = '{"kind":"inbox"}'; Errors = '' } }
        Invoke-WmGroupJobs -Config $cfg -Content $content
        Should -Invoke Invoke-WmUserScript -Times 2 -Exactly
        Should -Invoke Invoke-WmUserScript -Times 2 -Exactly -ParameterFilter { $Environment['WMANAGER_JOB'] -eq 'all/inbox' -and $File -like '*all+jobs+daily+inbox.ps1' }
        Should -Invoke Write-WmLog -Times 2 -Exactly -ParameterFilter { $Message -eq '{"kind":"inbox"}' -and $Task -eq 'all/inbox' }
        # Not due again today; a person who signs in later gets it
        $script:WmRunSessions = $null
        Invoke-WmGroupJobs -Config $cfg -Content $content
        Should -Invoke Invoke-WmUserScript -Times 2 -Exactly
        $script:WmRunSessions = $null
        Mock Get-WmUserSessions { @((New-Session 1 'S-1'), (New-Session 3 'S-3')) }
        Invoke-WmGroupJobs -Config $cfg -Content $content
        Should -Invoke Invoke-WmUserScript -Times 3 -Exactly
        (Read-WmTabState $script:WmJobsState).Keys | Sort-Object | Should -Be @('groups/all/jobs/daily/inbox.ps1|S-1', 'groups/all/jobs/daily/inbox.ps1|S-2', 'groups/all/jobs/daily/inbox.ps1|S-3')
    }
}

Describe 'Get-WmRequirements' {
    It 'returns a flat list, not a list nested in an array' {
        Mock Test-WmAgentWaiting { $false }
        Mock Get-WmManagedContent { [pscustomobject]@{ Requirements = (ConvertFrom-WmRequirements -Text "vlc`n7zip") } }
        $r = Get-WmRequirements -Config @{}
        $r.Count | Should -Be 2
        $r[0].Name | Should -Be 'vlc'
        $r[0].Pinned | Should -BeFalse
    }
}

Describe 'Get-WmGroupScripts' {
    It 'lists scripts of the given groups in group order, then by name' {
        $files = @{
            'groups/b/scripts/20-x.ps1' = $hashA
            'groups/b/scripts/10-y.ps1' = $hashA
            'groups/a/scripts/10-z.ps1' = $hashA
            'groups/a/scripts/sub/30-no.ps1' = $hashA
            'groups/a/scripts/readme.txt' = $hashA
            'groups/c/scripts/10-other.ps1' = $hashA
        }
        $s = Get-WmGroupScripts -Files $files -Groups @('b', 'a')
        @($s | ForEach-Object Path) | Should -Be @('groups/b/scripts/10-y.ps1', 'groups/b/scripts/20-x.ps1', 'groups/a/scripts/10-z.ps1')
        $s[0].Group | Should -Be 'b'
    }

    It 'returns nothing without groups' {
        (Get-WmGroupScripts -Files @{ 'groups/a/scripts/1.ps1' = $hashA } -Groups @()).Count | Should -Be 0
    }
}

Describe 'Get-WmGroupJobs' {
    It 'finds jobs by frequency folder and names them group/file' {
        $files = @{
            'groups/all/jobs/daily/system-report.ps1' = $hashA
            'groups/all/jobs/hourly/ping.ps1' = $hashA
            'groups/all/jobs/monthly/ignored.ps1' = $hashA
            'groups/all/scripts/10-x.ps1' = $hashA
        }
        $j = Get-WmGroupJobs -Files $files -Groups @('all')
        $j.Count | Should -Be 2
        ($j | Where-Object Every -eq 'daily').Name | Should -Be 'all/system-report'
        ($j | Where-Object Every -eq 'hourly').Path | Should -Be 'groups/all/jobs/hourly/ping.ps1'
    }
}

Describe 'Test-WmJobDue' {
    BeforeAll { $now = [datetime]'2026-11-14T12:00:00' }

    It 'runs a job that never ran' {
        Test-WmJobDue -Every 'daily' -LastRun $null -Now $now | Should -BeTrue
    }

    It 'keeps the period with a few minutes of slack' {
        Test-WmJobDue -Every 'daily' -LastRun $now.AddHours(-24).AddMinutes(2) -Now $now | Should -BeTrue
        Test-WmJobDue -Every 'daily' -LastRun $now.AddHours(-23) -Now $now | Should -BeFalse
        Test-WmJobDue -Every 'hourly' -LastRun $now.AddMinutes(-57) -Now $now | Should -BeTrue
        Test-WmJobDue -Every 'weekly' -LastRun $now.AddDays(-6) -Now $now | Should -BeFalse
    }

    It 'runs a job whose last run is in the future (clock went back)' {
        Test-WmJobDue -Every 'weekly' -LastRun $now.AddDays(2) -Now $now | Should -BeTrue
    }
}

Describe 'Get-WmJobAt' {
    It 'reads a time, days, lists and ranges' {
        $at = Get-WmJobAt "exit 0`r`n# wmanager-at: 18:00`r`n" 'daily'
        $at.Time | Should -Be '18:00'
        $at.Days | Should -Be @('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')
        (Get-WmJobAt '# wmanager-at: Mon-Fri 7:30' 'daily').Days | Should -Be @('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday')
        (Get-WmJobAt '# wmanager-at: Mon-Fri 7:30' 'daily').Time | Should -Be '07:30'
        (Get-WmJobAt '#wmanager-at: sat,MONDAY 06:00' 'daily').Days | Should -Be @('Monday', 'Saturday')
        (Get-WmJobAt '# wmanager-at: Fri-Mon 22:00' 'daily').Days | Should -Be @('Monday', 'Friday', 'Saturday', 'Sunday')
        (Get-WmJobAt '# wmanager-at: Mon, Wed, Fri 07:30' 'daily').Days | Should -Be @('Monday', 'Wednesday', 'Friday')
        (Get-WmJobAt '# wmanager-at: Mon - Fri 18:00' 'daily').Days | Should -Be @('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday')
        (Get-WmJobAt '# wmanager-at: Fri 17:00' 'weekly').Days | Should -Be @('Friday')
        (Get-WmJobAt '# wmanager-at: Fri 17:00' 'weekly').Text | Should -Be 'Fri 17:00'
        Get-WmJobAt "exit 0`r`n" 'daily' | Should -BeNullOrEmpty
    }

    It 'refuses what it can''t read, a second line, an hourly job, and a weekly job without exactly one day' {
        foreach ($bad in @('18', '25:00', '18:60', 'Mo 18:00', 'Mon-Tue-Wed 18:00', 'Mon- 18:00', 'Funday 18:00', 'Mon Fri 18:00', '')) {
            { Get-WmJobAt "# wmanager-at: $bad" 'daily' } | Should -Throw '*is not a time like*' -Because $bad
        }
        { Get-WmJobAt "# wmanager-at: 18:00`r`n# wmanager-at: 19:00" 'daily' } | Should -Throw '*more than one*'
        { Get-WmJobAt '# wmanager-at: 18:00' 'hourly' } | Should -Throw '*every hour*'
        { Get-WmJobAt '# wmanager-at: 17:00' 'weekly' } | Should -Throw '*names one day*'
        { Get-WmJobAt '# wmanager-at: Mon,Fri 17:00' 'weekly' } | Should -Throw '*names one day*'
    }
}

Describe 'Test-WmJobDue with a time' {
    BeforeAll {
        # Local times, as the user writes them; the job state keeps UTC
        function L { param([string]$Text) ([datetime]::ParseExact($Text, 'yyyy-MM-dd HH:mm', $null)).ToUniversalTime() }
        $workdays = Get-WmJobAt '# wmanager-at: Mon-Fri 18:00' 'daily'
    }

    It 'is due once its time has passed since the last run, a moment early included' {
        # 2026-11-24 is a Tuesday
        Test-WmJobDue -Every 'daily' -LastRun (L '2026-11-23 18:00') -Now (L '2026-11-24 17:00') -At $workdays | Should -BeFalse
        Test-WmJobDue -Every 'daily' -LastRun (L '2026-11-23 18:00') -Now (L '2026-11-24 17:59') -At $workdays | Should -BeTrue
        Test-WmJobDue -Every 'daily' -LastRun (L '2026-11-24 18:00') -Now (L '2026-11-24 23:00') -At $workdays | Should -BeFalse
    }

    It 'catches up at the next hour after a time the computer was off, and skips the days it doesn''t run' {
        # Off from Friday 17:00 to Monday 09:00: Friday's 18:00 is caught up, once
        Test-WmJobDue -Every 'daily' -LastRun (L '2026-11-26 18:00') -Now (L '2026-11-30 09:00') -At $workdays | Should -BeTrue
        Test-WmJobDue -Every 'daily' -LastRun (L '2026-11-27 18:00') -Now (L '2026-11-30 09:00') -At $workdays | Should -BeFalse
        $friday = Get-WmJobAt '# wmanager-at: Fri 17:00' 'weekly'
        Test-WmJobDue -Every 'weekly' -LastRun (L '2026-11-20 17:00') -Now (L '2026-11-26 12:00') -At $friday | Should -BeFalse
        Test-WmJobDue -Every 'weekly' -LastRun (L '2026-11-20 17:00') -Now (L '2026-11-27 17:00') -At $friday | Should -BeTrue
    }

    It 'leaves the catching up to its next time when that comes within the hour, so it runs once, not twice' {
        # Off on Monday at 18:00, on again on Tuesday: before 17:00 it catches up, after that the 18:00 run stands for both
        Test-WmJobDue -Every 'daily' -LastRun (L '2026-11-20 18:00') -Now (L '2026-11-24 16:58') -At $workdays | Should -BeTrue
        Test-WmJobDue -Every 'daily' -LastRun (L '2026-11-20 18:00') -Now (L '2026-11-24 17:30') -At $workdays | Should -BeFalse
        Test-WmJobDue -Every 'daily' -LastRun (L '2026-11-20 18:00') -Now (L '2026-11-24 18:00') -At $workdays | Should -BeTrue
        # After Friday's run the next one is Monday's, over the weekend
        Get-WmJobNextSlot -At $workdays -Now (L '2026-11-27 18:30') | Should -Be ([datetime]'2026-11-30 18:00')
    }
}

Describe 'Get-WmEventSpecs' {
    It 'reads the ready names, raw events with or without a source, a quoted log, and the gap' {
        $specs = Get-WmEventSpecs "exit 0`r`n# wmanager-event: Network`r`n#wmanager-event: unlock`r`n"
        @($specs.Events | ForEach-Object { $_.Name }) | Should -Be @('network', 'unlock')
        $specs.Events[0].Text | Should -Be 'Network'
        $specs.Gap | Should -Be 5
        $raw = (Get-WmEventSpecs "# wmanager-event: System 7040 Service Control Manager`r`n# wmanager-event-gap: 0").Events[0]
        $raw.Log | Should -Be 'System'
        $raw.Id | Should -Be 7040
        $raw.Provider | Should -Be 'Service Control Manager'
        $raw.Name | Should -Be ''
        (Get-WmEventSpecs "# wmanager-event: System 7040 Service Control Manager`r`n# wmanager-event-gap: 0").Gap | Should -Be 0
        $q = (Get-WmEventSpecs '# wmanager-event: "Windows PowerShell" 400').Events[0]
        $q.Log | Should -Be 'Windows PowerShell'
        $q.Provider | Should -Be ''
        (Get-WmEventSpecs "# wmanager-event: Microsoft-Windows-NetworkProfile/Operational 10000`r`n# wmanager-event-gap: 1440").Gap | Should -Be 1440
    }

    It 'refuses a script without an event, a line it can''t read, an event twice and a bad or second gap' {
        { Get-WmEventSpecs "exit 0`r`n" } | Should -Throw '*names its event*'
        foreach ($bad in @('thunder', 'System', 'System x', 'System 70000', '"System 7040', "System 7040 it's", 'System 7040 <x>', '')) {
            { Get-WmEventSpecs "# wmanager-event: $bad" } | Should -Throw '*is neither network*' -Because $bad
        }
        { Get-WmEventSpecs "# wmanager-event: lock`r`n# wmanager-event: LOCK" } | Should -Throw '*twice*'
        { Get-WmEventSpecs "# wmanager-event: System 7040`r`n# wmanager-event: system 7040" } | Should -Throw '*twice*'
        foreach ($gap in @('1441', '-1', '5 min', '')) {
            { Get-WmEventSpecs "# wmanager-event: wake`r`n# wmanager-event-gap: $gap" } | Should -Throw '*number of minutes*' -Because $gap
        }
        { Get-WmEventSpecs "# wmanager-event: wake`r`n# wmanager-event-gap: 1`r`n# wmanager-event-gap: 2" } | Should -Throw '*more than one*'
    }
}

Describe 'Event scripts' {
    BeforeAll {
        # The management settings and the secrets as the test's configuration gives them (the agent's state's, on a
        # computer)
        Mock Get-WmManagementSettings { $m = $Config['Management']; if ($m -is [hashtable]) { $m } }
        Mock Get-WmSecrets { $s = $Config['Secrets']; if ($s -is [hashtable]) { $s } else { @{} } }
        $script:WmManagedDir = Join-Path $TestDrive 'managed-events'
        $script:WmEventsDir = Join-Path $TestDrive 'events'
        $script:WmEventsState = Join-Path $TestDrive 'events-state.txt'
        # The agent's folder as the agent makes it (the administrators', SYSTEM's and theirs only): the event scripts'
        # lock is a file in it
        $script:savedStateDir = $script:WmStateDir
        $script:WmStateDir = Join-Path $TestDrive 'state-events'
        New-Item -ItemType Directory -Force -Path $script:WmStateDir | Out-Null
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [IO.Directory]::CreateDirectory((Join-Path $script:WmStateDir 'agent'), $acl) | Out-Null
        $script:WmHostName = 'PC-1'
        $cfg = @{ Management = @{ Source = 'https://example.test/acme'; SourceId = $sid; ScriptTimeoutMinutes = 7 }
                  Secrets = @{ ShareUser = 'office'; SharePassword = 'p4ss-W0rd' } }

        # Event scripts in the verified copy, as its manifest lists them (path -> SHA256)
        function Set-EventFiles {
            param([hashtable]$Scripts)
            $script:eventFiles = @{}
            foreach ($rel in $Scripts.Keys) {
                $file = Join-Path $script:WmManagedDir ($rel -replace '/', '\')
                New-Item -ItemType Directory -Force -Path (Split-Path $file -Parent) | Out-Null
                [IO.File]::WriteAllText($file, $Scripts[$rel])
                $script:eventFiles[$rel] = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
            }
        }
        function Set-LastRun {
            param([string]$Path, [datetime]$When)
            Save-WmTabState -Path $script:WmEventsState -Map @{ $Path = $When.ToUniversalTime().ToString('o') }
        }
    }
    AfterAll {
        $script:WmStateDir = $script:savedStateDir
    }
    BeforeEach {
        Remove-Item -LiteralPath $script:WmEventsDir, $script:WmManagedDir, $script:WmEventsState -Recurse -Force -ErrorAction SilentlyContinue
        Mock Write-WmLog { }
        Mock Get-WmVerifiedGroups { [pscustomobject]@{ Files = $script:eventFiles; Groups = @('all', 'office'); Settings = $cfg.Management } }
        Mock Invoke-WmScriptProcess { [pscustomobject]@{ ExitCode = 0; Output = 'mapped as office with p4ss-W0rd'; Errors = '' } }
        Mock Get-WmConsoleSession { [pscustomobject]@{ SessionId = 2; User = 'anna'; Domain = 'PC-1' } }
    }

    It 'lists a task for each event of each script, and none for a script whose events can''t be read' {
        Set-EventFiles @{
            'groups/office/events/drives.ps1' = "# wmanager-event: network`r`n# wmanager-event: wake`r`nexit 0`r`n"
            'groups/all/events/broken.ps1'    = "exit 0`r`n"
        }
        $content = [pscustomobject]@{ EventScripts = @(
            [pscustomobject]@{ Group = 'office'; Path = 'groups/office/events/drives.ps1'; Name = 'office/drives' },
            [pscustomobject]@{ Group = 'all'; Path = 'groups/all/events/broken.ps1'; Name = 'all/broken' }) }
        $list = @(Get-WmEventTaskList -Content $content)
        $list.Count | Should -Be 2
        @($list | ForEach-Object { "$($_.Script) $($_.Index) $($_.Spec.Name)" }) | Should -Be @('office/drives 1 network', 'office/drives 2 wake')
        $list[1].Description | Should -Be 'wmanager: event script office/drives, at "wake" (v1)'
        $list[1].Key | Should -Be (Get-WmEventKey 'wake')
        $list[1].Key | Should -Match '^[0-9a-f]{8}$'
        $list[0].Key | Should -Not -Be $list[1].Key
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'events.script_not_run' -and $Arguments[0] -eq 'all/broken' }
    }

    It 'runs the script for its event, with the event, its log and record, and only the secrets it names, hidden in the log' {
        Set-EventFiles @{
            'groups/office/events/drives.ps1' = "# wmanager-event: network`r`n# wmanager-event: System 7040 Service Control Manager`r`n# wmanager-secrets: ShareUser`r`nexit 0`r`n"
        }
        Invoke-WmEventScript -Config $cfg -Name 'office/drives' -Key (Get-WmEventKey 'System 7040 Service Control Manager') -Record '123' -Log 'System'
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly -ParameterFilter {
            $File -like '*office+events+drives.ps1' -and $Environment['WMANAGER_EVENT'] -eq 'System 7040 Service Control Manager' -and
            $Environment['WMANAGER_EVENT_RECORD'] -eq '123' -and $Environment['WMANAGER_EVENT_LOG'] -eq 'System' -and
            $Environment['WMANAGER_SECRET_SHAREUSER'] -eq 'office' -and -not $Environment.ContainsKey('WMANAGER_SECRET_SHAREPASSWORD') -and
            $Environment['WMANAGER_GROUP'] -eq 'office' -and $Environment['WMANAGER_COMPUTER'] -eq 'PC-1' -and $TimeoutMinutes -eq 7 }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'events.starting' -and $Arguments[1] -eq 'System 7040 Service Control Manager' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'events.script_done' -and $Arguments[0] -eq 'office/drives' }
        Should -Invoke Write-WmLog -Times 0 -ParameterFilter { "$Message" -match 'office with' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { "$Message" -match 'mapped as \*\*\* with' }
    }

    It 'gives lock and unlock the session at the screen, and leaves out the values Task Scheduler didn''t fill in' {
        Set-EventFiles @{ 'groups/all/events/screen.ps1' = "# wmanager-event: unlock`r`n# wmanager-event: Application 999`r`n# wmanager-event-gap: 0`r`nexit 0`r`n" }
        Invoke-WmEventScript -Config $cfg -Name 'all/screen' -Key (Get-WmEventKey 'unlock') -Session
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly -ParameterFilter {
            $Environment['WMANAGER_EVENT'] -eq 'unlock' -and $Environment['WMANAGER_EVENT_SESSION'] -eq '2' -and
            $Environment['WMANAGER_EVENT_USER'] -eq 'PC-1\anna' -and -not $Environment.ContainsKey('WMANAGER_EVENT_RECORD') }
        Invoke-WmEventScript -Config $cfg -Name 'all/screen' -Key (Get-WmEventKey 'Application 999') -Record '$(Record)' -Log '$(Log)'
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly -ParameterFilter {
            $Environment['WMANAGER_EVENT'] -eq 'Application 999' -and -not $Environment.ContainsKey('WMANAGER_EVENT_RECORD') -and
            -not $Environment.ContainsKey('WMANAGER_EVENT_LOG') -and -not $Environment.ContainsKey('WMANAGER_EVENT_SESSION') }
    }

    It 'doesn''t run again within its gap, whichever of its events comes, and runs after it' {
        Set-EventFiles @{ 'groups/all/events/net.ps1' = "# wmanager-event: network`r`n# wmanager-event: wake`r`nexit 0`r`n" }
        Invoke-WmEventScript -Config $cfg -Name 'all/net' -Key (Get-WmEventKey 'network')
        # Within the gap of the copy it ran from: it ends before verifying anything
        Invoke-WmEventScript -Config $cfg -Name 'all/net' -Key (Get-WmEventKey 'wake')
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly
        Should -Invoke Get-WmVerifiedGroups -Times 1 -Exactly
        # Without that copy the full run checks the gap too
        Remove-Item -LiteralPath $script:WmEventsDir -Recurse -Force
        Invoke-WmEventScript -Config $cfg -Name 'all/net' -Key (Get-WmEventKey 'wake')
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly
        Should -Invoke Get-WmVerifiedGroups -Times 2 -Exactly
        Set-LastRun 'groups/all/events/net.ps1' (Get-Date).AddMinutes(-6)
        Invoke-WmEventScript -Config $cfg -Name 'all/net' -Key (Get-WmEventKey 'wake')
        Should -Invoke Invoke-WmScriptProcess -Times 2 -Exactly
        # A last run in the future (the clock went back) doesn't hold it
        Set-LastRun 'groups/all/events/net.ps1' (Get-Date).AddHours(2)
        Invoke-WmEventScript -Config $cfg -Name 'all/net' -Key (Get-WmEventKey 'network')
        Should -Invoke Invoke-WmScriptProcess -Times 3 -Exactly
    }

    It 'skips a script gone from the source, an event its lines no longer have, and a copy that isn''t the verified one' {
        Set-EventFiles @{ 'groups/all/events/net.ps1' = "# wmanager-event: network`r`nexit 0`r`n" }
        Invoke-WmEventScript -Config $cfg -Name 'all/gone' -Key (Get-WmEventKey 'network')
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'events.not_here' -and $Arguments[0] -eq 'all/gone' }
        Invoke-WmEventScript -Config $cfg -Name 'all/net' -Key (Get-WmEventKey 'wake')
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'events.changed' -and $Arguments[0] -eq 'all/net' }
        [IO.File]::WriteAllText((Join-Path $script:WmManagedDir 'groups\all\events\net.ps1'), "# wmanager-event: network`r`nexit 5`r`n")
        Invoke-WmEventScript -Config $cfg -Name 'all/net' -Key (Get-WmEventKey 'network')
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'events.script_not_run' -and $Arguments[0] -eq 'all/net' }
        Should -Invoke Invoke-WmScriptProcess -Times 0
    }

    It 'finds its event by its key also when the lines were reordered since its task was made' {
        Set-EventFiles @{ 'groups/all/events/screen.ps1' = "# wmanager-event: network`r`n# wmanager-event: lock`r`nexit 0`r`n" }
        Invoke-WmEventScript -Config $cfg -Name 'all/screen' -Key (Get-WmEventKey 'lock') -Session
        Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly -ParameterFilter {
            $Environment['WMANAGER_EVENT'] -eq 'lock' -and $Environment['WMANAGER_EVENT_SESSION'] -eq '2' }
    }

    It 'says so without a verified copy, and when another event script is still running' {
        Mock Get-WmVerifiedGroups { $null }
        Invoke-WmEventScript -Config $cfg -Name 'all/net' -CopyWaitSeconds 0
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'events.no_copy' -and $Level -eq 'warn' }
        # Another one holds the lock of the event scripts (its file in the agent's folder, held open sharing nothing)
        $held = Enter-WmFileLock -Name 'events.lock'
        $held | Should -Not -BeNullOrEmpty
        try {
            Invoke-WmEventScript -Config $cfg -Name 'all/net' -WaitMinutes 0 -Session
            Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'events.busy' -and $Arguments[0] -eq 'all/net' }
            Should -Invoke Get-WmVerifiedGroups -Times 1 -Exactly
            # The person at the screen is read before waiting
            Should -Invoke Get-WmConsoleSession -Times 1 -Exactly
        } finally {
            Exit-WmLock $held
        }
    }

    It 'is not kept out by a named mutex of the old name somebody holds, nor by the runs'' lock' {
        Set-EventFiles @{ 'groups/all/events/net.ps1' = "# wmanager-event: network`r`nexit 0`r`n" }
        $m = New-Object System.Threading.Mutex($true, 'Global\wmanager-events')
        $run = Enter-WmLock
        try {
            Invoke-WmEventScript -Config $cfg -Name 'all/net' -Key (Get-WmEventKey 'network') -WaitMinutes 0
            Should -Invoke Write-WmLog -Times 0 -Exactly -ParameterFilter { $Key -eq 'events.busy' }
            Should -Invoke Invoke-WmScriptProcess -Times 1 -Exactly
        } finally {
            Exit-WmLock $run
            $m.ReleaseMutex()
            $m.Dispose()
        }
        # The lock let go after the run: the next one takes it
        $after = Enter-WmFileLock -Name 'events.lock'
        $after | Should -Not -BeNullOrEmpty
        Exit-WmLock $after
    }

    It 'runs no event script without the agent''s folder as the agent makes it (no lock)' {
        Set-EventFiles @{ 'groups/all/events/net.ps1' = "# wmanager-event: network`r`nexit 0`r`n" }
        $agentDir = Join-Path $script:WmStateDir 'agent'
        Rename-Item -LiteralPath $agentDir -NewName 'agent-aside'
        try {
            Invoke-WmEventScript -Config $cfg -Name 'all/net' -Key (Get-WmEventKey 'network') -WaitMinutes 0
            Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'events.busy' }
            Should -Invoke Invoke-WmScriptProcess -Times 0 -Exactly
        } finally {
            Rename-Item -LiteralPath (Join-Path $script:WmStateDir 'agent-aside') -NewName 'agent'
        }
    }
}

Describe 'The state wmanager-agent applied' {
    BeforeAll {
        $script:WmManagedDir = Join-Path $TestDrive 'managed'
        $script:WmAgentSettingsFile = Join-Path $TestDrive 'agent-settings.json'
        $files = Join-Path $script:WmManagedDir 'files'
        # A file of the agent's copy, its SHA-256 as the state names it (lower case)
        function Add-StateFile {
            param([string]$Rel, [string]$Text)
            $file = Join-Path $files ($Rel -replace '/', '\')
            New-Item -ItemType Directory -Force -Path (Split-Path $file -Parent) | Out-Null
            [IO.File]::WriteAllText($file, $Text)
            return (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        function New-View {
            param([hashtable]$Files, [string[]]$Groups = @('office'), [bool]$Listed = $true,
                  [hashtable]$Secrets = @{ NexusPassword = 'n3xus-Pw'; Wifi = 'wifi-Pw'; Bad = "two`nlines" }, [string]$Problem = '',
                  [string]$ReleaseZip = '', $Maintenance = $null)
            $view = [ordered]@{ hash = ('c' * 64); admins = 2; serial = 7; computer = ('d' * 64); name = 'OFFICE-01'; listed = $Listed
                                groups = $Groups; files = $Files; version = @{ name = 'v1.0.0'; files = @{} }
                                settings = [ordered]@{ update_days = @('Monday', 'Friday'); update_time = '08:30'
                                    chocolatey_install_url = 'https://community.chocolatey.org/install.ps1'
                                    chocolatey_sources = @(@{ name = 'chocolatey'; url = 'https://community.chocolatey.org/api/v2/'; priority = 0; enabled = $false; user = ''; password_secret = '' },
                                                           @{ name = 'nexus'; url = '\\files\choco'; priority = 1; enabled = $true; user = 'builder'; password_secret = 'NexusPassword' })
                                    skip_running_packages = $false; running_process_map = @{ rustdesk = @(); vlc = @('vlc', 'vlc helper') }
                                    rerun_debloat = $true; debloat = @{ remove_apps = $true; onedrive = $false; policies = $true; edge = $true }
                                    privacy = $true; remove_appx = @('Microsoft.BingNews'); default_browser = @{ package = 'firefox'; name = 'Firefox'; prog_id = 'FirefoxURL' }
                                    admin_account = 'wmadmin'; log_retention_days = 30; script_timeout_minutes = 7; job_timeout_minutes = 3 }
                                secrets = $Secrets }
            if ($Problem) { $view.secrets_problem = $Problem }
            if ($Maintenance) { $view.maintenance = $Maintenance }
            if ($ReleaseZip) {
                $view.version = @{ name = 'v1.3.0'; files = @{ 'wmanager-v1.3.0.zip' = ('e' * 64); 'wmanager-agent.exe' = ('f' * 64) } }
                $view.release_zip = $ReleaseZip
            }
            return ($view | ConvertTo-Json -Depth 5)
        }
    }
    BeforeEach {
        Remove-Item -LiteralPath $script:WmManagedDir, $script:WmAgentSettingsFile -Recurse -Force -ErrorAction SilentlyContinue
        $script:WmManaged = $null; $script:WmManagedError = $null
        $script:WmAgentView = $null; $script:WmAgentViewError = $null; $script:WmContentDir = $null
        $script:log = New-Object System.Collections.Generic.List[string]
        Mock Write-WmLog { [void]$script:log.Add($(if ($Key) { Get-WmText -Key $Key -Arguments $Arguments -English } else { $Message })) }
        Mock Test-WmAgentMode { $true }
        $common = Add-StateFile 'choco-reqs.txt' "7zip`r`n"
        $list = Add-StateFile 'groups/office/choco-reqs.txt' "vlc`r`n"
        $script1 = Add-StateFile 'groups/office/scripts/10-hello.ps1' "exit 0`r`n"
        $job = Add-StateFile 'groups/office/jobs/daily/report.ps1' "exit 0`r`n"
        $script:stateFiles = @{ 'choco-reqs.txt' = $common; 'groups/office/choco-reqs.txt' = $list
                                'groups/office/scripts/10-hello.ps1' = $script1; 'groups/office/jobs/daily/report.ps1' = $job }
        [IO.File]::WriteAllText((Join-Path $script:WmManagedDir 'state.json'), '{}')   # a state applied
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 0; Output = (New-View $script:stateFiles); Errors = '' } }
    }
    AfterAll {
        $script:WmContentDir = $null; $script:WmAgentView = $null; $script:WmAgentViewError = $null; $script:WmAgentMode = $null
        $script:WmManaged = $null; $script:WmManagedError = $null
    }

    It 'takes the settings of the management from the state, whatever the configuration names' {
        $cfg = @{ Management = @{ Source = 'https://example.test/acme'; SourceId = $sid } }
        # Before the content is read (under the lock), today's: nothing is asked of the agent outside the lock
        (Get-WmManagementSettings $cfg).ScriptTimeoutMinutes | Should -Be 15
        Should -Invoke Invoke-WmAgentVerify -Times 0 -Exactly
        $null = Get-WmManagedContent -Config $cfg
        $m = Get-WmManagementSettings $cfg
        $m.Agent | Should -BeTrue
        $m.ScriptTimeoutMinutes | Should -Be 7
        $m.JobTimeoutMinutes | Should -Be 3
        $m.Source | Should -BeNullOrEmpty
    }

    It 'runs the content of the agent''s view: its groups in order, the lists merged, the files under the copy''s files\' {
        $c = Get-WmManagedContent -Config @{}
        $c.Serial | Should -Be 7
        @($c.Groups) | Should -Be @('office')
        @($c.Requirements | ForEach-Object Name) | Should -Be @('7zip', 'vlc')
        @($c.Scripts | ForEach-Object Path) | Should -Be @('groups/office/scripts/10-hello.ps1')
        @($c.Scripts)[0].Hash | Should -Be $script:stateFiles['groups/office/scripts/10-hello.ps1']
        @($c.Jobs | ForEach-Object Path) | Should -Be @('groups/office/jobs/daily/report.ps1')
        $c.Wmanager | Should -BeNullOrEmpty
        Get-WmContentPath 'groups/office/scripts/10-hello.ps1' | Should -Be (Join-Path $files 'groups\office\scripts\10-hello.ps1')
        (Get-WmScriptEnvironment 'office' 'groups/office/scripts/10-hello.ps1').WMANAGER_GROUP_DIR | Should -Be (Join-Path $files 'groups\office')
        $script:log | Should -Contain 'State 7 of the company (admin list 2), as wmanager-agent verified it: 4 files.'
        Should -Invoke Invoke-WmAgentVerify -Times 1 -Exactly
        # Once per run
        $null = Get-WmManagementSettings @{}
        Should -Invoke Invoke-WmAgentVerify -Times 1 -Exactly
    }

    It 'names the version the agent fetched the release of, for the scheduled update to install (stage 6c)' {
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 0; Output = (New-View $script:stateFiles -ReleaseZip 'C:\ProgramData\wmanager\state\agent\releases\v1.3.0\wmanager-v1.3.0.zip'); Errors = '' } }
        $w = (Get-WmManagedContent -Config @{}).Wmanager
        $w.Version | Should -Be 'v1.3.0'
        $w.Url | Should -Be 'C:\ProgramData\wmanager\state\agent\releases\v1.3.0\wmanager-v1.3.0.zip'
        $w.Sha256 | Should -Be ('e' * 64)
    }

    It 'gives a computer the state doesn''t list (default_new) no common list' {
        $script:stateFiles.Remove('choco-reqs.txt')
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 0; Output = (New-View $script:stateFiles -Listed $false); Errors = '' } }
        @((Get-WmManagedContent -Config @{}).Requirements | ForEach-Object Name) | Should -Be @('vlc')
    }

    It 'refuses a package list that isn''t the one the agent verified' {
        [IO.File]::WriteAllText((Join-Path $files 'groups\office\choco-reqs.txt'), "vlc`r`nmalware`r`n")
        { Get-WmManagedContent -Config @{} } | Should -Throw '*groups/office/choco-reqs.txt*match*'
    }

    It 'runs nothing when the agent refuses its copy, and says why' {
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 1; Output = ''; Errors = "verify: no state applied`r`n" } }
        { Get-WmManagedContent -Config @{} } | Should -Throw 'No state of the company that wmanager-agent verified*'
        $script:log | Should -Contain 'No state wmanager-agent verified: wmanager-agent refused the copy of the state: verify: no state applied'
        (Get-WmManagementSettings @{}).ScriptTimeoutMinutes | Should -Be 15
    }

    It 'runs nothing, and forgets nothing, while the agent''s copy has no state' {
        Remove-Item -LiteralPath (Join-Path $script:WmManagedDir 'state.json')
        $script:WmScriptsState = Join-Path $TestDrive 'scripts-done.txt'
        $script:WmScriptsFailed = Join-Path $TestDrive 'scripts-failed.txt'
        Save-WmTabState -Path $script:WmScriptsState -Map @{ 'groups/office/scripts/10-hello.ps1' = ('a' * 64) }
        Mock Invoke-WmScriptProcess { [pscustomobject]@{ ExitCode = 0; Output = ''; Errors = '' } }
        # No content at all, rather than an empty one
        { Get-WmManagedContent -Config @{} } | Should -Throw 'wmanager-agent has applied no state*'
        (Get-WmRequirements -Config @{}).Count | Should -Be 0   # one list, as its callers take it
        Invoke-WmGroupScripts -Config @{}
        (Read-WmTabState $script:WmScriptsState).Count | Should -Be 1   # the scripts done aren't forgotten
        Should -Invoke Invoke-WmScriptProcess -Times 0 -Exactly
        $script:log | Should -Contain 'wmanager-agent has applied no state of the company yet (the computer was just enrolled, or the state doesn''t list it yet): nothing to run.'
        Should -Invoke Invoke-WmAgentVerify -Times 0 -Exactly
        (Get-WmManagementSettings @{}).Agent | Should -BeTrue   # its tasks stay: the state comes later
    }

    It 'doesn''t run a script changed after the agent verified it' {
        $c = Get-WmManagedContent -Config @{}
        $item = @($c.Scripts)[0]
        [IO.File]::WriteAllText((Get-WmContentPath $item.Path), "Remove-Item C:\ -Recurse`r`n")
        Mock Invoke-WmScriptProcess { [pscustomobject]@{ ExitCode = 0; Output = ''; Errors = '' } }
        $run = [pscustomobject]@{ Key = $item.Path; Label = $item.Path; Session = $null; NotRun = $null }
        $r = Invoke-WmGroupRun -Item $item -File (Get-WmContentPath $item.Path) -Run $run -Vars @{} -Secrets @{} -TimeoutMinutes 1 -Copies @{}
        $r.NotRun | Should -Not -BeNullOrEmpty
        Should -Invoke Invoke-WmScriptProcess -Times 0 -Exactly
    }

    It 'starts the scheduled update at its group''s window (v1.1), the company''s time without one, kept for a view not read' {
        $m = @{ restart = $true; notice_minutes = 15; deadline_days = 3; window_of = 'office'
                window = @{ days = @('Saturday'); start = '22:00'; end = '02:00' } }
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 0; Output = (New-View $script:stateFiles -Maintenance $m); Errors = '' } }
        $cfg = @{}
        Use-WmAgentConfig $cfg
        $cfg.UpdateTime | Should -Be '22:00'
        @($cfg.UpdateDays) | Should -Be @('Saturday')
        $m.window_of = ''
        $script:WmAgentView = $null
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 0; Output = (New-View $script:stateFiles -Maintenance $m); Errors = '' } }
        $cfg = @{}
        Use-WmAgentConfig $cfg
        $cfg.UpdateTime | Should -Be '08:30'
        $m.window_of = 'office'
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 0; Output = (New-View $script:stateFiles -Maintenance $m); Errors = '' } }
        Use-WmAgentConfig @{}
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 1; Output = ''; Errors = 'refused' } }
        $kept = @{}
        Use-WmAgentConfig $kept
        $kept.UpdateTime | Should -Be '22:00'
    }

    It 'gives the installer of a company''s Chocolatey mirror its SHA-256 from the state, none when the state leaves it out' {
        $settings = (New-View $script:stateFiles | ConvertFrom-Json).settings
        (ConvertTo-WmStateConfig -Settings $settings).ChocolateyInstallSha256 | Should -BeExactly ''
        $settings | Add-Member -NotePropertyName chocolatey_install_sha256 -NotePropertyValue ('ab' * 32)
        (ConvertTo-WmStateConfig -Settings $settings).ChocolateyInstallSha256 | Should -BeExactly ('ab' * 32)
    }

    It 'gives the configuration the state''s settings, in its keys and shapes, its source''s password from the secret it names' {
        $cfg = @{ UpdateTime = '06:00'; UpdateDays = @('Sunday'); AdminAccount = 'local'; Secrets = @{ NexusPassword = 'local-Pw' } }
        Use-WmAgentConfig $cfg
        $cfg.UpdateTime | Should -Be '08:30'
        @($cfg.UpdateDays) | Should -Be @('Monday', 'Friday')
        $cfg.AdminAccount | Should -Be 'wmadmin'
        $cfg.LogRetentionDays | Should -Be 30
        $cfg.SkipRunningPackages | Should -BeFalse
        @($cfg.ChocolateySources).Count | Should -Be 2
        $cfg.ChocolateySources[0].Enabled | Should -BeFalse
        $cfg.ChocolateySources[1].Url | Should -Be '\\files\choco'
        $cfg.ChocolateySources[1].Password | Should -Be 'n3xus-Pw'
        $cfg.ChocolateySources[1].Priority | Should -Be 1
        @($cfg.RunningProcessMap['rustdesk']).Count | Should -Be 0
        @($cfg.RunningProcessMap['vlc']) | Should -Be @('vlc', 'vlc helper')
        $cfg.Debloat.OneDrive | Should -BeFalse
        $cfg.Debloat.RemoveApps | Should -BeTrue
        @($cfg.RemoveAppx) | Should -Be @('Microsoft.BingNews')
        $cfg.DefaultBrowser.ProgId | Should -Be 'FirefoxURL'
        # With a copy the agent refuses (a swap under way): the state applied last's, not the configuration's in between
        $own = @{ UpdateTime = '06:00' }
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 1; Output = ''; Errors = 'refused' } }
        Use-WmAgentConfig $own
        $own.UpdateTime | Should -Be '08:30'
        @($own.UpdateDays) | Should -Be @('Monday', 'Friday')
        @($own.RunningProcessMap['rustdesk']).Count | Should -Be 0
        @($own.RunningProcessMap['vlc']) | Should -Be @('vlc', 'vlc helper')
        $own.DefaultBrowser.ProgId | Should -Be 'FirefoxURL'
        # The shapes kept: a list of one, the sources nested, booleans
        @($own.RemoveAppx).Count | Should -Be 1
        @($own.RemoveAppx)[0] | Should -Be 'Microsoft.BingNews'
        @($own.ChocolateySources).Count | Should -Be 2
        $own.ChocolateySources[1].Url | Should -Be '\\files\choco'
        $own.ChocolateySources[0].Enabled | Should -BeFalse
        $own.Debloat.OneDrive | Should -BeFalse
        # Not read in provisioning before its folder is checked
        $live = @{ UpdateTime = '06:00' }
        Use-WmAgentConfig $live -LiveOnly
        $live.UpdateTime | Should -Be '06:00'
        $script:log | Should -Contain 'wmanager-agent''s copy has no state now: the settings of the state applied last are used.'
        # Before any state: the defaults, said so
        Remove-Item -LiteralPath $script:WmAgentSettingsFile
        Remove-Item -LiteralPath (Join-Path $script:WmManagedDir 'state.json')
        $own = @{ UpdateTime = '06:00' }
        Use-WmAgentConfig $own
        $own.Keys.Count | Should -Be 1
        $script:log | Should -Contain 'No state of the company yet: the defaults are used until one comes.'
    }

    It 'says a source''s password the computer hasn''t' {
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 0; Output = (New-View $script:stateFiles -Secrets @{}); Errors = '' } }
        $cfg = @{ Secrets = @{ NexusPassword = 'local-Pw' } }   # not the configuration's: the state's
        Use-WmAgentConfig $cfg
        $cfg.ChocolateySources[1].Password | Should -Be ''
        $cfg.ChocolateySources[1].PasswordMissing | Should -BeTrue
        $script:log | Should -Contain 'The package source nexus names the secret NexusPassword for its password, which isn''t here now (provisioning doesn''t run as SYSTEM, whose values they are; or the agent hasn''t it): the source is left as it is until a run that has it.'
        # Left as it is, not set with no password (Windows PowerShell 5.1 would drop the empty one, and choco refuse it)
        $script:chocoCalls = New-Object System.Collections.Generic.List[string]
        Mock Invoke-WmChoco { [void]$script:chocoCalls.Add(($Arguments -join ' ')) }
        Set-WmChocoSources -Config $cfg
        @($script:chocoCalls | Where-Object { $_ -like '*nexus*' }).Count | Should -Be 0
        @($script:chocoCalls | Where-Object { $_ -like 'source disable -n chocolatey*' }).Count | Should -Be 1
    }

    It 'asks for no secret when no package source names one, so a run that can''t unseal them says nothing of it' {
        $script:WmAgentView = $null; $script:WmAgentSecretsSaid = $false
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 0; Errors = ''
            Output = ((New-View $script:stateFiles -Secrets @{} -Problem 'unsealing the secrets: not SYSTEM') -replace '"password_secret":\s*"NexusPassword"', '"password_secret": ""') } }
        $cfg = @{}
        Use-WmAgentConfig $cfg
        $cfg.UpdateTime | Should -Be '08:30'
        $cfg.ChocolateySources[1].PasswordMissing | Should -BeFalse
        @($script:log | Where-Object { $_ -like 'wmanager-agent can''t give the secrets'' values*' }).Count | Should -Be 0
    }

    It 'gives the scripts the secrets of the state the agent applied, not the configuration''s' {
        $s = Get-WmSecrets @{ Secrets = @{ Wifi = 'local-Wifi'; Only = 'local' } }
        $s['Wifi'] | Should -Be 'wifi-Pw'
        $s['NexusPassword'] | Should -Be 'n3xus-Pw'
        $s.ContainsKey('Only') | Should -BeFalse
        $s.ContainsKey('Bad') | Should -BeFalse   # one line, as the configuration's had to be
        $file = Join-Path $TestDrive 'uses-wifi.ps1'
        [IO.File]::WriteAllText($file, "# wmanager-secrets: WIFI`r`nexit 0`r`n")
        $vars = @{}
        Add-WmScriptSecrets -Environment $vars -Secrets $s -File $file
        $vars['WMANAGER_SECRET_WIFI'] | Should -Be 'wifi-Pw'
        # Values it can't unseal (not run as SYSTEM): none, said once in the log (before it is open, on the screen too)
        $script:WmAgentView = $null; $script:WmAgentSecretsSaid = $false
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 0; Output = (New-View $script:stateFiles -Secrets @{} -Problem 'unsealing the secrets: not SYSTEM'); Errors = '' } }
        (Get-WmSecrets @{}).Count | Should -Be 0
        $script:WmLogFile = Join-Path $TestDrive 'run.log'
        try {
            $null = Get-WmSecrets @{}
            $null = Get-WmSecrets @{}
        } finally { $script:WmLogFile = $null }
        @($script:log | Where-Object { $_ -like 'wmanager-agent can''t give the secrets'' values*' }).Count | Should -Be 2
    }

    It 'leaves its lines for the agent to give the server, and sends nothing itself' {
        $script:WmLogDir = Join-Path $TestDrive 'logs'
        $script:WmJob = 'update'
        $saved = $script:WmLogBuffer
        try {
            $script:WmLogBuffer = New-Object System.Collections.Generic.List[object]
            $script:WmLogBuffer.Add([pscustomobject]@{ Time = [DateTime]::UtcNow; Level = 'info'; Task = ''; Line = 'hello' })
            Mock Invoke-RestMethod { throw 'sent' }
            Send-WmLokiLog -Config @{ LokiUrl = 'https://logs.example.com'; LokiUser = '1'; LokiToken = 'x' }
            Should -Invoke Invoke-RestMethod -Times 0 -Exactly
            $outbox = Join-Path $script:WmLogDir 'outbox'
            $files = @(Get-ChildItem -LiteralPath $outbox -Filter '*.json')
            $files.Count | Should -Be 1
            [IO.File]::ReadAllText($files[0].FullName) | Should -Match '"hello"'
            @(Get-ChildItem -LiteralPath $outbox -Filter '*.tmp').Count | Should -Be 0
            # What is older than 30 days goes, and what a run left half written a day ago
            (Get-Item -LiteralPath $files[0].FullName).LastWriteTime = (Get-Date).AddDays(-31)
            $half = Join-Path $outbox 'half.json.tmp'
            Set-Content -LiteralPath $half -Value '{'
            (Get-Item -LiteralPath $half).LastWriteTime = (Get-Date).AddDays(-2)
            $script:WmLogBuffer.Clear()
            Send-WmLokiLog -Config @{}
            @(Get-ChildItem -LiteralPath $outbox -File).Count | Should -Be 0
        } finally { $script:WmLogBuffer = $saved }
    }

    It 'reads nothing on a computer without the agent' {
        Mock Test-WmAgentMode { $false }
        $own = @{ UpdateTime = '06:00' }
        Use-WmAgentConfig $own
        $own.UpdateTime | Should -Be '06:00'
        Should -Invoke Invoke-WmAgentVerify -Times 0 -Exactly
    }

    It 'asks the agent again for the groups at startup, which waits for its state' {
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 1; Output = ''; Errors = 'no state applied' } }
        Get-WmVerifiedGroups -Config @{} | Should -BeNullOrEmpty
        Mock Invoke-WmAgentVerify { [pscustomobject]@{ ExitCode = 0; Output = (New-View $script:stateFiles); Errors = '' } }
        $v = Get-WmVerifiedGroups -Config @{}
        @($v.Groups) | Should -Be @('office')
        $v.Files.Count | Should -Be 4
        Get-WmScriptTimeout $v.Settings | Should -Be 7   # the time limit of the state just read, not of the failure before
    }
}

Describe 'Get-WmScriptMark' {
    BeforeAll {
        $script:WmStateDir = Join-Path $TestDrive 'state'
        $script:WmMarkKey = $null   # a key of another test's state folder
        Mock Set-WmExplicitAcl { }
        $file = Join-Path $TestDrive 'wifi.ps1'
    }
    It 'is the hash for a script without secrets; with them, the hash and a keyed hash their new value changes' {
        $item = [pscustomobject]@{ Hash = 'AB' * 32 }
        [IO.File]::WriteAllText($file, "Write-Output 1`r`n")
        Get-WmScriptMark -Item $item -File $file -Secrets @{ WifiPassword = 'one' } | Should -BeExactly $item.Hash
        [IO.File]::WriteAllText($file, "# wmanager-secrets: WifiPassword`r`nWrite-Output 1`r`n")
        $one = Get-WmScriptMark -Item $item -File $file -Secrets @{ wifipassword = 'one'; Other = 'x' }
        $one | Should -Match ('^' + $item.Hash + ':[0-9a-f]{32}$')
        $one | Should -Not -Match 'one'
        Get-WmScriptMark -Item $item -File $file -Secrets @{ WifiPassword = 'one'; Other = 'y' } | Should -BeExactly $one
        Get-WmScriptMark -Item $item -File $file -Secrets @{ WifiPassword = 'two' } | Should -Not -Be $one
        Get-WmScriptMark -Item $item -File $file -Secrets @{} | Should -BeExactly $item.Hash   # not given: done as it was (the loop)
        # The key is kept: the same mark from a new run
        $script:WmMarkKey = $null
        Get-WmScriptMark -Item $item -File $file -Secrets @{ WifiPassword = 'one' } | Should -BeExactly $one
        (Get-Item (Join-Path $script:WmStateDir 'script-mark.key')).Length | Should -Be 32
        Should -Invoke Set-WmExplicitAcl -Times 2 -Exactly   # its private folder, then the file, before it is moved in place
    }
}

Describe "Get-WmScriptMark: the group's files a script names" {
    BeforeAll {
        $script:WmStateDir = Join-Path $TestDrive 'state-files'
        $script:WmMarkKey = $null
        Mock Set-WmExplicitAcl { }
        $script:WmManagedDir = Join-Path $TestDrive 'managed-files'
        $group = Join-Path $script:WmManagedDir 'groups\office'
        New-Item -ItemType Directory -Force -Path (Join-Path $group 'scripts') | Out-Null
        $file = Join-Path $group 'scripts\50-ovpn.ps1'
        [IO.File]::WriteAllText($file, "`$ConfigFile = 'office.ovpn'`r`n")
        $item = [pscustomobject]@{ Hash = 'CD' * 32; Path = 'groups/office/scripts/50-ovpn.ps1' }
    }
    It 'runs a script again when a file of its group it names changes, not for another' {
        Get-WmScriptMark -Item $item -File $file -Secrets @{} | Should -BeExactly $item.Hash   # none there yet
        [IO.File]::WriteAllText((Join-Path $group 'office.ovpn'), "client`r`n")
        $one = Get-WmScriptMark -Item $item -File $file -Secrets @{}
        $one | Should -Match ('^' + $item.Hash + ':[0-9a-f]{32}$')
        [IO.File]::WriteAllText((Join-Path $group 'other.ovpn'), "client`r`n")
        Get-WmScriptMark -Item $item -File $file -Secrets @{} | Should -BeExactly $one
        [IO.File]::WriteAllText((Join-Path $group 'office.ovpn'), "client`r`nremote vpn2.example.com`r`n")
        Get-WmScriptMark -Item $item -File $file -Secrets @{} | Should -Not -Be $one
    }
}

Describe 'the network profiles wmanager made' {
    BeforeEach {
        $office = 'groups/office/scripts/wifi-office.ps1'
        $script:records = @(
            [pscustomobject]@{ Kind = 'wifi'; Name = 'Office'; Source = $office },
            [pscustomobject]@{ Kind = 'wifi'; Name = 'Old office'; Source = $office },
            [pscustomobject]@{ Kind = 'wifi'; Name = 'Guests'; Source = 'groups/gone/scripts/wifi-guests.ps1' },
            [pscustomobject]@{ Kind = 'wifi'; Name = 'Office'; Source = 'groups/pilot/scripts/wifi-office.ps1' })
        $script:removed = @()
        Mock Get-WmProfiles { $script:records }
        Mock Remove-WmProfile { if ($Name -eq 'Stuck') { throw 'WlanSvc not running' }; $script:removed += "$Kind|$Name" }
        Mock Unregister-WmProfile { $script:records = @($script:records | Where-Object { "$($_.Kind)|$($_.Name)|$($_.Source)" -ne "$Kind|$Name|$Source" }) }
        Mock Write-WmLog { }
    }
    It 'lets go of the records of scripts gone, a profile with its last one, and keeps one that fails' {
        $script:records += [pscustomobject]@{ Kind = 'wifi'; Name = 'Stuck'; Source = 'groups/gone/scripts/wifi-stuck.ps1' }
        Remove-WmStaleProfiles -Scripts @($office)
        # Office's pilot record went, its profile stays: the office group's script still has it
        $script:removed | Should -Be @('wifi|Guests')
        @($script:records | ForEach-Object { "$($_.Name)|$($_.Source)" }) | Should -Be @("Office|$office", "Old office|$office", 'Stuck|groups/gone/scripts/wifi-stuck.ps1')
        Should -Invoke Write-WmLog -ParameterFilter { $Key -eq 'profiles.remove_failed' } -Times 1 -Exactly
        Should -Invoke Write-WmLog -ParameterFilter { $Key -eq 'profiles.kept' -and $Arguments[1] -eq 'Office' } -Times 1 -Exactly
        Remove-WmStaleProfiles -Scripts @()
        $script:removed | Should -Be @('wifi|Guests', 'wifi|Office', 'wifi|Old office')
        @($script:records.Name) | Should -Be @('Stuck')
    }
    It "lets go of an item's own record of another name (its network renamed), the profile kept for another script" {
        $out = Sync-WmProfiles -Kind wifi -Source $office -Keep @('Guests')
        $script:removed | Should -Be @('wifi|Old office')
        @($out).Count | Should -Be 2
        @($script:records | ForEach-Object { "$($_.Name)|$($_.Source)" }) | Should -Be @('Guests|groups/gone/scripts/wifi-guests.ps1', 'Office|groups/pilot/scripts/wifi-office.ps1')
    }
    It "tells Wi-Fi networks apart by case (two SSIDs), the rest not" {
        $script:records = @([pscustomobject]@{ Kind = 'wifi'; Name = 'office'; Source = 'groups/home/scripts/wifi.ps1' },
                            [pscustomobject]@{ Kind = 'wifi'; Name = 'Office'; Source = $office })
        Remove-WmStaleProfiles -Scripts @('groups/home/scripts/wifi.ps1')
        $script:removed | Should -Be @('wifi|Office')   # not kept for "office": another network
        Test-WmSameProfileName -Kind vpn -A 'Office VPN' -B 'office vpn' | Should -BeTrue
        Test-WmSameProfileName -Kind wifi -A 'Office' -B 'office' | Should -BeFalse
        Get-WmProfileValueName -Kind wifi -Name 'Of|f' -Source 'groups/a/scripts/w.ps1' | Should -BeExactly 'wifi|4f667c66|groups/a/scripts/w.ps1'
        Get-WmProfileValueName -Kind wifi -Name 'office' -Source 's' | Should -Not -Be (Get-WmProfileValueName -Kind wifi -Name 'Office' -Source 's')
    }
}

Describe 'Set-WmProfile' {
    BeforeEach {
        $script:records = @()
        Mock Get-WmProfiles { $script:records }
        Mock Register-WmProfile { $script:records += [pscustomobject]@{ Kind = $Kind; Name = $Name; Source = $Source } }
        Mock Unregister-WmProfile { $script:records = @($script:records | Where-Object { -not ($_.Name -ceq $Name -and $_.Source -eq $Source) }) }
    }
    It 'records first, and keeps the record when making it fails over nothing there (or over its own)' {
        Mock Test-WmProfileThere { $false }
        { Set-WmProfile -Kind wifi -Name 'Office' -Source 'groups/a/scripts/w.ps1' -Make { throw 'netsh failed' } } | Should -Throw '*netsh failed*'
        @($script:records).Count | Should -Be 1
        Set-WmProfile -Kind wifi -Name 'Office' -Source 'groups/a/scripts/w.ps1' -Make { 'made' } | Should -Be 'made'
        @($script:records).Count | Should -Be 2   # (the mock adds; the registry would set the one value again)
    }
    It "lets go of its record when making it fails over a profile of that name it didn't make" {
        Mock Test-WmProfileThere { $true }
        { Set-WmProfile -Kind wifi -Name 'Office' -Source 'groups/a/scripts/w.ps1' -Make { throw 'netsh failed' } } | Should -Throw
        @($script:records).Count | Should -Be 0   # the cleanup won't remove the one made by hand
        Set-WmProfile -Kind wifi -Name 'Office' -Source 'groups/a/scripts/w.ps1' -Make { }   # replaced: wmanager's now
        @($script:records).Count | Should -Be 1
    }
}

Describe 'Remove-WmProfile (Wi-Fi)' {
    BeforeEach {
        $script:files = @([pscustomobject]@{ FullName = 'C:\x\{1}.xml' })
        Mock Get-WmWifiProfileFiles { $script:files }
        Mock Remove-Item { $script:files = @() }
        function Get-Service { param([string]$Name) [pscustomobject]@{ Status = 'Stopped' } }   # the service stopped (none on Linux)
    }
    It "removes Windows' own file of an interface off or unplugged, and says so when one stays" {
        Remove-WmProfile -Kind wifi -Name 'Office'
        Should -Invoke Remove-Item -Times 1 -Exactly
        Mock Remove-Item { }
        $script:files = @([pscustomobject]@{ FullName = 'C:\x\{2}.xml' })
        { Remove-WmProfile -Kind wifi -Name 'Office' } | Should -Throw '*still there*'
        $script:files = @()
        Remove-WmProfile -Kind wifi -Name 'None'   # none: nothing to do
    }
}
