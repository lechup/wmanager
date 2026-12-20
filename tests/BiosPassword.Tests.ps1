# Tests for each computer's own BIOS password on a computer (lib\BiosPassword.ps1, the library's bios-password item and
# its job bios-password-new; v1.4, part 33c-4). The makers' WMI and the agent are mocked: no Dell, Lenovo or HP is at
# hand (decided 2026-12-19: their real BIOSes are tried before the release). To run (Pester 5):
#   Invoke-Pester .\tests\BiosPassword.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\WakeOnLan.ps1')
    . (Join-Path $root 'lib\BiosPassword.ps1')
    # A password with its id, by a letter (the password told from its id in an output)
    function Get-TestPw { param([string]$Letter) 'pw-' + $Letter * 9 }
    function New-TestPassword {
        param([string]$Letter)
        [pscustomobject]@{ id = $Letter * 32; password = (Get-TestPw $Letter) }
    }
}

Describe 'Set-WmBiosAdminPassword' {
    BeforeEach {
        $script:calls = @()
        $script:answer = $null
        Mock Invoke-WmCim { $script:calls += , @{ Class = $Class; Method = $Method; Arguments = $Arguments }; $script:answer }
    }
    It 'changes a Dell''s Admin password, with the old one as its handle; none: no handle' {
        $script:answer = [pscustomobject]@{ Status = 0 }
        Set-WmBiosAdminPassword -Maker dell -Old 'oldpw' -New 'bcdefghjknpr' | Should -Be 'set'
        $a = $script:calls[0].Arguments
        $script:calls[0].Method | Should -Be 'SetnewPassword'
        $a.SecType | Should -Be 1
        $a.SecHndCount | Should -Be 5
        [Text.Encoding]::UTF8.GetString($a.SecHandle) | Should -Be 'oldpw'
        $a.NameId | Should -Be 'Admin'
        $a.OldPassword | Should -Be 'oldpw'
        $a.NewPassword | Should -Be 'bcdefghjknpr'
        Set-WmBiosAdminPassword -Maker dell -New 'bcdefghjknpr' | Should -Be 'set'
        $script:calls[1].Arguments.SecType | Should -Be 0
        $script:calls[1].Arguments.SecHndCount | Should -Be 0
    }
    It 'tells a Dell''s wrong old password from its other refusals, never saying a password' {
        $script:answer = [pscustomobject]@{ Status = 3 }
        Set-WmBiosAdminPassword -Maker dell -Old 'oldpw' -New 'bcdefghjknpr' | Should -Be 'refused'
        $script:answer = [pscustomobject]@{ Status = 2 }
        $e = { Set-WmBiosAdminPassword -Maker dell -Old 'oldpw' -New 'bcdefghjknpr' } | Should -Throw -PassThru
        $e.Exception.Message | Should -BeLike '*invalid parameter*'
        $e.Exception.Message | Should -Not -BeLike '*oldpw*'
        $e.Exception.Message | Should -Not -BeLike '*bcdefghjknpr*'
    }
    It 'changes a Lenovo''s supervisor password; refuses one its interface can''t carry before any try' {
        $script:answer = [pscustomobject]@{ return = 'Success' }
        Set-WmBiosAdminPassword -Maker lenovo -Old 'oldpw' -New 'bcdefghjknpr' | Should -Be 'set'
        $script:calls[0].Class | Should -Be 'Lenovo_SetBiosPassword'
        $script:calls[0].Arguments.parameter | Should -BeExactly 'pap,oldpw,bcdefghjknpr,ascii,us'
        $script:answer = [pscustomobject]@{ return = 'Access Denied' }
        Set-WmBiosAdminPassword -Maker lenovo -Old 'oldpw' -New 'bcdefghjknpr' | Should -Be 'refused'
        $script:answer = [pscustomobject]@{ return = 'System Busy' }
        { Set-WmBiosAdminPassword -Maker lenovo -Old 'oldpw' -New 'bcdefghjknpr' } | Should -Throw '*System Busy*'
        $n = $script:calls.Count
        { Set-WmBiosAdminPassword -Maker lenovo -Old 'a,b' -New 'bcdefghjknpr' } | Should -Throw '*without a comma*'
        $script:calls.Count | Should -Be $n
    }
    It 'changes an HP''s setup password, both in its UTF-16 form' {
        $script:answer = [pscustomobject]@{ Return = 0 }
        Set-WmBiosAdminPassword -Maker hp -Old 'oldpw' -New 'bcdefghjknpr' | Should -Be 'set'
        $a = $script:calls[0].Arguments
        $a.Name | Should -Be 'Setup Password'
        $a.Value | Should -BeExactly '<utf-16/>bcdefghjknpr'
        $a.Password | Should -BeExactly '<utf-16/>oldpw'
        Set-WmBiosAdminPassword -Maker hp -New 'bcdefghjknpr' | Should -Be 'set'
        $script:calls[1].Arguments.Password | Should -BeExactly '<utf-16/>'
        $script:answer = [pscustomobject]@{ Return = 6 }
        Set-WmBiosAdminPassword -Maker hp -Old 'oldpw' -New 'bcdefghjknpr' | Should -Be 'refused'
        $script:answer = [pscustomobject]@{ Return = 4 }
        { Set-WmBiosAdminPassword -Maker hp -Old 'oldpw' -New 'bcdefghjknpr' } | Should -Throw '*failed (4)*'
    }
}

Describe 'Test-WmBiosInterface' {
    It 'finds the maker''s password interface; none for an older BIOS or another maker' {
        Mock Get-WmCim { [pscustomobject]@{ NameId = 'Admin' } }
        Test-WmBiosInterface -Maker dell | Should -BeTrue
        Should -Invoke Get-WmCim -Times 1 -Exactly -ParameterFilter { $Class -eq 'PasswordObject' }
        Test-WmBiosInterface -Maker hp | Should -BeTrue
        Should -Invoke Get-WmCim -Times 1 -Exactly -ParameterFilter { $Class -eq 'HP_BIOSPassword' -and $Filter -eq "Name='Setup Password'" }
        Test-WmBiosInterface -Maker other | Should -BeFalse
        Mock Get-WmCim { }
        Test-WmBiosInterface -Maker lenovo | Should -BeFalse
    }
}

Describe 'Read-WmBiosTries and Write-WmBiosTries' {
    It 'keeps a pending one''s tries in its boot; a new pending one, or a restart, starts them again' {
        $path = Join-Path $TestDrive 'tries.json'
        $t = Read-WmBiosTries -Pending 'p1' -Boot 'b1' -Path $path
        @($t.refused).Count | Should -Be 0
        $t.trying | Should -Be ''
        $t.refused = @('current:c1')
        $t.trying = 'secret'
        Write-WmBiosTries -Tries $t -Path $path
        $t = Read-WmBiosTries -Pending 'p1' -Boot 'b1' -Path $path
        @($t.refused) | Should -Be @('current:c1')
        $t.trying | Should -Be 'secret'
        $t = Read-WmBiosTries -Pending 'p1' -Boot 'b2' -Path $path
        @($t.refused).Count | Should -Be 0
        $t.trying | Should -Be 'secret'   # (the BIOS may have the new one still)
        $t = Read-WmBiosTries -Pending 'p2' -Boot 'b1' -Path $path
        $t.trying | Should -Be ''
        [IO.File]::WriteAllText($path, 'not json')
        (Read-WmBiosTries -Pending 'p1' -Boot 'b1' -Path $path).trying | Should -Be ''
    }
}

Describe 'Invoke-WmBiosPasswordItem' {
    BeforeAll {
        # The agent as the command answers: what it holds, a new one made when it would, taken, problems said
        function Invoke-TestAgent {
            param([string[]]$Arguments)
            $script:agentCalls += , ($Arguments -join ' ')
            $a = $script:agent
            $json = { [pscustomobject]@{ current = $a.Current; pending = $a.Pending; earlier = @($a.Earlier) } }
            switch ($Arguments[0]) {
                'problem' { $a.Problem = $Arguments[1]; return [pscustomobject]@{ ExitCode = 0; Json = $null; Errors = '' } }
                'taken' {
                    if ($a.TakenCode -ne 0) { return [pscustomobject]@{ ExitCode = $a.TakenCode; Json = $null; Errors = 'busy' } }
                    $a.Current, $a.Pending, $a.Earlier = $a.Pending, $null, @()
                    return [pscustomobject]@{ ExitCode = 0; Json = $null; Errors = '' }
                }
            }
            if (-not $a.Pending -and (-not $a.Current -or $Arguments[0] -eq 'new' -or @($a.Earlier).Count)) { $a.Pending = $a.Next }
            if (-not $a.Held) { return [pscustomobject]@{ ExitCode = 75; Json = $null; Errors = 'not held' } }
            [pscustomobject]@{ ExitCode = 0; Json = (& $json); Errors = '' }
        }
        # Its lines and exit code
        function Invoke-TestItem {
            param([hashtable]$With = @{})
            $a = @{ Maker = 'dell' }
            foreach ($k in $With.Keys) { $a[$k] = $With[$k] }
            $out = @(Invoke-WmBiosPasswordItem @a)
            [pscustomobject]@{ Code = [int]$out[-1]; Out = (@($out | Select-Object -SkipLast 1) -join "`n") }
        }
        # The BIOS: its password ('' none), which a change needs; a change's answer lost once when told
        function Set-TestBios {
            param([string]$Old, [string]$New)
            $script:sets += , $Old
            if ($Old -ne $script:bios.Password) { return 'refused' }
            $script:bios.Password = $New
            if ($script:bios.Lose) { $script:bios.Lose = $false; throw 'the BIOS gave no answer' }
            'set'
        }
    }
    BeforeEach {
        $script:WmBiosTriesFile = Join-Path $TestDrive 'tries.json'
        Remove-Item -LiteralPath $script:WmBiosTriesFile -ErrorAction SilentlyContinue
        $script:agentCalls = @()
        $script:sets = @()
        $script:agent = @{ Current = $null; Pending = $null; Earlier = @(); Held = $true; TakenCode = 0; Problem = $null
                           Next = (New-TestPassword 'n') }
        $script:bios = @{ Password = ''; Lose = $false }
        Mock Invoke-WmAgentBiosPassword { Invoke-TestAgent -Arguments $Arguments }
        Mock Test-WmBiosInterface { $true }
        Mock Test-WmBiosPassword { [bool]$script:bios.Password }
        Mock Set-WmBiosAdminPassword { Set-TestBios -Old $Old -New $New }
        Mock Get-WmBiosBoot { 'b1' }
    }

    It 'leaves another maker''s BIOS, or one without its interface, saying why' {
        $r = Invoke-TestItem -With @{ Maker = '' }
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'set by hand'
        $script:agent.Problem | Should -Be 'maker'
        ($script:agentCalls -join '|') | Should -Be 'problem maker'
        Mock Test-WmBiosInterface { $false }
        (Invoke-TestItem).Code | Should -Be 0
    }
    It 'sets the first one on a Dell or HP without a password, then tells the agent the BIOS took it' {
        $r = Invoke-TestItem
        $r.Code | Should -Be 0
        $r.Out | Should -Match "took the computer's own password n{32}; the server holds it"
        @($script:sets).Count | Should -Be 1
        $script:sets[0] | Should -Be ''
        $script:bios.Password | Should -Be (Get-TestPw 'n')
        $script:agent.Current.id | Should -Be ('n' * 32)
        Test-Path -LiteralPath $script:WmBiosTriesFile | Should -BeFalse
        $r.Out | Should -Not -Match 'pw-'
    }
    It 'sets nothing while the server doesn''t hold the new one (75)' {
        $script:agent.Held = $false
        $r = Invoke-TestItem
        $r.Code | Should -Be 75
        $r.Out | Should -Match 'doesn''t hold'
        $script:sets.Count | Should -Be 0
    }
    It 'leaves a BIOS that has the computer''s own, clearing a problem said before' {
        $script:agent.Current = New-TestPassword 'c'
        $script:bios.Password = Get-TestPw 'c'
        $r = Invoke-TestItem
        $r.Code | Should -Be 0
        $r.Out | Should -Match "wmanager holds the computer's own \(c{32}\)"
        $script:sets.Count | Should -Be 0
        $script:agent.Problem | Should -Be 'none'
    }
    It 'sets a new one on a BIOS that lost its password (cleared at the computer)' {
        $script:agent.Current = New-TestPassword 'c'
        $r = Invoke-TestItem
        $r.Code | Should -Be 0
        $script:agentCalls | Should -Contain 'new'
        @($script:sets).Count | Should -Be 1
        $script:sets[0] | Should -Be ''
        $script:agent.Current.id | Should -Be ('n' * 32)
    }
    It 'waits for a Lenovo''s first password by hand with the company''s secret named (75); without, says what to do (1)' {
        $r = Invoke-TestItem -With @{ Maker = 'lenovo'; SecretName = 'BiosPw'; Secret = 'Company1' }
        $r.Code | Should -Be 75
        $r.Out | Should -Match 'by hand in the BIOS''s setup'
        $script:agent.Problem | Should -Be 'lenovo-first'
        $script:sets.Count | Should -Be 0
        $r = Invoke-TestItem -With @{ Maker = 'lenovo' }
        $r.Code | Should -Be 1
        $r.Out | Should -Match 'name its secret in BiosPasswordSecret'
        # Set by hand: changed to the computer's own
        $script:bios.Password = 'Company1'
        $r = Invoke-TestItem -With @{ Maker = 'lenovo'; SecretName = 'BiosPw'; Secret = 'Company1' }
        $r.Code | Should -Be 0
        ($script:sets -join '|') | Should -Be 'Company1'
    }
    It 'changes the current one to a new one (the job: fresh)' {
        $script:agent.Current = New-TestPassword 'c'
        $script:bios.Password = Get-TestPw 'c'
        $r = Invoke-TestItem -With @{ Fresh = $true }
        $r.Code | Should -Be 0
        $script:agentCalls[0] | Should -Be 'new'
        ($script:sets -join '|') | Should -Be (Get-TestPw 'c')
        $script:bios.Password | Should -Be (Get-TestPw 'n')
    }
    It 'tries one password a run, in turn: the current one, the earlier ones, the company''s' {
        $script:agent.Current = New-TestPassword 'c'
        $script:agent.Earlier = @(New-TestPassword 'e')
        $script:bios.Password = 'Company1'
        $with = @{ SecretName = 'BiosPw'; Secret = 'Company1' }
        $r = Invoke-TestItem -With $with
        $r.Code | Should -Be 75
        $r.Out | Should -Match 'refused the current one \(c{32}\)'
        ($script:sets -join '|') | Should -Be (Get-TestPw 'c')
        $r = Invoke-TestItem -With $with
        $r.Code | Should -Be 75
        ($script:sets -join '|') | Should -Be ((Get-TestPw 'c') + '|' + (Get-TestPw 'e'))
        $r = Invoke-TestItem -With $with
        $r.Code | Should -Be 0
        ($script:sets -join '|') | Should -Be ((Get-TestPw 'c') + '|' + (Get-TestPw 'e') + '|Company1')
        $script:bios.Password | Should -Be (Get-TestPw 'n')
    }
    It 'fails once every one was refused in this boot (refused); a restart tries them again' {
        $script:agent.Current = New-TestPassword 'c'
        $script:agent.Pending = New-TestPassword 'n'
        $script:bios.Password = 'by hand'
        (Invoke-TestItem).Code | Should -Be 75   # the current one
        (Invoke-TestItem).Code | Should -Be 75   # the new one (set, its taking lost?)
        $r = Invoke-TestItem
        $r.Code | Should -Be 1
        $r.Out | Should -Match 'refused every password'
        $script:agent.Problem | Should -Be 'refused'
        $script:sets.Count | Should -Be 2
        Mock Get-WmBiosBoot { 'b2' }
        (Invoke-TestItem).Code | Should -Be 75
        $script:sets.Count | Should -Be 3
    }
    It 'tries none on a BIOS with a password wmanager doesn''t hold and no company''s (unknown)' {
        $script:bios.Password = 'by hand'
        $r = Invoke-TestItem
        $r.Code | Should -Be 1
        $r.Out | Should -Match 'doesn''t hold: name the company''s'
        $script:agent.Problem | Should -Be 'unknown'
        $script:sets.Count | Should -Be 0
    }
    It 'tries the new one first after a try whose answer was lost' {
        $script:agent.Current = New-TestPassword 'c'
        $script:agent.Pending = New-TestPassword 'n'
        $script:bios.Password = Get-TestPw 'c'
        $script:bios.Lose = $true
        { Invoke-TestItem } | Should -Throw '*no answer*'
        $script:bios.Password | Should -Be (Get-TestPw 'n')
        $r = Invoke-TestItem
        $r.Code | Should -Be 0
        ($script:sets -join '|') | Should -Be ((Get-TestPw 'c') + '|' + (Get-TestPw 'n'))
        $script:agent.Current.id | Should -Be ('n' * 32)
    }
    It 'tells the agent at the next run, without a try, when it wasn''t told the BIOS took it' {
        $script:agent.TakenCode = 75
        $r = Invoke-TestItem
        $r.Code | Should -Be 75
        $r.Out | Should -Match 'the agent wasn''t told'
        $script:agent.TakenCode = 0
        $r = Invoke-TestItem
        $r.Code | Should -Be 0
        $script:sets.Count | Should -Be 1
        $script:agent.Current.id | Should -Be ('n' * 32)
    }
}

Describe 'Get-WmBiosOwnPassword' {
    BeforeAll {
        $script:WmBiosAgentExe = Join-Path $TestDrive 'wmanager-agent.exe'
        Set-Content -LiteralPath $script:WmBiosAgentExe -Value ''
    }
    It 'gives the current one; a pending or earlier one, or the agent busy, is a change under way' {
        $script:held = [pscustomobject]@{ ExitCode = 0; Errors = ''
                                          Json = [pscustomobject]@{ current = [pscustomobject]@{ id = 'c' * 32; password = Get-TestPw 'c' } } }
        Mock Invoke-WmAgentBiosPassword { $script:held }
        $own = Get-WmBiosOwnPassword
        $own.Password | Should -Be (Get-TestPw 'c')
        $own.Changing | Should -BeFalse
        Should -Invoke Invoke-WmAgentBiosPassword -Times 1 -Exactly -ParameterFilter { ($Arguments -join ' ') -eq 'held' }
        $script:held.Json | Add-Member -NotePropertyName pending -NotePropertyValue ([pscustomobject]@{ id = 'p' * 32; password = '' })
        (Get-WmBiosOwnPassword).Changing | Should -BeTrue
        $script:held = [pscustomobject]@{ ExitCode = 0; Errors = ''; Json = [pscustomobject]@{ earlier = @([pscustomobject]@{ id = 'e' * 32 }) } }
        (Get-WmBiosOwnPassword).Changing | Should -BeTrue
        $script:held = [pscustomobject]@{ ExitCode = 0; Errors = ''; Json = [pscustomobject]@{} }
        $own = Get-WmBiosOwnPassword
        $own.Password | Should -Be ''
        $own.Changing | Should -BeFalse
        $script:held = [pscustomobject]@{ ExitCode = 75; Errors = 'busy'; Json = $null }
        (Get-WmBiosOwnPassword).Changing | Should -BeTrue
        $script:held = [pscustomobject]@{ ExitCode = 1; Errors = 'unreadable'; Json = $null }
        { Get-WmBiosOwnPassword } | Should -Throw '*unreadable*'
    }
}

Describe 'The item bios-password and the job bios-password-new' {
    BeforeAll {
        # Run as the agent runs them, in a process of their own, with a stub of the library (what they ask of it said
        # on the output) in a ProgramData of the test's own
        $script:data = Join-Path $TestDrive 'data'
        New-Item -ItemType Directory -Force -Path (Join-Path $script:data 'wmanager\lib') | Out-Null
        [IO.File]::WriteAllText((Join-Path $script:data 'wmanager\lib\WakeOnLan.ps1'), '', [Text.UTF8Encoding]::new($true))
        $stub = @'
function Invoke-WmBiosPasswordItem { param([string]$SecretName, [string]$Secret, [switch]$Fresh)
    "item: secret $SecretName of $($Secret.Length) characters, fresh $([bool]$Fresh)"; [int]$env:STUB_CODE }
'@
        $script:stubPath = Join-Path $script:data 'wmanager\lib\BiosPassword.ps1'
        [IO.File]::WriteAllText($script:stubPath, $stub, [Text.UTF8Encoding]::new($true))
        function Invoke-WmScript {
            param([string]$Item, [hashtable]$Replace = @{}, [hashtable]$Env = @{})
            $text = [IO.File]::ReadAllText((Join-Path $root "library\$Item"))
            foreach ($k in $Replace.Keys) {
                if (-not $text.Contains($k)) { throw "the item has no $k" }
                $text = $text.Replace($k, $Replace[$k])
            }
            $path = Join-Path $TestDrive (Split-Path $Item -Leaf)
            [IO.File]::WriteAllText($path, $text, [Text.UTF8Encoding]::new($true))
            $vars = @{ ProgramData = $script:data; WMANAGER_SCRIPT = 'groups/office/scripts/bios-password.ps1'; STUB_CODE = '0'
                       WMANAGER_SECRET_BIOSPW = '' }
            foreach ($k in $Env.Keys) { $vars[$k] = $Env[$k] }
            $saved = @{}
            foreach ($k in $vars.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $vars[$k]) }
            try {
                $ErrorActionPreference = 'Continue'
                $out = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $path 2>&1 | ForEach-Object { [string]$_ })
                [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($out -join "`n") }
            } finally {
                foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
            }
        }
    }
    It 'runs the item as a group script, with the company''s secret when named; its exit code its own' {
        $r = Invoke-WmScript -Item 'scripts\bios-password.ps1'
        $r.Code | Should -Be 0
        $r.Out | Should -BeExactly 'item: secret  of 0 characters, fresh False'
        $named = @{ "`$BiosPasswordSecret = ''" = "`$BiosPasswordSecret = 'BiosPw'" }
        $r = Invoke-WmScript -Item 'scripts\bios-password.ps1' -Replace $named -Env @{ WMANAGER_SECRET_BIOSPW = 'Sésame-1'; STUB_CODE = '75' }
        $r.Code | Should -Be 75
        $r.Out | Should -BeExactly 'item: secret BiosPw of 8 characters, fresh False'
        $r = Invoke-WmScript -Item 'scripts\bios-password.ps1' -Replace $named
        $r.Code | Should -Not -Be 0
        $r.Out | Should -Match 'the secret BiosPw isn''t given to this script'
        $r = Invoke-WmScript -Item 'scripts\bios-password.ps1' -Env @{ WMANAGER_SCRIPT = 'groups/office/jobs/daily/bios-password.ps1' }
        $r.Code | Should -Not -Be 0
        $r.Out | Should -Match 'runs as a group script'
    }
    It 'runs the job for a new one; its exit code its own' {
        $r = Invoke-WmScript -Item 'once\bios-password-new.ps1' -Env @{ STUB_CODE = '1' }
        $r.Code | Should -Be 1
        $r.Out | Should -BeExactly 'item: secret  of 0 characters, fresh True'
    }
    It 'waits for a payload that has the library''s part (75; the job: 3)' {
        Rename-Item -LiteralPath $script:stubPath -NewName 'BiosPassword.ps1.off'
        try {
            $r = Invoke-WmScript -Item 'scripts\bios-password.ps1'
            $r.Code | Should -Be 75
            $r.Out | Should -Match 'too old'
            $r = Invoke-WmScript -Item 'once\bios-password-new.ps1'
            $r.Code | Should -Be 3
        } finally {
            Rename-Item -LiteralPath "$script:stubPath.off" -NewName 'BiosPassword.ps1'
        }
    }
}
