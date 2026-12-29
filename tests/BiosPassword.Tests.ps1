# Tests for each computer's own BIOS password on a computer (lib\BiosPassword.ps1, the library's hourly job
# bios-password and its single job bios-password-new; v1.4, part 33c-4). The makers' WMI and the agent are mocked: no Dell, Lenovo or HP is at
# hand (decided 2026-12-19: their real BIOSes are tried before the release). To run (Pester 5):
#   Invoke-Pester .\tests\BiosPassword.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\WakeOnLan.ps1')
    . (Join-Path $root 'lib\BiosPassword.ps1')
    # The agent's folder as the agent makes it (the administrators', SYSTEM's and theirs only): the items' lock is a
    # file in it
    $script:WmStateDir = Join-Path $TestDrive 'state'
    New-Item -ItemType Directory -Force -Path $script:WmStateDir | Out-Null
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    [IO.Directory]::CreateDirectory((Join-Path $script:WmStateDir 'agent'), $acl) | Out-Null
    # A password with its id, by a letter (the password told from its id in an output)
    function Get-TestPw { param([string]$Letter) 'pw-' + $Letter * 9 }
    function New-TestPassword {
        param([string]$Letter)
        [pscustomobject]@{ id = $Letter * 32; password = (Get-TestPw $Letter) }
    }
}

Describe 'Read-WmBiosState' {
    BeforeEach { $file = Join-Path $TestDrive ('bios-state-' + [guid]::NewGuid().ToString('N') + '.json') }

    It 'reads back the times it wrote as the same text, so the same start keeps its wrong tries' {
        $s = Read-WmBiosState -Path $file
        $s.boot = '2026-12-29T07:15:02.1234567Z'
        $s.told = '2026-12-29T08:00:00.0000000Z'
        $s.wrong = 2
        Write-WmBiosState -State $s -Path $file
        $r = Read-WmBiosState -Path $file
        $r.boot | Should -BeExactly '2026-12-29T07:15:02.1234567Z'
        $r.told | Should -BeExactly '2026-12-29T08:00:00.0000000Z'
        $r.wrong | Should -Be 2
    }

    It 'gives a time that came back as a DateTime (PowerShell 7''s ConvertFrom-Json) its text again' {
        Set-Content -LiteralPath $file -Value '{}'
        $script:boot = [datetime]::new(2026, 12, 29, 7, 15, 2, [DateTimeKind]::Utc).AddTicks(1234567)
        Mock ConvertFrom-Json {
            [pscustomobject]@{ pending = 'p1'; boot = $script:boot; wrong = 2; refused = @(); trying = ''; set = $false
                               rest = $script:boot; problem = ''; told = $script:boot.AddHours(1).ToLocalTime(); said = 'x'
                               removed = ''; settingboot = $script:boot; settingmaybe = '' }
        }
        $r = Read-WmBiosState -Path $file
        $r.boot | Should -BeExactly '2026-12-29T07:15:02.1234567Z'
        $r.told | Should -BeExactly '2026-12-29T08:15:02.1234567Z'
        $r.rest | Should -BeExactly $r.boot
        $r.settingboot | Should -BeExactly $r.boot
        $r.pending | Should -BeExactly 'p1'
        $r.said | Should -BeExactly 'x'
        $r.wrong | Should -Be 2
        # As the items compare it with this start's (Get-WmBiosBoot's text): the same start
        $r.boot -ne $script:boot.ToString('o') | Should -BeFalse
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
        $r = Set-WmBiosAdminPassword -Maker dell -Old 'oldpw' -New 'bcdefghjknpr'
        $r | Should -BeLike 'other: invalid parameter*'
        $r | Should -Not -BeLike '*oldpw*'
        $r | Should -Not -BeLike '*bcdefghjknpr*'
        $script:answer = [pscustomobject]@{ }
        { Set-WmBiosAdminPassword -Maker dell -Old 'oldpw' -New 'bcdefghjknpr' } | Should -Throw '*no answer*'
    }
    It 'changes a Lenovo''s supervisor password; refuses one its interface can''t carry before any try' {
        $script:answer = [pscustomobject]@{ return = 'Success' }
        Set-WmBiosAdminPassword -Maker lenovo -Old 'oldpw' -New 'bcdefghjknpr' | Should -Be 'set'
        $script:calls[0].Class | Should -Be 'Lenovo_SetBiosPassword'
        $script:calls[0].Arguments.parameter | Should -BeExactly 'pap,oldpw,bcdefghjknpr,ascii,us'
        $script:answer = [pscustomobject]@{ return = 'Access Denied' }
        Set-WmBiosAdminPassword -Maker lenovo -Old 'oldpw' -New 'bcdefghjknpr' | Should -Be 'refused'
        $script:answer = [pscustomobject]@{ return = 'System Busy' }
        Set-WmBiosAdminPassword -Maker lenovo -Old 'oldpw' -New 'bcdefghjknpr' | Should -Be 'other: System Busy'
        $script:answer = $null
        { Set-WmBiosAdminPassword -Maker lenovo -Old 'oldpw' -New 'bcdefghjknpr' } | Should -Throw '*no answer*'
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
        Set-WmBiosAdminPassword -Maker hp -Old 'oldpw' -New 'bcdefghjknpr' | Should -Be 'other: failed (4)'
    }
}

Describe 'Set-WmBiosAdminPassword removing one' {
    BeforeEach {
        $script:calls = @()
        $script:answer = $null
        Mock Invoke-WmCim { $script:calls += , @{ Class = $Class; Method = $Method; Arguments = $Arguments }; $script:answer }
    }
    It 'removes a Dell''s or an HP''s password for a BIOS update (-Remove only); never a Lenovo''s' {
        $script:answer = [pscustomobject]@{ Status = 0 }
        Set-WmBiosAdminPassword -Maker dell -Old 'oldpw' -Remove | Should -Be 'set'
        $script:calls[0].Arguments.NewPassword | Should -BeExactly ''
        $script:calls[0].Arguments.SecType | Should -Be 1
        $script:answer = [pscustomobject]@{ Return = 0 }
        Set-WmBiosAdminPassword -Maker hp -Old 'oldpw' -Remove | Should -Be 'set'
        $script:calls[1].Arguments.Value | Should -BeExactly '<utf-16/>'
        $n = $script:calls.Count
        { Set-WmBiosAdminPassword -Maker lenovo -Old 'oldpw' -Remove } | Should -Throw "*isn't removed*"
        { Set-WmBiosAdminPassword -Maker dell -Old 'oldpw' -New '' } | Should -Throw '*-Remove alone*'   # (an empty one by mistake)
        { Set-WmBiosAdminPassword -Maker dell -Old 'oldpw' } | Should -Throw '*-Remove alone*'
        { Set-WmBiosAdminPassword -Maker dell -Old 'oldpw' -New 'bcdefghjknpr' -Remove } | Should -Throw '*-Remove alone*'
        $script:calls.Count | Should -Be $n
    }
}

Describe 'Set-WmBiosFlashWaits and Test-WmBiosFlashWaits' {
    BeforeAll {
        $script:WmBiosFlashHive = [Microsoft.Win32.RegistryHive]::CurrentUser
        $script:testParent = 'Software\wmanager-test-' + [guid]::NewGuid().ToString('n')
        $script:WmBiosFlashKey = "$script:testParent\BiosFlashWaits"
    }
    AfterAll {
        [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($script:testParent, $false)
    }
    It 'makes a volatile key (gone at the restart) and removes it' {
        Test-WmBiosFlashWaits | Should -BeFalse
        Set-WmBiosFlashWaits -On
        Test-WmBiosFlashWaits | Should -BeTrue
        Set-WmBiosFlashWaits -On   # (made again: no error)
        # Volatile: a key under it can't be made other than volatile
        $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($script:WmBiosFlashKey, $true)
        { $k.CreateSubKey('x', [Microsoft.Win32.RegistryKeyPermissionCheck]::Default, [Microsoft.Win32.RegistryOptions]::None) } |
            Should -Throw
        $k.Close()
        Set-WmBiosFlashWaits
        Test-WmBiosFlashWaits | Should -BeFalse
        Set-WmBiosFlashWaits   # (none: no error)
        # One there that isn't volatile (it would outlast the restart): made again, volatile
        [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($script:WmBiosFlashKey).Close()
        Set-WmBiosFlashWaits -On
        $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($script:WmBiosFlashKey, $true)
        { $k.CreateSubKey('x', [Microsoft.Win32.RegistryKeyPermissionCheck]::Default, [Microsoft.Win32.RegistryOptions]::None) } |
            Should -Throw
        $k.Close()
        Set-WmBiosFlashWaits
    }
}

Describe 'A password removed for a BIOS update' {
    BeforeEach {
        $script:WmBiosStateFile = Join-Path $TestDrive 'state.json'
        Remove-Item -LiteralPath $script:WmBiosStateFile -ErrorAction SilentlyContinue
        $script:bios = @{ Password = 'pw-ccccccccc'; Answer = 'set' }
        $script:waits = $false
        Mock Test-WmBiosInterface { $true }
        Mock Test-WmBiosPassword { [bool]$script:bios.Password }
        Mock Get-WmBiosOwnPassword { [pscustomobject]@{ Password = 'pw-ccccccccc'; Changing = $false } }
        Mock Set-WmBiosAdminPassword {
            if ($script:bios.Answer -eq 'throw') { throw 'the BIOS gave no answer' }
            if ($script:bios.Answer -ne 'set') { return $script:bios.Answer }
            if ($Old -ne $script:bios.Password) { return 'refused' }
            $script:bios.Password = if ($Remove) { '' } else { $New }
            'set'
        }
        Mock Set-WmBiosFlashWaits { $script:waits = [bool]$On }
        Mock Test-WmBiosFlashWaits { $script:waits }
        Mock Get-WmBiosBoot { 'b1' }
        $script:told = @()
        Mock Set-WmBiosPasswordProblem { $script:told += , $Problem; $State.problem = $Problem }
    }
    It 'removes a Dell''s or an HP''s the agent holds, keeping when, the flash''s key made' {
        foreach ($m in 'dell', 'hp') {
            $script:bios.Password = 'pw-ccccccccc'
            $r = Remove-WmBiosPasswordForFlash -Maker $m
            $r.Code | Should -Be 0
            $r.Removed | Should -BeTrue
            $r.Password | Should -Be 'pw-ccccccccc'
            $script:bios.Password | Should -Be ''
            (Read-WmBiosState).removed | Should -Not -BeNullOrEmpty
            $script:waits | Should -BeTrue
        }
        $script:told | Should -Be @('removed', 'removed')   # (the panel says the BIOS is without one)
        (Read-WmBiosState).problem | Should -Be 'removed'
    }
    It 'removes it though the server isn''t told (the item tells it), its state kept' {
        Mock Set-WmBiosPasswordProblem { throw 'wmanager-agent bios-password problem: not started' }
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $r.Code | Should -Be 0
        $r.Removed | Should -BeTrue
        $r.Password | Should -Be 'pw-ccccccccc'
        $script:bios.Password | Should -Be ''
        $s = Read-WmBiosState
        $s.removed | Should -Not -BeNullOrEmpty
        [int]$s.wrong | Should -Be 0
        $script:waits | Should -BeTrue
    }
    It 'returns its outcome alone though the tell says the server wasn''t told' {
        Mock Set-WmBiosPasswordProblem { "The server wasn't told why (wmanager-agent bios-password problem: 75); the next run tells it."; $State.told = '' }
        $r = @(Remove-WmBiosPasswordForFlash -Maker dell)
        $r.Count | Should -Be 1
        $r[0].Removed | Should -BeTrue
    }
    It 'removes nothing on a Lenovo, another maker, a BIOS without a password or its interface' {
        foreach ($m in 'lenovo', 'acme') { (Remove-WmBiosPasswordForFlash -Maker $m).Removed | Should -BeFalse }
        $script:bios.Password = ''
        (Remove-WmBiosPasswordForFlash -Maker dell).Removed | Should -BeFalse
        $script:bios.Password = 'pw-ccccccccc'
        Mock Test-WmBiosInterface { $false }
        (Remove-WmBiosPasswordForFlash -Maker hp).Code | Should -Be 0
        Should -Invoke Set-WmBiosAdminPassword -Times 0 -Exactly
        (Read-WmBiosState).removed | Should -Be ''
        $script:waits | Should -BeFalse
    }
    It 'puts it off to the next window (10): a change under way, the agent or the BIOS not answering, its tries used' {
        Mock Get-WmBiosOwnPassword { [pscustomobject]@{ Password = 'pw-ccccccccc'; Changing = $true } }
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'under way'
        Mock Get-WmBiosOwnPassword { throw 'wmanager-agent bios-password held: 1 busy' }
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'held: 1 busy'
        Should -Invoke Set-WmBiosAdminPassword -Times 0 -Exactly
        Mock Get-WmBiosOwnPassword { [pscustomobject]@{ Password = 'pw-ccccccccc'; Changing = $false } }
        $script:bios.Answer = 'throw'   # (its answer lost, the BIOS read again: still with it)
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $r.Code | Should -Be 10
        $r.Line | Should -Be 'the BIOS password not removed: the BIOS gave no answer'
        (Read-WmBiosState).removed | Should -Be ''
        $script:waits | Should -BeFalse
        $script:reads = 0
        Mock Test-WmBiosPassword { $script:reads++; if ($script:reads -gt 1) { throw 'WMI gone' } $true }   # (read again: not known)
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'no answer \(if it was, the job bios-password sets a new one\)'
        $r.Line | Should -Not -Match 'pw-'
        $r.Removed | Should -BeFalse
        (Read-WmBiosState).removed | Should -Not -BeNullOrEmpty   # (maybe removed: a new one set by the job at once)
        $script:waits | Should -BeFalse
        Mock Test-WmBiosPassword { [bool]$script:bios.Password }
        Mock Test-WmBiosInterface { throw 'the namespace is busy' }   # (any error: the next window)
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $r.Code | Should -Be 10
        $r.Line | Should -Be 'the BIOS password not removed: the namespace is busy'
        Mock Test-WmBiosInterface { $true }
        $s = Read-WmBiosState
        $s.removed, $s.boot, $s.wrong = '', 'b1', 2
        Write-WmBiosState -State $s
        $script:bios.Answer = 'set'
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'refused 2 tries'
        Mock Get-WmBiosBoot { 'b2' }   # (a restart: tried again)
        (Remove-WmBiosPasswordForFlash -Maker dell).Code | Should -Be 0
    }
    It 'goes on with the flash when an answer was lost but the BIOS has none now' {
        Mock Set-WmBiosAdminPassword { $script:bios.Password = ''; throw 'the BIOS gave no answer' }
        $r = Remove-WmBiosPasswordForFlash -Maker hp
        $r.Code | Should -Be 0
        $r.Removed | Should -BeTrue
        $r.Password | Should -Be 'pw-ccccccccc'
        $script:waits | Should -BeTrue
        (Read-WmBiosState).removed | Should -Not -BeNullOrEmpty
        (Read-WmBiosState).wrong | Should -Be 0
        # Its interface not seen when read again: not known (never taken for none)
        $script:bios.Password = 'pw-ccccccccc'
        $script:reads = 0
        Mock Test-WmBiosInterface { $script:reads++; $script:reads -lt 2 }
        $r = Remove-WmBiosPasswordForFlash -Maker hp
        $r.Code | Should -Be 10
        $r.Removed | Should -BeFalse
        $r.Line | Should -Match 'if it was'
        (Read-WmBiosState).wrong | Should -Be 1   # (a try whose answer is lost a wrong one, as the item counts them)
        $script:waits | Should -BeFalse
    }
    It 'removes nothing after an error once the flash''s key is made: the key removed, 10' {
        Mock Write-WmBiosState { throw 'the disk is full' }
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $r.Code | Should -Be 10
        $r.Line | Should -Be 'the BIOS password not removed: the disk is full'
        $script:waits | Should -BeFalse
        Should -Invoke Set-WmBiosAdminPassword -Times 0 -Exactly
        $script:bios.Password | Should -Be 'pw-ccccccccc'
        (Remove-WmBiosPasswordForFlash -Maker '').Code | Should -Be 0   # (no maker: nothing, no error)
    }
    It 'installs nothing with one wmanager doesn''t hold or the BIOS refusing to remove it (11)' {
        Mock Get-WmBiosOwnPassword { [pscustomobject]@{ Password = ''; Changing = $false } }
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $r.Code | Should -Be 11
        $r.Line | Should -Match "doesn't hold"
        Should -Invoke Set-WmBiosAdminPassword -Times 0 -Exactly
        Mock Get-WmBiosOwnPassword { [pscustomobject]@{ Password = 'pw-xxxxxxxxx'; Changing = $false } }
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $r.Code | Should -Be 11
        $r.Line | Should -Match 'refused'
        $s = Read-WmBiosState
        $s.removed | Should -Be ''
        $s.wrong | Should -Be 1
        $s.boot | Should -Be 'b1'   # (counted in this start, as the item counts them)
        $script:waits | Should -BeFalse
        $script:bios.Answer = 'other: failed (4)'
        $r = Remove-WmBiosPasswordForFlash -Maker hp
        $r.Code | Should -Be 11
        $r.Line | Should -Match 'failed \(4\)'
    }
    It 'sets it back when nothing is installed; not set back, the job sets a new one at once; never throws' {
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        Restore-WmBiosPassword -Maker dell -Password $r.Password | Should -Be 'the BIOS password set back'
        $script:bios.Password | Should -Be 'pw-ccccccccc'
        (Read-WmBiosState).removed | Should -Be ''
        $script:told[-1] | Should -Be ''   # (set back: not without one)
        $script:waits | Should -BeFalse
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        $script:bios.Answer = 'other: failed (4)'
        Restore-WmBiosPassword -Maker dell -Password $r.Password |
            Should -Be 'the BIOS password not set back (failed (4)): the job bios-password sets a new one'
        (Read-WmBiosState).removed | Should -Not -BeNullOrEmpty
        $script:waits | Should -BeFalse
        $script:bios.Answer = 'throw'
        Mock Set-WmBiosFlashWaits { throw 'registry gone' }
        Restore-WmBiosPassword -Maker dell -Password $r.Password | Should -BeLike 'the BIOS password not set back (the BIOS gave no answer)*'
    }
    It 'keeps it set back though the server isn''t told (the item tells it)' {
        $r = Remove-WmBiosPasswordForFlash -Maker dell
        (Read-WmBiosState).problem | Should -Be 'removed'
        Mock Set-WmBiosPasswordProblem { throw 'wmanager-agent bios-password problem: not started' }
        Restore-WmBiosPassword -Maker dell -Password $r.Password | Should -Be 'the BIOS password set back'
        $s = Read-WmBiosState
        $s.removed | Should -Be ''
        $s.problem | Should -Be 'removed'   # (told none by the item: the BIOS with a password, none pending)
    }
}

Describe 'Enable-WmLenovoFlash' {
    BeforeEach {
        $script:WmBiosStateFile = Join-Path $TestDrive 'state.json'
        Remove-Item -LiteralPath $script:WmBiosStateFile -ErrorAction SilentlyContinue
        $script:setting = @{ Name = 'BIOSUpdateByEndUsers'; Current = 'Disable'; Possible = @('Disable', 'Enable') }
        $script:settingName = 'BIOSUpdateByEndUsers'
        $script:changes = @()
        $script:answer = 'Success'
        $script:waits = $false
        Mock Test-WmBiosInterface { $true }
        Mock Test-WmBiosPassword { $true }
        Mock Get-WmBiosOwnPassword { [pscustomobject]@{ Password = 'pw-ccccccccc'; Changing = $false } }
        Mock Get-WmBiosSetting { if ($Name -eq $script:settingName) { $script:setting } else { $null } }
        Mock Set-WmBiosSetting {
            if ($script:answer -eq 'none') { throw 'Invoke-CimMethod: the call failed' }
            if ($script:answer -eq 'empty') { throw "the BIOS refused ${Name}=${Value}: " }
            if ($script:answer -ne 'Success') { throw "the BIOS refused ${Name}=${Value}: $($script:answer)" }
            $script:changes += , "$Name=$Value with $Password"
        }
        Mock Save-WmLenovoBios { $script:changes += , "saved with $Password" }
        Mock Set-WmBiosFlashWaits { $script:waits = [bool]$On } -ParameterFilter { $Key -eq $script:WmBiosSettingKey }
        Mock Test-WmBiosFlashWaits { $script:waits } -ParameterFilter { $Key -eq $script:WmBiosSettingKey }
        Mock Get-WmBiosBoot { 'b1' }
    }
    It 'turns a ThinkPad''s on with the computer''s own password (12, the same line until the restart)' {
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 12
        $r.Line | Should -Be 'the BIOS''s BIOSUpdateByEndUsers changed to let a flash go without its supervisor password: from the restart'
        ($script:changes -join '|') | Should -Be 'BIOSUpdateByEndUsers=Enable with pw-ccccccccc|saved with pw-ccccccccc'
        $r.Line | Should -Not -Match 'pw-'
        $script:waits | Should -BeTrue
        (Read-WmBiosState).wrong | Should -Be 0
        $script:setting.Current = 'Enable'   # (read as saved before the restart)
        $again = Enable-WmLenovoFlash -Maker lenovo
        $again.Code | Should -Be 12
        $again.Line | Should -Be $r.Line
        $script:changes.Count | Should -Be 2
        $script:waits = $false   # (restarted)
        (Enable-WmLenovoFlash -Maker lenovo).Code | Should -Be 0
    }
    It 'takes a start after Fast Startup''s "Shut down" (the key kept) for the restart: the BIOS ran its start' {
        (Enable-WmLenovoFlash -Maker lenovo).Code | Should -Be 12
        (Read-WmBiosState).settingboot | Should -Be 'b1'
        $script:setting.Current = 'Enable'
        Mock Get-WmBiosBoot { 'b2' }
        (Enable-WmLenovoFlash -Maker lenovo).Code | Should -Be 0
        $script:waits | Should -BeFalse
    }
    It 'keeps the key when the change''s keeping fails (10, then 12 until the restart); refuses a value it doesn''t offer (11)' {
        Mock Save-WmLenovoBios { throw 'the BIOS didn''t keep its settings: System Busy' }
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'maybe not kept: .*System Busy'
        $script:waits | Should -BeTrue
        (Enable-WmLenovoFlash -Maker lenovo).Code | Should -Be 12
        $script:waits = $false
        $script:setting = @{ Name = 'BIOSUpdateByEndUsers'; Current = 'Disable'; Possible = @('Disable', 'Locked') }
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 11
        $r.Line | Should -Match 'offers none of Enable, Enabled \(it has Disable, Locked\)'
    }
    It 'turns a ThinkStation''s or a ThinkCentre''s off in its own spelling; leaves one that lets it' {
        $script:settingName = 'RequireSVPwhenFlashing'
        $script:setting = @{ Name = 'RequireSVPwhenFlashing'; Current = 'Yes'; Possible = @('No', 'Yes') }
        (Enable-WmLenovoFlash -Maker lenovo).Code | Should -Be 12
        $script:changes[0] | Should -Be 'RequireSVPwhenFlashing=No with pw-ccccccccc'
        $script:waits = $false
        $script:changes = @()
        $script:setting.Current = 'No'
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 0
        $r.Line | Should -Be ''
        $script:changes.Count | Should -Be 0
    }
    It 'tries an older Lenovo (no such setting) as without a password; nothing for another maker or no password' {
        $script:settingName = 'none'
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 0
        $r.Line | Should -BeLike 'tried without the BIOS''s supervisor password*older Lenovo*'
        foreach ($m in 'dell', 'hp', '') { (Enable-WmLenovoFlash -Maker $m).Code | Should -Be 0 }
        Mock Test-WmBiosPassword { $false }
        $script:settingName = 'BIOSUpdateByEndUsers'
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 0
        $r.Line | Should -Be ''
        $script:changes.Count | Should -Be 0
    }
    It 'installs nothing with a password wmanager doesn''t hold, or the BIOS refusing it (11); puts it off (10)' {
        Mock Get-WmBiosOwnPassword { [pscustomobject]@{ Password = ''; Changing = $false } }
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 11
        $r.Line | Should -Match "BIOSUpdateByEndUsers Disable\), which wmanager doesn't hold"
        Mock Get-WmBiosOwnPassword { [pscustomobject]@{ Password = 'pw-ccccccccc'; Changing = $true } }
        (Enable-WmLenovoFlash -Maker lenovo).Code | Should -Be 10
        Mock Get-WmBiosOwnPassword { [pscustomobject]@{ Password = 'pw-ccccccccc'; Changing = $false } }
        $script:answer = 'Access Denied'
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 11
        $r.Line | Should -Match 'refused the supervisor password wmanager holds'
        $r.Line | Should -Not -Match 'pw-'
        $script:waits | Should -BeFalse   # (refused: nothing changed)
        (Read-WmBiosState).wrong | Should -Be 1
        $script:answer = 'System Busy'
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'not changed: .*System Busy'
        (Read-WmBiosState).wrong | Should -Be 2
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'refused 2 tries'
        $script:waits | Should -BeFalse
        Mock Get-WmBiosBoot { 'b2' }   # (a restart: tried again)
        $script:answer = 'Invalid Parameter'
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 11
        $r.Line | Should -Match 'not changed: .*Invalid Parameter'
        $script:waits | Should -BeFalse
        Mock Get-WmBiosSetting { throw 'WMI gone' }
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'not read or changed: WMI gone'
    }
    It 'keeps the key when the BIOS gave no answer to the change (10, then 12), or only the state''s writing failed (12)' {
        $script:answer = 'none'
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'maybe not changed: .*the call failed'
        $script:waits | Should -BeTrue
        $maybe = Enable-WmLenovoFlash -Maker lenovo
        $maybe.Code | Should -Be 12
        $maybe.Line | Should -Be 'the BIOS''s BIOSUpdateByEndUsers maybe changed to let a flash go without its supervisor password: from the restart'
        # Restarted, the change lost: made now, said otherwise (not the same 12 again, which the agent drops)
        $script:waits = $false
        Mock Get-WmBiosBoot { 'b3' }
        $script:answer = 'Success'
        $made = Enable-WmLenovoFlash -Maker lenovo
        $made.Code | Should -Be 12
        $made.Line | Should -Not -Be $maybe.Line
        (Enable-WmLenovoFlash -Maker lenovo).Line | Should -Be $made.Line   # (until the restart)
        (Read-WmBiosState).settingmaybe | Should -Be ''
        $script:waits = $false
        $script:answer = 'empty'   # (an empty answer: none)
        $script:setting.Current = 'Disable'
        Mock Get-WmBiosBoot { 'b1' }
        (Enable-WmLenovoFlash -Maker lenovo).Code | Should -Be 10
        $script:waits | Should -BeTrue
        (Enable-WmLenovoFlash -Maker lenovo).Line | Should -BeLike '*maybe changed to let*'
        Mock Get-WmBiosBoot { '' }   # (its start not known: 12 until the restart)
        (Enable-WmLenovoFlash -Maker lenovo).Code | Should -Be 12
        $script:waits = $false
        Mock Get-WmBiosBoot { 'b1' }
        $script:answer = 'Success'
        $script:writes = 0
        Mock Write-WmBiosState { $script:writes++; if ($script:writes -gt 1) { throw 'the disk is full' } }
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 12
        $script:waits | Should -BeTrue
    }
    It 'counts no try when the key can''t be made, or the password can''t be carried' {
        Mock Set-WmBiosFlashWaits { throw 'the registry refused' } -ParameterFilter { $Key -eq $script:WmBiosSettingKey -and $On }
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'the registry refused'
        Should -Invoke Set-WmBiosSetting -Times 0 -Exactly
        (Read-WmBiosState).wrong | Should -Be 0
        Mock Get-WmBiosOwnPassword { [pscustomobject]@{ Password = 'a,b'; Changing = $false } }
        $r = Enable-WmLenovoFlash -Maker lenovo
        $r.Code | Should -Be 10
        $r.Line | Should -Match 'without a comma'
        (Read-WmBiosState).wrong | Should -Be 0
        Should -Invoke Set-WmBiosSetting -Times 0 -Exactly
    }
}

Describe 'Invoke-WmBiosPasswordAfterFlash' {
    BeforeEach {
        $script:WmBiosStateFile = Join-Path $TestDrive 'state.json'
        Remove-Item -LiteralPath $script:WmBiosStateFile -ErrorAction SilentlyContinue
        Mock Start-Sleep { }
        Mock Test-WmBiosFlashWaits { $false }
    }
    It 'does nothing without a password removed, or with its flash still waiting (a Fast Startup start)' {
        Mock Invoke-WmBiosPasswordItem { 'x'; 0 }
        @(Invoke-WmBiosPasswordAfterFlash).Count | Should -Be 0
        $s = Read-WmBiosState
        $s.removed = '2026-12-23T18:00:00.0000000Z'
        Write-WmBiosState -State $s
        Mock Test-WmBiosFlashWaits { $true }
        @(Invoke-WmBiosPasswordAfterFlash).Count | Should -Be 0
        Should -Invoke Invoke-WmBiosPasswordItem -Times 0 -Exactly
    }
    It 'sets the computer''s own at the start, tried while the server can''t be reached; a failure or an error a line' {
        $s = Read-WmBiosState
        $s.removed = '2026-12-23T18:00:00.0000000Z'
        Write-WmBiosState -State $s
        $script:n = 0
        Mock Invoke-WmBiosPasswordItem { $script:n++; if ($script:n -lt 3) { 'not held'; 75 } else { 'took it'; 0 } }
        @(Invoke-WmBiosPasswordAfterFlash) | Should -Be @('took it')
        Should -Invoke Invoke-WmBiosPasswordItem -Times 3 -Exactly
        Should -Invoke Start-Sleep -Times 2 -Exactly
        Mock Invoke-WmBiosPasswordItem { 'not held'; 75 }
        @(Invoke-WmBiosPasswordAfterFlash -Tries 2) | Should -Be @('not held')
        Mock Invoke-WmBiosPasswordItem { 'refused for another reason'; 1 }
        $out = @(Invoke-WmBiosPasswordAfterFlash)
        $out[0] | Should -Be 'refused for another reason'
        $out[1] | Should -Be 'Error: the BIOS password after the BIOS update: exit code 1 (the job bios-password tries again)'
        Mock Invoke-WmBiosPasswordItem { throw 'the agent is gone' }
        @(Invoke-WmBiosPasswordAfterFlash)[0] | Should -BeLike 'Error: the BIOS password after the BIOS update: the agent is gone*'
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

Describe 'Read-WmBiosState, Write-WmBiosState and Reset-WmBiosTries' {
    It 'keeps what the items keep; a new pending one keeps the refused, a password taken starts them again' {
        $path = Join-Path $TestDrive 'state.json'
        $t = Read-WmBiosState -Path $path
        @($t.refused).Count | Should -Be 0
        $t.trying | Should -Be ''
        $t.pending, $t.boot, $t.wrong, $t.refused, $t.trying, $t.problem = 'p1', 'b1', 2, @('current:c1'), 'secret:00', 'refused'
        Write-WmBiosState -State $t -Path $path
        $t = Read-WmBiosState -Path $path
        @($t.refused) | Should -Be @('current:c1')
        $t.trying | Should -Be 'secret:00'
        $t.wrong | Should -Be 2
        $t.problem | Should -Be 'refused'
        Reset-WmBiosTries $t 'p2'
        $t.pending | Should -Be 'p2'
        $t.trying | Should -Be ''
        @($t.refused) | Should -Be @('current:c1')
        $t.wrong | Should -Be 2   # (the BIOS's count of this start)
        $t.rest = 'b1'
        Reset-WmBiosTries $t -Taken
        @($t.refused).Count | Should -Be 0
        $t.rest | Should -Be ''
        [IO.File]::WriteAllText($path, 'not json')
        (Read-WmBiosState -Path $path).trying | Should -Be ''
        # Not read (another process holds it): an error, never the tries forgotten
        $fs = [IO.File]::Open($path, 'Open', 'ReadWrite', 'None')
        try {
            { Read-WmBiosState -Path $path } | Should -Throw
        } finally {
            $fs.Dispose()
        }
    }
    It 'keeps the company''s password by its hash''s start only' {
        $k = Get-WmBiosSecretKey 'Company1'
        $k | Should -Match '^secret:[0-9a-f]{16}$'
        $k | Should -Not -BeLike '*Company1*'
        Get-WmBiosSecretKey 'Company2' | Should -Not -Be $k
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
            [pscustomobject]@{ Code = [int]$out[-1]; Out = (@($out | Select-Object -SkipLast 1) -join "`n"); Lines = @($out).Count - 1 }
        }
        # The BIOS: its password ('' none), which a change needs; a change's answer lost once when told
        function Set-TestBios {
            param([string]$Old, [string]$New)
            $script:sets += , $Old
            if ($script:bios.Other) { return 'other: invalid parameter (its password rules?) (2)' }
            if ($Old -ne $script:bios.Password) { return 'refused' }
            $script:bios.Password = $New
            if ($script:bios.Lose) { $script:bios.Lose = $false; throw 'the BIOS gave no answer' }
            'set'
        }
    }
    BeforeEach {
        $script:WmBiosStateFile = Join-Path $TestDrive 'state.json'
        Remove-Item -LiteralPath $script:WmBiosStateFile -ErrorAction SilentlyContinue
        $script:agentCalls = @()
        $script:sets = @()
        $script:agent = @{ Current = $null; Pending = $null; Earlier = @(); Held = $true; TakenCode = 0; Problem = $null
                           Next = (New-TestPassword 'n') }
        $script:bios = @{ Password = ''; Lose = $false; Other = $false }
        Mock Invoke-WmAgentBiosPassword { Invoke-TestAgent -Arguments $Arguments }
        Mock Test-WmBiosInterface { $true }
        Mock Test-WmBiosPassword { [bool]$script:bios.Password }
        Mock Set-WmBiosAdminPassword { Set-TestBios -Old $Old -New $New }
        Mock Get-WmBiosBoot { 'b1' }
        $script:waits = $false
        Mock Test-WmBiosFlashWaits { $script:waits }
    }

    It 'sets none after a password removed for a BIOS update until the restart; then the computer''s own' {
        $script:agent.Current = New-TestPassword 'c'
        $s = Read-WmBiosState
        $s.removed = '2026-12-23T18:00:00.0000000Z'
        Write-WmBiosState -State $s
        $script:waits = $true
        $r = Invoke-TestItem
        $r.Code | Should -Be 75
        $r.Out | Should -Match 'flashes at the restart'
        $script:sets.Count | Should -Be 0
        ($script:agentCalls -join '|') | Should -Be 'problem removed'   # (the panel says the BIOS is without one)
        $script:waits = $false   # (restarted)
        $r = Invoke-TestItem
        $r.Code | Should -Be 0
        $script:bios.Password | Should -Be (Get-TestPw 'n')
        (Read-WmBiosState).removed | Should -Be ''
        (Read-WmBiosState).problem | Should -Be ''   # (the server clears it when the BIOS takes one)
        @($script:agentCalls | Where-Object { $_ -eq 'problem removed' }).Count | Should -Be 1   # (told once a day)
    }
    It 'tells the BIOS without one itself (the removal''s tell lost), then sets the computer''s own' {
        $script:agent.Current = New-TestPassword 'c'
        $s = Read-WmBiosState
        $s.removed = '2026-12-23T18:00:00.0000000Z'
        Write-WmBiosState -State $s
        $r = Invoke-TestItem
        $r.Code | Should -Be 0
        ($script:agentCalls -match '^problem') | Should -Be @('problem removed')
        $script:bios.Password | Should -Be (Get-TestPw 'n')
        (Read-WmBiosState).removed | Should -Be ''
    }
    It 'tells the BIOS without one only while it has none: one set by hand, the item''s problem alone' {
        $s = Read-WmBiosState
        $s.removed = '2026-12-23T18:00:00.0000000Z'
        Write-WmBiosState -State $s
        $script:bios.Password = 'by hand'
        foreach ($i in 1..2) { (Invoke-TestItem).Code | Should -Be 1 }
        $script:agent.Problem | Should -Be 'unknown'
        ($script:agentCalls -match '^problem') | Should -Be @('problem unknown')
    }
    It 'tries nothing with a pending one the agent gave without its password, no wrong try counted' {
        $script:agent.Current = New-TestPassword 'c'
        $script:bios.Password = 'other'
        $script:agent.Next = [pscustomobject]@{ id = 'n' * 32; password = '' }
        $script:agent.Earlier = @(New-TestPassword 'e')
        { Invoke-WmBiosPasswordItem -Maker dell } | Should -Throw '*without its password*'
        $script:sets.Count | Should -Be 0
        (Read-WmBiosState).wrong | Should -Be 0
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
        (Read-WmBiosState).pending | Should -Be ''
        (Read-WmBiosState).wrong | Should -Be 0   # (a change made isn't a wrong try)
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
        # Two wrong tries a start: the next waits for a restart, then goes on with the next one
        $r = Invoke-TestItem -With $with
        $r.Code | Should -Be 75
        $r.Out | Should -Match 'refused 2 tries since the computer started: the next ones wait for a restart'
        $script:sets.Count | Should -Be 2
        Mock Get-WmBiosBoot { 'b2' }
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
        (Read-WmBiosState).wrong | Should -Be 1   # (counted as a wrong one)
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
    It 'tries a changed company''s password again, though the one before was refused' {
        $script:agent.Current = New-TestPassword 'c'
        $script:agent.Pending = New-TestPassword 'n'
        $script:bios.Password = 'Company2'
        $old = @{ SecretName = 'BiosPw'; Secret = 'Company1' }
        (Invoke-TestItem -With $old).Code | Should -Be 75   # the current one
        (Invoke-TestItem -With $old).Code | Should -Be 75   # the company's
        Mock Get-WmBiosBoot { 'b2' }
        (Invoke-TestItem -With $old).Code | Should -Be 75   # the new one
        (Invoke-TestItem -With $old).Code | Should -Be 1    # each refused
        $script:agent.Problem | Should -Be 'refused'
        $r = Invoke-TestItem -With @{ SecretName = 'BiosPw'; Secret = 'Company2' }
        $r.Code | Should -Be 0
        $script:sets[-1] | Should -Be 'Company2'
        $script:bios.Password | Should -Be (Get-TestPw 'n')
    }
    It 'leaves a try the BIOS refused for another reason neither under way nor refused (1)' {
        $script:agent.Current = New-TestPassword 'c'
        $script:agent.Pending = New-TestPassword 'n'
        $script:bios.Password = Get-TestPw 'c'
        $script:bios.Other = $true
        $r = Invoke-TestItem
        $r.Code | Should -Be 1
        $r.Out | Should -Match "new password n{32} for a reason other than the old one: invalid parameter"
        $st = Read-WmBiosState
        $st.trying | Should -Be ''
        @($st.refused).Count | Should -Be 0
        $script:bios.Other = $false
        (Invoke-TestItem).Code | Should -Be 0
        ($script:sets -join '|') | Should -Be ((Get-TestPw 'c') + '|' + (Get-TestPw 'c'))
    }
    It 'tries on a Lenovo only the passwords its interface carries' {
        $script:agent.Current = New-TestPassword 'c'
        $script:agent.Pending = New-TestPassword 'n'
        $script:bios.Password = 'Comp,any'
        $w = @{ Maker = 'lenovo'; SecretName = 'BiosPw'; Secret = 'Comp,any' }
        (Invoke-TestItem -With $w).Code | Should -Be 75
        (Invoke-TestItem -With $w).Code | Should -Be 75
        Mock Get-WmBiosBoot { 'b2' }
        (Invoke-TestItem -With $w).Code | Should -Be 1
        $script:sets | Should -Not -Contain 'Comp,any'
        $script:sets.Count | Should -Be 2
    }
    It 'keeps a lost answer''s try under way when the next try is refused for another reason' {
        $script:agent.Pending = New-TestPassword 'n'
        $script:bios.Password = 'Company1'
        $script:bios.Lose = $true
        $with = @{ SecretName = 'BiosPw'; Secret = 'Company1' }
        { Invoke-TestItem -With $with } | Should -Throw '*no answer*'
        $script:bios.Password | Should -Be (Get-TestPw 'n')
        $script:bios.Other = $true
        (Invoke-TestItem -With $with).Code | Should -Be 1
        (Read-WmBiosState).trying | Should -Be (Get-WmBiosSecretKey 'Company1')
        $script:bios.Other = $false
        Mock Get-WmBiosBoot { 'b2' }
        (Invoke-TestItem -With $with).Code | Should -Be 0
        ($script:sets -join '|') | Should -Be ('Company1|' + (Get-TestPw 'n') + '|' + (Get-TestPw 'n'))
        $script:agent.Current.id | Should -Be ('n' * 32)
    }
    It 'keeps the start when Windows no longer has its event: two wrong tries still wait for a restart' {
        $script:agent.Current = New-TestPassword 'c'
        $script:agent.Earlier = @(New-TestPassword 'e')
        $script:bios.Password = 'Company1'
        $with = @{ SecretName = 'BiosPw'; Secret = 'Company1' }
        (Invoke-TestItem -With $with).Code | Should -Be 75
        (Invoke-TestItem -With $with).Code | Should -Be 75
        Mock Get-WmBiosBoot { '' }
        $r = Invoke-TestItem -With $with
        $r.Code | Should -Be 75
        $r.Out | Should -Match 'wait for a restart'
        $script:sets.Count | Should -Be 2
        Mock Get-WmBiosBoot { 'b2' }
        (Invoke-TestItem -With $with).Code | Should -Be 0
        $script:sets[-1] | Should -Be 'Company1'
    }
    It 'fails when the agent can''t take what the BIOS took (not 75), telling it at the next run' {
        $script:agent.TakenCode = 1
        { Invoke-TestItem } | Should -Throw '*the agent wasn''t told*taken: 1*'
        (Read-WmBiosState).set | Should -BeTrue
        $script:agent.TakenCode = 0
        (Invoke-TestItem).Code | Should -Be 0
        $script:sets.Count | Should -Be 1
        $script:agent.Current.id | Should -Be ('n' * 32)
    }
    It 'says when a Lenovo''s company password has characters its interface can''t carry' {
        $w = @{ Maker = 'lenovo'; SecretName = 'BiosPw'; Secret = 'Comp,any' }
        $r = Invoke-TestItem -With $w
        $r.Code | Should -Be 1
        $r.Out | Should -Match 'characters Lenovo''s interface can''t carry'
        $script:agent.Problem | Should -Be 'lenovo-first'
        $script:bios.Password = 'Comp,any'
        $r = Invoke-TestItem -With $w
        $r.Code | Should -Be 1
        $r.Out | Should -Match 'characters Lenovo''s interface can''t carry'
        $script:agent.Problem | Should -Be 'unknown'
        $script:sets.Count | Should -Be 0
    }
    It 'says each outcome once when quiet (the hourly job), an error too; tells the server a problem when it changes' {
        $script:agent.Current = New-TestPassword 'c'
        $script:bios.Password = Get-TestPw 'c'
        $r = Invoke-TestItem -With @{ Quiet = $true }
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'wmanager holds the computer''s own'
        ($script:agentCalls -join '|') | Should -Be '|problem none'
        $r = Invoke-TestItem -With @{ Quiet = $true }
        $r.Code | Should -Be 0
        $r.Lines | Should -Be 0
        $script:agentCalls.Count | Should -Be 3   # (asked; the problem not told again)
        $st = Read-WmBiosState
        $st.told = [DateTime]::UtcNow.AddHours(-25).ToString('o')
        Write-WmBiosState -State $st
        $r = Invoke-TestItem -With @{ Quiet = $true }
        $r.Lines | Should -Be 0
        $script:agentCalls[-1] | Should -Be 'problem none'   # (told again a day after)
        Mock Test-WmBiosPassword { throw 'WMI broken' }
        $r = Invoke-TestItem -With @{ Quiet = $true }
        $r.Code | Should -Be 1
        $r.Out | Should -BeExactly 'Error: WMI broken'
        $r = Invoke-TestItem -With @{ Quiet = $true }
        $r.Code | Should -Be 1
        $r.Lines | Should -Be 0
        { Invoke-TestItem } | Should -Throw '*WMI broken*'   # (not quiet: the single job's error)
        Mock Test-WmBiosPassword { [bool]$script:bios.Password }
        $r = Invoke-TestItem -With @{ Quiet = $true }
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'wmanager holds the computer''s own'
    }
    It 'waits while another run changes the BIOS (75), quietly for the hourly job' {
        Mock Enter-WmBiosLock { $null }
        $r = Invoke-TestItem
        $r.Code | Should -Be 75
        $r.Out | Should -Match 'Another run changes the BIOS password now'
        $script:agentCalls.Count | Should -Be 0
        $r = Invoke-TestItem -With @{ Quiet = $true }
        $r.Code | Should -Be 75
        $r.Lines | Should -Be 0
    }
}

Describe 'Enter-WmBiosLock' {
    It 'lets one process at a time hold it, its file in the agent''s folder (lib\Common.ps1 loaded for it)' {
        $lib = Join-Path $root 'lib\BiosPassword.ps1'
        # (as the library's items load it: lib\WakeOnLan.ps1 and it only)
        $try = ". '$(Join-Path $root 'lib\WakeOnLan.ps1')'; . '$lib'; `$script:WmStateDir = '$($script:WmStateDir)'; " +
               "[bool](Enter-WmBiosLock -WaitSeconds 0)"
        $lock = Enter-WmBiosLock -WaitSeconds 0
        $lock | Should -Not -BeNullOrEmpty
        try {
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $try | Should -Be 'False'
            Enter-WmBiosLock -WaitSeconds 0 | Should -BeNullOrEmpty   # nor another of the same process
        } finally {
            Exit-WmBiosLock $lock
        }
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $try | Should -Be 'True'
        $file = Join-Path $script:WmStateDir 'agent\bios-password-item.lock'
        $acl = Get-Acl -LiteralPath $file
        $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -Be 'S-1-5-32-544'
        $acl.AreAccessRulesProtected | Should -BeTrue
        @(Get-WmUnexpectedAclSids -Path $file).Count | Should -Be 0
    }

    It 'is not kept out by a named mutex of the old name somebody holds, nor by the runs'' lock' {
        $m = New-Object System.Threading.Mutex($true, 'Global\wmanager-bios-password-item')
        $run = Enter-WmLock
        try {
            $lock = Enter-WmBiosLock -WaitSeconds 0
            $lock | Should -Not -BeNullOrEmpty
            Exit-WmBiosLock $lock
        } finally {
            Exit-WmLock $run
            $m.ReleaseMutex()
            $m.Dispose()
        }
    }

    It 'takes no lock without the agent''s folder as the agent makes it' {
        $saved = $script:WmStateDir
        $script:WmStateDir = Join-Path $TestDrive 'state-none'
        try {
            # (its security inherited: not the agent's folder)
            New-Item -ItemType Directory -Force -Path (Join-Path $script:WmStateDir 'agent') | Out-Null
            Enter-WmBiosLock -WaitSeconds 0 | Should -BeNullOrEmpty
            Test-Path -LiteralPath (Join-Path $script:WmStateDir 'agent\bios-password-item.lock') | Should -BeFalse
        } finally {
            $script:WmStateDir = $saved
        }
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

Describe 'The job bios-password and the single job bios-password-new' {
    BeforeAll {
        # Run as the agent runs them, in a process of their own, with a stub of the library (what they ask of it said
        # on the output) in a ProgramData of the test's own
        $script:data = Join-Path $TestDrive 'data'
        New-Item -ItemType Directory -Force -Path (Join-Path $script:data 'wmanager\lib') | Out-Null
        [IO.File]::WriteAllText((Join-Path $script:data 'wmanager\lib\WakeOnLan.ps1'), '', [Text.UTF8Encoding]::new($true))
        $stub = @'
function Invoke-WmBiosPasswordItem { param([string]$SecretName, [string]$Secret, [switch]$Fresh, [switch]$Quiet)
    if ($env:STUB_SAID -ne '1') { "item: secret $SecretName of $($Secret.Length) characters, fresh $([bool]$Fresh), quiet $([bool]$Quiet)" }
    [int]$env:STUB_CODE }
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
            $vars = @{ ProgramData = $script:data; WMANAGER_SCRIPT = 'groups/office/jobs/hourly/bios-password.ps1'; STUB_CODE = '0'
                       WMANAGER_SECRET_BIOSPW = ''; STUB_SAID = '' }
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
    It 'runs the item as a group job, quiet, with the company''s secret when named; a failure its own once, not now none' {
        $item = 'jobs\hourly\bios-password.ps1'
        $r = Invoke-WmScript -Item $item
        $r.Code | Should -Be 0
        $r.Out | Should -BeExactly 'item: secret  of 0 characters, fresh False, quiet True'
        $named = @{ "`$BiosPasswordSecret = ''" = "`$BiosPasswordSecret = 'BiosPw'" }
        $r = Invoke-WmScript -Item $item -Replace $named -Env @{ WMANAGER_SECRET_BIOSPW = 'Sésame-1'; STUB_CODE = '75' }
        $r.Code | Should -Be 0
        $r.Out | Should -BeExactly 'item: secret BiosPw of 8 characters, fresh False, quiet True'
        $r = Invoke-WmScript -Item $item -Env @{ STUB_CODE = '1' }
        $r.Code | Should -Be 1
        $r = Invoke-WmScript -Item $item -Env @{ STUB_CODE = '1'; STUB_SAID = '1' }
        $r.Code | Should -Be 0
        $r.Out | Should -BeExactly ''
        $r = Invoke-WmScript -Item $item -Replace $named
        $r.Code | Should -Not -Be 0
        $r.Out | Should -Match 'the secret BiosPw isn''t given to this job'
        $r = Invoke-WmScript -Item $item -Env @{ WMANAGER_SCRIPT = 'groups/office/scripts/bios-password.ps1' }
        $r.Code | Should -Not -Be 0
        $r.Out | Should -Match 'runs as a group job'
        $r = Invoke-WmScript -Item $item -Env @{ WMANAGER_SCRIPT = 'groups/office/jobs/daily/bios-password.ps1' }
        $r.Code | Should -Be 0
    }
    It 'runs the job for a new one; its exit code its own' {
        $r = Invoke-WmScript -Item 'once\bios-password-new.ps1' -Env @{ STUB_CODE = '1' }
        $r.Code | Should -Be 1
        $r.Out | Should -BeExactly 'item: secret  of 0 characters, fresh True, quiet False'
    }
    It 'waits for a payload that has the library''s part (the hourly job: nothing done; the single job: 3)' {
        Rename-Item -LiteralPath $script:stubPath -NewName 'BiosPassword.ps1.off'
        try {
            $r = Invoke-WmScript -Item 'jobs\hourly\bios-password.ps1'
            $r.Code | Should -Be 0
            $r.Out | Should -Match 'too old'
            $r = Invoke-WmScript -Item 'once\bios-password-new.ps1'
            $r.Code | Should -Be 3
        } finally {
            Rename-Item -LiteralPath "$script:stubPath.off" -NewName 'BiosPassword.ps1'
        }
    }
}
