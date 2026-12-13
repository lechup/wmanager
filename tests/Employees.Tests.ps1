# Tests for employees' local accounts (lib\Employees.ps1, v1.3 requirement 31). Windows only.
# - the checks and the order of the changes, with the accounts mocked (nothing on the computer changes)
# - Integration: real local accounts (made, changed and removed again) and the computer's minimum password length
#   (set back after), only on a throwaway CI runner (WM_CI_INTEGRATION set, see tests\ci\Invoke-Tests.ps1)

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\Accounts.ps1')
    . (Join-Path $root 'lib\Employees.ps1')
    $script:emp = 'a' * 32
    $script:mark = 'wmanager:e:' + $script:emp
    # Windows refusing a password by its policy, as ADSI throws it (HRESULT 0x800708C5, NERR_PasswordTooShort)
    $script:tooShort = New-Object System.Runtime.InteropServices.COMException('The password does not meet the password policy requirements.', -2147022651)
}

Describe 'Invoke-WmEmployeeJoin' {
    BeforeEach {
        $script:order = New-Object System.Collections.Generic.List[string]
        $script:flags = 0x800221   # as New-LocalUser -NoPassword makes it: expired, password not required, normal
        $script:length = 0
        $script:sid = 'S-1-5-21-1-2-3-1001'
        Mock Test-WmBlankPasswordLimited { $true }
        Mock Get-WmLocalUserOrNull { $null }
        Mock New-LocalUser { $script:order.Add('new'); [pscustomobject]@{ Name = $Name; SID = [pscustomobject]@{ Value = $script:sid }; Description = $Description } }
        Mock Set-LocalUser { $script:order.Add('set') }
        Mock Add-LocalGroupMember { $script:order.Add("group $SID") }
        Mock Get-WmAdminSids { @() }
        Mock Remove-WmAdminMember { $script:order.Add('not admin') }
        Mock Get-WmUserFlags { $script:flags }
        Mock Set-WmUserFlags { $script:order.Add(('flags {0:x}' -f $Flags)); $script:flags = $Flags }
        Mock Set-WmPasswordExpired { $script:order.Add('expired'); $script:flags = $script:flags -bor 0x800000 }
        Mock Get-WmMinPasswordLength { $script:length }
        Mock Set-WmMinPasswordLength { $script:order.Add("length $Length"); $script:length = $Length }
        Mock Enable-LocalUser { $script:order.Add('enabled') }
        Mock Disable-LocalUser { $script:order.Add('disabled') }
        Mock Get-WmStateAdminAccount { 'it-admin' }
    }

    It 'refuses values its rules would' {
        foreach ($bad in @(@{ Account = 'j kowalski' }, @{ Account = 'jkowalski.' }, @{ Account = 'a' * 21 }, @{ Employee = 'A' * 32 },
                           @{ Employee = 'a' * 31 }, @{ MinLength = 11 }, @{ MinLength = 15 }, @{ FullName = 'x' * 101 })) {
            $p = @{ Account = 'jkowalski'; FullName = 'Jan Kowalski'; Employee = $script:emp; MinLength = 12 }
            foreach ($k in $bad.Keys) { $p[$k] = $bad[$k] }
            { Invoke-WmEmployeeJoin @p } | Should -Throw
        }
        Should -Invoke New-LocalUser -Times 0
    }

    It 'refuses while an empty password works over the network' {
        Mock Test-WmBlankPasswordLimited { $false }
        { Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*LimitBlankPasswordUse*'
        Should -Invoke New-LocalUser -Times 0
    }

    It 'makes the account disabled without a password, "password required" set before the length is raised, enabled last' {
        $out = @(Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp -MinLength 12)
        Should -Invoke New-LocalUser -Times 1 -Exactly -ParameterFilter { $NoPassword -and $Disabled -and $Name -eq 'jkowalski' -and $Description -ceq $script:mark -and $FullName -eq 'Jan Kowalski' }
        ($script:order -join ', ') | Should -Be 'new, group S-1-5-32-545, flags 800201, length 12, enabled'
        $script:flags | Should -Be 0x800201   # required now, still expired
        ($out -join "`n") | Should -BeLike '*was made for the employee*at least 12 characters*anyone at the console*'
        ($out -join "`n") | Should -Not -BeLike '*stays off*'
    }

    It 'keeps "password required" off when Windows refuses it as the length is raised already, the length keeping it' {
        $script:length = 14
        Mock Set-WmUserFlags { throw $script:tooShort }
        $out = @(Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp -MinLength 12)
        Should -Invoke Set-WmMinPasswordLength -Times 0
        ($script:order -join ', ') | Should -Be 'new, group S-1-5-32-545, enabled'
        ($out -join "`n") | Should -BeLike '*stays off*minimum length of 14*'
    }

    It 'sets "password not required" again when Windows refuses to enable the account, the length keeping it' {
        Mock Enable-LocalUser { if (-not ($script:flags -band 0x20)) { throw 'refused' }; $script:order.Add('enabled') }
        $out = @(Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp -MinLength 12)
        ($script:order -join ', ') | Should -Be 'new, group S-1-5-32-545, flags 800201, length 12, flags 800221, enabled'
        ($out -join "`n") | Should -BeLike '*stays off*minimum length of 12*'
    }

    It 'fails, the account disabled and said so, when "password required" is refused for another reason' {
        Mock Set-WmUserFlags { throw 'Access is denied.' }
        $script:length = 14
        $out = @(try { Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp } catch { "threw: $($_.Exception.Message)" })
        $out[-1] | Should -Be 'threw: Access is denied.'
        ($out -join "`n") | Should -BeLike '*jkowalski is disabled*'
        Should -Invoke Enable-LocalUser -Times 0
    }

    It 'fails, the account disabled, when a policy keeps the minimum length lower' {
        Mock Set-WmMinPasswordLength { $script:order.Add('length'); $script:length = 7 }
        { Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*stayed at 7*'
        Should -Invoke Enable-LocalUser -Times 0
        Should -Invoke Disable-LocalUser -Times 1 -Exactly
    }

    It 'says so when the account can''t be disabled after a failure' {
        Mock Set-WmMinPasswordLength { $script:length = 7 }
        Mock Disable-LocalUser { throw 'busy' }
        $out = @(try { Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp } catch { 'threw' })
        ($out -join "`n") | Should -BeLike '*could NOT be disabled (busy): disable it by hand*threw'
    }

    It 'leaves an account that was enabled as it was when a step fails' {
        Mock Get-WmLocalUserOrNull { [pscustomobject]@{ Name = 'jkowalski'; SID = [pscustomobject]@{ Value = $script:sid }; Description = $script:mark; Enabled = $true; PasswordLastSet = (Get-Date) } }
        Mock Set-WmMinPasswordLength { $script:length = 7 }
        $out = @(try { Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp } catch { 'threw' })
        ($out -join "`n") | Should -BeLike '*stays enabled, as it was*threw'
        Should -Invoke Disable-LocalUser -Times 0
    }

    It 'refuses the computer''s administrator account and those Windows makes' {
        foreach ($name in @('IT-Admin', 'Administrator', 'guest')) {
            { Invoke-WmEmployeeJoin -Account $name -FullName 'X' -Employee $script:emp } | Should -Throw '*administrator account''s, or one Windows makes*'
        }
        foreach ($sid in @('S-1-5-21-1-2-3-500', 'S-1-5-21-1-2-3-501')) {
            Mock Get-WmLocalUserOrNull { [pscustomobject]@{ Name = 'boss'; SID = [pscustomobject]@{ Value = $sid }; Description = $script:mark } }
            { Invoke-WmEmployeeJoin -Account 'boss' -FullName 'X' -Employee $script:emp } | Should -Throw '*one Windows makes, or not a local one*'
        }
        Mock Get-WmLocalUserOrNull { [pscustomobject]@{ Name = 'jk'; SID = [pscustomobject]@{ Value = $script:sid }; Description = $script:mark; PrincipalSource = 'MicrosoftAccount' } }
        { Invoke-WmEmployeeJoin -Account 'jk' -FullName 'X' -Employee $script:emp } | Should -Throw '*not a local one*'
        $script:order.Count | Should -Be 0
    }

    It 'leaves an account of that name without this employee''s mark as it is' {
        foreach ($description in @('', 'Made by hand', 'wmanager:e:' + ('b' * 32), $script:mark.ToUpper())) {
            Mock Get-WmLocalUserOrNull { [pscustomobject]@{ Name = 'jkowalski'; SID = [pscustomobject]@{ Value = $script:sid }; Description = $description } }
            { Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*not this employee''s*'
        }
        $script:order.Count | Should -Be 0
    }

    It 'enables the same employee''s account again: its password kept, its change asked, a standard user' {
        $script:flags = 0x201
        $script:length = 12
        Mock Get-WmLocalUserOrNull { [pscustomobject]@{ Name = 'JKowalski'; SID = [pscustomobject]@{ Value = $script:sid }; Description = $script:mark } }
        Mock Get-WmAdminSids { @($script:sid) }
        Mock Add-LocalGroupMember { Write-Error -ErrorId 'MemberExists' -Message 'already a member' -ErrorAction Stop }
        $out = @(Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski-Nowak' -Employee $script:emp)
        Should -Invoke New-LocalUser -Times 0
        Should -Invoke Set-LocalUser -Times 1 -Exactly -ParameterFilter { $Name -eq 'JKowalski' -and $FullName -eq 'Jan Kowalski-Nowak' }
        ($script:order -join ', ') | Should -Be 'set, not admin, expired, enabled'
        ($out -join "`n") | Should -BeLike '*was an administrator*enabled again*set their password at their next sign-in*anyone at the console*'
    }

    It 'takes "the password never expires" off an account that had it, so Windows asks for the new password' {
        Mock Get-WmLocalUserOrNull { [pscustomobject]@{ Name = 'jk'; SID = [pscustomobject]@{ Value = $script:sid }; Description = $script:mark; PasswordLastSet = (Get-Date) } }
        $script:flags = 0x10201
        $script:length = 12
        $null = Invoke-WmEmployeeJoin -Account 'jk' -FullName 'Jan' -Employee $script:emp
        ($script:order -join ', ') | Should -Be 'set, group S-1-5-32-545, flags 201, expired, enabled'
        $script:flags | Should -Be 0x800201
    }

    It 'says an employee who had a password keeps it' {
        Mock Get-WmLocalUserOrNull { [pscustomobject]@{ Name = 'jk'; SID = [pscustomobject]@{ Value = $script:sid }; Description = $script:mark; PasswordLastSet = (Get-Date) } }
        $script:flags = 0x201
        $script:length = 12
        $out = @(Invoke-WmEmployeeJoin -Account 'jk' -FullName 'Jan' -Employee $script:emp)
        ($out -join "`n") | Should -BeLike '*keep their password*'
        ($out -join "`n") | Should -Not -BeLike '*anyone at the console*'
    }
}

Describe 'Sync-WmEmployeeAccounts' {
    BeforeEach {
        $script:WmEmployeeAccountsFile = Join-Path $TestDrive 'employee-accounts.json'
        Remove-Item -LiteralPath $script:WmEmployeeAccountsFile -ErrorAction SilentlyContinue
        $script:set = New-Object System.Collections.Generic.List[string]
        $script:users = @(
            [pscustomobject]@{ Name = 'new'; Enabled = $true; PrincipalSource = 'Local'; Description = 'wmanager:e:' + ('a' * 32); PasswordLastSet = $null },
            [pscustomobject]@{ Name = 'own'; Enabled = $true; PrincipalSource = 'Local'; Description = 'wmanager:e:' + ('b' * 32); PasswordLastSet = (Get-Date) },
            [pscustomobject]@{ Name = 'hand'; Enabled = $true; PrincipalSource = 'Local'; Description = ''; PasswordLastSet = (Get-Date) }
        )
        $script:userFlags = @{ new = 0x800221; own = 0x221; hand = 0x221 }
        Mock Get-LocalUser { $script:users }
        Mock Get-WmUserFlags { $script:userFlags[$Name] }
        Mock Set-WmUserFlags { $script:set.Add(('{0} {1:x}' -f $Name, $Flags)); $script:userFlags[$Name] = $Flags }
        Mock Write-WmLog { }
    }

    It 'sets "password required" and "the password never expires" on an employee''s account with a password of its own, only that one' {
        Sync-WmEmployeeAccounts | Should -BeTrue
        ($script:set -join ', ') | Should -Be 'own 10201'
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'jobs.password_required' -and $Arguments[0] -eq 'own' }
        $script:set.Clear()
        $null = Sync-WmEmployeeAccounts
        $script:set.Count | Should -Be 0   # set already
    }

    It 'tells a change of an employee''s account from none, the state kept once the inventory is written' {
        Sync-WmEmployeeAccounts | Should -BeTrue
        Save-WmEmployeeAccounts
        Sync-WmEmployeeAccounts | Should -BeFalse
        $script:userFlags['new'] = 0x221   # its password changed at the first sign-in
        $script:users[0].PasswordLastSet = Get-Date
        Sync-WmEmployeeAccounts | Should -BeTrue
        $script:userFlags['new'] | Should -Be 0x10201
        Sync-WmEmployeeAccounts | Should -BeTrue   # the inventory with it not written: told again
        Save-WmEmployeeAccounts
        Sync-WmEmployeeAccounts | Should -BeFalse
        $script:users[1].Enabled = $false
        Sync-WmEmployeeAccounts | Should -BeTrue
        Save-WmEmployeeAccounts
        $script:users[2].Enabled = $false   # not an employee's: no change of theirs
        Sync-WmEmployeeAccounts | Should -BeFalse
    }

    It 'goes on past an account it can''t read, and tells it as a change' {
        Mock Get-WmUserFlags { if ($Name -eq 'new') { throw 'ADSI' }; $script:userFlags[$Name] }
        Sync-WmEmployeeAccounts | Should -BeTrue
        ($script:set -join ', ') | Should -Be 'own 10201'
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'jobs.password_required_failed' -and $Arguments[0] -eq 'new' -and $Level -eq 'warn' }
        Save-WmEmployeeAccounts
        Mock Get-WmUserFlags { $script:userFlags[$Name] }
        Sync-WmEmployeeAccounts | Should -BeTrue
    }

    It 'says when "password required" can''t be set, and goes on' {
        Mock Set-WmUserFlags { throw 'refused' }
        Sync-WmEmployeeAccounts | Should -BeTrue
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'jobs.password_required_failed' -and $Level -eq 'warn' }
    }
}

Describe 'Employees'' accounts on Windows' -Tag 'Integration' -Skip:(-not $env:WM_CI_INTEGRATION) {
    BeforeAll {
        Mock Write-WmLog { }
        $script:names = @('wmci-emp1', 'wmci-emp2', 'wmci-emp3', 'wmci-hand')
        $script:WmEmployeeAccountsFile = Join-Path $TestDrive 'employee-accounts.json'
        . (Join-Path (Split-Path $PSScriptRoot -Parent) 'lib\Inventory.ps1')
        foreach ($n in $script:names) { Remove-LocalUser -Name $n -ErrorAction SilentlyContinue }
        $script:lengthBefore = Get-WmMinPasswordLength
        # As Windows comes: no minimum length, so the first account is made as on a new computer
        Set-WmMinPasswordLength -Length 0
    }
    AfterAll {
        foreach ($n in $script:names) { Remove-LocalUser -Name $n -ErrorAction SilentlyContinue }
        Set-WmMinPasswordLength -Length $script:lengthBefore
    }

    It 'makes an account without a password, "password required", expired, a standard user, and raises the length' {
        $out = @(Invoke-WmEmployeeJoin -Account 'wmci-emp1' -FullName 'Zażółć Gęślą' -Employee $script:emp -MinLength 12)
        $u = Get-LocalUser -Name 'wmci-emp1'
        $u.Enabled | Should -BeTrue
        $u.Description | Should -BeExactly $script:mark
        $u.FullName | Should -BeExactly 'Zażółć Gęślą'
        $flags = Get-WmUserFlags -Name 'wmci-emp1'
        Write-Host ("first account: flags 0x{0:x}; {1}" -f $flags, ($out -join ' | '))
        # "password required" set, or put off again as Windows refused to enable the account with it, and said so
        if ($flags -band 0x20) { ($out -join "`n") | Should -BeLike '*stays off*' }
        $flags -band 0x800000 | Should -Not -Be 0
        Get-WmMinPasswordLength | Should -Be 12
        @(Get-WmAdminSids) | Should -Not -Contain $u.SID.Value
        ($out -join "`n") | Should -BeLike '*was made for the employee*'
    }

    It 'makes a second one with the length raised already' {
        $out = @(Invoke-WmEmployeeJoin -Account 'wmci-emp2' -FullName 'Second' -Employee ('b' * 32) -MinLength 12)
        $u = Get-LocalUser -Name 'wmci-emp2'
        $u.Enabled | Should -BeTrue
        $flags = Get-WmUserFlags -Name 'wmci-emp2'
        Write-Host ("second account: flags 0x{0:x}; {1}" -f $flags, ($out -join ' | '))
        $flags -band 0x800000 | Should -Not -Be 0
        # "password required" either set, or kept off and said so (Windows refuses it while the length is above 0)
        if ($flags -band 0x20) { ($out -join "`n") | Should -BeLike '*stays off*' }
        Get-WmMinPasswordLength | Should -Be 12
    }

    It 'enables again an account that never had a password, disabled since' {
        Disable-LocalUser -Name 'wmci-emp2'
        $out = @(Invoke-WmEmployeeJoin -Account 'wmci-emp2' -FullName 'Second' -Employee ('b' * 32) -MinLength 12)
        $flags = Get-WmUserFlags -Name 'wmci-emp2'
        Write-Host ("second account again: flags 0x{0:x}; {1}" -f $flags, ($out -join ' | '))
        (Get-LocalUser -Name 'wmci-emp2').Enabled | Should -BeTrue
        $flags -band 0x800000 | Should -Not -Be 0
        if ($flags -band 0x20) { ($out -join "`n") | Should -BeLike '*stays off*' }
    }

    It 'sets "password required" once the employee has a password of their own, and the inventory tells it' {
        $null = Invoke-WmEmployeeJoin -Account 'wmci-emp3' -FullName 'Third' -Employee ('d' * 32) -MinLength 12
        (Get-WmLocalAccounts)['wmci-emp3'].password_change | Should -BeTrue
        # As the employee's first sign-in leaves it: a password of their own, no longer expired
        Set-LocalUser -Name 'wmci-emp3' -Password (ConvertTo-SecureString 'Emp3-pass-2026!xy' -AsPlainText -Force)
        $u = [ADSI]'WinNT://./wmci-emp3,user'
        $u.PasswordExpired = 0
        $u.SetInfo()
        $Error.Clear()
        $r = @(Sync-WmEmployeeAccounts)
        Write-Host ("sync: [{0}] ({1}); flags 0x{2:x}; errors: {3}" -f ($r -join ','), (($r | ForEach-Object { if ($null -eq $_) { 'null' } else { $_.GetType().Name } }) -join ','),
            (Get-WmUserFlags -Name 'wmci-emp3'), (@($Error | ForEach-Object { [string]$_ }) -join ' / '))
        $r | Should -Be @($true)
        Save-WmEmployeeAccounts
        (Get-WmUserFlags -Name 'wmci-emp3') -band 0x20 | Should -Be 0
        (Get-WmUserFlags -Name 'wmci-emp3') -band 0x10000 | Should -Not -Be 0
        $a = (Get-WmLocalAccounts)['wmci-emp3']
        $a.employee | Should -Be ('d' * 32)
        $a.password_change | Should -BeFalse
        $a.password_required | Should -BeTrue
        $a.admin | Should -BeFalse
        $a.builtin | Should -BeFalse
        Sync-WmEmployeeAccounts | Should -BeFalse
        # The employee back: "the password never expires" off, so Windows asks for a new one at the next sign-in
        $null = Invoke-WmEmployeeJoin -Account 'wmci-emp3' -FullName 'Third' -Employee ('d' * 32) -MinLength 12
        $flags = Get-WmUserFlags -Name 'wmci-emp3'
        Write-Host ("third account back: flags 0x{0:x}" -f $flags)
        $flags -band 0x10000 | Should -Be 0
        $flags -band 0x800000 | Should -Not -Be 0
    }

    It 'leaves an account without the mark, and another employee''s, as they are' {
        $hand = New-LocalUser -Name 'wmci-hand' -Password (ConvertTo-SecureString 'Hand-pass-2026!x' -AsPlainText -Force)
        { Invoke-WmEmployeeJoin -Account 'wmci-hand' -FullName 'X' -Employee $script:emp } | Should -Throw '*not this employee''s*'
        [string](Get-LocalUser -Name 'wmci-hand').Description | Should -Be ''
        { Invoke-WmEmployeeJoin -Account 'wmci-emp1' -FullName 'X' -Employee ('c' * 32) } | Should -Throw '*not this employee''s*'
        (Get-LocalUser -Name 'wmci-emp1').FullName | Should -BeExactly 'Zażółć Gęślą'
    }

    It 'enables the same employee''s account again, asked to change the password it kept, no longer an administrator' {
        Set-LocalUser -Name 'wmci-emp1' -Password (ConvertTo-SecureString 'Emp-pass-2026!xy' -AsPlainText -Force)
        $u = Get-LocalUser -Name 'wmci-emp1'
        Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $u.SID.Value
        Disable-LocalUser -Name 'wmci-emp1'
        $out = @(Invoke-WmEmployeeJoin -Account 'wmci-emp1' -FullName 'Back Again' -Employee $script:emp -MinLength 12)
        $u = Get-LocalUser -Name 'wmci-emp1'
        $u.Enabled | Should -BeTrue
        $u.FullName | Should -BeExactly 'Back Again'
        (Get-WmUserFlags -Name 'wmci-emp1') -band 0x800000 | Should -Not -Be 0
        @(Get-WmAdminSids) | Should -Not -Contain $u.SID.Value
        ($out -join "`n") | Should -BeLike '*enabled again*'
    }
}
