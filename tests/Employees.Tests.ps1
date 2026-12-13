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
        Mock Set-WmUserFlags { $script:order.Add('required'); $script:flags = $Flags }
        Mock Set-WmPasswordExpired { $script:order.Add('expired'); $script:flags = $script:flags -bor 0x800000 }
        Mock Get-WmMinPasswordLength { $script:length }
        Mock Set-WmMinPasswordLength { $script:order.Add("length $Length"); $script:length = $Length }
        Mock Enable-LocalUser { $script:order.Add('enabled') }
        Mock Disable-LocalUser { $script:order.Add('disabled') }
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

    It 'makes the account without a password, "password required" set before the minimum length is raised' {
        $out = @(Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp -MinLength 12)
        Should -Invoke New-LocalUser -Times 1 -Exactly -ParameterFilter { $NoPassword -and $Name -eq 'jkowalski' -and $Description -ceq $script:mark -and $FullName -eq 'Jan Kowalski' }
        ($script:order -join ', ') | Should -Be 'new, group S-1-5-32-545, required, length 12, enabled'
        $script:flags | Should -Be 0x800201   # required now, still expired
        ($out -join "`n") | Should -BeLike '*was made for the employee*at least 12 characters*'
        ($out -join "`n") | Should -Not -BeLike '*stays off*'
    }

    It 'keeps "password required" off when Windows refuses it as the length is raised already, the length keeping it' {
        $script:length = 14
        Mock Set-WmUserFlags { throw 'The password does not meet the password policy requirements.' }
        $out = @(Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp -MinLength 12)
        Should -Invoke Set-WmMinPasswordLength -Times 0
        ($script:order -join ', ') | Should -Be 'new, group S-1-5-32-545, enabled'
        ($out -join "`n") | Should -BeLike '*stays off*minimum length of 14*'
    }

    It 'fails, the account disabled, when "password required" is refused with no minimum length' {
        Mock Set-WmUserFlags { throw 'refused' }
        { Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp } | Should -Throw 'refused'
        Should -Invoke Enable-LocalUser -Times 0
        Should -Invoke Disable-LocalUser -Times 1 -Exactly
    }

    It 'fails, the account disabled, when a policy keeps the minimum length lower' {
        Mock Set-WmMinPasswordLength { $script:order.Add('length'); $script:length = 7 }
        { Invoke-WmEmployeeJoin -Account 'jkowalski' -FullName 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*stayed at 7*'
        Should -Invoke Enable-LocalUser -Times 0
        Should -Invoke Disable-LocalUser -Times 1 -Exactly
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
        ($out -join "`n") | Should -BeLike '*was an administrator*enabled again*keep their password*'
    }
}

Describe 'Employees'' accounts on Windows' -Tag 'Integration' -Skip:(-not $env:WM_CI_INTEGRATION) {
    BeforeAll {
        Mock Write-WmLog { }
        $script:names = @('wmci-emp1', 'wmci-emp2', 'wmci-hand')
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
        $flags -band 0x20 | Should -Be 0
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
        $flags -band 0x800000 | Should -Not -Be 0
        # "password required" either set, or kept off and said so (Windows refuses it while the length is above 0)
        if ($flags -band 0x20) { ($out -join "`n") | Should -BeLike '*stays off*' }
        Get-WmMinPasswordLength | Should -Be 12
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
