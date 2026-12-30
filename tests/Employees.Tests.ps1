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

Describe 'Invoke-WmEmployeeAdopt' {
    BeforeEach {
        $script:order = New-Object System.Collections.Generic.List[string]
        $script:flags = 0x201   # a password of its own, "password required"
        $script:blank = $false  # its password empty
        $script:denied = 0
        $script:length = 0
        $script:sid = 'S-1-5-21-1-2-3-1001'
        $script:adminSid = 'S-1-5-21-1-2-3-1005'
        $script:admins = @($script:adminSid)
        $script:user = [pscustomobject]@{ Name = 'Jan Kowalski'; SID = [pscustomobject]@{ Value = $script:sid }; Description = 'Front desk'; PrincipalSource = 'Local'; Enabled = $true }
        $script:adminUser = [pscustomobject]@{ Name = 'it-admin'; SID = [pscustomobject]@{ Value = $script:adminSid }; Description = 'wmanager: administrator account'; Enabled = $true }
        Mock Test-WmBlankPasswordLimited { $true }
        Mock Get-WmStateAdminAccount { 'it-admin' }
        Mock Get-WmLocalUserOrNull { if ($Name -eq 'it-admin') { $script:adminUser } else { $script:user } }
        Mock Set-LocalUser { $script:order.Add('mark') }
        Mock Add-LocalGroupMember { $script:order.Add("group $SID") }
        Mock Get-WmAdminSids { $script:admins }
        Mock Add-Content { $script:order.Add("noted $Value") }
        Mock Remove-WmAdminMember { $script:order.Add('not admin') }
        Mock Get-WmUserFlags { $script:flags }
        # As Windows does: "password required" refused to an empty password once the length is above 0
        Mock Set-WmUserFlags {
            if (-not ($Flags -band 0x20) -and $script:blank -and $script:length -gt 0) { throw $script:tooShort }
            if (-not ($Flags -band 0x20) -and $script:denied-- -gt 0) { throw 'Access is denied.' }
            $script:order.Add(('flags {0:x}' -f $Flags)); $script:flags = $Flags
        }
        Mock Set-WmPasswordExpired { $script:order.Add('expired'); $script:flags = $script:flags -bor 0x800000 }
        Mock Get-WmMinPasswordLength { $script:length }
        Mock Set-WmMinPasswordLength { $script:order.Add("length $Length"); $script:length = $Length }
        Mock Disable-WmAutoLogon { $script:order.Add('no autologon'); $true }
    }

    It 'adopts an account with a password: its password told first, then the mark and a standard user noted for Restore-Backup' {
        $script:admins = @($script:adminSid, $script:sid)
        $out = @(Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp -MinLength 12)
        Should -Invoke Get-WmStateAdminAccount -Times 1 -Exactly -ParameterFilter { $Strict }
        Should -Invoke Set-LocalUser -Times 1 -Exactly -ParameterFilter { $Description -ceq $script:mark -and $Name -eq 'Jan Kowalski' }
        Should -Invoke Add-Content -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $script:WmDemotedFile -and $Value -eq $script:sid }
        ($script:order -join ', ') | Should -Be "length 12, flags 221, flags 201, mark, group S-1-5-32-545, noted $($script:sid), not admin"
        $script:flags | Should -Be 0x201
        ($out -join "`n") | Should -BeLike '*raised to 12*"Front desk" is the employee''s mark*was an administrator*its password as it was*'
    }

    It 'asks for a password at the next sign-in of one without: "never expires" and "can''t change" off, no automatic sign-in' {
        $script:blank = $true
        $script:flags = 0x10241   # its empty password "required" (as a length of 0 let it), never expires, can't change
        $script:length = 12
        $out = @(Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp -MinLength 12)
        ($script:order -join ', ') | Should -Be 'flags 10261, flags 221, expired, no autologon, mark, group S-1-5-32-545'
        $script:flags | Should -Be 0x800221
        ($out -join "`n") | Should -BeLike '*Automatic sign-in as Jan Kowalski is off*had no password*at least 12 characters*'
    }

    It 'adopts the same employee''s account again, its mark as it is, without an administrator account when it isn''t one' {
        Mock Get-WmStateAdminAccount { '' }
        $script:user.Description = $script:mark
        $script:length = 14
        $out = @(Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp -MinLength 12)
        ($script:order -join ', ') | Should -Be 'flags 221, flags 201, group S-1-5-32-545'
        ($out -join "`n") | Should -Not -BeLike '*description*'
        Should -Invoke Disable-WmAutoLogon -Times 0
    }

    It 'refuses an administrator, changing nothing, while the computer''s administrator account doesn''t work' {
        $script:admins = @($script:adminSid, $script:sid)
        $script:adminUser.Enabled = $false
        { Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*is an administrator*set the administrator account up first*'
        $script:adminUser.Enabled = $true
        $script:admins = @($script:sid)
        { Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*is an administrator*'
        Mock Get-WmStateAdminAccount { '' }
        { Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*is an administrator*'
        $script:order.Count | Should -Be 0
    }

    It 'puts the flags back when Windows refuses "password required" for another reason, before the mark' {
        $script:denied = 1
        { Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp } | Should -Throw 'Access is denied.'
        ($script:order -join ', ') | Should -Be 'length 12, flags 221, flags 201'
        Should -Invoke Set-WmPasswordExpired -Times 0
    }

    It 'refuses another employee''s account, wmanager''s, one Windows makes, Microsoft''s or Entra ID''s, the administrator account, none' {
        foreach ($d in @(('wmanager:e:' + ('b' * 32)), 'wmanager: administrator account')) {
            $script:user.Description = $d
            { Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*another employee''s, or one wmanager made*'
        }
        $script:user.Description = ''
        foreach ($source in @('MicrosoftAccount', 'AzureAD')) {
            $script:user.PrincipalSource = $source
            { Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*not a local one*'
        }
        $script:user.PrincipalSource = 'Local'
        $script:adminUser.SID.Value = $script:sid   # the administrator account, found by another name
        { Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*is the computer''s administrator account*'
        $script:user.SID.Value = 'S-1-5-21-1-2-3-500'
        { Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*one Windows makes*'
        foreach ($name in @('IT-Admin', 'Administrator')) {
            { Invoke-WmEmployeeAdopt -Account $name -Employee $script:emp } | Should -Throw '*administrator account''s, or one Windows makes*'
        }
        Mock Get-WmLocalUserOrNull { $null }
        { Invoke-WmEmployeeAdopt -Account 'nobody' -Employee $script:emp } | Should -Throw '*No local account named nobody*'
        Mock Get-WmStateAdminAccount { throw 'unreadable' }
        { Invoke-WmEmployeeAdopt -Account 'nobody' -Employee $script:emp } | Should -Throw 'unreadable'
        $script:order.Count | Should -Be 0
    }

    It 'refuses names Windows refuses, a bad id or length, and while an empty password works over the network' {
        foreach ($bad in @(' jan', 'jan.', 'a\b', 'a@b', 'a,b', ('x' * 21), "a`tb", "a$([char]0x200B)b", '')) {
            { Invoke-WmEmployeeAdopt -Account $bad -Employee $script:emp } | Should -Throw
        }
        { Invoke-WmEmployeeAdopt -Account 'jan' -Employee ('A' * 32) } | Should -Throw
        { Invoke-WmEmployeeAdopt -Account 'jan' -Employee $script:emp -MinLength 11 } | Should -Throw
        Mock Test-WmBlankPasswordLimited { $false }
        { Invoke-WmEmployeeAdopt -Account 'jan' -Employee $script:emp } | Should -Throw '*LimitBlankPasswordUse*'
        Should -Invoke Get-WmLocalUserOrNull -Times 0
    }

    It 'fails when a policy keeps the minimum length lower, before anything of the account changes' {
        Mock Set-WmMinPasswordLength { $script:length = 7 }
        { Invoke-WmEmployeeAdopt -Account 'Jan Kowalski' -Employee $script:emp } | Should -Throw '*stayed at 7*'
        Should -Invoke Set-WmUserFlags -Times 0
        Should -Invoke Set-LocalUser -Times 0
    }
}

Describe 'Invoke-WmEmployeeRemove' {
    BeforeEach {
        $script:order = New-Object System.Collections.Generic.List[string]
        $script:sid = 'S-1-5-21-1-2-3-1001'
        $script:user = [pscustomobject]@{ Name = 'jkowalski'; SID = (New-Object System.Security.Principal.SecurityIdentifier($script:sid)); Description = $script:mark; PrincipalSource = 'Local'; Enabled = $false }
        $script:adminUser = [pscustomobject]@{ Name = 'it-admin'; SID = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1-2-3-1005')); Enabled = $true }
        $script:sessions = @()
        $script:profile = 'C:\Users\jkowalski'
        $script:profileCalls = 0
        $script:loadedFor = 0   # how many reads find the profile loaded
        $script:WmDemotedFile = Join-Path $TestDrive 'accounts-demoted.txt'
        Remove-Item -LiteralPath $script:WmDemotedFile -ErrorAction SilentlyContinue
        Mock Get-WmStateAdminAccount { 'it-admin' }
        Mock Get-WmLocalUserOrNull { if ($Name -eq 'it-admin') { $script:adminUser } else { $script:user } }
        Mock Get-WmAccountSessionIds { $script:sessions }
        Mock Close-WmSessionById { $script:order.Add("signed out $Id") }
        Mock Stop-WmAccountProcesses { 0 }
        Mock Disable-WmAutoLogon { $false }
        # Read again by its SID before each removal
        Mock Get-LocalUser { $script:user } -ParameterFilter { $SID }
        Mock Get-WmUserProfile {
            $script:profileCalls++
            if (-not $script:profile) { return $null }
            [pscustomobject]@{ LocalPath = $script:profile; Loaded = ($script:profileCalls -le $script:loadedFor) }
        }
        Mock Remove-WmUserProfile { $script:order.Add('profile removed') }
        Mock Remove-LocalUser { $script:order.Add("account removed $($SID[0].Value)") }
        Mock Start-Sleep { }
    }

    It 'removes a disabled employee''s account: its sessions signed out (by its SID), its profile, then the account' {
        $script:sessions = @(3, 5)
        Mock Disable-WmAutoLogon { $true }
        $out = @(Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp)
        ($script:order -join ', ') | Should -Be "signed out 3, signed out 5, profile removed, account removed $($script:sid)"
        ($out -join "`n") | Should -BeLike '*2 session(s) signed out*Automatic sign-in as jkowalski is off*profile C:\Users\jkowalski was removed*jkowalski was removed*'
        Should -Invoke Get-WmAccountSessionIds -Times 1 -Exactly -ParameterFilter { $Sid -eq $script:sid }
        Should -Invoke Disable-WmAutoLogon -Times 1 -Exactly -ParameterFilter { $Name -eq 'jkowalski' }
        Should -Invoke Get-LocalUser -Times 2 -Exactly -ParameterFilter { $SID }
        Should -Invoke Get-WmStateAdminAccount -Times 1 -Exactly -ParameterFilter { $Strict }
    }

    It 'leaves the account when it is enabled or changed meanwhile, its profile too when before it' {
        $twin = [pscustomobject]@{ Name = 'jkowalski'; SID = $script:user.SID; Description = $script:mark; Enabled = $true }
        Mock Get-LocalUser { $twin } -ParameterFilter { $SID }
        { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp } | Should -Throw '*enabled or changed meanwhile*'
        $twin.Enabled = $false
        $twin.Description = 'wmanager:e:' + ('b' * 32)
        { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp } | Should -Throw '*enabled or changed meanwhile*'
        Should -Invoke Remove-WmUserProfile -Times 0
        Should -Invoke Remove-LocalUser -Times 0
        # Enabled after the profile went: the account stays
        $script:n = 0
        Mock Get-LocalUser { $script:n++; [pscustomobject]@{ SID = $script:user.SID; Description = $script:mark; Enabled = ($script:n -gt 1) } } -ParameterFilter { $SID }
        { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp } | Should -Throw '*enabled or changed meanwhile*'
        Should -Invoke Remove-WmUserProfile -Times 1 -Exactly
        Should -Invoke Remove-LocalUser -Times 0
    }

    It 'says when automatic sign-in as it can''t be turned off, and goes on' {
        Mock Disable-WmAutoLogon { throw 'Access is denied' }
        $out = @(Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp)
        ($out -join "`n") | Should -BeLike '*could NOT be turned off (Access is denied)*'
        Should -Invoke Remove-LocalUser -Times 1 -Exactly
    }

    It 'waits for the profile to be unloaded after the sign-out' {
        $script:loadedFor = 3
        $null = Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp
        Should -Invoke Start-Sleep -Times 3 -Exactly
        ($script:order -join ', ') | Should -Be "profile removed, account removed $($script:sid)"
    }

    It 'keeps the account when its profile stays in use, or can''t be removed' {
        $script:loadedFor = 1000
        { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp } | Should -Throw '*still in use 120 seconds after*account stays*'
        Should -Invoke Start-Sleep -Times 60 -Exactly
        $script:loadedFor = 0
        Mock Remove-WmUserProfile { throw 'The process cannot access the file' }
        { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp } | Should -Throw '*cannot access*'
        Should -Invoke Remove-LocalUser -Times 0
    }

    It 'removes an account that has no profile, or whose profile goes while waited for; the demoted list as it is' {
        $script:profile = $null
        Set-Content -LiteralPath $script:WmDemotedFile -Value $script:sid -Encoding ASCII
        $out = @(Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp)
        ($out -join "`n") | Should -BeLike '*has no profile*'
        Should -Invoke Remove-LocalUser -Times 1 -Exactly
        @(Get-Content -LiteralPath $script:WmDemotedFile) | Should -Be @($script:sid)
        # Loaded at first, then gone (Windows removed it meanwhile)
        $script:profile = 'C:\Users\jkowalski'
        $script:profileCalls = 0
        $script:loadedFor = 1
        Mock Get-WmUserProfile { $script:profileCalls++; if ($script:profileCalls -le 1) { [pscustomobject]@{ LocalPath = $script:profile; Loaded = $true } } }
        $out = @(Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp)
        ($out -join "`n") | Should -BeLike '*has no profile*'
        Should -Invoke Remove-WmUserProfile -Times 0
        Should -Invoke Remove-LocalUser -Times 2 -Exactly
    }

    It 'refuses an enabled account, one without this employee''s mark, the administrator account, one Windows makes, none' {
        $script:user.Enabled = $true
        { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp } | Should -Throw '*is enabled*employee-leave*'
        $script:user.Enabled = $false
        foreach ($d in @('', 'Front desk', ('wmanager:e:' + ('b' * 32)), $script:mark.ToUpper())) {
            $script:user.Description = $d
            { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp } | Should -Throw '*isn''t this employee''s*'
        }
        $script:user.Description = $script:mark
        $script:adminUser.SID = $script:user.SID
        { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp } | Should -Throw '*administrator account*'
        $script:user.SID = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1-2-3-500')
        { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp } | Should -Throw '*one Windows makes*'
        Mock Get-WmLocalUserOrNull { $null }
        { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee $script:emp } | Should -Throw '*No local account*'
        foreach ($bad in @(' jan', 'a,b', 'a/b')) { { Invoke-WmEmployeeRemove -Account $bad -Employee $script:emp } | Should -Throw }
        { Invoke-WmEmployeeRemove -Account 'jkowalski' -Employee ('A' * 32) } | Should -Throw
        $script:order.Count | Should -Be 0
        Should -Invoke Get-WmAccountSessionIds -Times 0
    }
}

Describe 'Invoke-WmEmployeeLeave' {
    BeforeEach {
        $script:order = New-Object System.Collections.Generic.List[string]
        $script:sid = 'S-1-5-21-1-2-3-1001'
        $script:user = [pscustomobject]@{ Name = 'jkowalski'; SID = (New-Object System.Security.Principal.SecurityIdentifier($script:sid)); Description = $script:mark; PrincipalSource = 'Local'; Enabled = $true }
        $script:adminUser = [pscustomobject]@{ Name = 'it-admin'; SID = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1-2-3-1005')); Enabled = $true }
        $script:sessions = @()
        $script:procs = 0
        $script:profile = 'C:\Users\jkowalski'
        $script:loadedFor = 0
        $script:profileCalls = 0
        $script:scan = [pscustomobject]@{ Files = 1200; Bytes = 1572864; Encrypted = @(); EncryptedCount = 0; CloudFiles = @(); CloudFilesCount = 0
            CloudDirs = @(); CloudDirsCount = 0; Offline = @(); OfflineCount = 0; Special = @(); SpecialCount = 0; Unread = @(); UnreadCount = 0
            ExcludeFiles = @(); ExcludeDirs = @() }
        $script:code = 1
        $script:log = @()
        # robocopy's summary (its labels in Windows' language): it got to the end
        $script:summary = @('               Total    Copied   Skipped  Mismatch    FAILED    Extras', '    Pliki :      1200      1200         0         0         0         0')
        $script:robo = $null
        Mock Get-WmStateAdminAccount { 'it-admin' }
        Mock Get-WmLocalUserOrNull { if ($Name -eq 'it-admin') { $script:adminUser } else { $script:user } }
        Mock Disable-LocalUser { $script:order.Add('disabled') }
        Mock Get-WmAccountSessionIds { $script:sessions }
        Mock Close-WmSessionById { $script:order.Add("signed out $Id") }
        Mock Stop-WmAccountProcesses { if ($script:procs) { $script:order.Add("ended $script:procs") }; $script:procs }
        Mock Disable-WmAutoLogon { $false }
        Mock Get-WmUserProfile {
            $script:profileCalls++
            if (-not $script:profile) { return $null }
            [pscustomobject]@{ LocalPath = $script:profile; Loaded = ($script:profileCalls -le $script:loadedFor) }
        }
        Mock Start-Sleep { }
        Mock Get-WmProfileScan { $script:scan }
        # robocopy's log's folder where New-WmPrivateDir makes it, without the ACL that keeps out the person running the tests
        $script:workDirs = New-Object System.Collections.Generic.List[string]
        Mock New-WmPrivateDir {
            $d = Join-Path $TestDrive ('{0}-{1}' -f $Prefix, [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $d | Out-Null
            $script:workDirs.Add($d)
            $d
        }
        Mock Invoke-WmRobocopy {
            $script:robo = @{ Source = $Source; Destination = $Destination; Skip = $Skip; SkipFiles = $SkipFiles; ShareUser = $ShareUser; SharePassword = $SharePassword; Log = $Log }
            $script:order.Add('copied')
            Set-Content -LiteralPath $Log -Value (@($script:log) + @($script:summary)) -Encoding Unicode
            $script:code
        }
        $script:leave = @{ Account = 'jkowalski'; Employee = $script:emp; Share = '\\fs01\leavers\2026'; LeaveDate = '2026-12-14'
            ShareUser = 'CORP\svc-leavers'; SharePassword = 'Leavers-pass-1!' }
    }

    It 'disables the account at once, signs it out, ends its processes, then copies its profile into <share>\<account>-<date>\<computer>' {
        $script:sessions = @(4)
        $script:procs = 2
        $out = @(Invoke-WmEmployeeLeave @script:leave)
        ($script:order -join ', ') | Should -Be 'disabled, signed out 4, ended 2, copied'
        $script:robo.Source | Should -Be 'C:\Users\jkowalski'
        $script:robo.Destination | Should -Be ('\\fs01\leavers\2026\jkowalski-2026-12-14\' + $env:COMPUTERNAME)
        $script:robo.Skip | Should -Be @('C:\Users\jkowalski\AppData\Local\Microsoft\WindowsApps', 'C:\Users\jkowalski\AppData\Local\Temp', 'C:\Users\jkowalski\AppData\Local\Microsoft\OneDrive')
        $script:robo.ShareUser | Should -Be 'CORP\svc-leavers'
        $script:robo.SharePassword | Should -Be 'Leavers-pass-1!'
        ($out -join "`n") | Should -BeLike '*jkowalski is disabled*1 session(s) signed out*2 other process(es) ended*copied to \\fs01\leavers\2026\jkowalski-2026-12-14\*: 1200 files, 1.5 MB*copy is complete*'
        ($out -join "`n") | Should -Not -BeLike '*Leavers-pass-1!*'
        Should -Invoke Disable-WmAutoLogon -Times 1 -Exactly -ParameterFilter { $Name -eq 'jkowalski' }
        Should -Invoke Get-WmProfileScan -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\Users\jkowalski' -and $Skip.Count -eq 3 }
        Should -Invoke Get-WmStateAdminAccount -Times 1 -Exactly -ParameterFilter { $Strict }
    }

    It 'keeps robocopy''s log in a private folder of the state, never in TEMP, and removes it after' {
        $temp = @(Get-ChildItem ([IO.Path]::GetTempPath()) -Directory -Filter 'wmanager-leave-*').Count
        $null = Invoke-WmEmployeeLeave @script:leave
        Should -Invoke New-WmPrivateDir -Times 1 -Exactly -ParameterFilter { $Prefix -eq 'employee-leave' }
        $script:workDirs.Count | Should -Be 1
        $script:robo.Log | Should -Be (Join-Path $script:workDirs[0] 'robocopy.log')
        Test-Path -LiteralPath $script:workDirs[0] | Should -BeFalse
        @(Get-ChildItem ([IO.Path]::GetTempPath()) -Directory -Filter 'wmanager-leave-*').Count | Should -Be $temp
    }

    It 'takes a copy whose retries worked as complete (robocopy below 8), the error lines of the retries notwithstanding' {
        $script:code = 1
        $script:log = @('2026/12/14 10:00:01 ERROR 32 (0x00000020) Copying File C:\Users\jkowalski\Documents\a b.txt', 'Waiting 1 seconds... Retrying...')
        $out = @(Invoke-WmEmployeeLeave @script:leave)
        ($out -join "`n") | Should -BeLike '*1200 files*copy is complete*'
    }

    It 'lists the files left out (EFS, offline, special) and the cloud''s, and fails on files it couldn''t copy' {
        $script:scan.Encrypted = @('C:\Users\jkowalski\Documents\tajne.docx', 'C:\Users\jkowalski\Desktop\b.txt')
        $script:scan.EncryptedCount = 2
        $script:scan.CloudFilesCount = 3
        $script:scan.CloudDirsCount = 1
        $script:scan.Offline = @('C:\Users\jkowalski\old.pst')
        $script:scan.OfflineCount = 1
        $script:scan.Special = @('C:\Users\jkowalski\wsl.sock')
        $script:scan.SpecialCount = 1
        $script:code = 9
        $script:log = @(
            '2026/12/14 10:00:01 ERROR 32 (0x00000020) Copying File C:\Users\jkowalski\Documents\a b.txt',
            'The process cannot access the file because it is being used by another process.',
            '2026/12/14 10:00:02 ERROR 32 (0x00000020) Copying File C:\Users\jkowalski\Documents\a b.txt',
            '2026/12/14 10:00:03 BŁĄD 5 (0x00000005) Skanowanie katalogu źródłowego C:\Users\jkowalski\Zażółć\',
            '2026/12/14 10:00:04 ERROR 5 (0x00000005) Copying File C:\Users\other\x.txt')
        $out = New-Object System.Collections.Generic.List[string]
        { Invoke-WmEmployeeLeave @script:leave | ForEach-Object { $out.Add($_) } } | Should -Throw '*copy isn''t complete*run again*'
        $text = $out -join "`n"
        $text | Should -BeLike '*copied to * in part.*'
        $text | Should -BeLike '*2 file(s) encrypted by EFS stay in the profile*tajne.docx*b.txt*'
        $text | Should -BeLike '*3 file(s) and 1 folder(s) of OneDrive kept only in the cloud left out*'
        $text | Should -BeLike '*1 file(s) marked offline left out*old.pst*'
        $text | Should -BeLike '*1 file(s) no copy can read*wsl.sock*'
        $text | Should -BeLike '*2 file(s) or folder(s) of the profile couldn''t be copied:*Documents\a b.txt (error 32)*Zażółć (error 5)*'
        $text | Should -BeLike '*robocopy also failed at:*Copying File C:\Users\other\x.txt*'
        $text | Should -Not -BeLike '*copy is complete*'
    }

    It 'hands robocopy the cloud''s and the special ones to leave out, and takes their failures as left out' {
        $script:scan.ExcludeDirs = @('C:\Users\jkowalski\OneDrive - Firma\Projekty')
        $script:scan.ExcludeFiles = @('C:\Users\jkowalski\OneDrive - Firma\a.docx', 'C:\Users\jkowalski\wsl.sock')
        $script:code = 8
        $script:log = @(
            '2026/12/14 10:00:01 ERROR 362 (0x0000016A) Copying File C:\Users\jkowalski\OneDrive - Firma\a.docx',
            '2026/12/14 10:00:02 ERROR 362 (0x0000016A) Scanning Source Directory C:\Users\jkowalski\OneDrive - Firma\Projekty\Q1\')
        $out = @(Invoke-WmEmployeeLeave @script:leave)
        ($out -join "`n") | Should -BeLike '*copy is complete*'
        $script:robo.Skip | Should -Contain 'C:\Users\jkowalski\OneDrive - Firma\Projekty'
        $script:robo.SkipFiles | Should -Be @('C:\Users\jkowalski\OneDrive - Firma\a.docx', 'C:\Users\jkowalski\wsl.sock')
        # A folder of the share that couldn't be made, beside them: not complete
        $script:log += '2026/12/14 10:00:03 ERROR 206 (0x000000CE) Creating Destination Directory \\fs01\leavers\2026\jkowalski-2026-12-14\PC1\Documents\'
        $out = New-Object System.Collections.Generic.List[string]
        { Invoke-WmEmployeeLeave @script:leave | ForEach-Object { $out.Add($_) } } | Should -Throw '*copy isn''t complete*'
        ($out -join "`n") | Should -BeLike '*robocopy also failed at:*Creating Destination Directory*'
    }

    It 'takes no copy as complete when robocopy fails past the profile''s files, finds a mismatch, doesn''t run or doesn''t finish' {
        $script:code = 8
        $script:log = @('2026/12/14 10:00:01 ERROR 5 (0x00000005) Accessing Destination Directory \\fs01\leavers\2026\jkowalski-2026-12-14\PC1\')
        $out = New-Object System.Collections.Generic.List[string]
        { Invoke-WmEmployeeLeave @script:leave | ForEach-Object { $out.Add($_) } } | Should -Throw '*copy isn''t complete*run again*'
        ($out -join "`n") | Should -BeLike '*also failed at:*Accessing Destination*'
        $script:log = @()
        $out.Clear()
        { Invoke-WmEmployeeLeave @script:leave | ForEach-Object { $out.Add($_) } } | Should -Throw '*copy isn''t complete*'
        ($out -join "`n") | Should -BeLike '*exit code 8, its log naming nothing*'
        # 12: failed and mismatched, the failures listed all the same
        $script:code = 12
        $script:log = @('2026/12/14 10:00:01 ERROR 5 (0x00000005) Copying File C:\Users\jkowalski\a.txt')
        $out.Clear()
        { Invoke-WmEmployeeLeave @script:leave | ForEach-Object { $out.Add($_) } } | Should -Throw '*copy isn''t complete*'
        ($out -join "`n") | Should -BeLike '*a.txt (error 5)*same names*exit code 12*'
        $script:code = 16
        { $null = Invoke-WmEmployeeLeave @script:leave } | Should -Throw '*exit code 16*'
        # Not robocopy's own end: it couldn't start (0xC0000142), or the log has no summary
        $script:code = -1073741502
        { $null = Invoke-WmEmployeeLeave @script:leave } | Should -Throw '*exit code -1073741502*'
        $script:code = 1
        $script:summary = @()
        { $null = Invoke-WmEmployeeLeave @script:leave } | Should -Throw '*didn''t finish*no summary*'
    }

    It 'goes on with an account disabled already (a copy cut short); copies nothing without a share or a profile' {
        $script:user.Enabled = $false
        $out = @(Invoke-WmEmployeeLeave @script:leave)
        ($out -join "`n") | Should -BeLike '*was disabled already*copy is complete*'
        Should -Invoke Disable-LocalUser -Times 0
        $script:leave.Share = ''
        $out = @(Invoke-WmEmployeeLeave @script:leave)
        ($out -join "`n") | Should -BeLike '*No share given*'
        $script:leave.Share = '\\fs01\leavers'
        $script:profile = $null
        $out = @(Invoke-WmEmployeeLeave @script:leave)
        ($out -join "`n") | Should -BeLike '*no profile on this computer: nothing to copy*'
        Should -Invoke Invoke-WmRobocopy -Times 1 -Exactly
    }

    It 'copies with the computer''s own login without the secrets; refuses one secret alone' {
        $script:leave.ShareUser = ''
        $script:leave.SharePassword = ''
        $null = Invoke-WmEmployeeLeave @script:leave
        $script:robo.ShareUser | Should -Be ''
        $script:leave.ShareUser = 'CORP\svc-leavers'
        { Invoke-WmEmployeeLeave @script:leave } | Should -Throw '*both secrets*'
        Should -Invoke Disable-LocalUser -Times 1 -Exactly
    }

    It 'leaves a profile still loaded uncopied, the account disabled' {
        $script:loadedFor = 1000
        { $null = Invoke-WmEmployeeLeave @script:leave } | Should -Throw '*still in use 120 seconds after*not copied*run again*'
        ($script:order -join ', ') | Should -Be 'disabled'
    }

    It 'refuses a share or a date that isn''t one, another''s account, the administrator account, before changing anything' {
        foreach ($bad in @('C:\leavers', '\\fs01', '\\fs01\..\x', '\\fs01\a/b', "\\fs01\a`nb", '\\fs01\a\b\c\d\e\f\g\h\i', ('\\fs01\' + ('x' * 81)), "\\fs01\$([char]0xa0)a")) {
            $l = $script:leave.Clone(); $l.Share = $bad
            { Invoke-WmEmployeeLeave @l } | Should -Throw '*isn''t a share''s path*'
        }
        foreach ($bad in @('2026-13-01', '14.12.2026', '2026-12-14 ')) {
            $l = $script:leave.Clone(); $l.LeaveDate = $bad
            { Invoke-WmEmployeeLeave @l } | Should -Throw '*isn''t a date*'
        }
        $script:user.Description = 'wmanager:e:' + ('b' * 32)
        { Invoke-WmEmployeeLeave @script:leave } | Should -Throw '*isn''t this employee''s*'
        $script:user.Description = $script:mark
        $script:adminUser.SID = $script:user.SID
        { Invoke-WmEmployeeLeave @script:leave } | Should -Throw '*administrator account*'
        $script:order.Count | Should -Be 0
        Should -Invoke Get-WmAccountSessionIds -Times 0
    }
}

Describe 'The native helpers of leaving and removing' {
    It 'compiles in Windows PowerShell 5.1' {
        { Initialize-WmAccountSessionNative; Initialize-WmNetOnlyNative; Initialize-WmProfileScanNative } | Should -Not -Throw
    }

    It 'finds the processes of an account by its SID, in any session' {
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        @(Get-WmAccountProcessIds -Sid $me) | Should -Contain $PID
        @(Get-WmAccountProcessIds -Sid 'S-1-5-21-1-2-3-1001').Count | Should -Be 0
        Stop-WmAccountProcesses -Sid 'S-1-5-21-1-2-3-1001' | Should -Be 0
    }

    It 'reads a profile as robocopy copies it: junctions and the folders left out passed by, files marked offline listed' {
        $root = Join-Path $TestDrive 'profile'
        $null = New-Item -ItemType Directory -Path (Join-Path $root 'Documents\Zażółć') -Force
        Set-Content -LiteralPath (Join-Path $root 'a.txt') -Value 'abc' -NoNewline
        Set-Content -LiteralPath (Join-Path $root 'Documents\Zażółć\b.txt') -Value 'defgh' -NoNewline
        $null = New-Item -ItemType Directory -Path (Join-Path $root 'AppData\Local\Temp') -Force
        Set-Content -LiteralPath (Join-Path $root 'AppData\Local\Temp\t.txt') -Value 'x'
        $null = New-Item -ItemType Junction -Path (Join-Path $root 'Application Data') -Target $env:SystemRoot
        $old = New-Item -ItemType File -Path (Join-Path $root 'Documents\old.pst') -Value 'pst' -Force
        $old.Attributes = $old.Attributes -bor [IO.FileAttributes]::Offline
        $scan = Get-WmProfileScan -Path $root -Skip @(Join-Path $root 'AppData\Local\Temp')
        $scan.Files | Should -Be 2
        $scan.Bytes | Should -Be 8
        $scan.OfflineCount | Should -Be 1
        $scan.Offline | Should -Be @((Join-Path $root 'Documents\old.pst'))
        $scan.CloudFilesCount + $scan.EncryptedCount + $scan.SpecialCount + $scan.UnreadCount | Should -Be 0
        @($scan.ExcludeFiles).Count + @($scan.ExcludeDirs).Count | Should -Be 0
    }
}

Describe 'Read-WmRobocopyFailures' {
    It 'reads each path of the profile robocopy couldn''t copy once, with its error, in any language; the other failures as lines' {
        $log = Join-Path $TestDrive 'robocopy.log'
        Set-Content -LiteralPath $log -Encoding Unicode -Value @(
            '-------------------------------------------------------------------------------',
            '   ROBOCOPY     ::     Robust File Copy for Windows',
            '  Source : C:\Users\Jan Kowalski\',
            '2026/12/14 10:00:01 ERROR 1920 (0x00000780) Copying File C:\Users\Jan Kowalski\AppData\x.exe',
            'The file cannot be accessed by the system.',
            'Waiting 1 seconds... Retrying...',
            '2026/12/14 10:00:02 ERROR 1920 (0x00000780) Copying File C:\Users\Jan Kowalski\AppData\x.exe',
            '2026/12/14 10:00:03 FEHLER 5 (0x00000005) Quellverzeichnis wird überprüft C:\Users\Jan Kowalski\Gęś\',
            '2026/12/14 10:00:04 ERROR 5 (0x00000005) Copying File C:\Users\Jan Kowalskiego\y.txt',
            '2026/12/14 10:00:05 ERROR 53 (0x00000035) Accessing Destination Directory \\fs01\leavers\x\')
        $all = @(Read-WmRobocopyFailures -Log $log -Source 'C:\Users\Jan Kowalski')
        $f = @($all | Where-Object { $_.Source })
        $f.Count | Should -Be 2
        @($all | Where-Object { -not $_.Source } | ForEach-Object { $_.Path }) |
            Should -Be @('Copying File C:\Users\Jan Kowalskiego\y.txt', 'Accessing Destination Directory \\fs01\leavers\x\')
        $f[0].Path | Should -Be 'C:\Users\Jan Kowalski\AppData\x.exe'
        $f[0].Error | Should -Be 1920
        $f[0].Folder | Should -BeFalse
        $f[1].Path | Should -Be 'C:\Users\Jan Kowalski\Gęś'
        $f[1].Folder | Should -BeTrue
        @(Read-WmRobocopyFailures -Log (Join-Path $TestDrive 'none.log') -Source 'C:\Users\x').Count | Should -Be 0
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

Describe 'Invoke-WmWindowsReset' {
    BeforeEach {
        $script:re = $true
        $script:calls = New-Object System.Collections.Generic.List[string]
        Mock Invoke-WmResetReagentc {
            $script:calls.Add("reagentc $($Arguments -join ' ')")
            if ($Arguments[0] -eq '/enable') { if ($script:canEnable) { $script:re = $true }; 'done'; 0; return }
            if ($script:re) { "Windows RE status: Enabled`r`nWindows RE location: \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE"; 0 }
            else { 'Windows RE status: Disabled'; 0 }
        }
        Mock Invoke-WmResetMethod { $script:calls.Add('doWipeMethod'); $script:returned }
        $script:returned = [long]0
        $script:canEnable = $true
    }
    It 'calls the reset when the recovery environment is on, and says the computer comes back as a new one' {
        $out = @(Invoke-WmWindowsReset)
        ($script:calls -join ', ') | Should -Be 'reagentc /info, doWipeMethod'
        ($out -join "`n") | Should -BeLike '*is called*restarts into its reset*new one*installs wmanager*'
    }
    It 'puts the recovery environment back first when it is off' {
        $script:re = $false
        $out = @(Invoke-WmWindowsReset)
        ($script:calls -join ', ') | Should -Be 'reagentc /info, reagentc /enable, reagentc /info, doWipeMethod'
        ($out -join "`n") | Should -BeLike '*was off: put back*is called*'
    }
    It 'refuses without the recovery environment, never calling the reset' {
        $script:re = $false
        $script:canEnable = $false
        { $null = Invoke-WmWindowsReset } | Should -Throw '*recovery environment is off*no reset*'
        $script:calls | Should -Not -Contain 'doWipeMethod'
    }
    It 'fails when Windows doesn''t start its reset' {
        $script:returned = [long]5
        { $null = Invoke-WmWindowsReset } | Should -Throw '*didn''t start its reset (doWipeMethod returned 5)*'
    }
}

Describe 'Employees'' accounts on Windows' -Tag 'Integration' -Skip:(-not $env:WM_CI_INTEGRATION) {
    BeforeAll {
        Mock Write-WmLog { }
        $script:names = @('wmci-emp1', 'wmci-emp2', 'wmci-emp3', 'wmci-hand', 'wmci-old1', 'wmci-old2', 'wmci old3', 'wmci-adm', 'wmci-rm1', 'wmci-rm2', 'wmci-lv1', 'wmci-share')
        $script:WmEmployeeAccountsFile = Join-Path $TestDrive 'employee-accounts.json'
        $script:WmDemotedFile = Join-Path $TestDrive 'accounts-demoted.txt'
        # The state's administrator account (made in the adoption's test)
        $script:WmAgentSettingsFile = Join-Path $TestDrive 'agent-settings.json'
        [IO.File]::WriteAllText($script:WmAgentSettingsFile, '{"admin_account":"wmci-adm"}')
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
        # Its one value: $true (ADSI's SetInfo wrote a $null before it once)
        $r = @(Sync-WmEmployeeAccounts)
        $r.Count | Should -Be 1
        $r[0] | Should -BeTrue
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

    It 'adopts accounts from before wmanager: one with a password kept, those without asked for one, no sign-in tried' {
        Set-WmMinPasswordLength -Length 0
        $old1 = New-LocalUser -Name 'wmci-old1' -Password (ConvertTo-SecureString 'Old1-pass-2026!x' -AsPlainText -Force) -Description 'Front desk'
        Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $old1.SID.Value
        $null = New-LocalUser -Name 'wmci-old2' -NoPassword
        # As an account set up without a password on a computer of length 0: "required", not expired, never expires,
        # the user can't change it (if Windows takes it here)
        $null = New-LocalUser -Name 'wmci old3' -NoPassword
        try {
            Set-WmUserFlags -Name 'wmci old3' -Flags ((Get-WmUserFlags -Name 'wmci old3') -band (-bnot 0x20))
            $u = [ADSI]'WinNT://./wmci old3,user'
            $u.PasswordExpired = 0
            $null = $u.SetInfo()
            Set-WmUserFlags -Name 'wmci old3' -Flags ((Get-WmUserFlags -Name 'wmci old3') -bor 0x10040)
            $took = 'taken'
        } catch { $took = "refused: $($_.Exception.Message)" }
        Write-Host ("old3 before: {0}; flags 0x{1:x}" -f $took, (Get-WmUserFlags -Name 'wmci old3'))
        # An administrator while the computer's administrator account isn't there: refused, nothing changed
        { Invoke-WmEmployeeAdopt -Account 'wmci-old1' -Employee ('e' * 32) -MinLength 12 } | Should -Throw '*is an administrator*'
        (Get-LocalUser -Name 'wmci-old1').Description | Should -BeExactly 'Front desk'
        @(Get-WmAdminSids) | Should -Contain $old1.SID.Value
        $adm = New-LocalUser -Name 'wmci-adm' -Password (ConvertTo-SecureString 'Adm-pass-2026!xyz' -AsPlainText -Force)
        Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $adm.SID.Value
        $bad = @{}
        foreach ($n in @('wmci-old1', 'wmci-old2', 'wmci old3')) { $bad[$n] = [int]([ADSI]"WinNT://./$n,user").BadPasswordAttempts.Value }
        $out = @{}
        $out['wmci-old1'] = @(Invoke-WmEmployeeAdopt -Account 'wmci-old1' -Employee ('e' * 32) -MinLength 12)
        $out['wmci-old2'] = @(Invoke-WmEmployeeAdopt -Account 'wmci-old2' -Employee ('f' * 32) -MinLength 12)
        $out['wmci old3'] = @(Invoke-WmEmployeeAdopt -Account 'wmci old3' -Employee ('1' * 32) -MinLength 12)
        foreach ($n in @('wmci-old1', 'wmci-old2', 'wmci old3')) {
            Write-Host ("adopted {0}: flags 0x{1:x}; {2}" -f $n, (Get-WmUserFlags -Name $n), ($out[$n] -join ' | '))
            # Told without a sign-in: no bad password counted
            [int]([ADSI]"WinNT://./$n,user").BadPasswordAttempts.Value | Should -Be $bad[$n]
        }
        $u = Get-LocalUser -Name 'wmci-old1'
        $u.Description | Should -BeExactly ('wmanager:e:' + ('e' * 32))
        @(Get-WmAdminSids) | Should -Not -Contain $u.SID.Value
        Get-Content -LiteralPath $script:WmDemotedFile | Should -Contain $u.SID.Value
        $flags = Get-WmUserFlags -Name 'wmci-old1'
        $flags -band 0x800000 | Should -Be 0
        $flags -band 0x20 | Should -Be 0
        ($out['wmci-old1'] -join "`n") | Should -BeLike '*"Front desk"*was an administrator*its password as it was*'
        foreach ($n in @('wmci-old2', 'wmci old3')) {
            $flags = Get-WmUserFlags -Name $n
            $flags -band 0x800000 | Should -Not -Be 0
            $flags -band 0x20 | Should -Not -Be 0
            $flags -band 0x10040 | Should -Be 0
            ($out[$n] -join "`n") | Should -BeLike '*had no password*'
            (Get-LocalUser -Name $n).Description | Should -BeLike 'wmanager:e:*'
        }
        Get-WmMinPasswordLength | Should -Be 12
        # The hourly step: "required" and "never expires" on the one with a password, nothing on those without
        $null = Sync-WmEmployeeAccounts
        (Get-WmUserFlags -Name 'wmci-old1') -band 0x10020 | Should -Be 0x10000
        foreach ($n in @('wmci-old2', 'wmci old3')) { (Get-WmUserFlags -Name $n) -band 0x10020 | Should -Be 0x20 }
        $a = Get-WmLocalAccounts
        $a['wmci-old1'].employee | Should -Be ('e' * 32)
        $a['wmci old3'].password_required | Should -BeFalse
    }

    It 'removes a disabled employee''s account with its profile, never an enabled one nor another''s' {
        $rmMark = 'wmanager:e:' + ('9' * 32)
        $u = New-LocalUser -Name 'wmci-rm1' -Password (ConvertTo-SecureString 'Rm1-pass-2026!xyz' -AsPlainText -Force) -Description $rmMark
        $null = New-LocalUser -Name 'wmci-rm2' -NoPassword -Description ('wmanager:e:' + ('8' * 32))
        # A profile as a first sign-in makes it (userenv's CreateProfile: no sign-in needed)
        if (-not ('WmCiProfile' -as [type])) {
            Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; using System.Text; public static class WmCiProfile { [DllImport("userenv.dll", CharSet = CharSet.Unicode)] public static extern int CreateProfile(string sid, string name, StringBuilder path, uint size); }'
        }
        $path = New-Object System.Text.StringBuilder 260
        $hr = [WmCiProfile]::CreateProfile($u.SID.Value, 'wmci-rm1', $path, 260)
        Write-Host ("CreateProfile: 0x{0:x8} {1}" -f $hr, $path)
        $p = Get-WmUserProfile -Sid $u.SID.Value
        $p | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath $p.LocalPath | Should -BeTrue
        { Invoke-WmEmployeeRemove -Account 'wmci-rm1' -Employee ('9' * 32) } | Should -Throw '*is enabled*'
        { Invoke-WmEmployeeRemove -Account 'wmci-rm2' -Employee ('9' * 32) } | Should -Throw '*isn''t this employee''s*'
        Disable-LocalUser -Name 'wmci-rm1'
        $out = @(Invoke-WmEmployeeRemove -Account 'wmci-rm1' -Employee ('9' * 32))
        Write-Host ("removed: {0}" -f ($out -join ' | '))
        Get-WmLocalUserOrNull -Name 'wmci-rm1' | Should -BeNullOrEmpty
        Get-WmUserProfile -Sid $u.SID.Value | Should -BeNullOrEmpty
        Test-Path -LiteralPath $p.LocalPath | Should -BeFalse
        Get-WmLocalUserOrNull -Name 'wmci-rm2' | Should -Not -BeNullOrEmpty
        # Restore-Backup.ps1 skips an account removed since, and not another computer's or a cloud account
        $gone = $u.SID.Value
        $local = (Get-LocalUser | Select-Object -First 1).SID.AccountDomainSid.Value
        Test-WmLocalAccountGone -Sid $gone -LocalDomain $local | Should -BeTrue
        Test-WmLocalAccountGone -Sid (Get-LocalUser -Name 'wmci-rm2').SID.Value -LocalDomain $local | Should -BeFalse
        Test-WmLocalAccountGone -Sid 'S-1-5-21-1-2-3-1001' -LocalDomain $local | Should -BeFalse
        Test-WmLocalAccountGone -Sid 'S-1-12-1-1-2-3-4' -LocalDomain $local | Should -BeFalse
    }

    # NTLM takes a call to this computer's own share with the caller's own token: a NEW_CREDENTIALS login isn't used on
    # loopback (as runas /netonly isn't). So here robocopy reaches the share as SYSTEM, with the job's secrets or
    # without; the share's login itself is tried on the VM test, with another machine's share (stage 8).
    It 'disables a leaving employee''s account and copies its profile to a share, as SYSTEM, with the login''s logon session or without: EFS files listed' {
        $lvMark = 'wmanager:e:' + ('7' * 32)
        $u = New-LocalUser -Name 'wmci-lv1' -Password (ConvertTo-SecureString 'Lv1-pass-2026!xyz' -AsPlainText -Force) -Description $lvMark
        if (-not ('WmCiProfile' -as [type])) {
            Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; using System.Text; public static class WmCiProfile { [DllImport("userenv.dll", CharSet = CharSet.Unicode)] public static extern int CreateProfile(string sid, string name, StringBuilder path, uint size); }'
        }
        $null = [WmCiProfile]::CreateProfile($u.SID.Value, 'wmci-lv1', (New-Object System.Text.StringBuilder 260), 260)
        $prof = (Get-WmUserProfile -Sid $u.SID.Value).LocalPath
        $null = New-Item -ItemType File -Path (Join-Path $prof 'Documents\Raport roczny.txt') -Value 'report' -Force
        $null = New-Item -ItemType File -Path (Join-Path $prof 'Documents\Zażółć gęślą.txt') -Value 'pl' -Force
        $null = New-Item -ItemType File -Path (Join-Path $prof 'AppData\Local\Temp\tmp1.txt') -Value 'tmp' -Force
        $efs = New-Item -ItemType File -Path (Join-Path $prof 'Documents\tajne.txt') -Value 'efs' -Force
        $encrypted = $true
        try { $efs.Encrypt() } catch { $encrypted = $false; Write-Host "EFS not on this runner: $($_.Exception.Message)" }
        # The company's share: a folder, a login of its own with the right to change it (a throwaway runner's)
        $sharePassword = 'Share-pass-2026!xyz'
        $null = New-LocalUser -Name 'wmci-share' -Password (ConvertTo-SecureString $sharePassword -AsPlainText -Force)
        $dir = 'C:\wmci-leavers'
        $null = New-Item -ItemType Directory -Path $dir -Force
        $null = & icacls.exe $dir /grant 'wmci-share:(OI)(CI)M'
        $null = New-SmbShare -Name 'wmci-leavers' -Path $dir -ChangeAccess @("$env:COMPUTERNAME\wmci-share", 'NT AUTHORITY\SYSTEM')
        $work = 'C:\wm-ci-leave'
        $null = New-Item -ItemType Directory -Path $work -Force
        $lib = Join-Path (Split-Path $PSScriptRoot -Parent) 'lib'
        # Invoke-WmEmployeeLeave as SYSTEM (as the agent runs a job), from a scheduled task: its output and exit code
        $asSystem = {
            param([string]$Arguments, [string]$Name)
            $script = Join-Path $work "$Name.ps1"
            $out = Join-Path $work "$Name.txt"
            Set-Content -LiteralPath $script -Encoding UTF8 -Value @(
                '$ErrorActionPreference = ''Stop''',
                ". '$lib\Common.ps1'; . '$lib\Accounts.ps1'; . '$lib\Employees.ps1'",
                "`$script:WmAgentSettingsFile = '$($script:WmAgentSettingsFile)'",
                "try { Invoke-WmEmployeeLeave $Arguments *>&1 | Out-File -LiteralPath '$out' -Encoding UTF8; exit 0 }",
                "catch { ('Not done: ' + `$_.Exception.Message) | Out-File -LiteralPath '$out' -Encoding UTF8 -Append; exit 1 }")
            $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`""
            $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
            Register-ScheduledTask -TaskName 'wm-ci-leave' -Action $action -Principal $principal -Force | Out-Null
            try {
                Start-ScheduledTask -TaskName 'wm-ci-leave'
                # Queued or not run yet (0x41303) at first: waited for too
                $deadline = (Get-Date).AddMinutes(6)
                do {
                    Start-Sleep -Seconds 3
                    $state = (Get-ScheduledTask -TaskName 'wm-ci-leave').State
                    $code = (Get-ScheduledTaskInfo -TaskName 'wm-ci-leave').LastTaskResult
                } while ((Get-Date) -lt $deadline -and ($state -in @('Queued', 'Running') -or $code -eq 0x41303))
            } finally { Unregister-ScheduledTask -TaskName 'wm-ci-leave' -Confirm:$false }
            $text = (Get-Content -LiteralPath $out -Encoding UTF8 -ErrorAction SilentlyContinue) -join "`n"
            Write-Host "$Name as SYSTEM, exit $code`n$text"
            [pscustomobject]@{ Code = $code; Text = $text }
        }
        $login = "-ShareUser '$env:COMPUTERNAME\wmci-share' -SharePassword '$sharePassword'"
        $common = "-Account 'wmci-lv1' -Employee '$('7' * 32)' -Share '\\127.0.0.1\wmci-leavers\2026'"
        try {
            { Invoke-WmEmployeeLeave -Account 'wmci-lv1' -Employee ('8' * 32) -Share '\\127.0.0.1\wmci-leavers' -LeaveDate '2026-12-14' } | Should -Throw '*isn''t this employee''s*'
            (Get-LocalUser -Name 'wmci-lv1').Enabled | Should -BeTrue
            $r = & $asSystem "$common -LeaveDate '2026-12-14' $login" 'first'
            $r.Code | Should -Be 0
            (Get-LocalUser -Name 'wmci-lv1').Enabled | Should -BeFalse
            $copy = Join-Path $dir ('2026\wmci-lv1-2026-12-14\' + $env:COMPUTERNAME)
            $report = Join-Path $copy 'Documents\Raport roczny.txt'
            Get-Content -LiteralPath $report | Should -Be 'report'
            # On loopback, as SYSTEM (see above): said, to tell when that changes
            Write-Host "The copy's owner: $((Get-Acl -LiteralPath $report).Owner)"
            Test-Path -LiteralPath (Join-Path $copy 'Documents\Zażółć gęślą.txt') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $copy 'AppData\Local\Temp\tmp1.txt') | Should -BeFalse
            if ($encrypted) {
                Test-Path -LiteralPath (Join-Path $copy 'Documents\tajne.txt') | Should -BeFalse
                $r.Text | Should -BeLike '*1 file(s) encrypted by EFS*Documents\tajne.txt*'
            }
            $r.Text | Should -BeLike '*copy is complete*'
            $r.Text | Should -Not -BeLike "*$sharePassword*"
            # Again, as after a copy cut short, without the secrets (the computer's own login): goes on, disabled already
            Remove-Item -LiteralPath $report
            $r = & $asSystem "$common -LeaveDate '2026-12-14'" 'again'
            $r.Code | Should -Be 0
            $r.Text | Should -BeLike '*disabled already*copy is complete*'
            Test-Path -LiteralPath $report | Should -BeTrue
            # A share that isn't there: nothing copied, said
            $r = & $asSystem "-Account 'wmci-lv1' -Employee '$('7' * 32)' -Share '\\127.0.0.1\wmci-none' -LeaveDate '2026-12-15' $login" 'refused'
            $r.Code | Should -Be 1
            $r.Text | Should -BeLike '*Not done: robocopy*exit code 16*'
        } finally {
            Remove-SmbShare -Name 'wmci-leavers' -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $dir, $work -Recurse -Force -ErrorAction SilentlyContinue
            $p = Get-WmUserProfile -Sid $u.SID.Value
            if ($p) { Remove-WmUserProfile -UserProfile $p }
        }
    }
}
