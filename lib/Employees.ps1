# Employees' local accounts (v1.3, requirement 31, docs/v1.3.md "31 An employee joining and leaving"): made, adopted,
# disabled and removed by signed single jobs of the library (library\once\employee-*.ps1), as SYSTEM, with values
# checked against their scripts' rules on the computer before they run (verify.CheckJobScript). The values reach the
# scripts only as environment variables; the functions here check them again.
#
# An employee's account is told by its description, the mark "wmanager:e:" and the employee's id in 32 hex digits (43
# characters; a description holds 48). Only these jobs write it, with Set-LocalUser or New-LocalUser: "net user
# /comment" writes another field, and "net user" on an account without a password spoiled it (trial 29). An account of
# the employee's name without the mark (made by hand, or another employee's) is left alone, and the job fails.
#
# Joining: the account made without a password, with "password required" and "change the password at the next
# sign-in", a standard user; the computer's minimum password length raised to the job's value (12 to 14) if lower,
# read back. In that order, as trial 29 found: "password required" can't be set while the empty password is shorter
# than the minimum length (so on a computer whose length is raised already it stays off, and the length alone keeps
# the new password from staying empty). The account is made disabled and enabled last: a job stopped on the way (its
# time limit, the agent stopping, a restart) leaves none open. The employee sets their own password at the first
# sign-in, at the computer; until then anyone at the console can take the account, so the job lives 2 hours at most
# from its signature. Windows refuses an empty password over the network (LimitBlankPasswordUse, checked on) and
# Remote Desktop. Never the computer's administrator account (the state's admin_account) nor one Windows makes.
#
# Each hour (Invoke-Jobs, Sync-WmEmployeeAccounts): once an employee's account has a password of their own, "password
# required" and "the password never expires" (decided 2026-12-13); a change of an employee's account read into the
# inventory again.

$script:WmEmployeeMarkPrefix = 'wmanager:e:'
$script:WmUsersSid = 'S-1-5-32-545'
$script:WmLsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$script:WmPasswdNotReqd = 0x20       # UF_PASSWD_NOTREQD
$script:WmPasswordExpired = 0x800000 # UF_PASSWORD_EXPIRED
$script:WmDontExpirePassword = 0x10000 # UF_DONT_EXPIRE_PASSWD
$script:WmCantChangePassword = 0x40  # UF_PASSWD_CANT_CHANGE
$script:WmMinPasswordLengthMax = 14  # Windows' limit, without RelaxMinimumPasswordLengthLimits
# The names of the accounts Windows makes (WmBuiltinRids tells them by their SIDs, whatever they are named now)
$script:WmBuiltinNames = @('Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount')
# What the hourly run saw of the employees' accounts, to tell a change (Sync-WmEmployeeAccounts)
$script:WmEmployeeAccountsFile = Join-Path $script:WmStateDir 'employee-accounts.json'

# The minimum password length of this computer's accounts (the SAM's, as "net accounts" reads and sets it), read and
# set through NetUserModalsGet/NetUserModalsSet: their numbers, whatever Windows' language
function Initialize-WmEmployeeNative {
    if ('WmEmployeeNative' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class WmEmployeeNative {
    [StructLayout(LayoutKind.Sequential)] struct Modals1001 { public uint MinLength; }
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern uint NetUserModalsGet(string server, uint level, out IntPtr buffer);
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern uint NetUserModalsSet(string server, uint level, ref Modals1001 buffer, out uint parameter);
    [DllImport("netapi32.dll")] static extern uint NetApiBufferFree(IntPtr buffer);
    public static int MinLength() {
        IntPtr b;
        uint s = NetUserModalsGet(null, 0, out b);   // USER_MODALS_INFO_0: usrmod0_min_passwd_len first
        if (s != 0) throw new Win32Exception((int)s);
        try { return Marshal.ReadInt32(b); } finally { NetApiBufferFree(b); }
    }
    public static void SetMinLength(int n) {
        Modals1001 m = new Modals1001(); m.MinLength = (uint)n; uint p;
        uint s = NetUserModalsSet(null, 1001, ref m, out p);
        if (s != 0) throw new Win32Exception((int)s);
    }
}
'@
}
function Get-WmMinPasswordLength { Initialize-WmEmployeeNative; [WmEmployeeNative]::MinLength() }
function Set-WmMinPasswordLength { param([Parameter(Mandatory = $true)][int]$Length) Initialize-WmEmployeeNative; [WmEmployeeNative]::SetMinLength($Length) }

# An account's flags (ADSI's UserFlags) read and written: "password required" and "password expired" are set there,
# never with "net user". $Name is an account's name as Get-LocalUser found it, checked first to hold neither "/" nor
# "," (it is part of an ADSI path).
function Get-WmUserFlags { param([Parameter(Mandatory = $true)][string]$Name) [int](([ADSI]"WinNT://./$Name,user").UserFlags.Value) }
# (SetInfo through ADSI's adapter writes a $null to the output, seen in CI: kept out of the callers')
function Set-WmUserFlags {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][int]$Flags)
    $u = [ADSI]"WinNT://./$Name,user"
    $u.UserFlags.Value = $Flags
    $null = $u.SetInfo()
}
function Set-WmPasswordExpired {
    param([Parameter(Mandatory = $true)][string]$Name)
    $u = [ADSI]"WinNT://./$Name,user"
    $u.PasswordExpired = 1
    $null = $u.SetInfo()
}

# Whether Windows refuses an empty password off the console (LimitBlankPasswordUse: on when not there, as it comes)
function Test-WmBlankPasswordLimited {
    $v = (Get-ItemProperty -LiteralPath $script:WmLsaKey -Name 'LimitBlankPasswordUse' -ErrorAction SilentlyContinue).LimitBlankPasswordUse
    $null -eq $v -or [int]$v -ne 0
}

# Whether an error is Windows refusing a password by its policy (NERR_PasswordTooShort, 2245: ADSI's HRESULT
# 0x800708C5, or a Win32 error), anywhere in its exceptions
function Test-WmPolicyRefusal {
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($e) {
        if (($e.HResult -band 0xFFFF) -eq 2245 -or ($e -is [System.ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 2245)) { return $true }
        $e = $e.InnerException
    }
    $false
}

# The administrator account the state's settings name (admin_account), as the agent's stages applied them last; ""
# for none, or when they can't be read
# The state's admin_account ('' for none); -Strict: a settings file that can't be read is an error, not none
function Get-WmStateAdminAccount {
    param([switch]$Strict)
    try { [string](([IO.File]::ReadAllText($script:WmAgentSettingsFile) | ConvertFrom-Json).admin_account) }
    catch {
        if ($Strict) { throw "The computer's settings from the company's state can't be read ($($_.Exception.Message)): its administrator account is unknown." }
        ''
    }
}

# The local account $Name, $null when there is none
function Get-WmLocalUserOrNull {
    param([Parameter(Mandatory = $true)][string]$Name)
    try { Get-LocalUser -Name $Name -ErrorAction Stop }
    catch { if ([string]$_.FullyQualifiedErrorId -like 'UserNotFound*') { $null } else { throw } }
}

# Checks a job's values again (the job's rules said so; a function run another way says it too)
function Assert-WmEmployeeValues {
    param([string]$Account, [string]$Employee, [string]$FullName, [int]$MinLength = 12, [switch]$NoLength)
    if ($PSBoundParameters.ContainsKey('Account') -and $Account -cnotmatch '^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,18}[A-Za-z0-9_-])?\z') { throw "The account's name '$Account' isn't an employee's account name." }
    if ($Employee -cnotmatch '^[0-9a-f]{32}\z') { throw "The employee's id isn't 32 hex digits." }
    # Characters as the job's rule counts them (a character beyond the BMP is two UTF-16 units)
    $chars = $FullName.Length - [regex]::Matches([string]$FullName, '[\uDC00-\uDFFF]').Count
    if ($PSBoundParameters.ContainsKey('FullName') -and ($chars -lt 1 -or $chars -gt 100)) { throw "The employee's full name isn't 1 to 100 characters." }
    if (-not $NoLength -and ($MinLength -lt 12 -or $MinLength -gt $script:WmMinPasswordLengthMax)) { throw "The minimum password length $MinLength isn't 12 to $($script:WmMinPasswordLengthMax)." }
}

# Makes the employee's account, or enables it again for the same employee, and raises the minimum password length.
# Writes what it did, for the job's output; throws when it can't, after saying in what state the account is (a new
# one, or one disabled before, disabled; one enabled before, as it was). An account of that name without this
# employee's mark, the computer's administrator account and those Windows makes are left as they are.
function Invoke-WmEmployeeJoin {
    param([Parameter(Mandatory = $true)][string]$Account, [Parameter(Mandatory = $true)][string]$FullName,
          [Parameter(Mandatory = $true)][string]$Employee, [int]$MinLength = 12)
    Assert-WmEmployeeValues -Account $Account -Employee $Employee -FullName $FullName -MinLength $MinLength
    if (-not (Test-WmBlankPasswordLimited)) {
        throw 'LimitBlankPasswordUse is off on this computer: an account without a password could be signed in to over the network. Turn it on first.'
    }
    $admin = Get-WmStateAdminAccount
    if ($script:WmBuiltinNames -contains $Account -or ($admin -and $Account -ieq $admin)) {
        throw "The name $Account is the computer's administrator account's, or one Windows makes: not an employee's."
    }
    $mark = $script:WmEmployeeMarkPrefix + $Employee
    # The slow steps first (the native code compiled, the length read), before there is an account to leave open
    $length = Get-WmMinPasswordLength
    $user = Get-WmLocalUserOrNull -Name $Account
    $made = $false
    $wasEnabled = $false
    $noPassword = $true
    if ($null -ne $user) {
        if ($user.Description -cne $mark) {
            throw "An account named $Account is on this computer, not this employee's (made by hand, or another employee's): left as it is."
        }
        $rid = [long](([string]$user.SID.Value) -split '-')[-1]
        if ($script:WmBuiltinRids -contains $rid -or ($user.PrincipalSource -and [string]$user.PrincipalSource -ne 'Local')) {
            throw "The account $Account is one Windows makes, or not a local one: left as it is."
        }
        $wasEnabled = [bool]$user.Enabled
        $noPassword = $null -eq $user.PasswordLastSet
    } else {
        # Empty, expired, "password not required": the only way Windows makes an account without a password; disabled
        # until the end
        $user = New-LocalUser -Name $Account -NoPassword -Disabled -FullName $FullName -Description $mark -ErrorAction Stop
        $made = $true
    }
    $name = $user.Name
    $required = $true
    try {
        if (-not $made) { Set-LocalUser -Name $name -FullName $FullName -ErrorAction Stop }
        # A standard user: in Users (to sign in at the console), not in Administrators
        try { Add-LocalGroupMember -SID $script:WmUsersSid -Member $user.SID.Value -ErrorAction Stop }
        catch { if ([string]$_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw } }
        if (@(Get-WmAdminSids) -contains $user.SID.Value) {
            Remove-WmAdminMember -Sid $user.SID.Value
            Write-Output "The account $name was an administrator: now a standard user."
        }
        $flags = Get-WmUserFlags -Name $name
        if ($flags -band $script:WmPasswdNotReqd) {
            try { Set-WmUserFlags -Name $name -Flags ($flags -band (-bnot $script:WmPasswdNotReqd)) }
            catch {
                # Refused while the empty password is shorter than the minimum length (trial 29): the length, raised
                # below if lower, keeps the new password from staying empty
                if (-not (Test-WmPolicyRefusal $_)) { throw }
                $required = $false
            }
        }
        # Windows asks for no new password at the next sign-in while the password never expires: off until the hourly
        # run sees the employee's own
        $flags = Get-WmUserFlags -Name $name
        if ($flags -band $script:WmDontExpirePassword) { Set-WmUserFlags -Name $name -Flags ($flags -band (-bnot $script:WmDontExpirePassword)) }
        if (-not ((Get-WmUserFlags -Name $name) -band $script:WmPasswordExpired)) { Set-WmPasswordExpired -Name $name }
        if ($length -lt $MinLength) {
            Set-WmMinPasswordLength -Length $MinLength
            $length = Get-WmMinPasswordLength
            if ($length -lt $MinLength) {
                throw "The minimum password length stayed at $length after it was set to ${MinLength}: a policy of a domain or of Intune keeps it lower."
            }
            Write-Output "The computer's minimum password length raised to $length."
        }
        # Enabled last. Windows may refuse it while an empty password is shorter than the minimum length and required:
        # then "password not required" again, the length keeping the new password from staying empty
        if (-not $wasEnabled) {
            try { Enable-LocalUser -Name $name -ErrorAction Stop }
            catch {
                $flags = Get-WmUserFlags -Name $name
                if ($flags -band $script:WmPasswdNotReqd) { throw }
                Set-WmUserFlags -Name $name -Flags ($flags -bor $script:WmPasswdNotReqd)
                $required = $false
                Enable-LocalUser -Name $name -ErrorAction Stop
            }
        }
    } catch {
        $why = $_
        if ($wasEnabled) {
            Write-Output "The account $name stays enabled, as it was before the job."
        } else {
            try { Disable-LocalUser -Name $name -ErrorAction Stop; Write-Output "The account $name is disabled." }
            catch { Write-Output "The account $name could NOT be disabled ($($_.Exception.Message)): disable it by hand." }
        }
        throw $why
    }
    if ($made) {
        Write-Output "The account $name was made for the employee: a standard user without a password until their first sign-in at this computer, where they set their own (at least $length characters)."
    } elseif ($noPassword) {
        Write-Output "The account $name of the employee was enabled again: they set their password at their next sign-in at this computer (at least $length characters)."
    } else {
        Write-Output "The account $name of the employee was enabled again: they keep their password, and are asked to change it at their next sign-in."
    }
    if (-not $required) {
        Write-Output "Its ""password required"" stays off (Windows refuses it while the minimum length is above 0): the minimum length of $length keeps the new password from staying empty."
    }
    if ($made -or $noPassword) {
        Write-Output 'Until the first sign-in anyone at the console can take the account: the employee signs in now.'
    }
}

# Adopting (employee-adopt, for the staff from before v1.3): the employee's mark put on an existing local account, so
# that leaving works on it, and the account made a standard user as provisioning does the console's person (its SID
# in state\accounts-demoted.txt first, for Restore-Backup.ps1). Its password stays. One without a password (decided
# 2026-12-14) is asked for one at its next sign-in ("the password never expires" and "the user can't change the
# password" taken off, as either would keep Windows from asking; automatic sign-in as it turned off), the computer's
# minimum length raised as employee-join does. Told without trying a sign-in (which would log a failed one and count
# a bad password): once the length is above 0, Windows refuses "password required" only to an empty password (trial
# 29), so "password not required" is set and taken off again, and stays where refused. The checks, the length and
# the password first, the mark and the demotion last: a job that fails on the way leaves no account marked whose
# password the hourly run would take for the employee's own. An administrator is demoted only while the state's
# administrator account works (enabled, in Administrators itself), as provisioning makes sure first; without one
# (decided 2026-12-14) the job refuses and changes nothing. Its enabled stays as it was. Never the computer's
# administrator account (the state's admin_account, by its SID), one Windows makes, one of Microsoft or Entra ID,
# another employee's nor one wmanager made otherwise (a description "wmanager:..."). Its name as Windows takes local
# accounts' (spaces, letters of any language; neither a space nor a period at either end), as the account had it
# before wmanager.
$script:WmWindowsAccountName = '^[^"/\\\[\]:;|=,+*?<>@ .](?:[^"/\\\[\]:;|=,+*?<>@]{0,18}[^"/\\\[\]:;|=,+*?<>@ .])?\z'
function Invoke-WmEmployeeAdopt {
    param([Parameter(Mandatory = $true)][string]$Account, [Parameter(Mandatory = $true)][string]$Employee, [int]$MinLength = 12)
    # As verify checks a value: no control, format, private-use or separator characters
    if ($Account -cnotmatch $script:WmWindowsAccountName -or $Account -match '[\p{Cc}\p{Cf}\p{Co}\p{Zl}\p{Zp}]') { throw "The account's name '$Account' isn't a local account's name." }
    Assert-WmEmployeeValues -Employee $Employee -MinLength $MinLength
    if (-not (Test-WmBlankPasswordLimited)) {
        throw 'LimitBlankPasswordUse is off on this computer: an account without a password could be signed in to over the network. Turn it on first.'
    }
    $admin = Get-WmStateAdminAccount -Strict
    if ($script:WmBuiltinNames -contains $Account -or ($admin -and $Account -ieq $admin)) {
        throw "The name $Account is the computer's administrator account's, or one Windows makes: not an employee's."
    }
    $mark = $script:WmEmployeeMarkPrefix + $Employee
    $length = Get-WmMinPasswordLength
    $user = Get-WmLocalUserOrNull -Name $Account
    if ($null -eq $user) { throw "No local account named $Account on this computer." }
    $rid = [long](([string]$user.SID.Value) -split '-')[-1]
    if ($script:WmBuiltinRids -contains $rid -or ($user.PrincipalSource -and [string]$user.PrincipalSource -ne 'Local')) {
        throw "The account $Account is one Windows makes, or not a local one (Microsoft, Entra ID): left as it is."
    }
    $description = [string]$user.Description
    if ($description -cne $mark -and $description -cmatch '^wmanager:') {
        throw "The account $Account is another employee's, or one wmanager made otherwise (""$description""): left as it is."
    }
    # The state's administrator account by its SID: Windows may find it by a name that isn't the same to .NET
    $adminUser = if ($admin) { Get-WmLocalUserOrNull -Name $admin } else { $null }
    if ($adminUser -and [string]$adminUser.SID.Value -eq [string]$user.SID.Value) {
        throw "The account $Account is the computer's administrator account: not an employee's."
    }
    $name = $user.Name
    # An administrator becomes a standard user only while another way to administrator rights works
    $admins = @(Get-WmAdminSids)
    $wasAdmin = $admins -contains [string]$user.SID.Value
    if ($wasAdmin -and -not ($adminUser -and $adminUser.Enabled -and $admins -contains [string]$adminUser.SID.Value)) {
        throw "The account $Account is an administrator, and the computer's administrator account (the state's admin_account) isn't there, enabled, in Administrators: made a standard user, it could leave none. Left as it is: set the administrator account up first."
    }
    if ($length -lt $MinLength) {
        Set-WmMinPasswordLength -Length $MinLength
        $length = Get-WmMinPasswordLength
        if ($length -lt $MinLength) {
            throw "The minimum password length stayed at $length after it was set to ${MinLength}: a policy of a domain or of Intune keeps it lower."
        }
        Write-Output "The computer's minimum password length raised to $length."
    }
    # Without a password? "Password not required" set, then taken off: refused only to an empty password
    $flags = Get-WmUserFlags -Name $name
    if (-not ($flags -band $script:WmPasswdNotReqd)) { Set-WmUserFlags -Name $name -Flags ($flags -bor $script:WmPasswdNotReqd) }
    $noPassword = $false
    try { Set-WmUserFlags -Name $name -Flags ($flags -band (-bnot $script:WmPasswdNotReqd)) }
    catch {
        if (-not (Test-WmPolicyRefusal $_)) {
            $why = $_
            try { Set-WmUserFlags -Name $name -Flags $flags } catch { }
            throw $why
        }
        $noPassword = $true
    }
    if ($noPassword) {
        $flags = Get-WmUserFlags -Name $name
        $asks = $flags -band (-bnot ($script:WmDontExpirePassword -bor $script:WmCantChangePassword))
        if ($asks -ne $flags) { Set-WmUserFlags -Name $name -Flags $asks }
        if (-not ((Get-WmUserFlags -Name $name) -band $script:WmPasswordExpired)) { Set-WmPasswordExpired -Name $name }
        # Signing in automatically with the empty password would fail at each start once the employee has their own
        try { if (Disable-WmAutoLogon -Name $name) { Write-Output "Automatic sign-in as $name is off." } }
        catch { Write-Output "Automatic sign-in as $name could NOT be turned off ($($_.Exception.Message)): turn it off by hand." }
    }
    # The employee's now: the mark, a standard user (noted for Restore-Backup.ps1 first)
    if ($description -cne $mark) {
        Set-LocalUser -Name $name -Description $mark -ErrorAction Stop
        if ($description) { Write-Output "The account $name's description ""$description"" is the employee's mark now." }
    }
    try { Add-LocalGroupMember -SID $script:WmUsersSid -Member $user.SID.Value -ErrorAction Stop }
    catch { if ([string]$_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw } }
    if ($wasAdmin) {
        Add-Content -LiteralPath $script:WmDemotedFile -Value $user.SID.Value -Encoding ASCII -ErrorAction Stop
        Remove-WmAdminMember -Sid $user.SID.Value
        Write-Output "The account $name was an administrator: now a standard user (Restore-Backup.ps1 makes it one again)."
    }
    if ($noPassword) {
        Write-Output "The account $name is the employee's now. It had no password: they set one at their next sign-in at this computer (at least $length characters); until then anyone at the console can sign in to it, as before."
    } else {
        Write-Output "The account $name is the employee's now: a standard user, its password as it was."
    }
}

# The sessions of a local account (the console's and Remote Desktop's, active or disconnected), told by the SID of the
# user's token (a name could be another account's, renamed), through Windows' terminal services API; and their
# signing out (waited for). Not UserSession.ps1's Get-WmUserSessions: the sessions to run a script in, active only.
function Initialize-WmAccountSessionNative {
    if ('WmAccountSessionNative' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class WmAccountSessionNative {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct SessionInfo { public int SessionId; public string WinStationName; public int State; }
    [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW", SetLastError = true)] static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr info, out int count);
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr memory);
    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int sessionId, out IntPtr token);
    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSLogoffSession(IntPtr server, int id, bool wait);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    // The sessions whose user is the account of that SID
    public static int[] Of(string sid) {
        IntPtr info; int count;
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out info, out count)) throw new Win32Exception();
        List<int> ids = new List<int>();
        try {
            int size = Marshal.SizeOf(typeof(SessionInfo));
            for (int i = 0; i < count; i++) {
                SessionInfo s = (SessionInfo)Marshal.PtrToStructure(new IntPtr(info.ToInt64() + i * size), typeof(SessionInfo));
                IntPtr token;
                if (!WTSQueryUserToken(s.SessionId, out token)) continue;   // no user in it (session 0, the sign-in screen)
                try {
                    using (WindowsIdentity id = new WindowsIdentity(token)) {
                        if (id.User != null && string.Equals(id.User.Value, sid, StringComparison.OrdinalIgnoreCase)) ids.Add(s.SessionId);
                    }
                } finally { CloseHandle(token); }
            }
        } finally { WTSFreeMemory(info); }
        return ids.ToArray();
    }
    public static void Logoff(int id) { if (!WTSLogoffSession(IntPtr.Zero, id, true)) throw new Win32Exception(); }
    // The processes whose token's user is the account of that SID, in any session (a task of its own, runas, what a
    // sign-out left)
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfoEx { public int SessionId; public int ProcessId; public IntPtr ProcessName; public IntPtr UserSid; public int Threads, Handles, Pagefile, PeakPagefile, WorkingSet, PeakWorkingSet; public long UserTime, KernelTime; }
    [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateProcessesExW", SetLastError = true)] static extern bool WTSEnumerateProcessesEx(IntPtr server, ref int level, int session, out IntPtr info, out int count);
    [DllImport("wtsapi32.dll", EntryPoint = "WTSFreeMemoryExW")] static extern bool WTSFreeMemoryEx(int type, IntPtr memory, int count);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int access, bool inherit, int id);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, int access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr info, int length, out int needed);
    // The user of a process opened by its handle (TokenUser), null when it can't be read
    static string UserOf(IntPtr process) {
        IntPtr token;
        if (!OpenProcessToken(process, 0x8, out token)) return null;   // TOKEN_QUERY
        try {
            int needed;
            GetTokenInformation(token, 1, IntPtr.Zero, 0, out needed);   // TokenUser
            if (needed <= 0) return null;
            IntPtr buffer = Marshal.AllocHGlobal(needed);
            try {
                if (!GetTokenInformation(token, 1, buffer, needed, out needed)) return null;
                return new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value;   // TOKEN_USER: SID_AND_ATTRIBUTES, its SID first
            } finally { Marshal.FreeHGlobal(buffer); }
        } finally { CloseHandle(token); }
    }
    // Ends the processes of that SID: each opened by its id, its user read again on that handle (an id freed meanwhile
    // may be another's process), ended through the same handle. How many ended.
    public static int EndProcessesOf(string sid) {
        int ended = 0;
        foreach (int id in ProcessesOf(sid)) {
            IntPtr h = OpenProcess(0x1001, false, id);   // PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION
            if (h == IntPtr.Zero) continue;
            try {
                if (string.Equals(UserOf(h), sid, StringComparison.OrdinalIgnoreCase) && TerminateProcess(h, 1)) ended++;
            } finally { CloseHandle(h); }
        }
        return ended;
    }
    public static int[] ProcessesOf(string sid) {
        int level = 1; IntPtr info; int count;
        if (!WTSEnumerateProcessesEx(IntPtr.Zero, ref level, -2, out info, out count)) throw new Win32Exception();   // WTS_ANY_SESSION
        List<int> ids = new List<int>();
        try {
            int size = Marshal.SizeOf(typeof(ProcessInfoEx));
            for (int i = 0; i < count; i++) {
                ProcessInfoEx p = (ProcessInfoEx)Marshal.PtrToStructure(new IntPtr(info.ToInt64() + i * size), typeof(ProcessInfoEx));
                if (p.UserSid != IntPtr.Zero && string.Equals(new SecurityIdentifier(p.UserSid).Value, sid, StringComparison.OrdinalIgnoreCase)) ids.Add(p.ProcessId);
            }
        } finally { WTSFreeMemoryEx(1, info, count); }   // WTSTypeProcessInfoLevel1
        return ids.ToArray();
    }
}
'@
}
function Get-WmAccountSessionIds { param([Parameter(Mandatory = $true)][string]$Sid) Initialize-WmAccountSessionNative; @([WmAccountSessionNative]::Of($Sid)) }
function Close-WmSessionById { param([Parameter(Mandatory = $true)][int]$Id) Initialize-WmAccountSessionNative; [WmAccountSessionNative]::Logoff($Id) }
# A local account's sessions signed out; how many there were
function Stop-WmAccountSessions {
    param([Parameter(Mandatory = $true)][string]$Sid)
    $ids = @(Get-WmAccountSessionIds -Sid $Sid)
    foreach ($id in $ids) { Close-WmSessionById -Id $id }
    $ids.Count
}

# A local account's processes outside its sessions ended (a scheduled task of its own, runas from another's session):
# they would keep its profile loaded, or change it during the copy. How many there were.
function Get-WmAccountProcessIds { param([Parameter(Mandatory = $true)][string]$Sid) Initialize-WmAccountSessionNative; @([WmAccountSessionNative]::ProcessesOf($Sid)) }
function Stop-WmAccountProcesses { param([Parameter(Mandatory = $true)][string]$Sid) Initialize-WmAccountSessionNative; [WmAccountSessionNative]::EndProcessesOf($Sid) }
# Its sessions signed out and its other processes ended, said in the job's output
function Stop-WmAccountUse {
    param([Parameter(Mandatory = $true)][string]$Sid)
    $signedOut = Stop-WmAccountSessions -Sid $Sid
    if ($signedOut -gt 0) { Write-Output "Its $signedOut session(s) signed out." }
    try { $ended = Stop-WmAccountProcesses -Sid $Sid } catch { Write-Output "Its other processes couldn't be read ($($_.Exception.Message))."; return }
    if ($ended -gt 0) { Write-Output "Its $ended other process(es) ended." }
}

# An account's profile as Windows keeps it (Win32_UserProfile: its folder, whether it is loaded), $null for none; and
# its removal as Windows does it (the folder and its registry)
function Get-WmUserProfile {
    param([Parameter(Mandatory = $true)][string]$Sid)
    if ($Sid -cnotmatch '^S-1-5-21(-\d+){4}\z') { throw "Not a local account's SID: $Sid" }
    Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$Sid'" -ErrorAction Stop | Select-Object -First 1
}
function Remove-WmUserProfile { param([Parameter(Mandatory = $true)]$UserProfile) Remove-CimInstance -InputObject $UserProfile -ErrorAction Stop }

# The account an employee-remove or employee-leave job names, checked: a local account's name, this employee's mark
# exactly, local, not one Windows makes nor the computer's administrator account (by its SID; the state's settings
# read strictly). Returns it; throws, leaving it as it is, otherwise.
function Get-WmEmployeeAccountChecked {
    param([Parameter(Mandatory = $true)][string]$Account, [Parameter(Mandatory = $true)][string]$Employee)
    if ($Account -cnotmatch $script:WmWindowsAccountName -or $Account -match '[\p{Cc}\p{Cf}\p{Co}\p{Zl}\p{Zp}]') { throw "The account's name '$Account' isn't a local account's name." }
    Assert-WmEmployeeValues -Employee $Employee -NoLength
    $mark = $script:WmEmployeeMarkPrefix + $Employee
    $user = Get-WmLocalUserOrNull -Name $Account
    if ($null -eq $user) { throw "No local account named $Account on this computer." }
    if ([string]$user.Description -cne $mark) { throw "The account $Account isn't this employee's (its description isn't their mark): left as it is." }
    $sid = [string]$user.SID.Value
    $rid = [long]($sid -split '-')[-1]
    if ($script:WmBuiltinRids -contains $rid -or ($user.PrincipalSource -and [string]$user.PrincipalSource -ne 'Local')) {
        throw "The account $Account is one Windows makes, or not a local one: left as it is."
    }
    $admin = Get-WmStateAdminAccount -Strict
    $adminUser = if ($admin) { Get-WmLocalUserOrNull -Name $admin } else { $null }
    if ($adminUser -and [string]$adminUser.SID.Value -eq $sid) { throw "The account $Account is the computer's administrator account: left as it is." }
    $user
}

# An account's profile once Windows has unloaded it after the sign-out, waited for 2 minutes at most: Profile ($null
# for none, or one gone meanwhile; Loaded still when the wait ran out) and Seconds waited
function Wait-WmProfileUnloaded {
    param([Parameter(Mandatory = $true)][string]$Sid)
    $userProfile = Get-WmUserProfile -Sid $Sid
    $waited = 0
    while ($userProfile -and $userProfile.Loaded -and $waited -lt $script:WmProfileUnloadSeconds) {
        Start-Sleep -Seconds 2
        $waited += 2
        $userProfile = Get-WmUserProfile -Sid $Sid
    }
    [pscustomobject]@{ Profile = $userProfile; Seconds = $waited }
}

# Automatic sign-in as a leaving employee's account turned off (its password would stay in the registry or the LSA);
# a failure said, not stopping the job
function Disable-WmEmployeeAutoLogon {
    param([Parameter(Mandatory = $true)][string]$Name)
    try { if (Disable-WmAutoLogon -Name $Name) { Write-Output "Automatic sign-in as $Name is off." } }
    catch { Write-Output "Automatic sign-in as $Name could NOT be turned off ($($_.Exception.Message)): turn it off by hand." }
}

# Removing (employee-remove): the employee's account and its profile, once they have left. Decided 2026-12-14: only a
# disabled account, as employee-leave leaves it, so a removal signed by mistake can't take the data of someone
# working. Its sessions signed out first (a disabled account's may still be open), the profile removed as Windows does
# it (its other processes ended first, which would keep it loaded), then the account; a profile that can't be removed
# keeps the account, so the job can run again. The account is
# read again (still disabled, still the employee's) before the profile and the account go: a job of the same computer
# may change it meanwhile. Automatic sign-in as it is turned off (its password would stay in the registry or the LSA).
# Its SID stays in state\accounts-demoted.txt, which other jobs may write at the same time: Restore-Backup.ps1 skips
# an account that is gone. Only an account with this employee's mark; never one Windows makes, the computer's
# administrator account, nor one not local.
$script:WmProfileUnloadSeconds = 120
function Invoke-WmEmployeeRemove {
    param([Parameter(Mandatory = $true)][string]$Account, [Parameter(Mandatory = $true)][string]$Employee)
    $user = Get-WmEmployeeAccountChecked -Account $Account -Employee $Employee
    $mark = $script:WmEmployeeMarkPrefix + $Employee
    $sid = [string]$user.SID.Value
    if ($user.Enabled) {
        throw "The account $Account is enabled: an employee who left has theirs disabled first (employee-leave). Left as it is."
    }
    $name = $user.Name
    Stop-WmAccountUse -Sid $sid
    Disable-WmEmployeeAutoLogon -Name $name
    # Still disabled, still the employee's: read again by its SID before each removal
    $still = {
        $now = Get-LocalUser -SID $user.SID -ErrorAction Stop
        if ($now.Enabled -or [string]$now.Description -cne $mark) { throw "The account $name was enabled or changed meanwhile: left as it is." }
    }
    $waited = Wait-WmProfileUnloaded -Sid $sid
    $userProfile = $waited.Profile
    if ($userProfile) {
        if ($userProfile.Loaded) { throw "The profile $($userProfile.LocalPath) is still in use $($waited.Seconds) seconds after the sign-out: the account stays; the job can run again." }
        & $still
        Remove-WmUserProfile -UserProfile $userProfile
        Write-Output "Its profile $($userProfile.LocalPath) was removed."
    } else {
        Write-Output 'It has no profile on this computer.'
    }
    & $still
    Remove-LocalUser -SID $user.SID -ErrorAction Stop
    Write-Output "The account $name was removed."
}

# robocopy with the share's login on the network only: a logon session of its own (LogonUser's
# LOGON32_LOGON_NEW_CREDENTIALS), so locally it is still SYSTEM (its backup privilege too) and the login goes only
# with what robocopy opens on the network. Nothing of it stays in SYSTEM's own session (every service's): no other
# process uses the share's login, no other login of SYSTEM's to that server meets it (error 1219), two jobs don't
# share it, and it ends with robocopy, a job killed at its time limit too. The password never on a command line.
function Initialize-WmNetOnlyNative {
    if ('WmNetOnly' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class WmNetOnly {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct StartupInfo {
        public int cb; public string lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] struct ProcessInformation { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool LogonUserW(string user, string domain, string password, int type, int provider, out IntPtr token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessAsUserW(IntPtr token, string application, StringBuilder commandLine, IntPtr processAttributes,
        IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory, ref StartupInfo startup, out ProcessInformation info);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr handle, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr handle, out int code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateJobObjectW(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr job, int cls, ref ExtendedLimit info, int length);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [StructLayout(LayoutKind.Sequential)]
    struct BasicLimit {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)] struct IoCounters { public ulong Reads, Writes, Others, ReadBytes, WriteBytes, OtherBytes; }
    [StructLayout(LayoutKind.Sequential)]
    struct ExtendedLimit { public BasicLimit Basic; public IoCounters Io; public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed; }
    // Runs commandLine (application, hidden, the caller's environment) and waits for its exit code. The process is in
    // a job object that ends it when the job's handle closes: when this process ends, however it is killed, robocopy
    // and its logon session (the share's login) end with it.
    public static int Run(string application, string commandLine, string user, string domain, string password) {
        IntPtr token;
        if (!LogonUserW(user, domain, password, 9, 3, out token)) throw new Win32Exception(Marshal.GetLastWin32Error(), "LogonUser");   // NEW_CREDENTIALS, WINNT50
        ProcessInformation pi = new ProcessInformation();
        IntPtr job = IntPtr.Zero;
        try {
            job = CreateJobObjectW(IntPtr.Zero, null);
            if (job == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObject");
            ExtendedLimit limit = new ExtendedLimit();
            limit.Basic.LimitFlags = 0x2000;   // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if (!SetInformationJobObject(job, 9, ref limit, Marshal.SizeOf(typeof(ExtendedLimit))))   // JobObjectExtendedLimitInformation
                throw new Win32Exception(Marshal.GetLastWin32Error(), "SetInformationJobObject");
            StartupInfo si = new StartupInfo();
            si.cb = Marshal.SizeOf(typeof(StartupInfo));
            if (!CreateProcessAsUserW(token, application, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, false, 0x08000004,
                    IntPtr.Zero, null, ref si, out pi))   // CREATE_NO_WINDOW | CREATE_SUSPENDED
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessAsUser");
            if (!AssignProcessToJobObject(job, pi.hProcess)) {
                int e = Marshal.GetLastWin32Error();
                TerminateProcess(pi.hProcess, 1);
                throw new Win32Exception(e, "AssignProcessToJobObject");
            }
            ResumeThread(pi.hThread);
            WaitForSingleObject(pi.hProcess, 0xFFFFFFFF);
            int code;
            if (!GetExitCodeProcess(pi.hProcess, out code)) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetExitCodeProcess");
            return code;
        } finally {
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            if (job != IntPtr.Zero) CloseHandle(job);
            CloseHandle(token);
        }
    }
}
'@
}

# What of a profile robocopy copies, read before it (FindFirstFileEx with the backup privilege, as robocopy /B reads;
# long paths too): the files it copies (Files, Bytes); those it leaves out and the job lists: encrypted by EFS
# (Encrypted: a raw copy to a share came out empty, trial 30), OneDrive's kept only in the cloud (CloudFiles,
# CloudDirs: a cloud file's reparse point, OFFLINE or RECALL_ON_DATA_ACCESS; a folder RECALL_ON_OPEN: SYSTEM can't
# fetch them), marked offline otherwise (Offline: robocopy's /XA:O leaves them out), ones no copy can read (Special:
# Unix sockets, WSL's links and devices, apps' aliases); folders it couldn't read (Unread). Junctions and symbolic
# links are passed by, as robocopy's /XJ does (a profile's old junctions would loop; a link could lead out of the
# profile), and the folders in $Skip. ExcludeFiles and ExcludeDirs are the cloud's and the special ones robocopy is to
# leave out, whole; each list to show holds 1000 at most, its count in *Count.
function Initialize-WmProfileScanNative {
    if ('WmProfileScan' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public sealed class WmProfileScan {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FindData {
        public uint Attributes; public uint C1, C2, A1, A2, W1, W2; public uint SizeHigh, SizeLow, Tag, Reserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string Alternate;
    }
    // TOKEN_PRIVILEGES with one LUID_AND_ATTRIBUTES: a LUID is two 32-bit halves (aligned on 4, not 8)
    [StructLayout(LayoutKind.Sequential)] struct TokenPrivilege { public int Count; public uint LuidLow; public int LuidHigh; public int Attributes; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr FindFirstFileExW(string name, int level, out FindData data, int op, IntPtr filter, int flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool FindNextFileW(IntPtr h, out FindData data);
    [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr h);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, int access, out IntPtr token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivilege state, int length, IntPtr previous, IntPtr returned);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    const uint Directory = 0x10, Reparse = 0x400, OfflineAttribute = 0x1000, Encrypt = 0x4000, RecallOnOpen = 0x40000, RecallOnAccess = 0x400000;
    const uint MountPoint = 0xA0000003, SymLink = 0xA000000C;
    static readonly uint[] SpecialTags = { 0x80000023, 0xA000001D, 0x8000001B, 0x80000024, 0x80000025, 0x80000026 };
    const int Max = 1000;
    public long Files, Bytes;
    public List<string> Encrypted = new List<string>(), CloudFiles = new List<string>(), CloudDirs = new List<string>(),
        Offline = new List<string>(), Special = new List<string>(), Unread = new List<string>();
    public int EncryptedCount, CloudFilesCount, CloudDirsCount, OfflineCount, SpecialCount, UnreadCount;
    public List<string> ExcludeFiles = new List<string>(), ExcludeDirs = new List<string>();
    static void Add(List<string> list, ref int count, string item) { count++; if (list.Count < Max) list.Add(item); }
    static bool Cloud(uint tag) { return (tag & 0xFFFF0FFF) == 0x9000001A; }
    // The backup privilege on (SYSTEM holds it): folders whose permissions leave SYSTEM out are read as robocopy /B does
    static void Backup() {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) return;   // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
        try {
            long luid;
            if (!LookupPrivilegeValueW(null, "SeBackupPrivilege", out luid)) return;
            TokenPrivilege p = new TokenPrivilege();
            p.LuidLow = (uint)(luid & 0xFFFFFFFF);
            p.LuidHigh = (int)(luid >> 32);
            p.Count = 1;
            p.Attributes = 2;   // SE_PRIVILEGE_ENABLED
            AdjustTokenPrivileges(token, false, ref p, 0, IntPtr.Zero, IntPtr.Zero);
        } finally { CloseHandle(token); }
    }
    public static WmProfileScan Of(string root, string[] skip) {
        Backup();
        WmProfileScan s = new WmProfileScan();
        HashSet<string> skipped = new HashSet<string>(skip, StringComparer.OrdinalIgnoreCase);
        Stack<string> dirs = new Stack<string>();
        dirs.Push(root.TrimEnd('\\'));
        while (dirs.Count > 0) {
            string dir = dirs.Pop();
            FindData d;
            IntPtr h = FindFirstFileExW(@"\\?\" + dir + @"\*", 1, out d, 0, IntPtr.Zero, 2);   // FindExInfoBasic, FIND_FIRST_EX_LARGE_FETCH
            if (h == new IntPtr(-1)) {
                int e = Marshal.GetLastWin32Error();
                if (e != 2 && e != 18) Add(s.Unread, ref s.UnreadCount, dir + " (error " + e + ")");
                continue;
            }
            try {
                do {
                    if (d.Name == "." || d.Name == "..") continue;
                    string path = dir + "\\" + d.Name;
                    uint tag = (d.Attributes & Reparse) != 0 ? d.Tag : 0;
                    if (tag == MountPoint || tag == SymLink) continue;
                    if ((d.Attributes & Directory) != 0) {
                        if (skipped.Contains(path)) continue;
                        if ((d.Attributes & (RecallOnOpen | RecallOnAccess)) != 0) { Add(s.CloudDirs, ref s.CloudDirsCount, path); s.ExcludeDirs.Add(path); continue; }
                        dirs.Push(path);
                    } else if ((d.Attributes & Encrypt) != 0) {
                        Add(s.Encrypted, ref s.EncryptedCount, path);
                    } else if (Array.IndexOf(SpecialTags, tag) >= 0) {
                        Add(s.Special, ref s.SpecialCount, path);
                        s.ExcludeFiles.Add(path);
                    } else if ((d.Attributes & RecallOnAccess) != 0 || ((d.Attributes & OfflineAttribute) != 0 && Cloud(tag))) {
                        Add(s.CloudFiles, ref s.CloudFilesCount, path);
                        if ((d.Attributes & OfflineAttribute) == 0) s.ExcludeFiles.Add(path);
                    } else if ((d.Attributes & OfflineAttribute) != 0) {
                        Add(s.Offline, ref s.OfflineCount, path);
                    } else {
                        s.Files++;
                        s.Bytes += ((long)d.SizeHigh << 32) | d.SizeLow;
                    }
                } while (FindNextFileW(h, out d));
            } finally { FindClose(h); }
        }
        return s;
    }
}
'@
}
function Get-WmProfileScan {
    param([Parameter(Mandatory = $true)][string]$Path, [string[]]$Skip = @())
    Initialize-WmProfileScanNative
    [WmProfileScan]::Of($Path, $Skip)
}

# A profile's folders robocopy leaves out: the apps' aliases (no copy can read them, error 1920), the temporary files,
# OneDrive's program (installed for each user)
function Get-WmProfileSkipped {
    param([Parameter(Mandatory = $true)][string]$Path)
    @('AppData\Local\Microsoft\WindowsApps', 'AppData\Local\Temp', 'AppData\Local\Microsoft\OneDrive') | ForEach-Object { Join-Path $Path $_ }
}

# robocopy of a profile in backup mode (/B: past the files' permissions, as SYSTEM may), going on file by file where a
# copy before stopped (a file there already, of the same size and time, is passed by); the folders in $Skip and the
# files in $SkipFiles left out, as many as its command line holds (the rest fail, and are taken as left out). With
# $ShareUser (DOMAIN\user, user@domain, or an account of the share's server: user, .\user), the share's login on the
# network only (Initialize-WmNetOnlyNative); without, the computer's own. Its log in Unicode at $Log; returns robocopy's
# exit code (bits: 1 copied, 2 extra, 4 mismatched, 8 failed, 16 none; another value: it didn't run as robocopy).
$script:WmMaxCommandLine = 30000
function Invoke-WmRobocopy {
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Destination,
          [Parameter(Mandatory = $true)][string]$Log, [string[]]$Skip = @(), [string[]]$SkipFiles = @(),
          [AllowEmptyString()][string]$ShareUser = '', [AllowEmptyString()][string]$SharePassword = '')
    $arguments = New-Object System.Collections.Generic.List[string]
    foreach ($a in @($Source, $Destination, '/E', '/B', '/COPY:DAT', '/DCOPY:T', '/XJ', '/XA:EO', '/R:1', '/W:1', '/NP', '/NDL', '/NFL', '/BYTES', "/UNILOG:$Log")) { $arguments.Add($a) }
    $length = ($arguments | Measure-Object -Property Length -Sum).Sum + 200
    foreach ($group in @(@{ Switch = '/XD'; Paths = $Skip }, @{ Switch = '/XF'; Paths = $SkipFiles })) {
        if (@($group.Paths).Count -eq 0) { continue }
        $arguments.Add($group.Switch)
        foreach ($p in $group.Paths) {
            if ($length + $p.Length + 3 -gt $script:WmMaxCommandLine) { break }
            $arguments.Add($p)
            $length += $p.Length + 3
        }
    }
    if (-not $ShareUser) {
        $argv = $arguments.ToArray()
        $null = & robocopy.exe @argv
        return $LASTEXITCODE
    }
    # Each argument quoted when it holds a space: none holds a quote nor ends in a backslash (the values' rules)
    $commandLine = (@('robocopy.exe') + @($arguments) | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    # DOMAIN\user, user@domain; a bare name or .\name is an account of the share's server (as Windows takes it there)
    $domain = $null
    $user = $ShareUser
    if ($ShareUser -match '^(?<domain>[^\\@]+)\\(?<user>[^\\]+)$') { $domain = $Matches['domain']; $user = $Matches['user'] }
    if ($user -notmatch '@' -and (-not $domain -or $domain -eq '.')) { $domain = ([regex]::Match($Destination, '^\\\\([^\\]+)\\')).Groups[1].Value }
    Initialize-WmNetOnlyNative
    [WmNetOnly]::Run((Join-Path $env:SystemRoot 'System32\Robocopy.exe'), $commandLine, $user, $domain, $SharePassword)
}

# What a robocopy log says it couldn't do, each once (a line "... ERROR 5 (0x00000005) Copying File C:\Users\...": the
# words in Windows' language, the code and the path not): a path under $Source with its error (Folder when robocopy
# ends it with a backslash), or, Source $false, a line that names none of the profile's (the share's folders, say)
function Read-WmRobocopyFailures {
    param([Parameter(Mandatory = $true)][string]$Log, [Parameter(Mandatory = $true)][string]$Source)
    if (-not (Test-Path -LiteralPath $Log)) { return @() }
    $root = $Source.TrimEnd('\') + '\'
    $seen = [ordered]@{}
    foreach ($line in (Get-Content -LiteralPath $Log -Encoding Unicode)) {
        if ($line -notmatch '\s(\d+) \(0x[0-9A-Fa-f]{8}\) (.*)$') { continue }
        $number = [long]$Matches[1]
        $rest = $Matches[2].Trim()
        if ($line -match '\s(\d+) \(0x[0-9A-Fa-f]{8}\) .*?\s([A-Za-z]:\\.*?)(\\?)\s*$' -and ($Matches[2] + '\').StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
            $item = [pscustomobject]@{ Path = $Matches[2]; Error = $number; Folder = [bool]$Matches[3]; Source = $true }
        } else {
            $item = [pscustomobject]@{ Path = $rest; Error = $number; Folder = $false; Source = $false }
        }
        if (-not $seen.Contains($item.Path)) { $seen[$item.Path] = $item }
    }
    @($seen.Values)
}

# Leaving (employee-leave): the employee's account disabled at once (no new sign-in), its sessions signed out and its
# other processes ended, automatic sign-in as it off; then, when the job names a share, its profile copied there by
# robocopy in backup mode, into <share>\<account>-<leave date>\<computer> (decided 2026-12-14: one folder for each
# leaver, one inside for each of their computers, whatever day the copy runs). The share's login comes from the job's
# secrets LeaversShareUser and LeaversSharePassword (both or neither: without them, the computer's own), used by
# robocopy alone on the network (Invoke-WmRobocopy). Left out, and said: files encrypted by EFS (they stay in the
# profile on this computer), OneDrive's kept only in the cloud (they stay in the company's Microsoft 365), files marked
# offline, ones no copy can read, the apps' aliases, the temporary files, OneDrive's program. A copy cut short is gone
# on with by the next job, file by file; files robocopy couldn't copy are listed and the job fails, so the panel
# doesn't take the copy as done. The account and its profile stay (employee-remove takes them). Only an account with
# this employee's mark; never one Windows makes, the computer's administrator account, nor one not local.
$script:WmShareRoot = '^\\\\[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\\[^\\/:*?"<>|.\s][^\\/:*?"<>|]{0,79}'
$script:WmLeaversShare = $script:WmShareRoot + '(?:\\[^\\/:*?"<>|.\s][^\\/:*?"<>|]{0,79}){0,7}\z'
$script:WmMaxListed = 50
function Write-WmListed {
    param([string[]]$Items, [int]$Count)
    $Items | Select-Object -First $script:WmMaxListed | ForEach-Object { Write-Output "  $_" }
    if ($Count -gt $script:WmMaxListed) { Write-Output "  ... and $($Count - $script:WmMaxListed) more." }
}
function Invoke-WmEmployeeLeave {
    param([Parameter(Mandatory = $true)][string]$Account, [Parameter(Mandatory = $true)][string]$Employee,
          [AllowEmptyString()][string]$Share = '', [Parameter(Mandatory = $true)][string]$LeaveDate,
          [AllowEmptyString()][string]$ShareUser = '', [AllowEmptyString()][string]$SharePassword = '')
    if ($LeaveDate -cnotmatch '^20\d\d-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\z') { throw "The leave date '$LeaveDate' isn't a date (YYYY-MM-DD)." }
    if ($Share -and ($Share -cnotmatch $script:WmLeaversShare -or $Share -match '[\p{Cc}\p{Cf}\p{Co}\p{Zl}\p{Zp}]')) { throw "The share '$Share' isn't a share's path (\\server\share\folder)." }
    if ([bool]$ShareUser -ne [bool]$SharePassword) { throw 'The share''s login needs both secrets, LeaversShareUser and LeaversSharePassword, or neither.' }
    $user = Get-WmEmployeeAccountChecked -Account $Account -Employee $Employee
    $sid = [string]$user.SID.Value
    $name = $user.Name
    if ($user.Enabled) {
        Disable-LocalUser -SID $user.SID -ErrorAction Stop
        Write-Output "The account $name is disabled."
    } else {
        Write-Output "The account $name was disabled already."
    }
    Stop-WmAccountUse -Sid $sid
    Disable-WmEmployeeAutoLogon -Name $name
    if (-not $Share) { Write-Output 'No share given: its profile stays on this computer, not copied.'; return }
    $waited = Wait-WmProfileUnloaded -Sid $sid
    $userProfile = $waited.Profile
    if (-not $userProfile) { Write-Output 'It has no profile on this computer: nothing to copy.'; return }
    if ($userProfile.Loaded) { throw "The profile $($userProfile.LocalPath) is still in use $($waited.Seconds) seconds after the sign-out: not copied; the job can run again." }
    $source = [string]$userProfile.LocalPath
    $destination = '{0}\{1}-{2}\{3}' -f $Share.TrimEnd('\'), $name, $LeaveDate, $env:COMPUTERNAME
    $skip = @(Get-WmProfileSkipped -Path $source)
    $scan = Get-WmProfileScan -Path $source -Skip $skip
    # robocopy's log, which says what failed, in a new folder only SYSTEM and the administrators may open, not in
    # SYSTEM's TEMP, whose folders any user may make files in (a log of theirs there first, kept open, would be read)
    $work = New-WmPrivateDir -Prefix 'employee-leave'
    $failed = @()
    $other = @()
    try {
        $log = Join-Path $work 'robocopy.log'
        $code = Invoke-WmRobocopy -Source $source -Destination $destination -Log $log -Skip (@($skip) + @($scan.ExcludeDirs)) `
            -SkipFiles @($scan.ExcludeFiles) -ShareUser $ShareUser -SharePassword $SharePassword
        $lines = @(Get-Content -LiteralPath $log -Encoding Unicode -ErrorAction SilentlyContinue)
        $tail = (@($lines | Where-Object { $_ -match '\(0x[0-9A-Fa-f]{8}\)' } | Select-Object -Last 3) -join ' ').Trim()
        # 16: nothing copied; below 0 or above: not robocopy's own end (it couldn't start, or was ended)
        if ($code -lt 0 -or $code -ge 16) { throw "robocopy couldn't copy the profile to $destination (exit code $code): $tail The job can run again." }
        # Its summary, the numbers of its table (in any language): robocopy got to the end
        if (-not @($lines | Where-Object { $_ -match ':\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s*$' }).Count) {
            throw "robocopy didn't finish the copy to $destination (exit code $code, no summary in its log): the job can run again to go on."
        }
        if ($code -band 8) {
            # Below 8 every file is copied, a retry's too; the cloud's and the special ones are left out, not failed
            $raw = @(Read-WmRobocopyFailures -Log $log -Source $source)
            $files = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($f in $scan.ExcludeFiles) { $null = $files.Add($f) }
            $failed = @($raw | Where-Object { $_.Source } | Where-Object {
                $p = $_.Path
                -not ($files.Contains($p) -or @($scan.ExcludeDirs | Where-Object { ($p + '\').StartsWith($_ + '\', [StringComparison]::OrdinalIgnoreCase) }).Count)
            })
            $other = @($raw | Where-Object { -not $_.Source })
            if ($raw.Count -eq 0) { $other = @([pscustomobject]@{ Path = "exit code $code, its log naming nothing"; Error = 0; Folder = $false; Source = $false }) }
        }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    $mismatch = [bool]($code -band 4)
    $complete = $failed.Count -eq 0 -and $other.Count -eq 0 -and -not $mismatch
    $megabytes = ([Math]::Round($scan.Bytes / 1MB, 1)).ToString([Globalization.CultureInfo]::InvariantCulture)
    if ($complete) {
        Write-Output ("Its profile {0} is copied to {1}: {2} files, {3} MB." -f $source, $destination, $scan.Files, $megabytes)
    } else {
        Write-Output ("Its profile {0} is copied to {1} in part." -f $source, $destination)
    }
    Write-Output 'Left out: the apps'' aliases, the temporary files, OneDrive''s program.'
    if ($scan.EncryptedCount -gt 0) {
        Write-Output "$($scan.EncryptedCount) file(s) encrypted by EFS stay in the profile on this computer, not copied:"
        Write-WmListed -Items $scan.Encrypted -Count $scan.EncryptedCount
    }
    if ($scan.CloudFilesCount + $scan.CloudDirsCount -gt 0) {
        Write-Output "$($scan.CloudFilesCount) file(s) and $($scan.CloudDirsCount) folder(s) of OneDrive kept only in the cloud left out: they stay in the company's Microsoft 365."
    }
    if ($scan.OfflineCount -gt 0) {
        Write-Output "$($scan.OfflineCount) file(s) marked offline left out (robocopy copies none), they stay in the profile on this computer:"
        Write-WmListed -Items $scan.Offline -Count $scan.OfflineCount
    }
    if ($scan.SpecialCount -gt 0) {
        Write-Output "$($scan.SpecialCount) file(s) no copy can read (sockets, WSL's links, apps' aliases) left out:"
        Write-WmListed -Items $scan.Special -Count $scan.SpecialCount
    }
    if ($scan.UnreadCount -gt 0) {
        Write-Output "$($scan.UnreadCount) folder(s) couldn't be read before the copy:"
        Write-WmListed -Items $scan.Unread -Count $scan.UnreadCount
    }
    if ($failed.Count -gt 0) {
        Write-Output "$($failed.Count) file(s) or folder(s) of the profile couldn't be copied:"
        Write-WmListed -Items @($failed | ForEach-Object { '{0} (error {1})' -f $_.Path, $_.Error }) -Count $failed.Count
    }
    if ($other.Count -gt 0) {
        Write-Output 'robocopy also failed at:'
        Write-WmListed -Items @($other | ForEach-Object { $_.Path }) -Count $other.Count
    }
    if ($mismatch) { Write-Output "robocopy found files and folders of the same names, one a file and the other a folder, in $destination already (exit code $code)." }
    if (-not $complete) { throw "The copy isn't complete (listed above): the job can run again to go on." }
    Write-Output 'The copy is complete.'
}

# Whether a local account is an employee's (its description the mark, a local account)
function Test-WmEmployeeAccount {
    param($User)
    [string]$User.Description -cmatch '^wmanager:e:[0-9a-f]{32}\z' -and @('', 'Local') -contains [string]$User.PrincipalSource
}

# Each hour (Invoke-Jobs, as SYSTEM), on an employee's account once it has a password of its own (no longer expired,
# one set):
# - "password required": employee-join can't enable an account with it while its empty password is shorter than the
#   minimum length, so each starts with the length alone (decided 2026-12-13: both from then on);
# - "the password never expires" (decided 2026-12-13, as Microsoft's security baseline and NIST advise): only then,
#   as Windows asks for no new password at the next sign-in while it is set.
# One account that can't be read or set is a warning, the others go on. $true when an employee's account changed
# since the state last kept (made, gone, enabled, disabled, its first password set, now required): the inventory is
# read again then, so the panel and the alert after 24 hours know within the hour; the state is kept
# (Save-WmEmployeeAccounts) once that inventory is written, so a failed one is read again the next hour.
function Sync-WmEmployeeAccounts {
    $seen = [ordered]@{}
    foreach ($u in @(Get-LocalUser | Where-Object { Test-WmEmployeeAccount $_ } | Sort-Object Name)) {
        try {
            $flags = Get-WmUserFlags -Name $u.Name
            $expired = [bool]($flags -band $script:WmPasswordExpired)
            if (-not $expired -and $null -ne $u.PasswordLastSet) {
                $want = ($flags -band (-bnot $script:WmPasswdNotReqd)) -bor $script:WmDontExpirePassword
                if ($want -ne $flags) {
                    $null = Set-WmUserFlags -Name $u.Name -Flags $want
                    $flags = $want
                    Write-WmLog -Key 'jobs.password_required' -Arguments @($u.Name)
                }
            }
            $seen[$u.Name] = '{0}{1}{2}' -f [int][bool]$u.Enabled, [int]$expired, [int](-not ($flags -band $script:WmPasswdNotReqd))
        } catch {
            $seen[$u.Name] = '?'
            Write-WmLog -Key 'jobs.password_required_failed' -Arguments @($u.Name, (Get-WmErrorText $_)) -Level warn
        }
    }
    $script:WmEmployeeAccountsNow = $seen | ConvertTo-Json -Compress
    $before = ''
    try { $before = [IO.File]::ReadAllText($script:WmEmployeeAccountsFile) } catch { }
    -not ($script:WmEmployeeAccountsNow -ceq $before)
}

# Keeps the employees' accounts' state Sync-WmEmployeeAccounts read last (once the inventory with it is written)
function Save-WmEmployeeAccounts {
    if ($null -eq $script:WmEmployeeAccountsNow) { return }
    [IO.File]::WriteAllText($script:WmEmployeeAccountsFile, $script:WmEmployeeAccountsNow, (New-Object Text.UTF8Encoding $false))
}

# --- A Windows reset (v1.3, requirement 31; docs/v1.3.md "reset")

# reagentc, a function of its own for the tests: its output, and its exit code last.
function Invoke-WmResetReagentc {
    param([string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $out = & (Join-Path $env:SystemRoot 'System32\reagentc.exe') @Arguments 2>&1 | Out-String
    $out.Trim()
    $LASTEXITCODE
}

# Whether Windows' recovery environment is on: its location, which reagentc /info names only then (its words are the
# system's language, the path isn't; a recovery image's location, which it may name too, isn't WindowsRE's).
function Test-WmResetRecovery {
    $r = @(Invoke-WmResetReagentc -Arguments @('/info'))
    [bool]([string]$r[0] -match '\\\\\?\\GLOBALROOT\\[^\r\n]*\\WindowsRE')
}

# MDM_RemoteWipe's doWipeMethod, a function of its own for the tests: the WMI bridge's method, as SYSTEM; its return
# value (0: Windows restarts into the reset some seconds after).
function Invoke-WmResetMethod {
    $ns = 'root\cimv2\mdm\dmmap'
    $instance = Get-CimInstance -Namespace $ns -ClassName MDM_RemoteWipe -Filter "ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'" -ErrorAction Stop
    if (-not $instance) { throw 'Windows has no MDM_RemoteWipe here' }
    $session = New-CimSession -ErrorAction Stop
    try {
        $params = New-Object Microsoft.Management.Infrastructure.CimMethodParametersCollection
        $params.Add([Microsoft.Management.Infrastructure.CimMethodParameter]::Create('param', '', 'String', 'In'))
        $r = $session.InvokeMethod($ns, $instance, 'doWipeMethod', $params)
        if ($r -and $r.ReturnValue -and $null -ne $r.ReturnValue.Value) { [long]$r.ReturnValue.Value } else { [long]0 }
    } finally {
        Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue
    }
}

# Windows' reset, "remove everything" (doWipeMethod: not the lost wipe's protected one, so a reset that fails leaves
# the computer usable). It needs the recovery environment, put back when it is off. The server marked the computer
# as being reset when the run started (its BitLocker keys deleted); a throw, before the call or by it, takes the mark
# off (the job's exit code). Windows restarts some seconds after the call, so the job's end may never be told.
function Invoke-WmWindowsReset {
    if (-not (Test-WmResetRecovery)) {
        $r = @(Invoke-WmResetReagentc -Arguments @('/enable'))
        if (-not (Test-WmResetRecovery)) { throw "Windows' recovery environment is off and couldn't be put back (reagentc /enable: exit code $($r[-1]): $($r[0])): no reset." }
        Write-Output "Windows' recovery environment was off: put back."
    }
    Write-Output "Windows' reset (remove everything) is called."
    $code = Invoke-WmResetMethod
    if ($code -ne 0) { throw "Windows didn't start its reset (doWipeMethod returned $code)." }
    Write-Output 'Windows restarts into its reset in a few seconds. The computer comes back as a new one: Windows'' setup asks for an account at its screen, then a person there installs wmanager from the company''s installer.'
}
