# OpenVPN configurations (v1.1, requirement 40): the library's `vpn-openvpn` item puts a group's .ovpn where OpenVPN
# (the package openvpn) takes it: config-auto, run by its service from the computer's start (OpenVPNService, as
# SYSTEM; a login from secrets in a file only SYSTEM and the administrators read), or config, listed in OpenVPN GUI
# for each person to connect. The item dot-sources this from %ProgramData%\wmanager\lib.
# Compatible with Windows PowerShell 5.1.

. (Join-Path $PSScriptRoot 'Profiles.ps1')

$script:WmOpenVpnRoot = $env:ProgramFiles
if (-not $script:WmOpenVpnRoot) { $script:WmOpenVpnRoot = 'C:\Program Files' }   # none outside Windows (the tests)
$script:WmOpenVpnRoot += '\OpenVPN'
$script:WmOpenVpnAuthDir = Join-Path $env:ProgramData 'wmanager\state\openvpn'

# What is wrong with the settings ('' none).
function Test-WmOpenVpnSettings {
    param([string]$Name, [string]$Mode, [string]$Config, [string]$LoginUser, [string]$LoginPassword)
    if ($Name -cnotmatch '^[A-Za-z0-9_.-]{1,32}$') { return "the configuration's name must be 1 to 32 of letters, digits and _ . -" }
    if ($Mode -cnotin @('auto', 'user')) { return "Mode must be auto or user" }
    if ($Mode -eq 'user' -and ($LoginUser -or $LoginPassword)) { return 'a login from secrets is for Mode auto only (OpenVPN GUI asks the person for theirs)' }
    if (($LoginUser -and -not $LoginPassword) -or ($LoginPassword -and -not $LoginUser)) { return 'a login needs both its user and its password' }
    if ($Config -notmatch '(?m)^\s*client\s*$' -and $Config -notmatch '(?m)^\s*remote\s+\S') { return 'the .ovpn is no client configuration (no client or remote line)' }
    # Files beside it aren't copied: its certificates and keys inline (<ca>...</ca>)
    foreach ($o in 'ca', 'cert', 'key', 'pkcs12', 'tls-auth', 'tls-crypt', 'tls-crypt-v2', 'secret', 'crl-verify', 'extra-certs', 'capath') {
        if ($Config -match "(?m)^\s*$o\s+(?!\[inline\])\S") { return "the .ovpn names a file for ${o}: put it inline (<${o}>...</${o}>), files beside it aren't copied" }
    }
    # Run by the service, nobody to ask: a login the server asks for comes from secrets (or inline)
    if ($Mode -eq 'auto' -and -not $LoginUser -and $Config -match '(?m)^\s*auth-user-pass\s*$' -and $Config -notmatch '<auth-user-pass>') {
        return 'the .ovpn asks a login (auth-user-pass) and Mode auto has nobody to ask: give LoginUserSecret and LoginPasswordSecret'
    }
    return ''
}

# The configuration as installed, CRLF line ends: with a login (Mode auto), its own auth-user-pass (a line or an inline
# block) replaced by one naming the login's file; else as it is (OpenVPN GUI asks the person).
function New-WmOpenVpnConfig {
    param([Parameter(Mandatory = $true)][string]$Config, [string]$AuthFile = '')
    $lines = @($Config -split "\r?\n")
    if ($AuthFile) {
        $Config = [regex]::Replace($Config, '(?s)<auth-user-pass>.*?</auth-user-pass>\r?\n?', '')
        $lines = @(($Config -split "\r?\n") | Where-Object { $_ -notmatch '^\s*auth-user-pass(\s|$)' })
    }
    while ($lines.Count -and -not $lines[-1].Trim()) { $lines = @($lines | Select-Object -First ($lines.Count - 1)) }
    if ($AuthFile) { $lines += 'auth-user-pass "' + $AuthFile.Replace('\', '\\') + '"' }
    return ($lines -join "`r`n") + "`r`n"
}

# The folder a mode's configurations are in.
function Get-WmOpenVpnDir {
    param([Parameter(Mandatory = $true)][string]$Mode)
    if ($Mode -eq 'auto') { return Join-Path $script:WmOpenVpnRoot 'config-auto' }
    return Join-Path $script:WmOpenVpnRoot 'config'
}

# A file written so only SYSTEM and the administrators read it (lib\Common.ps1), or every user too: made in the
# private folder (state\openvpn, its ACL set first) with its own ACL, then moved where it goes, so nobody reads it on
# the way (a folder of OpenVPN's lets Users read what it makes).
function Write-WmOpenVpnFile {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Text, [switch]$Users)
    New-Item -ItemType Directory -Force -Path $script:WmOpenVpnAuthDir, (Split-Path $Path -Parent) | Out-Null
    Set-WmExplicitAcl -Path $script:WmOpenVpnAuthDir
    $tmp = Join-Path $script:WmOpenVpnAuthDir ('new-' + [guid]::NewGuid().ToString('N'))
    try {
        [IO.File]::WriteAllText($tmp, $Text, (New-Object Text.UTF8Encoding $false))
        if ($Users) { Set-WmExplicitAcl -Path $tmp -ReadExecute @($script:WmUsersSid) } else { Set-WmExplicitAcl -Path $tmp }
        Move-Item -LiteralPath $tmp -Destination $Path -Force
    } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

# OpenVPN's automatic service (OpenVPNService, which runs config-auto), a feature its MSI doesn't install by default
# (2.6, 2.7): added to the installed OpenVPN (tried, 2.7.9); an upgrade of it keeps its features.
function Add-WmOpenVpnService {
    if (Get-Service -Name 'OpenVPNService' -ErrorAction SilentlyContinue) { return }
    $p = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
           Where-Object { $_.DisplayName -like 'OpenVPN 2.*' -and $_.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$' }) | Select-Object -First 1
    if (-not $p) { throw "OpenVPN's MSI isn't installed: its automatic service can't be added" }
    $r = Start-Process -FilePath 'msiexec.exe' -ArgumentList "/i $($p.PSChildName) ADDLOCAL=OpenVPN.Service /qn /norestart" -Wait -PassThru
    if (-not (Get-Service -Name 'OpenVPNService' -ErrorAction SilentlyContinue)) {
        # 1612, 1706: Windows lost its copy of the installer; installed again with every feature, it has the service
        throw "OpenVPN's automatic service wasn't added (msiexec exit $($r.ExitCode)): install OpenVPN again with it (the group's list: openvpn | --install-arguments=`"ADDLOCAL=ALL`" --force)"
    }
}

# OpenVPN's automatic service there, automatic and running (an upgrade of OpenVPN makes it again disabled: the group
# scripts' run repairs it, Repair-WmProfiles); -Restart: started again to read config-auto. $true when repaired.
function Repair-WmOpenVpnService {
    param([switch]$Restart)
    $repaired = -not (Get-Service -Name 'OpenVPNService' -ErrorAction SilentlyContinue)
    Add-WmOpenVpnService
    $s = Get-Service -Name 'OpenVPNService' -ErrorAction Stop
    if ([string]$s.StartType -ne 'Automatic') { Set-Service -Name 'OpenVPNService' -StartupType Automatic -ErrorAction Stop; $repaired = $true }
    if ($Restart) { Restart-Service -Name 'OpenVPNService' -Force -ErrorAction Stop }
    elseif ([string]$s.Status -ne 'Running') { Start-Service -Name 'OpenVPNService' -ErrorAction Stop; $repaired = $true }
    return $repaired
}

# The configuration set: in its mode's folder (and not in the other's), its login's file beside the state; the
# service started again for one run by it.
function Set-WmOpenVpnConfig {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Mode,
          [Parameter(Mandatory = $true)][string]$Config, [string]$LoginUser = '', [string]$LoginPassword = '')
    $auth = ''
    if ($LoginUser) {
        $auth = Join-Path $script:WmOpenVpnAuthDir "$Name.auth"
        Write-WmOpenVpnFile -Path $auth -Text ("$LoginUser`n$LoginPassword`n")
    } else {
        Remove-Item -LiteralPath (Join-Path $script:WmOpenVpnAuthDir "$Name.auth") -Force -ErrorAction SilentlyContinue
    }
    $other = 'user'
    if ($Mode -eq 'user') { $other = 'auto' }
    $before = Join-Path (Get-WmOpenVpnDir $other) "$Name.ovpn"
    $wasAuto = $other -eq 'auto' -and (Test-Path -LiteralPath $before -PathType Leaf)
    Remove-Item -LiteralPath $before -Force -ErrorAction SilentlyContinue
    Write-WmOpenVpnFile -Path (Join-Path (Get-WmOpenVpnDir $Mode) "$Name.ovpn") -Text (New-WmOpenVpnConfig -Config $Config -AuthFile $auth) -Users:($Mode -eq 'user')
    if ($Mode -eq 'auto') {
        $null = Repair-WmOpenVpnService -Restart
    } elseif ($wasAuto -and (Get-Service -Name 'OpenVPNService' -ErrorAction SilentlyContinue)) {
        Restart-Service -Name 'OpenVPNService' -Force -ErrorAction Stop   # the service's tunnel of it stopped
    }
}

# The configuration removed (the cleanup): from both folders, its login's file; the service started again for the
# rest when it ran it.
function Remove-WmOpenVpnConfig {
    param([Parameter(Mandatory = $true)][string]$Name)
    $auto = Join-Path (Get-WmOpenVpnDir 'auto') "$Name.ovpn"
    $wasAuto = Test-Path -LiteralPath $auto -PathType Leaf
    foreach ($f in @($auto, (Join-Path (Get-WmOpenVpnDir 'user') "$Name.ovpn"), (Join-Path $script:WmOpenVpnAuthDir "$Name.auth"))) {
        if (Test-Path -LiteralPath $f -PathType Leaf) { Remove-Item -LiteralPath $f -Force -ErrorAction Stop }
    }
    if ($wasAuto -and (Get-Service -Name 'OpenVPNService' -ErrorAction SilentlyContinue)) { Restart-Service -Name 'OpenVPNService' -Force -ErrorAction Stop }
}
