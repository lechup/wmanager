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
    foreach ($o in 'ca', 'cert', 'key', 'pkcs12', 'tls-auth', 'tls-crypt', 'tls-crypt-v2', 'secret') {
        if ($Config -match "(?m)^\s*$o\s+(?!\[inline\])\S") { return "the .ovpn names a file for ${o}: put it inline (<${o}>...</${o}>), files beside it aren't copied" }
    }
    return ''
}

# The configuration as installed: the group's, its own auth-user-pass taken out and, with a login, one naming the
# login's file; CRLF line ends.
function New-WmOpenVpnConfig {
    param([Parameter(Mandatory = $true)][string]$Config, [string]$AuthFile = '')
    $lines = @(($Config -split "\r?\n") | Where-Object { $_ -notmatch '^\s*auth-user-pass(\s|$)' })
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

# A file written so only SYSTEM and the administrators read it (lib\Common.ps1), or every user too.
function Write-WmOpenVpnFile {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Text, [switch]$Users)
    New-Item -ItemType Directory -Force -Path (Split-Path $Path -Parent) | Out-Null
    [IO.File]::WriteAllText($Path, '', (New-Object Text.UTF8Encoding $false))
    if ($Users) { Set-WmExplicitAcl -Path $Path -ReadExecute @($script:WmUsersSid) } else { Set-WmExplicitAcl -Path $Path }
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false))
}

# OpenVPN's automatic service (OpenVPNService, which runs config-auto), a feature its MSI doesn't install by default
# (2.6, 2.7): added to the installed OpenVPN (tried, 2.7.9); an upgrade of it keeps its features.
function Add-WmOpenVpnService {
    if (Get-Service -Name 'OpenVPNService' -ErrorAction SilentlyContinue) { return }
    $p = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
           Where-Object { $_.DisplayName -like 'OpenVPN 2.*' -and $_.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$' }) | Select-Object -First 1
    if (-not $p) { throw "OpenVPN's MSI isn't installed: its automatic service can't be added" }
    $r = Start-Process -FilePath 'msiexec.exe' -ArgumentList "/i $($p.PSChildName) ADDLOCAL=OpenVPN.Service /qn /norestart" -Wait -PassThru
    if (-not (Get-Service -Name 'OpenVPNService' -ErrorAction SilentlyContinue)) { throw "OpenVPN's automatic service wasn't added (msiexec exit $($r.ExitCode))" }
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
    Remove-Item -LiteralPath (Join-Path (Get-WmOpenVpnDir $other) "$Name.ovpn") -Force -ErrorAction SilentlyContinue
    Write-WmOpenVpnFile -Path (Join-Path (Get-WmOpenVpnDir $Mode) "$Name.ovpn") -Text (New-WmOpenVpnConfig -Config $Config -AuthFile $auth) -Users:($Mode -eq 'user')
    if ($Mode -eq 'auto') {
        Add-WmOpenVpnService
        Set-Service -Name 'OpenVPNService' -StartupType Automatic -ErrorAction Stop
        Restart-Service -Name 'OpenVPNService' -Force -ErrorAction Stop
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
