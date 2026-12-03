# wmanager library: wifi, revision 1
# Wi-Fi: a network for every user of the computer (WPA2/WPA3, Personal or Enterprise), removed when the item goes.
#
# Group script: wmanager runs it as SYSTEM once, and again whenever this file changes or the value of a secret it
# names does (a password changed). It adds the network's profile for all users (netsh wlan add profile user=all),
# replacing one of that name. The password comes from the company's secrets: its name in PasswordSecret and in the
# wmanager-secrets line below (its value: wmanager-sign secret set). The profile is recorded: removing this item from
# the group, or the computer from the group, removes it at the next run; a new name removes the one before.
# Certificates it imports (Enterprise) stay. A computer without Wi-Fi (no adapter, or its service stopped) is left
# alone, without an error, and tried again at the next run. The panel's Wi-Fi page fills the settings and the secrets line: by hand,
# the line names the password's secret (Personal), the .pfx's (TLS), the login's two (PEAP 'login', for every user of
# the computer: it connects once someone signs in, not at the sign-in screen) or none (PEAP with a sign-in: no
# line), as a script naming a
# secret the company hasn't doesn't run. WPA3-Enterprise needs Windows 11. Needs the payload of v1.1 (lib\Wifi.ps1).
# wmanager-secrets: WifiPassword
$ErrorActionPreference = 'Stop'

# --- Settings -----------------------------------------------------------------------------------------------
$Ssid                = 'Office'             # the network's name (1-32 bytes)
$Security            = 'WPA2-Personal'      # WPA2-Personal, WPA3-Personal, WPA2-Enterprise or WPA3-Enterprise
$PasswordSecret      = 'WifiPassword'       # Personal: the password's secret (8-63 characters), named above
$Eap                 = 'PEAP'               # Enterprise: PEAP (a sign-in) or TLS (the computer's certificate)
$PeapSignIn          = 'user'               # PEAP: 'user' (the person's), 'computer' (in a domain) or 'login'
$LoginUserSecret     = ''                   # PEAP 'login': its user's secret (DOMAIN\user), named above
$LoginPasswordSecret = ''                   # PEAP 'login': its password's secret, named above too
$ServerNames         = ''                   # Enterprise: the RADIUS server's name in its certificate
$RootCaFile          = ''                   # Enterprise: its root certificate (.cer), in this group's folder
$PfxFile             = ''                   # TLS: the computer's certificate (.pfx), in this group's folder
$PfxPasswordSecret   = ''                   # TLS: the .pfx's password's secret, named above too
$Hidden              = $false               # $true: the network doesn't broadcast its name
$AutoConnect         = $true                # $false: listed, connected by hand
# ------------------------------------------------------------------------------------------------------------

$lib = Join-Path $env:ProgramData 'wmanager\lib'
. (Join-Path $lib 'Common.ps1')
. (Join-Path $lib 'Wifi.ps1')

function Get-Secret {
    param([string]$Name)
    if (-not $Name) { return '' }
    $v = [Environment]::GetEnvironmentVariable('WMANAGER_SECRET_' + $Name.ToUpperInvariant())
    if (-not $v) { throw "the secret $Name isn't given to this script: name it in the wmanager-secrets line" }
    return $v
}
function Get-GroupFile {
    param([string]$Name, [string]$What)
    if (-not $Name) { throw "$What is needed" }
    $path = Join-Path $env:WMANAGER_GROUP_DIR $Name
    if ($Name -match '[\\/]|^\.\.?$' -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "$What $Name isn't in the group's folder" }
    return $path
}

# Recorded by its script, a group script's (lib\Profiles.ps1): not one of a job, a sign-in or another kind
if ([string]$env:WMANAGER_SCRIPT -notmatch '^groups/[^/]+/scripts/[^/]+$') { throw 'the wifi item runs as a group script (in its scripts folder)' }
# No Wi-Fi on this computer now (a desktop without a Wi-Fi adapter, or its service stopped): not now, no error; tried
# again at the next run, so a card plugged in later gets the network
if (-not (Test-WmWifiThere)) {
    Write-Output 'No Wi-Fi on this computer now (no Wi-Fi adapter, or the WLAN service not running): the network is added once there is one.'
    exit $script:WmExitNotNow
}
$enterprise = $Security -like '*-Enterprise'
$password = ''
if (-not $enterprise) { $password = Get-Secret $PasswordSecret }
$loginUser, $loginPassword = '', ''
if ($enterprise -and $Eap -eq 'PEAP' -and $PeapSignIn -eq 'login') {   # read before anything is set
    $loginUser, $loginPassword = (Get-Secret $LoginUserSecret), (Get-Secret $LoginPasswordSecret)
}
$root = ''
if ($enterprise) {
    $cer = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (Get-GroupFile $RootCaFile 'RootCaFile')
    $root = $cer.Thumbprint
}
$problem = Test-WmWifiSettings -Ssid $Ssid -Security $Security -Password $password -Eap $Eap -SignIn $PeapSignIn `
                               -ServerNames $ServerNames -RootThumbprint $root -LoginUser $loginUser -LoginPassword $loginPassword
if ($problem) { throw $problem }

if ($enterprise) {
    # The server's root trusted by the computer; for TLS, the computer's certificate with its key
    Import-Certificate -FilePath (Get-GroupFile $RootCaFile 'RootCaFile') -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    if ($Eap -eq 'TLS') {
        $pw = ConvertTo-SecureString (Get-Secret $PfxPasswordSecret) -AsPlainText -Force
        $c = Import-PfxCertificate -FilePath (Get-GroupFile $PfxFile 'PfxFile') -CertStoreLocation Cert:\LocalMachine\My -Password $pw
        Write-Output "The computer's certificate $($c.Subject) is imported."
    }
}
$xml = New-WmWifiProfileXml -Ssid $Ssid -Security $Security -Password $password -Eap $Eap -SignIn $PeapSignIn `
                            -ServerNames $ServerNames -RootThumbprint $root -Hidden:$Hidden -Manual:(-not $AutoConnect)
# Recorded first (never a profile without its record); a failure over a profile of that name not wmanager's lets go of it
Set-WmProfile -Kind wifi -Name $Ssid -Source $env:WMANAGER_SCRIPT -Make {
    Add-WmWifiProfile -Xml $xml -Folder (Join-Path $script:WmStateDir 'wifi-profiles')
}
if ($enterprise -and $Eap -eq 'PEAP' -and $PeapSignIn -eq 'login') {
    Set-WmWifiLogin -Name $Ssid -Xml (New-WmWifiLoginXml -User $loginUser -Password $loginPassword)
    Write-Output "The login of $Ssid is set for every user."
}
Sync-WmProfiles -Kind wifi -Source $env:WMANAGER_SCRIPT -Keep @($Ssid)
Write-Output "The Wi-Fi network $Ssid ($Security) is set for every user."
exit 0
